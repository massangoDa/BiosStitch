#!/usr/bin/env python3
"""Core logic for building a flashable BIOS chip image from a dump + vendor file.

Design rules (v0.1):
- The dump is the base. Output size always equals dump size.
- Nothing is replaced unless its placement in the dump is established
  (full image / exact region / block-matched slice).
- Board-unique data (descriptor, ME, GbE/MAC, identity NVRAM, MSDM/DMI/serial
  candidates) is restored from the dump after replacement, by default.
- Every judgment carries its reasons; "unknown" refuses synthesis instead of
  guessing.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
import queue
import re
import shutil
import signal
import struct
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

IFD_SIGNATURE = b"\x5a\xa5\xf0\x0f"
REGION_NAMES = {
    0: "Descriptor", 1: "BIOS", 2: "ME/CSME", 3: "GbE", 4: "PDR",
    5: "DevExp1", 6: "BIOS2", 7: "IE", 8: "EC", 9: "DevExp2",
    10: "IE2", 11: "10GbE0", 12: "10GbE1", 13: "PTT", 14: "Reserved14",
    15: "Reserved15",
}
# Regions that are board-unique or strap/config bearing: keep by default.
KEEP_BY_DEFAULT = {"Descriptor", "ME/CSME", "GbE", "PDR", "EC", "PTT"}
PLACEHOLDERS = [
    b"To Be Filled By O.E.M.", b"Default string", b"System Serial Number",
    b"Not Applicable", b"To be filled by O.E.M.", b"0123456789",
    b"System manufacturer", b"System Product Name",
]
KEY_RE = re.compile(rb"(?<![A-Z0-9])[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}(?![A-Z0-9])")
LABEL_RE = re.compile(
    rb"(?i)(service\s*tag|serial\s*(?:number|no\.?)?|system\s*serial|"
    rb"asset\s*tag|uuid|mac\s*address)\W{0,24}([A-Za-z0-9][A-Za-z0-9\-]{5,35})"
)
KNOWN_FV_GUIDS = {
    # 8C8CE578 is the FFS2 file-system GUID, not NVRAM.
    "8c8ce578-8a3d-4f1c-9935-896185c32dd3": "FFS2 FV",
    "5473c07a-3dcb-4dca-bd6f-1e9689e7349a": "FFS3 FV",
    "fff12b8d-7696-4c8b-a985-2747075b4f50": "NVRAM",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fmt_size(n: int) -> str:
    for unit, div in (("MiB", 1 << 20), ("KiB", 1 << 10)):
        if n >= div and n % div == 0:
            return f"{n // div} {unit}"
    return f"{n} B"


def mask(text: str) -> str:
    if len(text) <= 4:
        return "****"
    return text[:2] + "*" * (len(text) - 4) + text[-2:]


@dataclass
class Region:
    index: int
    name: str
    base: int
    size: int

    @property
    def end(self) -> int:
        return self.base + self.size


@dataclass
class Fv:
    offset: int
    size: int
    guid: str
    header_len: int

    @property
    def end(self) -> int:
        return self.offset + self.size


@dataclass
class ProtectedRange:
    kind: str
    offset: int          # dump coordinates
    size: int
    confidence: str      # 高 / 中 / 低
    preview: str         # masked, never the raw secret
    enabled: bool = True
    note: str = ""


@dataclass
class Segment:
    """One row in the comparison table."""
    name: str
    dump_offset: int
    size: int
    official_offset: int | None   # None = not present in official file
    diff_ratio: float | None
    ff_ratio: float
    recommendation: str
    replace: bool
    protected: bool = False
    kind: str = "region"          # region | fv | gap | slice
    note: str = ""
    # Explicit flag for "推奨を適用"; never infer it from recommendation text.
    recommend_replace: bool = False


@dataclass
class Analysis:
    dump_path: str
    official_path: str
    dump_size: int
    official_size: int
    dump_sha256: str
    official_sha256: str
    classification: str
    confidence: str
    reasons: list[str] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    protected: list[ProtectedRange] = field(default_factory=list)
    dump_regions: list[Region] = field(default_factory=list)
    official_regions: list[Region] = field(default_factory=list)
    dump_fvs: list[Fv] = field(default_factory=list)
    official_fvs: list[Fv] = field(default_factory=list)
    synthesizable: bool = False


# ---------------------------------------------------------------- parsing

def parse_ifd(data: bytes) -> list[Region]:
    """Parse an Intel Flash Descriptor at offset 0. Empty list if absent."""
    if len(data) < 0x1000 or data[0x10:0x14] != IFD_SIGNATURE:
        return []
    flmap0 = struct.unpack_from("<I", data, 0x14)[0]
    frba = ((flmap0 >> 16) & 0xFF) << 4
    if frba == 0 or frba + 16 * 4 > 0x1000:
        frba = 0x40
    regions: list[Region] = []
    for i in range(16):
        flreg = struct.unpack_from("<I", data, frba + i * 4)[0]
        base = (flreg & 0x7FFF) << 12
        limit = (((flreg >> 16) & 0x7FFF) << 12) | 0xFFF
        if base > limit or limit >= len(data) and i > 1 and base >= len(data):
            continue
        if base >= len(data):
            continue
        size = min(limit + 1, len(data)) - base
        if size <= 0:
            continue
        regions.append(Region(i, REGION_NAMES.get(i, f"Region{i}"), base, size))
    # Descriptor itself is the first 4 KiB even if FLREG0 looks odd.
    if not any(r.index == 0 for r in regions):
        regions.insert(0, Region(0, "Descriptor", 0, 0x1000))
    return sorted(regions, key=lambda r: r.base)


def descriptor_regions(data: bytes) -> tuple[list[Region], dict]:
    """Recover regions from FLREG entries even if the IFD signature
    is destroyed.

    A full SPI dump whose 4 signature bytes at 0x10 were corrupted
    still carries a plausible Flash Descriptor: FLMAP0 points at the
    FLREG table, Descriptor/BIOS/ME regions are aligned, inside the
    file, and non-overlapping, and BIOS ends at the top of the chip.
    That is strong evidence this is a full image with a broken
    Descriptor -- not a BIOS-region-only file.  Returns ([], evidence)
    when the structure is not plausible enough to trust.
    """
    evidence: dict = {"signature": data[0x10:0x14].hex() if len(data) >= 0x14 else ""}
    if len(data) < 0x1000:
        return [], evidence
    flmap0 = struct.unpack_from("<I", data, 0x14)[0]
    frba = ((flmap0 >> 16) & 0xFF) << 4
    if frba == 0 or frba + 16 * 4 > 0x1000:
        frba = 0x40
    evidence["frba"] = frba
    regions: list[Region] = []
    for i in range(16):
        flreg = struct.unpack_from("<I", data, frba + i * 4)[0]
        base = (flreg & 0x7FFF) << 12
        limit = (((flreg >> 16) & 0x7FFF) << 12) | 0xFFF
        if base > limit or base >= len(data) or limit >= len(data):
            continue
        regions.append(Region(i, REGION_NAMES.get(i, f"Region{i}"),
                              base, limit + 1 - base))
    regions.sort(key=lambda r: r.base)
    evidence["plausible_regions"] = [r.name for r in regions]
    by_name = {r.name: r for r in regions}
    bios = by_name.get("BIOS")
    me = by_name.get("ME/CSME")
    descriptor = by_name.get("Descriptor")
    overlap = any(cur.base < prev.end
                  for prev, cur in zip(regions, regions[1:]))
    plausible = (
        len(regions) >= 3 and not overlap
        and descriptor is not None and descriptor.base == 0
        and bios is not None and bios.size >= (1 << 20)
        and bios.end == len(data)
        and me is not None and me.size >= 0x10000
        and ff_ratio(data[:0x1000]) > 0.5)
    evidence["plausible"] = plausible
    return (regions if plausible else []), evidence


def scan_fvs(data: bytes) -> list[Fv]:
    fvs: list[Fv] = []
    pos = 0
    while True:
        pos = data.find(b"_FVH", pos)
        if pos < 0:
            break
        start = pos - 40
        if start >= 0 and start + 56 <= len(data):
            length = struct.unpack_from("<Q", data, start + 32)[0]
            header_len = struct.unpack_from("<H", data, start + 48)[0]
            if 0x38 <= header_len <= 0x1000 and 0 < length <= len(data) - start \
                    and length % 8 == 0:
                guid = str(uuid.UUID(bytes_le=data[start + 16:start + 32]))
                if not any(f.offset == start for f in fvs):
                    fvs.append(Fv(start, int(length), guid, header_len))
        pos += 4
    return sorted(fvs, key=lambda f: f.offset)


def diff_ratio(a: bytes, b: bytes) -> float:
    n = min(len(a), len(b))
    if n == 0:
        return 1.0
    diff = 0
    step = 1 << 16
    for i in range(0, n, step):
        ca, cb = a[i:i + step], b[i:i + step]
        if ca != cb:
            diff += sum(x != y for x, y in zip(ca, cb))
    return diff / n


def ff_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return data.count(0xFF) / len(data)


def block_match_delta(dump: bytes, official: bytes, block: int = 0x1000):
    """Find dominant (dump_offset - official_offset) via exact block hashes.

    Returns (delta, matched_blocks, total_blocks). Only non-trivial blocks
    (not all-FF / all-00) count, so padding cannot fake a placement.
    """
    # Only blocks unique within the dump may vote: a repeated pattern
    # (padding, filler, duplicated tables) must not fake a placement.
    seen: dict[bytes, int] = {}
    duplicated: set[bytes] = set()
    for off in range(0, len(dump) - block + 1, block):
        chunk = dump[off:off + block]
        if chunk.count(0xFF) == block or chunk.count(0) == block:
            continue
        digest = hashlib.sha256(chunk).digest()
        if digest in seen:
            duplicated.add(digest)
        else:
            seen[digest] = off
    index = {d: o for d, o in seen.items() if d not in duplicated}
    votes: dict[int, int] = {}
    total = 0
    for off in range(0, len(official) - block + 1, block):
        chunk = official[off:off + block]
        if chunk.count(0xFF) == block or chunk.count(0) == block:
            continue
        total += 1
        hit = index.get(hashlib.sha256(chunk).digest())
        if hit is not None:
            votes[hit - off] = votes.get(hit - off, 0) + 1
    if not votes:
        return None, 0, total
    delta, matched = max(votes.items(), key=lambda kv: kv[1])
    return delta, matched, total


# ------------------------------------------------------- protected data

_LZMA_SECTION_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
_VSS_GUIDS = (
    "ddcf3616-3275-4164-98b6-fe85707ffe7d",   # EDK2 variable store (no auth)
    "aaf32c78-947b-439a-a180-2e144ec37792",   # EDK2 variable store (auth)
)


def _looks_like_nvar(blob: bytes) -> bool:
    """True when blob starts like an AMI NVAR store or EDK2 var store."""
    if blob[:4] == b"NVAR" or b"NVAR" in blob[:0x10]:
        return True
    if len(blob) >= 16:
        g = str(uuid.UUID(bytes_le=blob[:16]))
        if g in _VSS_GUIDS:
            return True
    return False


def boot_guard_measured_ranges(data: bytes) -> list[tuple[int, int]]:
    """Dump-offset ranges covered by the Boot Guard IBB digest.

    Anything restored from the old dump inside these ranges changes the
    measured IBB and fails verified boot, so protected ranges there must
    not be kept. Returns [] when no Boot Guard manifest is present.
    """
    if len(data) < 0x100:
        return []
    pos = data.rfind(b"__ACBP__", max(0, len(data) - (4 << 20)))
    if pos < 0:
        return []
    blob = data[pos:pos + 0x4000]
    ibbs = blob.find(b"__IBBS__")
    if ibbs < 0:
        return []
    layouts = []
    for base_off in (0x60, 0x38):
        p = ibbs + base_off
        if p + 4 > len(blob):
            continue
        alg, hsize = struct.unpack_from("<HH", blob, p)
        if alg not in (4, 0x0B, 0x0C) or not (1 <= hsize <= 64) \
                or p + 4 + hsize > len(blob):
            continue
        if base_off == 0x38:
            # CBnT: IbbHash struct at +0x38, then PostIbbHash at +4.
            q = p + 4 + hsize + 4
            if q + 4 > len(blob):
                continue
            alg, hsize = struct.unpack_from("<HH", blob, q)
            if alg not in (4, 0x0B, 0x0C) or not (1 <= hsize <= 64):
                continue
            p = q
        layouts.append(p + 4 + hsize)
    ranges: list[tuple[int, int]] = []
    for p in layouts:
        if p >= len(blob):
            continue
        count = blob[p]
        p += 1
        if not (0 < count <= 32) or p + count * 12 > len(blob):
            continue
        for flags_at in (2, 0):
            got = []
            ok = True
            for i in range(count):
                seg = p + i * 12
                flags = struct.unpack_from("<H", blob, seg + flags_at)[0]
                base_phys, size = struct.unpack_from("<II", blob, seg + 4)
                if flags & 1:
                    continue
                if base_phys > 0xFF000000:
                    off = len(data) - (0x100000000 - base_phys)
                else:
                    off = base_phys
                if off < 0 or size == 0 or off + size > len(data):
                    ok = False
                    break
                got.append((off, off + size))
            if ok and got:
                ranges.extend(got)
        if ranges:
            break
    return sorted(set(ranges))


def _lzma_decompress_store(payload: bytes) -> bytes | None:
    """Decompress an LZMA-alone payload (with or without 4-byte prefix)."""
    for candidate in (payload, payload[4:] if len(payload) > 17 else b""):
        if len(candidate) < 14:
            continue
        try:
            out = lzma.decompress(candidate, format=lzma.FORMAT_ALONE)
        except (lzma.LZMAError, EOFError):
            continue
        if out and len(out) <= (64 << 20):
            return out
    return None


def _ffs_file_nvar_kind(data: bytes, pos: int, size: int) -> str | None:
    """Classify a FFS file that holds NVRAM variables (raw or compressed).

    Only a store whose NVAR/var-store header is at the start counts:
    a huge compressed code volume that merely embeds the letters NVAR
    deep inside must not be mistaken for an identity store.
    """
    body = data[pos + 24:pos + size]
    if _looks_like_nvar(body[:0x40]):
        return "AMI NVAR" if b"NVAR" in body[:0x10] else "EDK2変数ストア"
    if size > (1 << 18):
        return None  # large compressed code volume, not a small var store
    p = pos + 24
    end = pos + size
    while p + 4 <= end:
        ssize = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16)
        stype = data[p + 3]
        if ssize < 4 or p + ssize > end:
            break
        if stype == 0x02 and ssize >= 0x18 + 14:
            guid = str(uuid.UUID(bytes_le=data[p + 4:p + 20]))
            data_off = struct.unpack_from("<H", data, p + 20)[0]
            if guid == _LZMA_SECTION_GUID and 0x18 <= data_off < ssize:
                unpacked = _lzma_decompress_store(data[p + data_off:p + ssize])
                if unpacked and _looks_like_nvar(unpacked[:0x40]):
                    return "NVAR（LZMA圧縮）"
        p += (ssize + 3) & ~3
    return None


def _iter_ffs_files(data: bytes, fv: Fv):
    """Yield (offset, size) for FFS files in one FV."""
    pos = (fv.offset + fv.header_len + 7) & ~7
    while pos + 24 <= fv.end:
        header = data[pos:pos + 24]
        if header == b"\xff" * 24 or header == b"\x00" * 24:
            break
        size = header[20] | (header[21] << 8) | (header[22] << 16)
        if size < 24 or pos + size > fv.end:
            break
        yield pos, size
        pos += (size + 7) & ~7


def is_nv_store_fv(data: bytes, fv: Fv) -> bool:
    """FV dedicated to NVRAM variables (NVRAM GUID or NVAR store file)."""
    if KNOWN_FV_GUIDS.get(fv.guid) == "NVRAM":
        return True
    head = data[fv.offset:min(fv.end, fv.offset + 0x200)]
    if b"NVAR" in head:
        return True
    for pos, size in _iter_ffs_files(data, fv):
        body = data[pos + 24:min(pos + size, pos + 24 + 0x40)]
        if _looks_like_nvar(body):
            return True
        break
    return False


def find_protected(dump: bytes, official: bytes,
                   official_delta: int | None,
                   regions: list[Region],
                   dump_fvs: list[Fv]) -> list[ProtectedRange]:
    out: list[ProtectedRange] = []
    measured = boot_guard_measured_ranges(dump)

    def add(kind, off, size, conf, preview, note=""):
        if off < 0 or size <= 0 or off + size > len(dump):
            return
        # Old bytes inside a Boot Guard measured range would break the
        # IBB digest: never "protect" (restore) them from the dump.
        if any(off < end and off + size > start for start, end in measured):
            return
        # Skip a range already covered by a larger protected range (e.g.
        # the Windows key inside a DVAR store).
        if any(p.offset <= off and off + size <= p.offset + p.size
               for p in out):
            return
        out[:] = [p for p in out
                  if not (off <= p.offset and p.offset + p.size <= off + size)]
        out.append(ProtectedRange(kind, off, size, conf, preview, True, note))

    # GbE MAC (first 6 bytes of the GbE region, plus the usual mirror).
    for r in regions:
        if r.name == "GbE" and r.size >= 6:
            mac = dump[r.base:r.base + 6]
            if mac not in (b"\xff" * 6, b"\x00" * 6) and not mac[0] & 1:
                add("GbE MACアドレス", r.base, 6, "高",
                    ":".join(f"{b:02x}" for b in mac[:3]) + ":**:**:**",
                    "GbE region全体も既定で保持")
            if r.size >= 0x1006:
                mac2 = dump[r.base + 0x1000:r.base + 0x1006]
                if mac2 == mac and mac not in (b"\xff" * 6, b"\x00" * 6):
                    add("GbE MACミラー", r.base + 0x1000, 6, "高",
                        ":".join(f"{b:02x}" for b in mac[:3]) + ":**:**:**")

    # ACPI MSDM table (OA3 Windows key). Never show the key itself.
    pos = 0
    while True:
        pos = dump.find(b"MSDM", pos)
        if pos < 0:
            break
        if pos + 36 <= len(dump):
            length = struct.unpack_from("<I", dump, pos + 4)[0]
            if 36 <= length <= 4096 and pos + length <= len(dump) \
                    and sum(dump[pos:pos + length]) % 256 == 0:
                add("ACPI MSDM (Windowsキー)", pos, length, "高",
                    "MSDM ****", "チェックサム一致")
        pos += 4

    # Dell DVAR board-identity store (service tag, Windows key, model...).
    # A real store starts on a 4 KiB boundary and fills consecutive
    # non-FF flash blocks (it can contain short FF gaps internally);
    # protect that block-aligned extent (capped at 128 KiB).
    for m in re.finditer(rb"DVAR", dump):
        off = m.start()
        if off % 0x1000 != 0:
            continue
        end = off
        while end + 0x1000 <= len(dump) and end - off < 0x20000:
            blk = dump[end:end + 0x1000]
            if blk == b"\xff" * 0x1000 or blk == b"\x00" * 0x1000:
                break
            end += 0x1000
        if end - off >= 0x100:
            add("Dell DVAR（個体設定）", off, end - off, "高",
                "DVAR ****", "Dell個体設定（シリアル/キー/機種情報）を含む")

    # Dell PPID record (piece-part ID / service tag string).
    for m in re.finditer(rb"PPID", dump):
        off = m.start()
        if off % 0x1000 != 0:
            continue
        end = off
        while end < len(dump) and end - off < 0x200:
            if dump[end:end + 4] == b"\xff\xff\xff\xff":
                break
            end += 1
        if end - off >= 12:
            printed = re.findall(rb"[\x20-\x7e]{6,}", dump[off + 4:end])
            text = printed[0].decode("ascii", errors="ignore") if printed else ""
            add("Dell PPID（シリアル情報）", off, end - off, "高",
                "PPID " + (mask(text) if text else "****"),
                "サービス情報/シリアルを含む")

    # NVRAM variable store FFS files (raw NVAR or small LZMA-wrapped NVAR).
    for fv in dump_fvs:
        for pos, size in _iter_ffs_files(dump, fv):
            kind = _ffs_file_nvar_kind(dump, pos, size)
            if kind:
                add("NVRAM変数ストア（FFS）", pos, size, "高",
                    f"{kind} ****",
                    "NVRAM変数を含むFFSファイル。保持すると設定/SecureBoot等を維持")

    # SMBIOS anchors.
    for sig in (b"_SM3_", b"_SM_"):
        pos = 0
        while True:
            pos = dump.find(sig, pos)
            if pos < 0:
                break
            add("SMBIOSアンカー", pos, 64, "中", sig.decode(),
                "DMI実体は近傍のFV/NVRAM側にあることが多い")
            pos += len(sig)

    # Windows-key-shaped strings present in dump but not at the mapped
    # official position (or official has a placeholder there).
    for m in KEY_RE.finditer(dump):
        token = m.group(0).decode()
        if len(set(token.replace("-", ""))) <= 2:
            continue  # XXXXX-XXXXX... style placeholder
        if official_delta is not None:
            o_off = m.start() - official_delta
            if 0 <= o_off and official[o_off:o_off + len(token)] == m.group(0):
                continue  # same in official: not board-unique evidence
        add("Windowsキー候補", m.start(), len(token), "中", mask(token),
            "公式側に同一文字列なし。誤検出ならチェックを外す")

    # Labelled serial / service tag / UUID / MAC strings (ASCII).
    for m in LABEL_RE.finditer(dump):
        label = m.group(1).decode(errors="replace")
        value = m.group(2).decode(errors="replace")
        if value.lower() in ("number", "address", "tag"):
            continue
        add(f"{label} 候補", m.start(2), len(m.group(2)), "中",
            mask(value), "ラベル近傍の文字列")

    # Placeholders in official where dump has real data at mapped position:
    # that range is exactly where the vendor expects board data to be kept.
    if official_delta is not None:
        for ph in PLACEHOLDERS:
            pos = 0
            while True:
                pos = official.find(ph, pos)
                if pos < 0:
                    break
                d_off = pos + official_delta
                if 0 <= d_off and d_off + len(ph) <= len(dump):
                    dump_slice = dump[d_off:d_off + len(ph)]
                    # Code-FV placeholders are false positives: restoring
                    # dump bytes there breaks signatures/hashes.
                    in_code_fv = any(
                        fv.offset <= d_off < fv.end
                        and KNOWN_FV_GUIDS.get(fv.guid) != "NVRAM"
                        for fv in dump_fvs)
                    if in_code_fv:
                        pos += len(ph)
                        continue
                    if dump_slice != ph and dump_slice.strip(b"\x00\xff "):
                        preview = dump_slice.split(b"\x00")[0][:24]
                        try:
                            text = preview.decode()
                        except UnicodeDecodeError:
                            text = "****"
                        add("DMIプレースホルダ対応箇所", d_off, len(ph), "高",
                            mask(text) if text else "****",
                            f"公式側は {ph.decode(errors='replace')!r}")
                pos += len(ph)

    # Identity-bearing FVs are handled as segments; note ranges inside an FV
    # so the user knows byte-level restore may affect FV file checksums.
    for p in out:
        if p.kind.startswith("NVRAM変数ストア"):
            continue  # whole FFS file range: restoring it keeps its checksum
        for fv in dump_fvs:
            if fv.offset <= p.offset < fv.end:
                p.note = (p.note + " / FV内: 可能ならFVごと保持が安全").strip(" /")
                break
    return sorted(out, key=lambda p: p.offset)


# ---------------------------------------------------------------- analysis

def analyze(dump_path: str | Path, official_path: str | Path) -> Analysis:
    dump = Path(dump_path).read_bytes()
    official = Path(official_path).read_bytes()
    a = Analysis(
        dump_path=str(dump_path), official_path=str(official_path),
        dump_size=len(dump), official_size=len(official),
        dump_sha256=sha256(dump), official_sha256=sha256(official),
        classification="不明", confidence="低",
    )
    a.dump_regions = parse_ifd(dump)
    a.official_regions = parse_ifd(official)
    a.dump_fvs = scan_fvs(dump)
    a.official_fvs = scan_fvs(official)

    if not a.dump_regions:
        recovered, _evidence = descriptor_regions(dump)
        if recovered:
            # Signature destroyed but FLREG structure intact: this is
            # a full image with a broken Descriptor, and the regions
            # (including Descriptor itself) can be repaired by
            # replacement from a full official image.
            a.dump_regions = recovered
            a.reasons.append(
                "Descriptor署名が壊れているが、FLREG表から区画を復元できた。"
                "フルイメージのDescriptor破損として扱う")
        else:
            a.reasons.append("ダンプ先頭にIntel Flash Descriptorが無い。"
                             "AMD/単一BIOS region/2チップ構成の可能性。全体を1区画として扱う")
            a.dump_regions = [Region(1, "BIOS", 0, len(dump))]

    bios_region = next((r for r in a.dump_regions if r.name == "BIOS"), None)
    official_delta: int | None = None   # dump_offset - official_offset
    mapped: list[tuple[Region, int]] = []  # (dump region, official offset)

    if a.official_regions and len(official) == len(dump):
        a.classification = "フルSPIイメージ"
        a.confidence = "高"
        a.reasons.append(f"公式側にもFlash Descriptorがあり、サイズがダンプと一致"
                         f" ({fmt_size(len(dump))})")
        official_delta = 0
        mapped = [(r, r.base) for r in a.dump_regions]
        a.synthesizable = True
    else:
        # Exact region-size match (BIOS region only / ME only, the common case).
        exact = [r for r in a.dump_regions if r.size == len(official)]
        # Prefer BIOS, then ME, when several regions share a size.
        exact.sort(key=lambda r: {"BIOS": 0, "ME/CSME": 1}.get(r.name, 2))
        if exact:
            r = exact[0]
            a.classification = f"{r.name} regionのみ（フル）"
            a.confidence = "高"
            a.reasons.append(f"公式サイズ {fmt_size(len(official))} がダンプの"
                             f"{r.name} region ({hex(r.base)}+{fmt_size(r.size)}) と一致")
            if a.official_fvs:
                a.reasons.append(f"公式側にUEFI FVを{len(a.official_fvs)}個検出")
            official_delta = r.base
            mapped = [(r, 0)]
            a.synthesizable = True
        else:
            delta, matched, total = block_match_delta(dump, official)
            coverage = matched / total if total else 0.0
            if delta is not None and matched >= 4 and coverage >= 0.25 \
                    and 0 <= delta and delta + len(official) <= len(dump):
                a.classification = "部分／差分スライス（位置特定済み）"
                a.confidence = "高" if coverage >= 0.6 else "中"
                a.reasons.append(
                    f"4KiBブロック照合: {matched}/{total} ({coverage:.0%}) が"
                    f"ダンプ {hex(delta)} への配置で一致。公式はフルではなく一部")
                official_delta = delta
                a.synthesizable = True
                seg = Segment(
                    name="公式スライス", dump_offset=delta, size=len(official),
                    official_offset=0,
                    diff_ratio=diff_ratio(dump[delta:delta + len(official)], official),
                    ff_ratio=ff_ratio(official),
                    recommendation="置き換え候補（一致ブロック以外が実質の更新部分）",
                    replace=True, kind="slice",
                    note="スライス外の区画はダンプのまま",
                    recommend_replace=True)
                a.segments.append(seg)
            elif bios_region and len(official) < bios_region.size \
                    and a.official_fvs:
                # Trimmed BIOS region (trailing FF omitted) is common, and the
                # boot block sits at the top, so end-alignment is plausible —
                # but not proven. Refuse to auto-place it.
                a.classification = "トリム済みBIOS regionの可能性（要確認）"
                a.confidence = "低"
                a.reasons.append(
                    f"公式 {fmt_size(len(official))} < BIOS region "
                    f"{fmt_size(bios_region.size)} でFVはあるが、ブロック照合で"
                    "配置を証明できなかった。末尾FF省略なら終端合わせだが、"
                    "推測では合成しない。BIOSUtilitiesの展開結果か、"
                    "regionサイズちょうどのファイルを用意してほしい")
            elif Path(official_path).suffix.lower() in (".exe", ".rcv", ".cap", ".cab"):
                a.classification = "コンテナ（展開が必要）"
                a.reasons.append("そのままではregionとして配置できない。"
                                 "BIOSUtilitiesで展開してから再解析する")
            else:
                a.reasons.append("サイズ一致もブロック照合も成立せず、配置を特定できない")

    # Region rows for full / exact-region cases.
    if mapped:
        for r in a.dump_regions:
            off = next((o for rr, o in mapped if rr.name == r.name), None)
            if off is None:
                a.segments.append(Segment(
                    name=r.name, dump_offset=r.base, size=r.size,
                    official_offset=None, diff_ratio=None,
                    ff_ratio=ff_ratio(dump[r.base:r.end]),
                    recommendation="公式に無いので保持", replace=False,
                    protected=r.name in KEEP_BY_DEFAULT))
            else:
                d = diff_ratio(dump[r.base:r.end], official[off:off + r.size])
                keep = r.name in KEEP_BY_DEFAULT
                broken_descriptor = (
                    r.name == "Descriptor"
                    and dump[0x10:0x14] != IFD_SIGNATURE)
                if broken_descriptor:
                    rec = "置き換え候補（Descriptor署名が壊れている）"
                else:
                    rec = ("個体固有/設定を含むため保持を推奨" if keep else
                           "置き換え候補" if d > 0.001 else "ほぼ同一（置き換えても同じ）")
                want_replace = broken_descriptor or (not keep and d > 0.001)
                a.segments.append(Segment(
                    name=r.name, dump_offset=r.base, size=r.size,
                    official_offset=off, diff_ratio=d,
                    ff_ratio=ff_ratio(official[off:off + r.size]),
                    recommendation=rec, replace=want_replace, protected=keep,
                    recommend_replace=want_replace))

    a.protected = find_protected(dump, official, official_delta,
                                 a.dump_regions, a.dump_fvs)

    # FV sub-rows inside the BIOS region: identity FVs default to keep, which
    # preserves FV/file checksums better than byte-level restore.
    if bios_region and official_delta is not None and a.synthesizable:
        for fv in a.dump_fvs:
            if not (bios_region.base <= fv.offset < bios_region.end):
                continue
            o_off = fv.offset - official_delta
            if o_off < 0 or o_off + fv.size > len(official):
                continue
            # An FV is replaced as a unit only when it is genuinely
            # identity-bearing (NVRAM FV, or holds DVAR/PPID/keys etc.).
            # A code FV that merely contains one NVRAM store file is
            # replaced normally; that file is restored byte-for-byte from
            # the dump by the protected-range step, so code stays new
            # while the variable store keeps its checksum/contents.
            identity = (
                KNOWN_FV_GUIDS.get(fv.guid) == "NVRAM"
                or is_nv_store_fv(dump, fv)
                or any(fv.offset <= p.offset < fv.end
                       and not p.kind.startswith("NVRAM変数ストア")
                       for p in a.protected)
            )
            d = diff_ratio(dump[fv.offset:fv.end], official[o_off:o_off + fv.size])
            label = KNOWN_FV_GUIDS.get(fv.guid, "FV")
            if identity and is_nv_store_fv(dump, fv):
                label = "NVRAM"
            elif identity and KNOWN_FV_GUIDS.get(fv.guid) != "NVRAM":
                label = "個体情報FV"
            a.segments.append(Segment(
                name=f"  └ {label} {fv.guid[:8]}…", dump_offset=fv.offset,
                size=fv.size, official_offset=o_off, diff_ratio=d,
                ff_ratio=ff_ratio(official[o_off:o_off + fv.size]),
                recommendation=("個体情報/NVRAMを含む可能性。保持を推奨"
                                if identity else "BIOS region置き換えに追随"),
                replace=not identity, protected=identity, kind="fv",
                note="保持するとregion置き換え後にこのFVだけダンプへ戻す",
                recommend_replace=not identity))

    # Gap children: BIOS-region bytes outside any FV (boot block, FIT,
    # padding). They are selectable children like FVs, so the parent
    # BIOS row never decides anything by itself.
    if bios_region and official_delta is not None and a.synthesizable:
        covered = sorted(
            (max(fv.offset, bios_region.base), min(fv.end, bios_region.end))
            for fv in a.dump_fvs
            if bios_region.base <= fv.offset < bios_region.end)
        cursor = bios_region.base
        gaps = []
        for start, end in covered:
            if start > cursor:
                gaps.append((cursor, start))
            cursor = max(cursor, end)
        if cursor < bios_region.end:
            gaps.append((cursor, bios_region.end))
        for start, end in gaps:
            o_off = start - official_delta
            if o_off < 0 or o_off + (end - start) > len(official):
                continue
            a.segments.append(Segment(
                name="  └ BIOS regionのFV以外（ブートブロック等）",
                dump_offset=start, size=end - start,
                official_offset=o_off,
                diff_ratio=diff_ratio(dump[start:end],
                                      official[o_off:o_off + end - start]),
                ff_ratio=ff_ratio(official[o_off:o_off + end - start]),
                recommendation="置き換え候補（起動コードを含む）",
                replace=True, protected=False, kind="gap",
                note="FVに属さないBIOS region部分",
                recommend_replace=True))
    a.segments.sort(key=lambda s: (s.dump_offset, 0 if s.kind == "region" else 1))
    return a


# ---------------------------------------------------------------- synthesis

@dataclass
class BuildResult:
    output_path: str
    sha256: str
    size: int
    report_path: str
    checks: list[str]
    uefiextract: str


def build_output_bytes(analysis: Analysis, dump: bytes | None = None,
                       official: bytes | None = None) -> tuple[bytes, list[str]]:
    """Compute the synthesized image in memory (no file written).

    The GUI right panel uses this for the before/after preview, so the
    previewed SHA-256 and changed ranges are exactly what synthesize()
    would save -- not an estimate from diff ratios.  Callers that
    already read and cached the input files may pass them as `dump` /
    `official`; their SHA-256 is still verified against the analysis so
    a stale cache cannot slip through.
    """
    if not analysis.synthesizable:
        raise ValueError(f"合成不可: {analysis.classification}。"
                         "配置が証明できていないファイルは書き込まない")
    if dump is None:
        dump = Path(analysis.dump_path).read_bytes()
    if official is None:
        official = Path(analysis.official_path).read_bytes()
    if sha256(dump) != analysis.dump_sha256 or sha256(official) != analysis.official_sha256:
        raise ValueError("解析後にファイルが変わっている。再解析してほしい")
    out = bytearray(dump)
    checks: list[str] = []

    def copy_into(off: int, size: int, src_off: int, label: str) -> None:
        """Copy exactly `size` bytes; never resize `out` by accident."""
        if off < 0 or off + size > len(out):
            raise ValueError(f"ダンプ側の範囲が不正: {label} "
                             f"0x{off:x}+0x{size:x}")
        if src_off < 0 or src_off + size > len(official):
            raise ValueError(f"公式側の範囲が足りない: {label} "
                             f"0x{src_off:x}+0x{size:x} > {len(official):#x}")
        out[off:off + size] = official[src_off:src_off + size]

    # Children decide: when FV sub-rows exist inside a region, the
    # parent region row is display-only and never replaces by itself.
    fv_children = [seg for seg in analysis.segments
                   if seg.kind in ("fv", "gap")]
    def has_children(seg):
        return any(seg.dump_offset <= c.dump_offset < seg.dump_offset + seg.size
                   for c in fv_children)
    for seg in analysis.segments:
        # Parent with FV children: base layer follows the children.
        # If any child is replaced, non-FV parts (boot block etc.) come
        # from official, then kept children are restored below.
        child_replaced = any(
            c.replace and seg.dump_offset <= c.dump_offset
            < seg.dump_offset + seg.size for c in fv_children)
        if seg.kind in ("region", "slice") and seg.official_offset is not None \
                and (child_replaced if has_children(seg) else seg.replace):
            copy_into(seg.dump_offset, seg.size, seg.official_offset,
                      seg.name.strip())
            checks.append(f"置換: {seg.name} {hex(seg.dump_offset)}+{fmt_size(seg.size)}")
    for seg in fv_children:
        if seg.official_offset is None:
            continue
        if seg.replace:
            copy_into(seg.dump_offset, seg.size, seg.official_offset,
                      seg.name.strip())
            checks.append(f"置換(FV): {seg.name.strip()} {hex(seg.dump_offset)}")
        else:
            out[seg.dump_offset:seg.dump_offset + seg.size] = \
                dump[seg.dump_offset:seg.dump_offset + seg.size]
            checks.append(f"保持(FV): {seg.name.strip()} {hex(seg.dump_offset)}")
    for p in analysis.protected:
        if p.enabled:
            out[p.offset:p.offset + p.size] = dump[p.offset:p.offset + p.size]
            checks.append(f"保護復元: {p.kind} {hex(p.offset)}+{p.size}B")

    # Verification: size, protected equality, IFD, FVs.  Explicit raises
    # (not assert, which `python -O` strips) so a bad mapping can never
    # be written to a chip silently.
    if len(out) != len(dump):
        raise ValueError(f"合成後のサイズがダンプと一致しない: "
                         f"{len(out)} != {len(dump)}")
    checks.append(f"サイズ一致: {fmt_size(len(out))} == ダンプ")
    for p in analysis.protected:
        if p.enabled and bytes(out[p.offset:p.offset + p.size]) != dump[p.offset:p.offset + p.size]:
            raise ValueError(f"保護範囲が一致しない: {p.kind}")
    checks.append("有効な保護範囲はすべてダンプと一致")
    if dump[0x10:0x14] == IFD_SIGNATURE:
        checks.append("Flash Descriptor署名: " +
                      ("維持" if out[0x10:0x14] == IFD_SIGNATURE else "消失（異常）"))
    checks.append(f"出力内FV: {len(scan_fvs(bytes(out)))}個"
                  f"（ダンプ {len(analysis.dump_fvs)}個 / 公式 {len(analysis.official_fvs)}個）")
    return bytes(out), checks


def changed_ranges(before: bytes, after: bytes,
                   block: int = 0x1000) -> list[tuple[int, int]]:
    """Merged [start, end) ranges that differ, at block granularity.

    Block granularity keeps this O(blocks) with C-speed slice compares
    instead of a per-byte Python loop over a 16 MiB image, which is
    what the GUI needs on every checkbox toggle.
    """
    ranges: list[tuple[int, int]] = []
    n = min(len(before), len(after))
    for start in range(0, n, block):
        end = min(start + block, n)
        if before[start:end] != after[start:end]:
            if ranges and ranges[-1][1] == start:
                ranges[-1] = (ranges[-1][0], end)
            else:
                ranges.append((start, end))
    if len(before) != len(after):
        ranges.append((n, max(len(before), len(after))))
    return ranges


def count_changed_bytes(before: bytes, after: bytes,
                        block: int = 0x1000) -> int:
    """Number of bytes that differ, comparing 4KiB blocks first.

    Whole blocks that compare equal are skipped at C speed; inside a
    differing block, XOR + `bytes.count(0)` counts in C as well, so
    this stays fast even for a fully replaced 16-64 MiB image.
    """
    n = min(len(before), len(after))
    changed = abs(len(before) - len(after))
    for start in range(0, n, block):
        end = min(start + block, n)
        ca, cb = before[start:end], after[start:end]
        if ca == cb:
            continue
        size = end - start
        xor = int.from_bytes(ca, "big") ^ int.from_bytes(cb, "big")
        changed += size - xor.to_bytes(size, "big").count(0)
    return changed


def synthesize(analysis: Analysis, output_path: str | Path,
               uefiextract_path: str | None = None,
               cancel_event=None, progress=None) -> BuildResult:
    out, checks = build_output_bytes(analysis)
    output_path = Path(output_path)
    if output_path.resolve() in (Path(analysis.dump_path).resolve(),
                                 Path(analysis.official_path).resolve()):
        raise ValueError("入力ファイルへの上書きは禁止")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(out))
    digest = sha256(bytes(out))
    Path(str(output_path) + ".sha256").write_text(
        f"{digest}  {output_path.name}\n", encoding="utf-8")

    uefi_msg = run_uefiextract(output_path, uefiextract_path,
                               cancel_event=cancel_event, progress=progress)
    checks.append(uefi_msg)

    report = {
        "classification": analysis.classification,
        "confidence": analysis.confidence,
        "reasons": analysis.reasons,
        "dump": {"path": analysis.dump_path, "size": analysis.dump_size,
                 "sha256": analysis.dump_sha256},
        "official": {"path": analysis.official_path, "size": analysis.official_size,
                     "sha256": analysis.official_sha256},
        "output": {"path": str(output_path), "size": len(out), "sha256": digest},
        "segments": [asdict(s) for s in analysis.segments],
        "protected": [asdict(p) for p in analysis.protected],
        "checks": checks,
    }
    report_path = Path(str(output_path) + ".report.json")
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                           encoding="utf-8")
    return BuildResult(str(output_path), digest, len(out), str(report_path),
                       checks, uefi_msg)


def find_uefiextract(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() or shutil.which(explicit) else None
    import tools_setup
    bundled = tools_setup.uefiextract_path()
    if bundled.exists():
        return str(bundled)
    for name in ("UEFIExtract", "uefiextract", "UEFIExtract.exe"):
        hit = shutil.which(name)
        if hit:
            return hit
    return None


def _tools_env() -> dict:
    """PATH with tools/ first, so BIOSUtilities finds 7zzs/uefiextract."""
    env = dict(os.environ)
    try:
        import tools_setup
        env["PATH"] = str(tools_setup.TOOLS_DIR) + os.pathsep + env.get("PATH", "")
    except Exception:  # noqa: BLE001
        pass
    return env


def _kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    proc.wait(timeout=5)


def run_streaming(cmd: list[str], timeout: float = 180,
                  cancel_event: threading.Event | None = None,
                  progress=None, cwd: str | None = None):
    """Run a child with stdin closed, streaming output line by line.

    Returns (returncode or None, log text, status) where status is
    "ok" / "timeout" / "cancelled" / "error".  Closing stdin and
    killing the whole process group matter: BIOSUtilities pauses with
    input("Press any key to exit...") unless -e is given, and a child
    left waiting on stdin looks exactly like a hang.
    """
    lines: list[str] = [f"$ {' '.join(cmd)}"]
    if progress:
        progress(lines[0])
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace",
            bufsize=1, cwd=cwd, env=_tools_env(),
            start_new_session=(os.name == "posix"))
    except Exception as e:  # noqa: BLE001
        return None, "\n".join(lines + [f"実行失敗: {e}"]), "error"
    q: queue.Queue = queue.Queue()

    def reader():
        try:
            for line in proc.stdout:
                q.put(line.rstrip("\r\n"))
        except (OSError, ValueError):
            pass
        q.put(None)

    threading.Thread(target=reader, daemon=True).start()
    deadline = time.monotonic() + timeout
    status = "ok"
    while True:
        if cancel_event is not None and cancel_event.is_set():
            status = "cancelled"
            _kill_tree(proc)
            break
        if time.monotonic() > deadline:
            status = "timeout"
            _kill_tree(proc)
            break
        try:
            line = q.get(timeout=0.2)
        except queue.Empty:
            if proc.poll() is not None and q.empty():
                break
            continue
        if line is None:
            break
        lines.append(line)
        if progress and line:
            progress(line)
    # Drain whatever arrived while killing.
    while True:
        try:
            line = q.get(timeout=0.2)
        except queue.Empty:
            break
        if line is None:
            break
        lines.append(line)
        if progress and line:
            progress(line)
    proc.wait(timeout=10)
    if status == "timeout":
        lines.append(f"{timeout:.0f}秒で終わらなかったので打ち切った")
    elif status == "cancelled":
        lines.append("中止した（子プロセスも終了させた）")
    lines.append(f"終了コード{proc.returncode}")
    return proc.returncode, "\n".join(lines), status


def run_uefiextract(image: Path, explicit: str | None = None,
                    cancel_event: threading.Event | None = None,
                    progress=None) -> str:
    exe = find_uefiextract(explicit)
    if not exe:
        return "UEFIExtract: 未検出（内部FV走査のみ実施）"
    code, log, status = run_streaming(
        [exe, str(image), "report"], timeout=180,
        cancel_event=cancel_event, progress=progress,
        cwd=str(image.parent))
    if status != "ok":
        return f"UEFIExtract: {status}（{log.splitlines()[-2] if len(log.splitlines()) > 1 else log}）"
    report_file = Path(str(image) + ".report.txt")
    detail = ""
    if report_file.exists():
        text = report_file.read_text(errors="replace")
        lines = text.splitlines()
        # UEFIExtract labels normal placeholder/deleted entries as
        # "Invalid" (FPT placeholders, old NVAR versions), so those must
        # not be counted as problems. Only actual parser errors matter.
        bad = [ln for ln in lines
               if re.search(r"\b(parse error|error|failed|corrupt|"
                            r"truncated|unparsable)\b", ln, re.I)]
        detail = f"、レポート{len(lines)}行" + (
            f"、エラー行{len(bad)}件（レポート参照）" if bad
            else "、パースエラー行なし")
    return f"UEFIExtract: 終了コード{code}{detail}"


# ------------------------------------------------------- BIOSUtilities glue

def find_biosutilities(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() or shutil.which(explicit) else None
    import tools_setup
    bundled = tools_setup.biosutilities_main()
    if bundled.exists():
        return str(bundled)
    for cand in (Path.home() / "BIOSUtilities" / "main.py",
                 Path.home() / "biosutilities" / "main.py"):
        if cand.exists():
            return str(cand)
    return shutil.which("biosutilities")


# BIOSUtilities main.py tries every utility in a fixed order and the
# first one (Apple EFI PKG) shells out to 7-Zip even for a Dell .rcv,
# so a missing 7z crashes the whole run before Dell is ever tried --
# and then it pauses for a keypress.  Run one utility at a time with
# -u instead: unrelated formats and their external deps cannot block
# the format the file actually is, and each failure is isolated.
_UTILITIES_BY_SUFFIX = {
    ".rcv": ["DellPfsExtract"],
    ".cap": ["AmiPfatExtract", "AmiUcpExtract", "InsydeIfdExtract",
             "DellPfsExtract"],
    ".pkg": ["DellPfsExtract", "AppleEfiPkgExtract"],
}
_UTILITIES_ALL = [
    "DellPfsExtract", "AmiPfatExtract", "AmiUcpExtract",
    "InsydeIfdExtract", "PhoenixTdkExtract", "PanasonicBiosExtract",
    "VaioPackageExtract", "FujitsuSfxExtract", "FujitsuUpcExtract",
    "AwardBiosExtract", "PortwellEfiExtract", "ToshibaComExtract",
    "AppleEfiPkgExtract", "AppleEfiPbzxExtract", "AppleEfiIm4pSplit",
]


def run_biosutilities(official_path: str | Path, work_dir: str | Path,
                      explicit: str | None = None,
                      cancel_event: threading.Event | None = None,
                      progress=None, timeout: float = 180,
                      ) -> tuple[list[Path], str]:
    """Extract a vendor container. Returns (extracted files, log text)."""
    official = Path(official_path)
    if official.suffix.lower() in (".bin", ".rom"):
        return [official], \
            "展開済みファイルなので展開しない。そのまま比較に使う"
    tool = find_biosutilities(explicit)
    if not tool:
        return [], ("BIOSUtilitiesがまだ用意できていない。"
                    "起動時の自動取得が終わるか、再試行してほしい")
    if tool.endswith(".py"):
        import sys
        import tools_setup
        python = str(tools_setup.venv_python()) \
            if tools_setup.venv_python().exists() else sys.executable
        base_cmd = [python, tool]
    else:
        base_cmd = [tool]
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    utilities = _UTILITIES_BY_SUFFIX.get(official.suffix.lower(),
                                         _UTILITIES_ALL)
    logs: list[str] = []
    for util in utilities:
        if cancel_event is not None and cancel_event.is_set():
            logs.append("中止した")
            break
        # One subdir per utility so a failed attempt's leftovers are
        # never mistaken for the successful attempt's output.
        attempt = work / util
        attempt.mkdir(parents=True, exist_ok=True)
        before = {p for p in attempt.rglob("*") if p.is_file()}
        # -e: do not pause for a keypress on exit (the v0.5 hang).
        cmd = base_cmd + ["-e", "-u", util, "-o", str(attempt),
                          str(official)]
        if progress:
            progress(f"BIOSUtilities: {util} で展開を試す")
        code, log, status = run_streaming(
            cmd, timeout=timeout, cancel_event=cancel_event,
            progress=progress)
        logs.append(log)
        after = sorted(p for p in attempt.rglob("*")
                       if p.is_file() and p not in before
                       and p.stat().st_size > 0)
        if after:
            logs.append(f"{util}: {len(after)}件を展開した")
            return after, "\n".join(logs)
        if status == "cancelled":
            break
        if "ModuleNotFoundError" in log:
            mod = log.rsplit("No module named ", 1)[-1].splitlines()[0] \
                .strip().strip("'\"")
            logs.append(
                f"対処: BIOSUtilitiesの依存モジュール {mod} が無い。"
                ".venvの再作成（外部ツールを再試行）で入るはず。"
                "展開済み.binを直接選んでもよい")
            break
        if "requirement could not be found" in log:
            logs.append(f"{util}: 外部依存が無いので飛ばした"
                        "（7-Zipは起動時にtools/へ用意される）")
        elif status == "timeout":
            logs.append(f"{util}: 時間切れで打ち切った。次の形式を試す")
        else:
            logs.append(f"{util}: この形式ではない（終了コード{code}）")
    return [], "\n".join(logs)


def score_extracted_candidate(path: Path, dump_size: int,
                              region_sizes: list[int]) -> int:
    try:
        if path.stat().st_size > (256 << 20):
            return -1
        data = path.read_bytes()
    except OSError:
        return -1
    score = 0
    if len(data) == dump_size:
        score += 50
    if len(data) in region_sizes:
        score += 40
    if parse_ifd(data):
        score += 20
    score += min(len(scan_fvs(data)), 10)
    name = path.name.lower()
    if "bios" in name or "system" in name:
        score += 10
    if path.suffix.lower() in (".bin", ".rom"):
        score += 5
    return score
