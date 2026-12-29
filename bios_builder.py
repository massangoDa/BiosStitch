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
import map_layout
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
# OA3/Windows keys in Dell DVAR stores use a wider alphabet than the
# classic 24-character set (e.g. they can contain N), so match the
# 5x5 shape over A-Z0-9 and filter placeholders/letter-only strings.
KEY_RE = re.compile(
    rb"(?<![A-Z0-9])[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}(?![A-Z0-9])")
# Same product-key shape stored as UTF-16LE (some OEM strings).
KEY16_RE = re.compile(
    rb"(?<![A-Z0-9]\x00)(?:[A-Z0-9]\x00){5}"
    rb"(?:-\x00(?:[A-Z0-9]\x00){5}){4}"
    rb"(?![A-Z0-9]\x00)")
LABEL_RE = re.compile(
    rb"(?i)(service\s*tag|serial\s*(?:number|no\.?)?|system\s*serial|"
    rb"asset\s*tag|uuid|mac\s*address)\W{0,24}([A-Za-z0-9][A-Za-z0-9\-]{5,35})"
)
# Decoded-text equivalent of LABEL_RE (used for UTF-16LE strings).
LABEL_TEXT_RE = re.compile(
    r"(?i)(service\s*tag|serial\s*(?:number|no\.?)?|system\s*serial|"
    r"asset\s*tag|uuid|mac\s*address)(\W{0,24})"
    r"([A-Za-z0-9][A-Za-z0-9\-]{5,35})"
)
_UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
ASUS_SMBIOS_GUID = "fd44820b-f1ab-41c0-ae4e-0c55556eb9bd"
_LENV_BLOCK_SIZE = 0x1000
_LDBG_BLOCK_SIZE = 0x2000
_INSYDE_DMI_SIZE = 0x1000
_GBE_NVM_SUM = 0xBABA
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


def fmt_diff(ratio: float | None, diff_bytes: int | None = None) -> str:
    """Show mismatch count with ratio; '一致' only when truly identical."""
    if ratio is None and diff_bytes is None:
        return "-"
    if diff_bytes is None:
        diff_bytes = 0 if ratio == 0 else 1
    if diff_bytes == 0:
        return "一致"
    if ratio is None:
        return fmt_size(diff_bytes)
    pct = "<0.01%" if ratio < 0.0001 else f"{ratio:.2%}"
    return f"{fmt_size(diff_bytes)} ({pct})"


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
    # Whole FFS file range: transplanted byte-for-byte even when the
    # containing FV is replaced, so the file's own checksum stays valid.
    file_level: bool = False
    # Decoded value for GUI display only (never logged/reported).
    display_value: str = field(default="", repr=False)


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
    # Number of differing bytes (None = not compared).  0 means identical.
    diff_bytes: int | None = None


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
        attrs = header[19]
        size = header[20] | (header[21] << 8) | (header[22] << 16)
        hdr = 24
        if attrs & 0x01 and size == 0:  # FFS_ATTRIB_LARGE_FILE
            if pos + 32 > fv.end:
                break
            size = struct.unpack_from("<Q", data, pos + 24)[0]
            hdr = 32
        if size < hdr or pos + size > fv.end:
            break
        yield pos, size
        pos += (size + 7) & ~7


def _all_ffs_files(data: bytes, fvs: list[Fv]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for fv in fvs:
        out.extend(_iter_ffs_files(data, fv))
    return out


def _containing_ffs(off: int, size: int,
                    files: list[tuple[int, int]]) -> tuple[int, int] | None:
    """Smallest FFS file that fully contains [off, off+size)."""
    holder = None
    for pos, fsize in files:
        if pos <= off and off + size <= pos + fsize \
                and (holder is None or fsize < holder[1]):
            holder = (pos, fsize)
    return holder


def gbe_nvm_checksum_valid(region: bytes) -> bool:
    if len(region) < 0x80:
        return False
    return sum(struct.unpack_from("<64H", region, 0)) & 0xFFFF == _GBE_NVM_SUM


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


def _lenv_block_valid(data: bytes, off: int) -> bool:
    """Validate one Lenovo LENV block (XOR body + checksum + entry walk)."""
    if off < 0 or off + _LENV_BLOCK_SIZE > len(data) \
            or data[off:off + 4] != b"LENV":
        return False
    _magic, _gen, entry_count, _access, key, checksum = \
        struct.unpack_from("<4sIIBBH", data, off)
    if entry_count > 0x40:
        return False
    raw = data[off:off + _LENV_BLOCK_SIZE]
    if sum(raw[0x10:]) & 0xFFFF != checksum:
        return False
    body = bytes(b ^ key for b in raw[0x10:])
    p = 0
    for _ in range(entry_count):
        if p + 0x18 > len(body):
            return False
        dsize = struct.unpack_from("<I", body, p + 0x10)[0]
        if dsize > 0x800:
            return False
        p += 0x18 + dsize
        if p > len(body):
            return False
    tail = body[p:]
    pad = {0x00, 0xFF, key}
    return not tail or set(tail) <= pad \
        or all(b in pad for b in tail[:16])


def _lenv_ranges(data: bytes) -> list[tuple[int, int]]:
    """Contiguous LENV/LDBG store runs: (offset, size).

    LENV blocks are pair copies 0x1000 apart; the LDBG journal, when
    present, sits 0x2000 bytes right before the first copy.
    """
    valid: list[int] = []
    pos = 0
    while True:
        pos = data.find(b"LENV", pos)
        if pos < 0:
            break
        if _lenv_block_valid(data, pos):
            valid.append(pos)
        pos += 4
    runs: list[list[int]] = []
    for off in sorted(set(valid)):
        if runs and off == runs[-1][1]:
            runs[-1][1] = off + _LENV_BLOCK_SIZE
        else:
            runs.append([off, off + _LENV_BLOCK_SIZE])
    out: list[tuple[int, int]] = []
    for start, end in runs:
        ldbg = start - _LDBG_BLOCK_SIZE
        if ldbg >= 0 and data[ldbg:ldbg + 4] == b"LDBG":
            write_off = struct.unpack_from("<I", data, ldbg + 4)[0]
            if 0x20 <= write_off <= _LDBG_BLOCK_SIZE:
                start = ldbg
        out.append((start, end - start))
    return out


def _evsa_store_at(data: bytes, sig_pos: int) -> tuple[int, int] | None:
    """Validate a Phoenix EVSA store whose 'EVSA' signature is at sig_pos."""
    if sig_pos < 4 or data[sig_pos:sig_pos + 4] != b"EVSA":
        return None
    start = sig_pos - 4
    if start + 0x14 > len(data) or data[start] != 0xEC:
        return None
    if struct.unpack_from("<H", data, start + 2)[0] != 0x14:
        return None
    # Checksum covers the entry from Size (offset +2) to the end (+0x14).
    if (data[start + 1] + sum(data[start + 2:start + 0x14])) & 0xFF:
        return None
    store_size = struct.unpack_from("<I", data, start + 12)[0]
    if store_size <= 0x14 or store_size > 0x400000 \
            or start + store_size > len(data):
        return None
    end = start + store_size
    p = start + 0x14
    entries = 0
    while p < end:
        etype = data[p]
        if etype in (0x00, 0xFF):
            break
        if etype not in (0xED, 0xE1, 0xEE, 0xE2, 0xEF, 0xE3, 0x83):
            return None
        if p + 4 > end:
            return None
        hsize = struct.unpack_from("<H", data, p + 2)[0]
        if hsize < 4 or p + hsize > end:
            return None
        if etype in (0xEF, 0xE3, 0x83):
            if p + 12 > end:
                return None
            attrs = struct.unpack_from("<I", data, p + 8)[0]
            if attrs & 0x10000000:
                if p + 16 > end:
                    return None
                body_size = struct.unpack_from("<I", data, p + 12)[0]
                if p + 16 + body_size > end:
                    return None
                p += 16 + body_size
                entries += 1
                continue
            if hsize < 12:
                return None
        if (data[p + 1] + sum(data[p + 2:p + hsize])) & 0xFF:
            return None
        p += hsize
        entries += 1
    if entries == 0:
        return None
    return start, store_size


def _evsa_ranges(data: bytes) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    pos = 0
    while True:
        pos = data.find(b"EVSA", pos)
        if pos < 0:
            break
        got = _evsa_store_at(data, pos)
        if got is not None:
            out.append(got)
        pos += 4
    return out


def _insyde_dmi_valid(data: bytes, off: int) -> bool:
    """Validate an Insyde $DMI store (0x1000 bytes, FF padded)."""
    if off < 0 or off + _INSYDE_DMI_SIZE > len(data) \
            or data[off:off + 4] != b"$DMI":
        return False
    p = off + 4
    end = off + _INSYDE_DMI_SIZE
    records = 0
    while p + 5 <= end:
        stype = data[p]
        if stype == 0xFF:
            break
        state = data[p + 2]
        rsize = struct.unpack_from("<H", data, p + 3)[0]
        if state not in (0x00, 0xFF) or rsize < 5 or p + rsize > end:
            return False
        p += rsize
        records += 1
    if records == 0:
        return False
    return all(b == 0xFF for b in data[p:end])


def find_protected(dump: bytes, official: bytes,
                   official_delta: int | None,
                   regions: list[Region],
                   dump_fvs: list[Fv],
                   mappings: list[tuple[int, int, int]] | None = None,
                   ) -> list[ProtectedRange]:
    """Find board-unique data to restore from the dump after replacement.

    `mappings` is an optional list of proven (dump_offset, official_offset,
    size) ranges when the official file maps in several pieces instead of
    one uniform `official_delta`.
    """
    out: list[ProtectedRange] = []
    measured = boot_guard_measured_ranges(dump)
    ffs_files = _all_ffs_files(dump, dump_fvs)

    def mapped_official(d_pos: int, length: int) -> int | None:
        if mappings is not None:
            for d_off, o_off, size in mappings:
                if d_off <= d_pos and d_pos + length <= d_off + size:
                    return o_off + (d_pos - d_off)
            return None
        if official_delta is not None:
            return d_pos - official_delta
        return None

    def add(kind, off, size, conf, preview, note="", file_level=False,
            display_value=""):
        if off < 0 or size <= 0 or off + size > len(dump):
            return
        # Old bytes inside a Boot Guard measured range would break the
        # IBB digest: never "protect" (restore) them from the dump.
        if any(off < end and off + size > start for start, end in measured):
            return
        # Skip a range already covered by a larger protected range (e.g.
        # the Windows key inside a DVAR store).
        if any(p.offset <= off and off + size <= p.offset + p.size
               for p in out) and "Windowsキー" not in kind:
            return
        out[:] = [p for p in out
                  if not (off <= p.offset and p.offset + p.size <= off + size)]
        out.append(ProtectedRange(kind, off, size, conf, preview, True, note,
                                  file_level, display_value))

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
    for pos, size in ffs_files:
        kind = _ffs_file_nvar_kind(dump, pos, size)
        if kind:
            add("NVRAM変数ストア（FFS）", pos, size, "高",
                f"{kind} ****",
                "NVRAM変数を含むFFSファイル。保持すると設定/SecureBoot等を維持",
                file_level=True)

    # Lenovo ThinkPad/consumer LENV store: XOR-obfuscated identity fields
    # (serial, UUID, MTM, product name) and the OA3/Windows license key.
    for off, size in _lenv_ranges(dump):
        add("Lenovo LENV（個体情報/OA3キー）", off, size, "高",
            "LENV ****",
            "XOR難読化された個体情報とWindowsキー。LDBG/LENVブロックごと保持")
        # Decode LENV entries (XOR body) and surface the OA3 key and
        # serial-like strings individually, masked by default.
        for blk in range(off, off + size, _LENV_BLOCK_SIZE):
            if dump[blk:blk + 4] != b"LENV" \
                    or not _lenv_block_valid(dump, blk):
                continue
            _m, _gen, count, _acc, xkey, _chk = struct.unpack_from(
                "<4sIIBBH", dump, blk)
            body = bytes(b ^ xkey
                         for b in dump[blk + 0x10:blk + _LENV_BLOCK_SIZE])
            p = 0
            for _i in range(count):
                if p + 0x18 > len(body):
                    break
                dsize = struct.unpack_from("<I", body, p + 0x10)[0]
                payload = body[p + 0x18:p + 0x18 + dsize]
                for m in KEY_RE.finditer(payload):
                    token = m.group(0).decode()
                    if any(c.isdigit() for c in token):
                        add("Windowsキー（LENV内）",
                            blk + 0x10 + p + 0x18 + m.start(), len(token),
                            "高", mask(token),
                            f"LENVエントリ内（XOR 0x{xkey:02x} で難読化）",
                            display_value=token)
                p += 0x18 + dsize

    # Phoenix EVSA variable stores holding OA3 license / identity variables.
    evsa_files_done: set[tuple[int, int]] = set()
    for off, size in _evsa_ranges(dump):
        holder = _containing_ffs(off, size, ffs_files)
        if holder is not None:
            if holder in evsa_files_done:
                continue
            evsa_files_done.add(holder)
            add("Phoenix EVSA（ライセンス/個体情報）", holder[0], holder[1],
                "高", "EVSA ****",
                "Phoenix NVRAM変数ストア（Windowsライセンス/個体情報）。"
                "FFSファイル単位で保持", file_level=True)
        else:
            add("Phoenix EVSA（ライセンス/個体情報）", off, size, "高",
                "EVSA ****",
                "Phoenix NVRAM変数ストア（Windowsライセンス/個体情報）")

    # ASUS SMBiosFlashData FFS file (serial/MAC/UUID identity data).
    asus_found = False
    for pos, size in ffs_files:
        if str(uuid.UUID(bytes_le=dump[pos:pos + 16])) == ASUS_SMBIOS_GUID:
            add("ASUS SMBiosFlashData（個体情報）", pos, size, "高",
                "SMBiosFlashData ****",
                "シリアル/MAC/UUID等のASUS個体情報。ファイル単位で保持",
                file_level=True)
            asus_found = True
    if not asus_found:
        guid_bytes = uuid.UUID(ASUS_SMBIOS_GUID).bytes_le
        pos = 0
        while True:
            pos = dump.find(guid_bytes, pos)
            if pos < 0:
                break
            add("ASUS SMBiosFlashData（個体情報）", pos, len(guid_bytes),
                "中", "SMBiosFlashData ****", "SMBiosFlashData GUIDを検出")
            pos += 1

    # Insyde $DMI store: SMBIOS field overrides (serial/UUID/MAC...).
    pos = 0
    while True:
        pos = dump.find(b"$DMI", pos)
        if pos < 0:
            break
        if _insyde_dmi_valid(dump, pos):
            holder = _containing_ffs(pos, _INSYDE_DMI_SIZE, ffs_files)
            if holder is not None:
                add("Insyde DMIストア（個体情報）", holder[0], holder[1],
                    "高", "Insyde $DMI ****",
                    "SMBIOS上書き（シリアル/UUID/MAC等）。FFSファイル単位で保持",
                    file_level=True)
            else:
                add("Insyde DMIストア（個体情報）", pos, _INSYDE_DMI_SIZE,
                    "高", "Insyde $DMI ****",
                    "SMBIOS上書き（シリアル/UUID/MAC等）")
        pos += 4

    # ACPI SLIC (OEM license table, Windows 7/8 SLP).
    pos = 0
    while True:
        pos = dump.find(b"SLIC", pos)
        if pos < 0:
            break
        if pos + 36 <= len(dump):
            length = struct.unpack_from("<I", dump, pos + 4)[0]
            if 36 <= length <= 4096 and pos + length <= len(dump) \
                    and dump[pos + 8] in (1, 2) \
                    and sum(dump[pos:pos + length]) % 256 == 0 \
                    and all(0x20 <= b < 0x7F for b in dump[pos + 10:pos + 16]):
                add("ACPI SLIC（OEMライセンス）", pos, length, "高",
                    "SLIC ****", "OEMライセンス（SLIC）テーブル。チェックサム一致")
        pos += 4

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
        if len(set(token.replace("-", ""))) <= 2 \
                or not any(c.isdigit() for c in token):
            continue  # placeholder / letter-only string, not a key
        o_off = mapped_official(m.start(), len(m.group(0)))
        if o_off is not None and 0 <= o_off \
                and official[o_off:o_off + len(m.group(0))] == m.group(0):
            continue  # same in official: not board-unique evidence
        add("Windowsキー候補", m.start(), len(token), "中", mask(token),
            "公式側に同一文字列なし。誤検出ならチェックを外す")

    # Same product key stored as UTF-16LE (some OEM/DMI strings).
    for m in KEY16_RE.finditer(dump):
        raw = m.group(0)
        try:
            token = raw.decode("utf-16le")
        except UnicodeDecodeError:
            continue
        if len(set(token.replace("-", ""))) <= 2 \
                or not any(c.isdigit() for c in token):
            continue
        o_off = mapped_official(m.start(), len(raw))
        if o_off is not None and 0 <= o_off \
                and official[o_off:o_off + len(raw)] == raw:
            continue
        add("Windowsキー候補（UTF-16）", m.start(), len(raw), "中",
            mask(token), "公式側に同一文字列なし（UTF-16LE）")

    # Labelled serial / service tag / UUID / MAC strings (ASCII).
    for m in LABEL_RE.finditer(dump):
        label = m.group(1).decode(errors="replace")
        value = m.group(2).decode(errors="replace")
        if value.lower() in ("number", "address", "tag"):
            continue
        add(f"{label} 候補", m.start(2), len(m.group(2)), "中",
            mask(value), "ラベル近傍の文字列")

    # The same labels stored as UTF-16LE.
    for run in _UTF16_STRING_RE.finditer(dump):
        text = run.group(0).decode("utf-16le", errors="ignore")
        for m in LABEL_TEXT_RE.finditer(text):
            label = m.group(1)
            value = m.group(3)
            if value.lower() in ("number", "address", "tag"):
                continue
            off = run.start() + m.start(3) * 2
            add(f"{label} 候補（UTF-16）", off, len(value) * 2, "中",
                mask(value), "ラベル近傍の文字列（UTF-16LE）")

    # Identity data inside compressed sections / nested FVs: the raw
    # dump scan above cannot see MSDM/SLIC/key strings that only exist
    # after decompression.  Protect the containing FFS file instead.
    try:
        import hii_ifr as _hii
        for fpos, fsize in ffs_files:
            if fsize < 24:
                continue
            fv_of = next((fv for fv in dump_fvs
                          if fv.offset <= fpos < fv.end), None)
            if fv_of is None:
                continue
            warn: list[str] = []
            ffs = _hii.parse_ffs(dump, fv_of, fpos, fsize, warn)
            if ffs is None:
                continue
            blobs: list[bytes] = []
            stack = list(ffs.sections)
            while stack:
                node = stack.pop()
                stack.extend(node.children)
                if node.inner:
                    blobs.append(node.inner)
                payload = node.payload()
                if payload:
                    blobs.append(payload)
            found: list[str] = []
            for blob in blobs:
                pos = 0
                while True:
                    pos = blob.find(b"MSDM", pos)
                    if pos < 0:
                        break
                    if pos + 36 <= len(blob):
                        length = struct.unpack_from("<I", blob, pos + 4)[0]
                        if 36 <= length <= 4096 \
                                and pos + length <= len(blob) \
                                and sum(blob[pos:pos + length]) % 256 == 0:
                            found.append("ACPI MSDM (Windowsキー)")
                    pos += 4
            for kind in dict.fromkeys(found):
                add(kind + "（圧縮内）", fpos, fsize, "高", "****",
                    "圧縮セクション展開後に検出。FFSファイル単位で保持",
                    file_level=True)
    except Exception:  # noqa: BLE001 - identity scan must not break analysis
        pass

    # Empty LENV placeholders: report explicitly that no key is stored
    # there instead of silently finding nothing.
    if not _lenv_ranges(dump):
        pos = dump.find(b"LENV")
        if pos >= 0 and dump[pos + 4:pos + 0x100].strip(b"\x00\xff") == b"":
            add("Lenovo LENV（空）", pos, 0x1000, "中", "LENV (空)",
                "LENVブロックはあるが中身が空。OA3キーはここに無い")

    # Placeholders in official where dump has real data at mapped position:
    # that range is exactly where the vendor expects board data to be kept.
    placeholder_hits: list[tuple[bytes, int]] = []
    if mappings is not None:
        for d_seg, o_seg, seg_len in mappings:
            end = o_seg + seg_len
            for ph in PLACEHOLDERS:
                pos = o_seg
                while True:
                    pos = official.find(ph, pos, end)
                    if pos < 0:
                        break
                    placeholder_hits.append((ph, d_seg + (pos - o_seg)))
                    pos += len(ph)
    elif official_delta is not None:
        for ph in PLACEHOLDERS:
            pos = 0
            while True:
                pos = official.find(ph, pos)
                if pos < 0:
                    break
                placeholder_hits.append((ph, pos + official_delta))
                pos += len(ph)
    for ph, d_off in placeholder_hits:
        if 0 <= d_off and d_off + len(ph) <= len(dump):
            dump_slice = dump[d_off:d_off + len(ph)]
            # Code-FV placeholders are false positives: restoring
            # dump bytes there breaks signatures/hashes.
            in_code_fv = any(
                fv.offset <= d_off < fv.end
                and KNOWN_FV_GUIDS.get(fv.guid) != "NVRAM"
                for fv in dump_fvs)
            if in_code_fv:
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

    # A byte-level patch inside a replaced FFS file would break the file's
    # checksum.  Expand every protected range that lies inside an FFS file
    # to the whole file, so the file can be transplanted from the dump even
    # when the surrounding FV is replaced by the official contents.
    if ffs_files:
        merged: list[ProtectedRange] = []
        seen: set[tuple[int, int]] = set()
        for p in sorted(out, key=lambda p: (p.offset, -p.size)):
            if not p.file_level:
                holder = _containing_ffs(p.offset, p.size, ffs_files)
                if holder is not None and not any(
                        holder[0] < end and holder[0] + holder[1] > start
                        for start, end in measured):
                    p.offset, p.size = holder
                    p.file_level = True
                    p.note = (p.note + " / FFSファイル単位で保持"
                              "（チェックサム維持）").strip(" /")
            key = (p.offset, p.size)
            if key in seen:
                continue
            seen.add(key)
            merged.append(p)
        out[:] = merged

    # Identity-bearing FVs are handled as segments; note ranges inside an FV
    # so the user knows byte-level restore may affect FV file checksums.
    for p in out:
        if p.file_level:
            continue  # whole FFS file range: restoring it keeps its checksum
        for fv in dump_fvs:
            if fv.offset <= p.offset < fv.end:
                p.note = (p.note + " / FV内: 可能ならFVごと保持が安全").strip(" /")
                break
    return sorted(out, key=lambda p: p.offset)


# ---------------------------------------------------------------- analysis

# Vendor containers must be extracted first.  Their size can coincide
# with a region (or the whole dump), so this check has to win over
# every size-based placement below.
CONTAINER_SUFFIXES = (".exe", ".rcv", ".cap", ".cab")


def _exact_region_content(region: Region, dump: bytes, official: bytes,
                          dump_fvs: list[Fv],
                          official_fvs: list[Fv]) -> tuple[str | None, bool]:
    """Content check for a size-only exact-region match.

    Returns (mismatch_reason, corroborated).  Size alone does not prove
    placement: an ME file whose size happens to equal the BIOS region
    must not be judged "BIOS region only", and vice versa.  When the
    dump side carries a recognisable structure (UEFI FVs in BIOS, $FPT
    in ME, IFD signature in Descriptor, GbE NVM checksum), the official
    file must carry the same kind of structure; a contradicting
    structure (ME $FPT with no FV, FV with no $FPT) is a mismatch.
    `corroborated` is True only when such a structure actually matched,
    so uncorroborated size-only matches get 中 confidence, not 高.
    """
    dump_slice = dump[region.base:region.end]
    off_has_fv = bool(official_fvs)
    dump_has_fv = any(region.base <= fv.offset < region.end
                      for fv in dump_fvs)
    # $FPT/$CPD sit near the start of an ME region/file.
    off_has_fpt = b"$FPT" in official[:0x10000] \
        or b"$CPD" in official[:0x10000]
    dump_has_fpt = b"$FPT" in dump_slice[:0x10000] \
        or b"$CPD" in dump_slice[:0x10000]
    if region.name == "Descriptor":
        if official[0x10:0x14] != IFD_SIGNATURE:
            return ("Descriptorサイズと一致するが、Flash Descriptor署名が無い"
                    "のでDescriptorとは判定しない"), False
        return None, True
    if region.name == "GbE":
        if gbe_nvm_checksum_valid(dump_slice) \
                and not gbe_nvm_checksum_valid(official):
            return ("GbEサイズと一致するが、GbE NVMチェックサムが合わない"
                    "のでGbEとは判定しない"), False
        return None, gbe_nvm_checksum_valid(official)
    if region.name == "BIOS":
        if off_has_fpt and not off_has_fv:
            return ("BIOS regionサイズと一致するが、中身はME（$FPTあり・"
                    "UEFI FVなし）なのでBIOS regionとは判定しない"), False
        if dump_has_fv and not off_has_fv:
            return ("BIOS regionサイズと一致するが、ダンプのBIOS regionに"
                    "あるUEFI FVが公式側に無いのでBIOS regionとは"
                    "判定しない"), False
        return None, off_has_fv
    if region.name == "ME/CSME":
        if off_has_fv and not off_has_fpt:
            return ("ME regionサイズと一致するが、中身はBIOS（UEFI FVあり・"
                    "$FPTなし）なのでME regionとは判定しない"), False
        if dump_has_fpt and not off_has_fpt:
            return ("ME regionサイズと一致するが、ダンプのME regionにある"
                    "$FPTが公式側に無いのでME regionとは判定しない"), False
        return None, off_has_fpt
    return None, False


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
    generic_proven: list[tuple[int, int, int]] = []  # (dump, official, size)
    is_container = Path(official_path).suffix.lower() in CONTAINER_SUFFIXES

    if is_container:
        # Container detection beats every size match: a .rcv/.exe/.cap
        # whose size coincides with a region is still a container.
        a.classification = "コンテナ（展開が必要）"
        a.confidence = "低"
        a.reasons.append(
            "公式ファイルはコンテナ形式（"
            + Path(official_path).suffix.lower()
            + "）なので、サイズが区画と一致してもそのままでは配置できない。"
            "BIOSUtilitiesで展開してから再解析する")
    elif a.official_regions and len(official) == len(dump):
        official_by_name = {r.name: r for r in a.official_regions}
        dump_by_name = {r.name: r for r in a.dump_regions}
        unmapped = []      # missing in official, or size differs
        layout_diff = []   # unmapped, base differs, or official-only
        for r in a.dump_regions:
            o = official_by_name.get(r.name)
            if o is None or o.size != r.size:
                unmapped.append(r.name)
                layout_diff.append(r.name)
            elif o.base != r.base:
                layout_diff.append(r.name)
        layout_diff += [r.name for r in a.official_regions
                        if r.name not in dump_by_name]
        official_bios = official_by_name.get("BIOS")
        bios_mapped = bool(bios_region and official_bios
                           and official_bios.size == bios_region.size)
        # A full image whose BIOS region has no UEFI FV while the dump
        # BIOS does is not the same kind of image, whatever its size.
        if bios_mapped and bios_region is not None \
                and official_bios is not None:
            dump_bios_fv = any(bios_region.base <= fv.offset < bios_region.end
                               for fv in a.dump_fvs)
            off_bios_fv = any(
                official_bios.base <= fv.offset < official_bios.end
                for fv in a.official_fvs)
            if dump_bios_fv and not off_bios_fv:
                bios_mapped = False
                a.reasons.append(
                    "公式側BIOS regionにUEFI FVが無く、ダンプのBIOS regionと"
                    "中身の種類が違う")
        if not bios_mapped:
            # Different region layout (e.g. another board's full image):
            # same total size + an IFD does not prove placement.  In
            # particular Descriptor/ME/GbE must not become replaceable
            # just because their sizes happen to match.  Only the
            # FV-level proof below may still establish placement.
            a.classification = "フルSPIイメージ（区画配置がダンプと違う）"
            a.confidence = "低"
            a.reasons.append(
                f"公式側にもFlash Descriptorがありサイズも一致する"
                f" ({fmt_size(len(dump))}) が、BIOS regionのサイズ/配置が"
                "ダンプと違う（違う区画: "
                + (", ".join(layout_diff) or "BIOS")
                + "）。別機種・別構成のフルイメージの可能性があり、"
                "区画単位では配置を証明できないので合成しない")
            mapped = []
            official_delta = None
            a.synthesizable = False
        else:
            assert bios_region is not None and official_bios is not None
            a.classification = "フルSPIイメージ"
            # 高 only when the whole layout matches; a partially
            # different layout maps only the size-matching regions.
            a.confidence = "高" if not layout_diff else "中"
            a.reasons.append(
                f"公式側にもFlash Descriptorがあり、サイズがダンプと一致"
                f" ({fmt_size(len(dump))})")
            mapped = [(r, official_by_name[r.name].base)
                      for r in a.dump_regions
                      if r.name in official_by_name
                      and official_by_name[r.name].size == r.size]
            official_delta = bios_region.base - official_bios.base
            if layout_diff:
                a.reasons.append(
                    "公式側の区画配置がダンプと一部違う（"
                    + ", ".join(layout_diff)
                    + "）。サイズが一致する区画だけを対応付け、"
                    "違う区画はダンプのまま保持する（確度は中）")
            a.synthesizable = True
    else:
        # Exact region-size match (BIOS region only / ME only, the
        # common case) -- but only when the content is the same kind
        # of region.  Several regions can share a size, so try every
        # candidate in preference order and take the first whose
        # content does not contradict it.
        exact = [r for r in a.dump_regions if r.size == len(official)]
        exact.sort(key=lambda r: {"BIOS": 0, "ME/CSME": 1}.get(r.name, 2))
        chosen_exact = None
        exact_corroborated = False
        for r in exact:
            mismatch, corroborated = _exact_region_content(
                r, dump, official, a.dump_fvs, a.official_fvs)
            if mismatch is None:
                chosen_exact = r
                exact_corroborated = corroborated
                break
            a.reasons.append(mismatch)
        if chosen_exact is not None:
            r = chosen_exact
            a.classification = f"{r.name} regionのみ（フル）"
            a.confidence = "高" if exact_corroborated else "中"
            a.reasons.append(f"公式サイズ {fmt_size(len(official))} がダンプの"
                             f"{r.name} region ({hex(r.base)}+{fmt_size(r.size)}) と一致")
            if a.official_fvs:
                a.reasons.append(f"公式側にUEFI FVを{len(a.official_fvs)}個検出")
            if not exact_corroborated:
                a.reasons.append(
                    "中身の構造では裏付けが取れていない（サイズ一致のみ）"
                    "ので確度は中")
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
                slice_diff = count_changed_bytes(
                    dump[delta:delta + len(official)], official)
                slice_changed = slice_diff > 0
                seg = Segment(
                    name="公式スライス", dump_offset=delta, size=len(official),
                    official_offset=0,
                    diff_ratio=diff_ratio(dump[delta:delta + len(official)], official),
                    ff_ratio=ff_ratio(official),
                    recommendation=(
                        "置き換え候補（一致ブロック以外が実質の更新部分）"
                        if slice_changed else "一致（置き換え不要）"),
                    replace=slice_changed, kind="slice",
                    note="スライス外の区画はダンプのまま",
                    recommend_replace=slice_changed, diff_bytes=slice_diff)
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
            else:
                a.reasons.append("配置を特定できない（サイズ一致は中身の"
                                 "種類が合わないか、一致自体が無い。"
                                 "ブロック照合も成立しなかった）")

    # Generic FV-level proof (AMD / partial official files): when the
    # IFD/region-size and 4KiB-block paths above cannot establish a
    # placement, match FVs by their FFS file-GUID sets instead.  Only the
    # individually proven FV ranges may be replaced; everything else in
    # the dump stays untouched.  Containers are excluded: they must be
    # extracted first, not mined for embedded FVs.
    if not a.synthesizable and not is_container:
        proof = map_layout.map_layout(official, dump)
        candidates: list[tuple[int, int, int]] = []
        if proof.get("proven"):
            for item in proof.get("segments", []):
                try:
                    d_off = int(item["dump"], 16)
                    o_off = int(item["official"], 16)
                    seg_len = int(item["length"], 16)
                except (KeyError, TypeError, ValueError):
                    continue
                if seg_len <= 0 or d_off < 0 or o_off < 0 \
                        or d_off + seg_len > len(dump) \
                        or o_off + seg_len > len(official):
                    continue
                if bios_region is not None and not (
                        bios_region.base <= d_off
                        and d_off + seg_len <= bios_region.end):
                    continue
                candidates.append((d_off, o_off, seg_len))
        if candidates:
            candidates.sort()
            generic_proven = candidates
            a.classification = "部分／差分ファイル（FV単位で配置証明）"
            a.confidence = "高"
            a.reasons.append(
                f"汎用FV照合: 公式FV {proof.get('official_volumes', 0)}個 / "
                f"ダンプFV {proof.get('dump_volumes', 0)}個を照合し、"
                f"{len(candidates)}個のFVで配置を証明"
                "（FFSファイルGUID集合が6割以上一致し、"
                "同じ差分のFVが3個以上）。証明したFVだけを置き換え、"
                "それ以外はダンプのまま")
            skipped = max(0, len(proof.get("segments", [])) - len(candidates))
            if skipped:
                a.reasons.append(
                    f"汎用FV照合で証明できたがBIOS region外/範囲外の"
                    f"FV候補 {skipped}個は対象外")
            rejected = proof.get("rejected", [])
            if rejected:
                why = sorted({str(x.get("reason", "不証明")) for x in rejected})
                a.reasons.append(
                    f"汎用FV照合で配置を証明できなかった公式FV "
                    f"{len(rejected)}個（{', '.join(why)}）")
            a.synthesizable = True

    # Region rows for full / exact-region cases.
    if mapped:
        for r in a.dump_regions:
            off = next((o for rr, o in mapped if rr.name == r.name), None)
            if off is None:
                a.segments.append(Segment(
                    name=r.name, dump_offset=r.base, size=r.size,
                    official_offset=None, diff_ratio=None,
                    ff_ratio=ff_ratio(dump[r.base:r.end]),
                    recommendation="公式に対応区画なし/サイズ不一致なので保持",
                    replace=False, protected=r.name in KEEP_BY_DEFAULT))
            else:
                d_dump = dump[r.base:r.end]
                d_off = official[off:off + r.size]
                d = diff_ratio(d_dump, d_off)
                n_diff = count_changed_bytes(d_dump, d_off)
                keep = r.name in KEEP_BY_DEFAULT
                broken_descriptor = (
                    r.name == "Descriptor"
                    and dump[0x10:0x14] != IFD_SIGNATURE)
                if broken_descriptor:
                    rec = "置き換え候補（Descriptor署名が壊れている）"
                else:
                    rec = ("個体固有/設定を含むため保持を推奨" if keep else
                           "置き換え候補" if n_diff > 0
                           else "ほぼ同一（置き換えても同じ）")
                want_replace = broken_descriptor or (not keep and n_diff > 0)
                a.segments.append(Segment(
                    name=r.name, dump_offset=r.base, size=r.size,
                    official_offset=off, diff_ratio=d,
                    ff_ratio=ff_ratio(official[off:off + r.size]),
                    recommendation=rec, replace=want_replace, protected=keep,
                    recommend_replace=want_replace, diff_bytes=n_diff))
    elif generic_proven:
        # Keep the region map usable: regions themselves stay from the
        # dump, and only their proven FV children below can be replaced.
        for r in a.dump_regions:
            a.segments.append(Segment(
                name=r.name, dump_offset=r.base, size=r.size,
                official_offset=None, diff_ratio=None,
                ff_ratio=ff_ratio(dump[r.base:r.end]),
                recommendation=(
                    "FV単位で配置を証明（子行のFVだけ置き換え可能）"
                    if r.name == "BIOS" else
                    "公式に対応区画なし/配置未証明なので保持"),
                replace=False, protected=r.name in KEEP_BY_DEFAULT))

    a.protected = find_protected(dump, official, official_delta,
                                 a.dump_regions, a.dump_fvs,
                                 mappings=generic_proven or None)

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
                       and not p.file_level
                       for p in a.protected)
            )
            fv_dump = dump[fv.offset:fv.end]
            fv_off = official[o_off:o_off + fv.size]
            d = diff_ratio(fv_dump, fv_off)
            n_diff = count_changed_bytes(fv_dump, fv_off)
            label = KNOWN_FV_GUIDS.get(fv.guid, "FV")
            if identity and is_nv_store_fv(dump, fv):
                label = "NVRAM"
            elif identity and KNOWN_FV_GUIDS.get(fv.guid) != "NVRAM":
                label = "個体情報FV"
            if identity:
                fv_rec = "個体情報/NVRAMを含む可能性。保持を推奨"
            elif n_diff > 0:
                fv_rec = "BIOS region置き換えに追随"
            else:
                fv_rec = "一致（置き換え不要）"
            fv_want = not identity and n_diff > 0
            a.segments.append(Segment(
                name=f"  └ {label} {fv.guid[:8]}…", dump_offset=fv.offset,
                size=fv.size, official_offset=o_off, diff_ratio=d,
                ff_ratio=ff_ratio(official[o_off:o_off + fv.size]),
                recommendation=fv_rec,
                replace=fv_want, protected=identity, kind="fv",
                note="保持するとregion置き換え後にこのFVだけダンプへ戻す",
                recommend_replace=fv_want, diff_bytes=n_diff))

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
            gap_dump = dump[start:end]
            gap_off = official[o_off:o_off + end - start]
            n_diff = count_changed_bytes(gap_dump, gap_off)
            gap_want = n_diff > 0
            a.segments.append(Segment(
                name="  └ BIOS regionのFV以外（ブートブロック等）",
                dump_offset=start, size=end - start,
                official_offset=o_off,
                diff_ratio=diff_ratio(gap_dump, gap_off),
                ff_ratio=ff_ratio(gap_off),
                recommendation=("置き換え候補（起動コードを含む）"
                                if gap_want else "一致（置き換え不要）"),
                replace=gap_want, protected=False, kind="gap",
                note="FVに属さないBIOS region部分",
                recommend_replace=gap_want, diff_bytes=n_diff))

    # Segments for the generic FV proof: each row is one independently
    # proven FV with its own official offset, so synthesis copies only
    # these ranges into the dump.
    if generic_proven:
        for d_off, o_off, seg_len in generic_proven:
            scanned = next((f for f in a.dump_fvs if f.offset == d_off), None)
            if scanned is not None:
                fv = Fv(d_off, seg_len, scanned.guid, scanned.header_len)
            else:
                guid = str(uuid.UUID(bytes_le=dump[d_off + 16:d_off + 32]))
                hl = struct.unpack_from("<H", dump, d_off + 0x30)[0]
                fv = Fv(d_off, seg_len, guid, hl)
            nv_store = is_nv_store_fv(dump, fv)
            identity = (
                KNOWN_FV_GUIDS.get(fv.guid) == "NVRAM"
                or nv_store
                or any(d_off <= p.offset < d_off + seg_len
                       and not p.file_level for p in a.protected))
            label = KNOWN_FV_GUIDS.get(fv.guid, "FV")
            if identity and nv_store:
                label = "NVRAM"
            elif identity and KNOWN_FV_GUIDS.get(fv.guid) != "NVRAM":
                label = "個体情報FV"
            gen_dump = dump[d_off:d_off + seg_len]
            gen_off = official[o_off:o_off + seg_len]
            d = diff_ratio(gen_dump, gen_off)
            n_diff = count_changed_bytes(gen_dump, gen_off)
            gen_want = not identity and n_diff > 0
            a.segments.append(Segment(
                name=f"{label} {fv.guid[:8]}…（配置証明）",
                dump_offset=d_off, size=seg_len, official_offset=o_off,
                diff_ratio=d,
                ff_ratio=ff_ratio(gen_off),
                recommendation=(
                    "個体情報/NVRAMを含む可能性。保持を推奨" if identity else
                    "置き換え候補（FVのGUID集合一致で配置証明）" if gen_want
                    else "一致（置き換え不要）"),
                replace=gen_want, protected=identity, kind="fv",
                note=("FV内のFFSファイルGUID集合の一致と同一差分のFV数から"
                      "配置を証明。このFV以外はダンプのまま"),
                recommend_replace=gen_want, diff_bytes=n_diff))
    # A slice that contains FV/gap children is a parent row like a
    # region: the child checkboxes decide synthesis, the slice row
    # itself never replaces.  Without this, a slice crossing an FV
    # (change only in the part outside the fully-contained children,
    # children identical/identity) was recommended and counted as one
    # replaced segment while the output stayed byte-identical to the
    # dump.  Parts of the slice outside any child (e.g. half of a
    # crossed FV) are kept from the dump.
    fv_gap_children = [s for s in a.segments if s.kind in ("fv", "gap")]
    for seg in a.segments:
        if seg.kind != "slice":
            continue
        if any(seg.dump_offset <= c.dump_offset
               < seg.dump_offset + seg.size for c in fv_gap_children):
            seg.replace = False
            seg.recommend_replace = False
            seg.recommendation = "子行（FV/ギャップ）のチェックで決まる"
            seg.note = (seg.note + " / スライス行自体は置き換えない。"
                        "子行で選んだ範囲だけ公式側になり、"
                        "FVを跨ぐ部分はダンプのまま保持する").strip(" /")
    a.segments.sort(key=lambda s: (s.dump_offset, 0 if s.kind == "region" else 1))
    return a


def select_official_full_base(a: Analysis) -> None:
    """Use the official full image as the base, transplanting dump keys.

    Only valid for フルSPIイメージ.  Every region/FV/gap that exists in
    the official image is selected for replacement, except identity-
    bearing FVs (NVRAM and FVs carrying detected license/identity data),
    which stay from the dump.  Enabled protected ranges still restore
    the dump's keys/identity data afterwards (GbE MAC, MSDM/SLIC,
    Lenovo LENV, Phoenix EVSA, ASUS SMBiosFlashData, Insyde $DMI,
    Windows keys, DMI serials, NVRAM stores...).
    """
    if a.classification not in ("フルSPIイメージ",
                                "BIOS regionのみ（フル）"):
        raise ValueError("公式ファイルがフルイメージのときだけ使える")
    for seg in a.segments:
        if seg.official_offset is None:
            continue
        if seg.kind == "fv" and seg.protected:
            seg.replace = False
            seg.recommend_replace = False
        else:
            seg.replace = True
            seg.recommend_replace = True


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

    # Children decide: when FV/gap sub-rows exist inside a region or
    # slice, the parent row is display-only and never replaces by
    # itself -- not even as a "base layer" under the children.  A base
    # copy would also overwrite the parts no child covers (half of an
    # FV crossed by a slice, an FV with no official counterpart),
    # which no checkbox selected.  Gap children already cover the
    # non-FV parts (boot block etc.) as their own selectable rows, so
    # copying only the checked children loses nothing.
    fv_children = [seg for seg in analysis.segments
                   if seg.kind in ("fv", "gap")]
    def has_children(seg):
        return any(seg.dump_offset <= c.dump_offset < seg.dump_offset + seg.size
                   for c in fv_children)
    for seg in analysis.segments:
        if seg.kind in ("region", "slice") and seg.official_offset is not None \
                and not has_children(seg) and seg.replace:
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
    gbe_pre_valid: dict[int, bool] = {}
    for r in analysis.dump_regions:
        if r.name == "GbE" and r.size >= 0x80:
            gbe_pre_valid[r.base] = gbe_nvm_checksum_valid(
                bytes(out[r.base:r.base + 0x80]))
    for p in analysis.protected:
        if p.enabled:
            out[p.offset:p.offset + p.size] = dump[p.offset:p.offset + p.size]
            checks.append(f"保護復元: {p.kind} {hex(p.offset)}+{p.size}B")

    # An official GbE region with the dump's MAC transplanted in needs its
    # NVM checksum recomputed or the GbE may be ignored by firmware/NIC.
    for r in analysis.dump_regions:
        if r.name != "GbE" or r.size < 0x80 \
                or not gbe_pre_valid.get(r.base):
            continue
        if gbe_nvm_checksum_valid(bytes(out[r.base:r.base + 0x80])):
            continue
        words = list(struct.unpack_from("<64H", out, r.base))
        delta = (_GBE_NVM_SUM - (sum(words) & 0xFFFF)) & 0xFFFF
        words[0x3F] = (words[0x3F] + delta) & 0xFFFF
        struct.pack_into("<H", out, r.base + 0x3F * 2, words[0x3F])
        checks.append(f"GbE NVMチェックサム再計算: {hex(r.base)}")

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
    if sha256(bytes(out)) == analysis.dump_sha256:
        # Nothing actually changed (no effective replacement, or the
        # only differences were protected identity data restored from
        # the dump).  Saving that as a "repaired" image would claim a
        # replacement that did not happen.  build_output_bytes() stays
        # usable for the preview, which shows the identical result.
        raise ValueError(
            "合成結果がダンプと同一（実質置き換わる範囲が無い）ので"
            "保存しない。置き換える区画のチェックを確認してほしい")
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
