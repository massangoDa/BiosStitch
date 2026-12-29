#!/usr/bin/env python3
"""Estimate what changed between two firmware images from the actual bytes.

The preview computes the exact output bytes; this module reads the
before/after difference and extracts the evidence that is really in the
bytes: FFS modules added/removed/updated, UI names and version sections,
Intel microcode revisions and dates, ACPI tables, ME manifest versions,
and added/removed strings.  Those become "確実な変化" (deterministic
facts).  Claims about *features* (e.g. "NVMe support") are always
labelled 推定 and carry the evidence string they came from -- a byte
diff alone cannot prove what a vendor intended.

Secret values (keys, serials, protected ranges) are never emitted;
all displayed strings go through content_inspector.redact() and the
per-address explanation masks protected byte positions.
"""
from __future__ import annotations

import bisect
import hashlib
import lzma
import re
import struct
import uuid
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import bios_builder as bb
import content_inspector as ci

_LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
_CRC32_GUID = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"

MAX_DECOMP_TOTAL = 48 << 20
MAX_DECOMP_PER_FILE = 8 << 20
MAX_DETAIL_MODULES = 60
MAX_LISTED_ADDED = 8
MAX_LISTED_REMOVED = 5
MAX_LISTED_UPDATED = 8
MAX_STRINGS_PER_MODULE = 4000
_MAX_MICROCODE_SIZE = 4 << 20

_FFS_DESC = {
    0x01: "RAW", 0x02: "FREEFORM", 0x03: "SECURITY_CORE",
    0x04: "PEIコア", 0x05: "DXEコア", 0x06: "PEIM（起動初期化）",
    0x07: "DRIVER（ドライバー）", 0x08: "PEIM/DRIVER",
    0x09: "APPLICATION（ユーティリティ）", 0x0A: "MM（管理モード）",
    0x0B: "FVイメージ", 0x0C: "MM/DXE複合", 0x0D: "MMコア",
    0x0E: "MMスタンドアロン", 0xF0: "FFSパディング",
}

_SETUP_NAME_RE = re.compile(
    r"setup|hii|form|browser|menu|config|string|amitse|systemcp|tse",
    re.IGNORECASE)

# (regex, display label) -- matched only in added/removed strings.
_FEATURES: list[tuple[str, str]] = [
    (r"\bthunderbolt\b", "Thunderbolt"),
    (r"\bnvme\b", "NVMe（ストレージ）"),
    (r"\busb4\b", "USB4"),
    (r"secure\s*boot|secureboot", "Secure Boot"),
    (r"\btpm\b|tcg2|trusted\s*platform", "TPM/セキュリティ"),
    (r"\bvmd\b|\braid\b", "RAID/VMD（ストレージ構成）"),
    (r"resizable\s*bar|\bre-?bar\b|above\s*4g", "Resizable BAR / Above 4G"),
    (r"\bsr-?iov\b", "SR-IOV"),
    (r"\bvt-?d\b|\biommu\b|\bvmx\b|virtuali[sz]ation",
     "仮想化（VT-x/VT-d/IOMMU）"),
    (r"\bsgx\b|\btdx\b|\btxt\b", "Intel SGX/TDX/TXT"),
    (r"wi-?fi|wireless|\bwlan\b", "Wi-Fi/無線"),
    (r"bluetooth", "Bluetooth"),
    (r"\bwwan\b|\blte\b|\b5g\b", "WWAN/モバイル通信"),
    (r"\bpxe\b|network\s*boot|http\s*boot", "ネットワークブート"),
    (r"\bipmi\b|\bbmc\b", "IPMI/BMC（遠隔管理）"),
    (r"overclock|over-voltage|undervolt", "オーバークロック/電圧制御"),
    (r"fan\s*(control|speed|curve)|thermal", "ファン/温度制御"),
    (r"\bcsm\b|legacy\s*boot", "CSM/レガシーブート"),
    (r"capsule|firmware\s*update", "ファームウェア更新（Capsule）"),
    (r"\bhda\b|azalia|audio\s*codec", "オーディオ"),
    (r"\bhii\b|form\s*browser|setup\s*(menu|utility)",
     "Setup/HII設定画面"),
    (r"\bboot\s*menu\b|boot\s*order", "ブートメニュー"),
    (r"usb\s*charg|usb-?c|usb\s*power", "USB給電/USB-C"),
    (r"\bhdmi\b|displayport|gop\b|graphics", "表示/グラフィック"),
    (r"\bdebug\b|serial\s*console", "デバッグ/シリアル"),
]

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

_ACPI_SIGS = (
    b"DSDT", b"SSDT", b"FACP", b"APIC", b"MCFG", b"HPET", b"DMAR",
    b"BGRT", b"TPM2", b"SLIC", b"MSDM", b"WSMT", b"NHLT", b"LPIT",
    b"FPDT", b"SRAT", b"SLIT", b"SPCR", b"FACS", b"DBG2", b"UEFI",
    b"TCPA", b"HEST", b"BERT", b"PPTT", b"IORT",
)
_ACPI_SIG_SET = set(_ACPI_SIGS)
_ACPI_RE = re.compile(b"(?:" + b"|".join(_ACPI_SIGS) + b")")
_MICROCODE_HDR = b"\x01\x00\x00\x00"


@dataclass
class Insight:
    level: str          # 確実 | 推定
    category: str
    text: str
    confidence: str = "高"
    offset: int | None = None


@dataclass
class PredictionResult:
    identical: bool = False
    insights: list[Insight] = field(default_factory=list)
    changed_bytes: int = 0
    notes: list[str] = field(default_factory=list)


@dataclass
class ModuleRef:
    guid: str
    ftype: int
    offset: int
    size: int
    hdr_size: int
    fv_guid: str
    fv_label: str
    digest: str


@dataclass
class ModuleMeta:
    ui_names: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    section_types: list[int] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)


@dataclass
class Microcode:
    sig: int
    rev: int
    date: str
    offset: int
    size: int


@dataclass
class AcpiTable:
    sig: str
    revision: int
    length: int
    offset: int
    digest: int


class _DecompressBudget:
    def __init__(self, total: int = MAX_DECOMP_TOTAL):
        self.remaining = max(0, total)

    def cap(self) -> int:
        return min(self.remaining, MAX_DECOMP_PER_FILE)

    def spend(self, n: int) -> None:
        self.remaining = max(0, self.remaining - n)


# ------------------------------------------------------------ text helpers

def _safe(text: str, limit: int = 48) -> str:
    """Redact secrets, drop control chars, and truncate for display."""
    text = ci.redact(text)
    text = "".join(max(ch, " ") for ch in text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return text


def _meaningful_string(s: str, min_len: int = 5) -> bool:
    s = s.strip()
    if len(s) < min_len or len(s) > 200:
        return False
    if sum(ch.isalpha() for ch in s) < 2:
        return False
    compact = s.replace("-", "").replace(" ", "")
    if len(compact) >= 8 and all(
            c in "0123456789abcdefABCDEF" for c in compact):
        return False
    return not _GUID_RE.match(s)


def _strings_with_offsets(blob: bytes, base: int = 0):
    out = []
    for m in _ASCII_RE.finditer(blob):
        out.append((base + m.start(), base + m.end(),
                    m.group(0).decode("ascii", errors="ignore")))
    for m in _UTF16_RE.finditer(blob):
        out.append((base + m.start(), base + m.end(),
                    m.group(0).decode("utf-16le", errors="ignore")))
    out.sort(key=lambda x: x[0])
    return out


def _ffs_desc(ftype: int) -> str:
    return _FFS_DESC.get(ftype, ci.FFS_FILE_TYPES.get(ftype, hex(ftype)))


def _section_name(stype: int) -> str:
    return ci.SECTION_TYPES.get(stype, hex(stype))


# --------------------------------------------------------------- FFS walk

def _walk_fv_files(data: bytes, fv: bb.Fv):
    """Yield ModuleRef for each FFS file in one FV (headers + digest)."""
    pos = (fv.offset + fv.header_len + 7) & ~7
    label = bb.KNOWN_FV_GUIDS.get(fv.guid, f"FV {fv.guid[:8]}…")
    view = memoryview(data)
    while pos + 24 <= fv.end:
        header = data[pos:pos + 24]
        if header == b"\xff" * 24 or header == b"\x00" * 24:
            break
        ftype, attrs = header[18], header[19]
        size = header[20] | (header[21] << 8) | (header[22] << 16)
        hdr = 24
        if attrs & 0x01:  # FFS_ATTRIB_LARGE_FILE
            if pos + 32 > fv.end:
                break
            size = struct.unpack_from("<Q", data, pos + 24)[0]
            hdr = 32
        if size < hdr or pos + size > fv.end:
            break
        guid = str(uuid.UUID(bytes_le=header[:16]))
        digest = hashlib.blake2b(view[pos:pos + size],
                                 digest_size=16).hexdigest()
        yield ModuleRef(guid, ftype, pos, size, hdr, fv.guid, label, digest)
        pos += (size + 7) & ~7


def _scan_modules(data: bytes) -> list[ModuleRef]:
    out: list[ModuleRef] = []
    for fv in bb.scan_fvs(data):
        out.extend(_walk_fv_files(data, fv))
    return out


def _lzma_decompress(payload: bytes, expected: int | None,
                     cap: int) -> bytes | None:
    if cap <= 0:
        return None
    if expected is not None and (expected <= 0 or expected > cap):
        return None
    candidates = [payload]
    if len(payload) > 17:
        candidates.append(payload[4:])
    for cand in candidates:
        if len(cand) < 14:
            continue
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = dec.decompress(cand, max_length=cap + 1)
        except lzma.LZMAError:
            continue
        if len(out) > cap:
            continue
        if expected is not None:
            if len(out) != expected:
                continue
        elif not dec.eof:
            continue
        return out
    return None


class _MetaBuilder:
    def __init__(self, budget: _DecompressBudget,
                 hidden: set[str] | None = None):
        self.budget = budget
        self.hidden = hidden or set()
        self.meta = ModuleMeta()
        self._seen: set[str] = set()

    def add_strings(self, blob: bytes) -> None:
        if len(self._seen) >= MAX_STRINGS_PER_MODULE:
            return
        for _s, _e, text in _strings_with_offsets(blob):
            text = text.strip()
            if not _meaningful_string(text):
                continue
            if text in self.hidden or text in self._seen:
                continue
            self._seen.add(text)
            self.meta.strings.append(text)
            if len(self._seen) >= MAX_STRINGS_PER_MODULE:
                return

    def walk(self, data: bytes, start: int, end: int, depth: int = 0) -> None:
        if depth > 6:
            return
        pos = start
        while pos + 4 <= end:
            size24 = int.from_bytes(data[pos:pos + 3], "little")
            stype = data[pos + 3]
            hdr = 4
            if size24 == 0xFFFFFF:
                if pos + 8 > end:
                    break
                size = struct.unpack_from("<I", data, pos + 4)[0]
                hdr = 8
            else:
                size = size24
            if size < hdr or pos + size > end:
                break
            b0, b1 = pos + hdr, pos + size
            self.meta.section_types.append(stype)
            if stype == 0x15:  # UI name (UTF-16LE)
                name = data[b0:b1].decode(
                    "utf-16le", errors="ignore").strip("\x00").strip()
                if name:
                    self.meta.ui_names.append(name)
            elif stype == 0x14:  # version: u16 build + UTF-16LE text
                if b1 - b0 >= 2:
                    build = struct.unpack_from("<H", data, b0)[0]
                    ver = data[b0 + 2:b1].decode(
                        "utf-16le", errors="ignore").strip("\x00").strip()
                    text = ver or (f"build {build}" if build else "")
                    if text:
                        self.meta.versions.append(text)
            elif stype == 0x01:  # compression section
                if b1 - b0 >= 5:
                    unc = struct.unpack_from("<I", data, b0)[0]
                    ctype = data[b0 + 4]
                    if ctype == 0:
                        self.walk(data, b0 + 5, b1, depth + 1)
                    elif ctype == 2:
                        cap = self.budget.cap()
                        if (cap > 0 and 0 < unc <= cap):
                            out = _lzma_decompress(data[b0 + 5:b1], unc, cap)
                            if out is not None:
                                self.budget.spend(len(out))
                                self.walk(out, 0, len(out), depth + 1)
            elif stype == 0x02:  # GUID-defined section
                if b1 - b0 >= 20:
                    guid = str(uuid.UUID(bytes_le=data[b0:b0 + 16]))
                    data_off = struct.unpack_from("<H", data, b0 + 16)[0]
                    attrs = struct.unpack_from("<H", data, b0 + 18)[0]
                    pstart = pos + data_off
                    if pos <= pstart <= b1:
                        if guid == _LZMA_GUID:
                            payload = data[pstart:b1]
                            expected = None
                            if len(payload) >= 13:
                                declared = struct.unpack_from(
                                    "<Q", payload, 5)[0]
                                if declared != 0xFFFFFFFFFFFFFFFF:
                                    expected = declared
                            cap = self.budget.cap()
                            if expected is not None and 0 < expected <= cap:
                                out = _lzma_decompress(
                                    payload, expected, cap)
                                if out is not None:
                                    self.budget.spend(len(out))
                                    self.walk(out, 0, len(out), depth + 1)
                        elif guid == _CRC32_GUID:
                            self.walk(data, pstart, b1, depth + 1)
                        elif not (attrs & 0x0001):
                            # Unknown encapsulation: only look at strings,
                            # not structure (it may not be a section stream).
                            self.add_strings(data[pstart:b1])
            elif stype != 0x17:  # leaf section data
                self.add_strings(data[b0:b1])
            pos += (size + 3) & ~3


def _module_meta(data: bytes, mod: ModuleRef,
                 budget: _DecompressBudget,
                 hidden: set[str] | None = None) -> ModuleMeta:
    builder = _MetaBuilder(budget, hidden)
    start = mod.offset + mod.hdr_size
    end = mod.offset + mod.size
    if mod.ftype in (0x01, 0x02):  # RAW / FREEFORM: body may not be sections
        builder.add_strings(data[start:end])
    builder.walk(data, start, end, 0)
    return builder.meta


# ------------------------------------------------------------- microcode

def _bcd_byte(value: int) -> int | None:
    hi, lo = (value >> 4) & 0xF, value & 0xF
    if hi > 9 or lo > 9:
        return None
    return hi * 10 + lo


def _decode_microcode_date(date: int) -> str | None:
    """Intel microcode date: BCD year in bits 31..16, month, day."""
    digits = [(date >> 28) & 0xF, (date >> 24) & 0xF,
              (date >> 20) & 0xF, (date >> 16) & 0xF]
    if any(d > 9 for d in digits):
        return None
    year = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3]
    month = _bcd_byte((date >> 8) & 0xFF)
    day = _bcd_byte(date & 0xFF)
    if month is None or day is None:
        return None
    if not (1990 <= year <= 2099 and 1 <= month <= 12 and 1 <= day <= 31):
        return None
    return f"{year:04d}-{month:02d}-{day:02d}"


def _microcode_at(data: bytes, pos: int) -> Microcode | None:
    if pos < 0 or pos + 48 > len(data):
        return None
    (hdrver, rev, date, sig, _cksum, ldrver, _pf,
     datasize, totalsize) = struct.unpack_from("<9I", data, pos)
    if hdrver != 1 or ldrver != 1:
        return None
    if rev == 0 or sig in (0, 0xFFFFFFFF):
        return None
    if totalsize < 48 or totalsize % 4 != 0 \
            or totalsize > _MAX_MICROCODE_SIZE or pos + totalsize > len(data):
        return None
    if datasize == 0 or datasize + 48 > totalsize:
        return None
    date_text = _decode_microcode_date(date)
    if date_text is None:
        return None
    view = memoryview(data)[pos:pos + totalsize]
    total = 0
    for (word,) in struct.iter_unpack("<I", view):
        total += word
    if total & 0xFFFFFFFF:
        return None
    return Microcode(sig, rev, date_text, pos, totalsize)


def _find_microcodes_slice(data: bytes, lo: int, hi: int) -> list[Microcode]:
    out: list[Microcode] = []
    pos = lo
    while pos + 48 <= hi:
        pos = data.find(_MICROCODE_HDR, pos, hi)
        if pos < 0:
            break
        mc = _microcode_at(data, pos)
        if mc is not None and pos + mc.size <= hi:
            out.append(mc)
            pos += mc.size
        else:
            pos += 4
    return out


def find_microcodes(data: bytes) -> list[Microcode]:
    return _find_microcodes_slice(data, 0, len(data))


def _module_microcodes(data: bytes, mod: ModuleRef) -> list[Microcode]:
    return _find_microcodes_slice(data, mod.offset + mod.hdr_size,
                                  mod.offset + mod.size)


def _module_acpi(data: bytes, mod: ModuleRef | None) -> AcpiTable | None:
    if mod is None:
        return None
    pos = mod.offset + mod.hdr_size
    end = mod.offset + mod.size
    while pos < end:
        m = _ACPI_RE.search(data, pos, end)
        if m is None:
            return None
        table = _acpi_at(data, m.start())
        if table is not None and table.offset + table.length <= end:
            return table
        pos = m.start() + 1
    return None


def _compare_microcodes(before: bytes, after: bytes
                        ) -> tuple[list[Insight], bool]:
    b_list = find_microcodes(before)
    a_list = find_microcodes(after)
    b_best = {}
    for mc in b_list:
        if mc.sig not in b_best or mc.rev > b_best[mc.sig].rev:
            b_best[mc.sig] = mc
    a_best = {}
    for mc in a_list:
        if mc.sig not in a_best or mc.rev > a_best[mc.sig].rev:
            a_best[mc.sig] = mc
    facts: list[Insight] = []
    changed = False
    for sig in sorted(set(b_best) | set(a_best)):
        b = b_best.get(sig)
        a = a_best.get(sig)
        if b is None and a is not None:
            changed = True
            facts.append(Insight(
                "確実", "マイクロコード",
                f"追加: CPUID 0x{sig:08x} rev 0x{a.rev:x}（{a.date}）"
                f" @0x{a.offset:08x}"))
        elif a is None and b is not None:
            changed = True
            facts.append(Insight(
                "確実", "マイクロコード",
                f"削除: CPUID 0x{sig:08x} rev 0x{b.rev:x}（{b.date}）"))
        elif a is not None and b is not None:
            if a.rev != b.rev:
                changed = True
                facts.append(Insight(
                    "確実", "マイクロコード",
                    f"更新: CPUID 0x{sig:08x} rev 0x{b.rev:x} → 0x{a.rev:x}"
                    f"（{b.date} → {a.date}）"))
            elif a.date != b.date or a.size != b.size:
                changed = True
                facts.append(Insight(
                    "確実", "マイクロコード",
                    f"内容変化: CPUID 0x{sig:08x} rev 0x{a.rev:x}"
                    f"（{b.date} → {a.date}）"))
    return facts, changed


# -------------------------------------------------------------------- ACPI

def _acpi_at(data: bytes, pos: int) -> AcpiTable | None:
    if pos < 0 or pos + 36 > len(data):
        return None
    sig = data[pos:pos + 4]
    if sig not in _ACPI_SIG_SET:
        return None
    length = struct.unpack_from("<I", data, pos + 4)[0]
    if length < 36 or length > (1 << 20) or pos + length > len(data):
        return None
    revision = data[pos + 8]
    if revision > 0x40:
        return None
    if sum(data[pos:pos + length]) & 0xFF:
        return None
    digest = zlib.crc32(memoryview(data)[pos:pos + length]) & 0xFFFFFFFF
    return AcpiTable(sig.decode("ascii"), revision, length, pos, digest)


def find_acpi_tables(data: bytes) -> list[AcpiTable]:
    out: list[AcpiTable] = []
    pos = 0
    while True:
        m = _ACPI_RE.search(data, pos)
        if m is None:
            break
        table = _acpi_at(data, m.start())
        if table is not None:
            out.append(table)
            pos = m.start() + max(table.length, 4)
        else:
            pos = m.start() + 1
    return out


def _compare_acpi(before: bytes, after: bytes) -> list[Insight]:
    b_tables = find_acpi_tables(before)
    a_tables = find_acpi_tables(after)
    facts: list[Insight] = []
    b_msdm = any(t.sig == "MSDM" for t in b_tables)
    a_msdm = any(t.sig == "MSDM" for t in a_tables)
    if b_msdm != a_msdm:
        facts.append(Insight(
            "確実", "ACPI",
            "MSDMテーブルの有無が変化（Windowsキー格納。値は非表示）"))
    b_map: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    a_map: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    for t in b_tables:
        if t.sig != "MSDM":
            b_map[t.sig].append((t.revision, t.length, t.digest))
    for t in a_tables:
        if t.sig != "MSDM":
            a_map[t.sig].append((t.revision, t.length, t.digest))
    for sig in sorted(set(b_map) | set(a_map)):
        bl = sorted(b_map.get(sig, []))
        al = sorted(a_map.get(sig, []))
        if len(al) > len(bl):
            facts.append(Insight(
                "確実", "ACPI",
                f"テーブル追加: {sig}×{len(al) - len(bl)}"))
        elif len(bl) > len(al):
            facts.append(Insight(
                "確実", "ACPI",
                f"テーブル削除: {sig}×{len(bl) - len(al)}"))
        if len(bl) == len(al):
            for (rb, lb, db), (ra, la, da) in zip(bl, al):
                if (rb, lb, db) == (ra, la, da):
                    continue
                if rb != ra:
                    facts.append(Insight(
                        "確実", "ACPI",
                        f"テーブル更新: {sig} rev {rb} → {ra}"
                        f"（長さ 0x{lb:x} → 0x{la:x}）"))
                else:
                    facts.append(Insight(
                        "確実", "ACPI",
                        f"テーブル内容変化: {sig} rev {ra}"
                        f"（長さ 0x{la:x}）"))
    return facts[:8]


# -------------------------------------------------------------- ME/CSME

def _me_versions(data: bytes) -> list[str]:
    versions: set[str] = set()
    pos = 0
    while True:
        pos = data.find(b"$MN2", pos)
        if pos < 0:
            break
        base = pos - 0x1C
        if base >= 0 and base + 0x30 <= len(data):
            ven = struct.unpack_from("<I", data, base + 0x10)[0]
            hdr_ver = struct.unpack_from("<I", data, base + 0x08)[0]
            if ven == 0x8086 and hdr_ver in (0x10000, 0x21000):
                major, minor, hotfix, build = struct.unpack_from(
                    "<HHHH", data, base + 0x24)
                if 1 <= major <= 30 and minor <= 99:
                    versions.add(f"{major}.{minor}.{hotfix}.{build}")
        pos += 4
    return sorted(versions)


def _compare_me(before: bytes, after: bytes) -> list[Insight]:
    b_ver = _me_versions(before)
    a_ver = _me_versions(after)
    if b_ver == a_ver:
        return []
    return [Insight(
        "確実", "ME/CSME",
        f"版数: {', '.join(b_ver) or 'なし'} → "
        f"{', '.join(a_ver) or 'なし'}")]


# ------------------------------------------------------ module comparison

def _pair_modules(before_mods: list[ModuleRef], after_mods: list[ModuleRef]):
    b_by: dict[str, list[ModuleRef]] = defaultdict(list)
    a_by: dict[str, list[ModuleRef]] = defaultdict(list)
    for m in before_mods:
        if m.ftype != 0xF0:
            b_by[m.guid].append(m)
    for m in after_mods:
        if m.ftype != 0xF0:
            a_by[m.guid].append(m)
    added: list[ModuleRef] = []
    removed: list[ModuleRef] = []
    updated: list[tuple[ModuleRef, ModuleRef]] = []
    for guid in set(b_by) | set(a_by):
        bl = b_by.get(guid, [])
        al = a_by.get(guid, [])
        used_a = [False] * len(al)
        b_rem: list[ModuleRef] = []
        for bm in bl:
            match = next((i for i, am in enumerate(al)
                          if not used_a[i] and am.digest == bm.digest), None)
            if match is None:
                b_rem.append(bm)
            else:
                used_a[match] = True
        a_rem = [am for i, am in enumerate(al) if not used_a[i]]
        while a_rem and b_rem:
            updated.append((b_rem.pop(0), a_rem.pop(0)))
        added.extend(a_rem)
        removed.extend(b_rem)
    added.sort(key=lambda m: m.offset)
    removed.sort(key=lambda m: m.offset)
    updated.sort(key=lambda pair: pair[1].offset)
    return added, removed, updated


def _module_name(meta: ModuleMeta | None, mod: ModuleRef) -> str:
    if meta and meta.ui_names:
        return _safe(meta.ui_names[0], 40)
    return f"GUID {mod.guid[:8]}…"


def _named_meta(*metas: ModuleMeta | None) -> ModuleMeta | None:
    for meta in metas:
        if meta is not None and meta.ui_names:
            return meta
    return None


def _is_setup_like(name: str, ftype: int, added_count: int) -> bool:
    if name and _SETUP_NAME_RE.search(name):
        return True
    return added_count >= 25 and ftype in (0x02, 0x07, 0x09, 0x0A)


def _feature_estimates(added_pool: list[str],
                       removed_pool: list[str]) -> list[Insight]:
    added_unique = list(dict.fromkeys(added_pool))
    removed_unique = list(dict.fromkeys(removed_pool))
    out: list[Insight] = []
    for pattern, label in _FEATURES:
        rx = re.compile(pattern, re.IGNORECASE)
        a_hits = [s for s in added_unique if rx.search(s)]
        r_hits = [s for s in removed_unique if rx.search(s)]
        if not a_hits and not r_hits:
            continue
        if len(a_hits) > len(r_hits):
            diff = len(a_hits) - len(r_hits)
            ev = _safe(a_hits[0], 44)
            out.append(Insight(
                "推定", label,
                f"{label} に関連する文字列が{diff}件増加（例:「{ev}」）"
                " → 関連機能の追加・更新の可能性",
                "中" if diff >= 2 else "低"))
        elif len(r_hits) > len(a_hits):
            diff = len(r_hits) - len(a_hits)
            ev = _safe(r_hits[0], 44)
            out.append(Insight(
                "推定", label,
                f"{label} に関連する文字列が{diff}件減少（例:「{ev}」）"
                " → 関連機能の削除・縮小の可能性",
                "中" if diff >= 2 else "低"))
    return out


def _module_insights(before: bytes, after: bytes,
                     added: list[ModuleRef], removed: list[ModuleRef],
                     updated: list[tuple[ModuleRef, ModuleRef]],
                     budget: _DecompressBudget,
                     hidden: set[str] | None = None,
                     ) -> tuple[list[Insight], list[Insight], int, int]:
    facts: list[Insight] = []
    ests: list[Insight] = []
    added_pool: list[str] = []
    removed_pool: list[str] = []
    processed = 0
    total_detail = len(added) + len(removed) + len(updated)

    def meta_of(data: bytes, mod: ModuleRef) -> ModuleMeta | None:
        try:
            return _module_meta(data, mod, budget, hidden)
        except Exception:  # noqa: BLE001 - corrupt module must not abort
            return None

    # Updated modules
    for idx, (bm, am) in enumerate(updated):
        meta_b = meta_a = None
        if processed < MAX_DETAIL_MODULES:
            meta_b = meta_of(before, bm)
            meta_a = meta_of(after, am)
            processed += 1
        name = _module_name(_named_meta(meta_a, meta_b), am)
        detail = ""
        if meta_b is not None and meta_a is not None:
            b_name = meta_b.ui_names[0] if meta_b.ui_names else ""
            a_name = meta_a.ui_names[0] if meta_a.ui_names else ""
            if b_name and a_name and b_name != a_name:
                detail += (f" 名前「{_safe(b_name, 28)}」→"
                           f"「{_safe(a_name, 28)}」")
                added_pool.append(a_name)
                removed_pool.append(b_name)
            b_ver = " / ".join(meta_b.versions[:2])
            a_ver = " / ".join(meta_a.versions[:2])
            if (b_ver or a_ver) and b_ver != a_ver:
                detail += (f" 版 {_safe(b_ver or 'なし', 24)} →"
                           f" {_safe(a_ver or 'なし', 24)}")
            bset = set(meta_b.strings)
            aset = set(meta_a.strings)
            ast = [s for s in meta_a.strings if s not in bset]
            rst = [s for s in meta_b.strings if s not in aset]
            added_pool.extend(ast)
            removed_pool.extend(rst)
            if ast or rst:
                label = a_name or b_name
                if _is_setup_like(label, am.ftype, len(ast)):
                    sample = ", ".join(
                        f"「{_safe(s, 36)}」" for s in ast[:3])
                    ests.append(Insight(
                        "推定", "Setup/UI",
                        f"設定項目/UI文字列が変化: モジュール"
                        f"「{_safe(label or name, 28)}」で追加{len(ast)}件/"
                        f"削除{len(rst)}件"
                        + (f"（例: {sample}）" if sample else "")
                        + " → 設定メニュー項目の追加・変更の可能性",
                        "中"))
        if idx < MAX_LISTED_UPDATED:
            facts.append(Insight(
                "確実", "モジュール更新",
                f"{_ffs_desc(am.ftype)}「{name}」 GUID {am.guid[:8]}…"
                f"（0x{am.offset:08x}）{detail}"))
    if len(updated) > MAX_LISTED_UPDATED:
        facts.append(Insight(
            "確実", "モジュール更新",
            f"他{len(updated) - MAX_LISTED_UPDATED}件のモジュールが変化"))

    # Added modules
    for idx, am in enumerate(added):
        meta = None
        if processed < MAX_DETAIL_MODULES:
            meta = meta_of(after, am)
            processed += 1
        name = _module_name(meta, am)
        if meta is not None:
            added_pool.extend(meta.strings)
            added_pool.extend(meta.ui_names)
            if meta.strings and _is_setup_like(
                    meta.ui_names[0] if meta.ui_names else "",
                    am.ftype, len(meta.strings)):
                sample = ", ".join(
                    f"「{_safe(s, 36)}」" for s in meta.strings[:3])
                ests.append(Insight(
                    "推定", "Setup/UI",
                    f"新しい設定系モジュール「{name}」に文字列"
                    f"{len(meta.strings)}件（例: {sample}）"
                    " → 設定メニュー/UIの追加の可能性",
                    "低"))
        if idx < MAX_LISTED_ADDED:
            facts.append(Insight(
                "確実", "モジュール追加",
                f"{_ffs_desc(am.ftype)}「{name}」 GUID {am.guid[:8]}…"
                f"（0x{am.offset:08x}）"))
    if len(added) > MAX_LISTED_ADDED:
        facts.append(Insight(
            "確実", "モジュール追加",
            f"他{len(added) - MAX_LISTED_ADDED}件のモジュールが追加"))

    # Removed modules
    for idx, bm in enumerate(removed):
        meta = None
        if processed < MAX_DETAIL_MODULES:
            meta = meta_of(before, bm)
            processed += 1
        name = _module_name(meta, bm)
        if meta is not None:
            removed_pool.extend(meta.strings)
            removed_pool.extend(meta.ui_names)
        if idx < MAX_LISTED_REMOVED:
            facts.append(Insight(
                "確実", "モジュール削除",
                f"{_ffs_desc(bm.ftype)}「{name}」 GUID {bm.guid[:8]}…"
                f"（旧 0x{bm.offset:08x}）"))
    if len(removed) > MAX_LISTED_REMOVED:
        facts.append(Insight(
            "確実", "モジュール削除",
            f"他{len(removed) - MAX_LISTED_REMOVED}件のモジュールが削除"))

    # Module-count based estimates
    if added:
        counts = Counter(_FFS_DESC.get(m.ftype, hex(m.ftype))
                         for m in added)
        types = ", ".join(f"{k}×{v}" for k, v in counts.most_common(3))
        ests.append(Insight(
            "推定", "機能追加",
            f"新しいモジュールが{len(added)}件追加（{types}）"
            " → 新機能・新ハードウェア対応・ドライバー追加の可能性",
            "中"))
    if updated:
        ests.append(Insight(
            "推定", "機能更新",
            f"既存モジュール{len(updated)}件が更新"
            " → 機能追加・不具合修正・版数更新の可能性",
            "中" if len(updated) >= 2 else "低"))

    ests.extend(_feature_estimates(added_pool, removed_pool))
    return facts, ests, processed, total_detail


def _hidden_strings(before: bytes, after: bytes,
                    protected: list[bb.ProtectedRange] | None) -> set[str]:
    """Exact strings inside small protected ranges; never show them."""
    hidden: set[str] = set()
    for p in protected or []:
        if p.size <= 0 or p.size > 0x1000 or p.offset < 0:
            continue
        for blob in (before, after):
            if p.offset + p.size > len(blob):
                continue
            for _s, _e, text in _strings_with_offsets(
                    blob[p.offset:p.offset + p.size]):
                text = text.strip()
                if len(text) >= 5:
                    hidden.add(text)
    return hidden


def predict_changes(before: bytes, after: bytes,
                    protected: list[bb.ProtectedRange] | None = None
                    ) -> PredictionResult:
    """Compare two same-size images and report factual and estimated changes."""
    res = PredictionResult()
    if len(before) != len(after):
        res.notes.append("サイズが異なるため比較できない")
        return res
    if before == after:
        res.identical = True
        return res
    res.changed_bytes = bb.count_changed_bytes(before, after)
    budget = _DecompressBudget()

    facts: list[Insight] = []
    ests: list[Insight] = []

    mc_facts, mc_changed = _compare_microcodes(before, after)
    facts.extend(mc_facts)
    if mc_changed:
        ests.append(Insight(
            "推定", "CPU対応",
            "CPUマイクロコードが更新/追加 → CPU対応の追加や"
            "脆弱性修正（セキュリティ更新）の可能性", "中"))

    facts.extend(_compare_me(before, after))

    acpi_facts = _compare_acpi(before, after)
    facts.extend(acpi_facts)
    if acpi_facts:
        ests.append(Insight(
            "推定", "ACPI",
            "ACPIテーブルが変化 → 電源管理・デバイス認識・"
            "設定機能の更新の可能性", "低"))

    before_mods = _scan_modules(before)
    after_mods = _scan_modules(after)
    added, removed, updated = _pair_modules(before_mods, after_mods)
    hidden = _hidden_strings(before, after, protected)
    mod_facts, mod_ests, processed, total_detail = _module_insights(
        before, after, added, removed, updated, budget, hidden)
    facts.extend(mod_facts)
    ests.extend(mod_ests)
    if processed < total_detail:
        res.notes.append(
            f"変化したモジュールが多いため詳細解析は{processed}/"
            f"{total_detail}件（残りは件数のみ）")
    res.insights = facts + ests
    return res


def format_predictions(res: PredictionResult | None,
                       max_facts: int = 14,
                       max_estimates: int = 8) -> list[str]:
    lines = ["【機能予測（実バイト差分からの推定）】"]
    if res is None:
        lines.append("  （予測を計算できなかった）")
        return lines
    if res.identical:
        lines.append("  変化するバイトが無い → 追加・変更される機能はない")
        return lines
    lines.append("  バイト列から確実に言えるのはモジュール/版数/"
                 "マイクロコード/ACPI等の構造変化まで。機能名は文字列・"
                 "名前からの推定で断定ではない")
    facts = [x for x in res.insights if x.level == "確実"]
    ests = [x for x in res.insights if x.level == "推定"]
    if facts:
        lines.append(f"  確実な変化: {len(facts)}件")
        for x in facts[:max_facts]:
            lines.append(f"    - [{x.category}] {x.text}")
        if len(facts) > max_facts:
            lines.append(f"    …他{len(facts) - max_facts}件")
    if ests:
        lines.append(f"  推定される機能変化（根拠付き）: {len(ests)}件")
        for x in ests[:max_estimates]:
            conf = f"〔確度:{x.confidence}〕" if x.confidence else ""
            lines.append(f"    - [{x.category}] {x.text}{conf}")
        if len(ests) > max_estimates:
            lines.append(f"    …他{len(ests) - max_estimates}件")
    if not facts and not ests:
        lines.append("  FV/FFS/マイクロコード/ACPI等の構造として解釈できる"
                     "変化は見つからなかった（FV外のコード・パディング等の"
                     "可能性）")
    for note in res.notes[:3]:
        lines.append(f"  ※ {note}")
    return lines


# -------------------------------------------------------- per-address view

def _fv_at(fvs: list[bb.Fv], offset: int) -> bb.Fv | None:
    return next((fv for fv in fvs if fv.offset <= offset < fv.end), None)


def _module_at(data: bytes, fvs: list[bb.Fv],
               offset: int) -> ModuleRef | None:
    fv = _fv_at(fvs, offset)
    if fv is None:
        return None
    for m in _walk_fv_files(data, fv):
        if m.offset <= offset < m.offset + m.size:
            return m
    return None


def _find_module_by_guid(data: bytes, fvs: list[bb.Fv],
                         guid: str) -> ModuleRef | None:
    for fv in fvs:
        for m in _walk_fv_files(data, fv):
            if m.guid == guid:
                return m
    return None


def _raw_sections(data: bytes, mod: ModuleRef):
    """Top-level section headers of a module: (rel, size, stype)."""
    out = []
    pos = mod.offset + mod.hdr_size
    end = mod.offset + mod.size
    while pos + 4 <= end:
        size24 = int.from_bytes(data[pos:pos + 3], "little")
        stype = data[pos + 3]
        hdr = 4
        if size24 == 0xFFFFFF:
            if pos + 8 > end:
                break
            size = struct.unpack_from("<I", data, pos + 4)[0]
            hdr = 8
        else:
            size = size24
        if size < hdr or pos + size > end:
            break
        out.append((pos - mod.offset, size, stype))
        pos += (size + 3) & ~3
    return out


def _ffs_size_from_header(hdr: bytes) -> int:
    if len(hdr) >= 32 and (hdr[19] & 0x01):
        return struct.unpack_from("<Q", hdr, 24)[0]
    return hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)


def _string_change_lines(before: bytes, after: bytes, start: int, end: int,
                         diffs: list[int], masked: list[tuple[int, int]],
                         limit: int = 4,
                         allowed_b: list[tuple[int, int]] | None = None,
                         allowed_a: list[tuple[int, int]] | None = None
                         ) -> list[str]:
    diffs_sorted = sorted(diffs)

    def overlaps_diff(s: int, e: int) -> bool:
        idx = bisect.bisect_left(diffs_sorted, s)
        return idx < len(diffs_sorted) and diffs_sorted[idx] < e

    def allowed(s: int, spans: list[tuple[int, int]] | None) -> bool:
        if spans is None:
            return True
        return any(a <= s < b for a, b in spans)

    def hits(data: bytes, spans: list[tuple[int, int]] | None):
        return [(s, e, t) for s, e, t in
                _strings_with_offsets(data[start:end], start)
                if _meaningful_string(t, min_len=4)
                and overlaps_diff(s, e) and allowed(s, spans)]

    b_hit = hits(before, allowed_b)
    a_hit = hits(after, allowed_a)
    used_a: set[int] = set()
    pairs: list[tuple[tuple | None, tuple | None]] = []
    for old in b_hit:
        best = None
        for i, new in enumerate(a_hit):
            if i in used_a:
                continue
            if new[0] < old[1] and new[1] > old[0]:
                best = i
                break
        if best is None:
            pairs.append((old, None))
        else:
            used_a.add(best)
            new = a_hit[best]
            if new[2] != old[2]:
                pairs.append((old, new))
    for i, new in enumerate(a_hit):
        if i not in used_a:
            pairs.append((None, new))

    def fmt(item: tuple | None) -> str:
        if item is None:
            return "（なし）"
        s, e, text = item
        if any(a < e and b > s for a, b in masked):
            return "**（保護範囲）"
        return f"「{_safe(text, 44)}」"

    out: list[str] = []
    seen: set[str] = set()
    for old, new in pairs:
        if old is not None and new is not None:
            line = f"文字列変化: {fmt(old)} → {fmt(new)}"
        elif new is not None:
            line = f"文字列追加: {fmt(new)}"
        else:
            line = f"文字列削除: {fmt(old)}"
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
        if len(out) >= limit:
            break
    return out


def _mc_line(bmc: Microcode | None, amc: Microcode | None) -> str | None:
    if bmc is None and amc is None:
        return None
    if bmc is None and amc is not None:
        return (f"マイクロコード追加: CPUID 0x{amc.sig:08x} "
                f"rev 0x{amc.rev:x}（{amc.date}）")
    if bmc is not None and amc is None:
        return (f"マイクロコード削除: CPUID 0x{bmc.sig:08x} "
                f"rev 0x{bmc.rev:x}（{bmc.date}）")
    assert bmc is not None and amc is not None
    if bmc.sig != amc.sig:
        return (f"別のマイクロコードに置換: CPUID 0x{bmc.sig:08x} → "
                f"0x{amc.sig:08x}（rev 0x{bmc.rev:x} → 0x{amc.rev:x}）")
    if bmc.rev != amc.rev:
        return (f"マイクロコード更新: CPUID 0x{amc.sig:08x} "
                f"rev 0x{bmc.rev:x} → 0x{amc.rev:x}"
                f"（{bmc.date} → {amc.date}）")
    if bmc.date != amc.date:
        return (f"マイクロコード: CPUID 0x{amc.sig:08x} rev 0x{amc.rev:x} "
                f"日付 {bmc.date} → {amc.date}")
    return (f"マイクロコード: CPUID 0x{amc.sig:08x} rev 0x{amc.rev:x} "
            "の周辺バイトが変化（同じ版数）")


def explain_window(before: bytes, after: bytes, start: int, end: int,
                   focus: int, protected: list[bb.ProtectedRange] | None = None
                   ) -> list[str]:
    """Explain what the changed bytes in a window mean (evidence-based)."""
    if not before or len(before) != len(after):
        return []
    start = max(0, start)
    end = min(len(before), end)
    if start >= end:
        return []
    focus = max(0, min(focus, len(before) - 1))
    diffs = [p for p in range(start, end) if before[p] != after[p]]
    if not diffs:
        return []
    protected = protected or []
    masked = [(p.offset, p.offset + p.size) for p in protected]

    def in_window(a: int, b: int) -> bool:
        return a < end and b > start

    lines: list[str] = []
    specific = 0
    fvs_b = bb.scan_fvs(before)
    fvs_a = bb.scan_fvs(after)
    # Module layouts can shift between dump and official.  Prefer the
    # module that exists at the address in the after image, then match
    # its GUID in the before image; fall back to the before module.
    a_mod = _module_at(after, fvs_a, focus)
    b_at = _module_at(before, fvs_b, focus)
    if a_mod is not None:
        if b_at is not None and b_at.guid == a_mod.guid:
            b_mod = b_at
        else:
            b_mod = _find_module_by_guid(before, fvs_b, a_mod.guid)
    else:
        b_mod = b_at
        if b_mod is not None:
            a_mod = _find_module_by_guid(after, fvs_a, b_mod.guid)

    b_mcs = _module_microcodes(before, b_mod) if b_mod is not None else []
    a_mcs = _module_microcodes(after, a_mod) if a_mod is not None else []
    a_mc = next((m for m in a_mcs
                 if m.offset <= focus < m.offset + m.size), None)
    b_mc = None
    if a_mc is not None:
        b_mc = next((m for m in b_mcs if m.sig == a_mc.sig), None)
        if b_mc is None and b_mcs:
            b_mc = b_mcs[0]
    else:
        b_mc = next((m for m in b_mcs
                     if m.offset <= focus < m.offset + m.size), None)
        if b_mc is not None and a_mcs:
            a_mc = next((m for m in a_mcs if m.sig == b_mc.sig), a_mcs[0])

    # ------ module context
    meta_b = meta_a = None
    if b_mod is not None or a_mod is not None:
        if b_mod is not None and a_mod is not None \
                and b_mod.guid == a_mod.guid:
            changed_mod = (b_mod.digest != a_mod.digest
                           or b_mod.ftype != a_mod.ftype)
            if changed_mod:
                meta_b = _module_meta(
                    before, b_mod, _DecompressBudget(4 << 20))
                meta_a = _module_meta(
                    after, a_mod, _DecompressBudget(4 << 20))
            name = _module_name(_named_meta(meta_a, meta_b), a_mod)
            rel = focus - a_mod.offset
            where = (f"（モジュール内 +0x{rel:x}）"
                     if 0 <= rel < a_mod.size
                     else f"（置き換え後の位置 0x{a_mod.offset:08x}）")
            lines.append(
                f"FFSモジュール: {_ffs_desc(a_mod.ftype)}「{name}」 "
                f"GUID {a_mod.guid[:8]}…{where}")
            if meta_b is not None and meta_a is not None:
                b_name = meta_b.ui_names[0] if meta_b.ui_names else ""
                a_name = meta_a.ui_names[0] if meta_a.ui_names else ""
                if b_name and a_name and b_name != a_name:
                    lines.append(
                        f"  モジュール名が変化: 「{_safe(b_name, 32)}」→"
                        f"「{_safe(a_name, 32)}」")
                    specific += 1
                vb = " / ".join(meta_b.versions[:2])
                va = " / ".join(meta_a.versions[:2])
                if (vb or va) and vb != va:
                    lines.append(
                        f"  版数が変化: {_safe(vb or 'なし', 24)} →"
                        f" {_safe(va or 'なし', 24)}")
                    specific += 1
            # FFS header fields
            b_hdr = before[b_mod.offset:b_mod.offset + b_mod.hdr_size]
            a_hdr = after[a_mod.offset:a_mod.offset + a_mod.hdr_size]
            if len(b_hdr) >= 24 and len(a_hdr) >= 24:
                hdr_notes = []
                if b_hdr[16:18] != a_hdr[16:18]:
                    hdr_notes.append(("チェックサム",
                                      (16, 18), None))
                if b_hdr[18] != a_hdr[18]:
                    hdr_notes.append((
                        "種別", (18, 19),
                        f"{_ffs_desc(b_hdr[18])} → {_ffs_desc(a_hdr[18])}"))
                if b_hdr[19] != a_hdr[19]:
                    hdr_notes.append(("属性", (19, 20),
                                      f"0x{b_hdr[19]:02x} → 0x{a_hdr[19]:02x}"))
                b_size = _ffs_size_from_header(b_hdr)
                a_size = _ffs_size_from_header(a_hdr)
                if b_size != a_size:
                    span = (20, 32) if ((b_hdr[19] | a_hdr[19]) & 0x01) \
                        else (20, 24)
                    hdr_notes.append(("サイズ", span,
                                      f"0x{b_size:x} → 0x{a_size:x}"))
                if b_hdr[23] != a_hdr[23]:
                    hdr_notes.append(("状態", (23, 24),
                                      f"0x{b_hdr[23]:02x} → 0x{a_hdr[23]:02x}"))
                for field_name, span, detail in hdr_notes:
                    if not (in_window(b_mod.offset + span[0],
                                      b_mod.offset + span[1])
                            or in_window(a_mod.offset + span[0],
                                         a_mod.offset + span[1])):
                        continue
                    if detail:
                        lines.append(f"  FFSヘッダ: {field_name} {detail}")
                    else:
                        lines.append(f"  FFSヘッダ: {field_name}が更新")
                    specific += 1
            # Section header differences (top-level, aligned layout)
            b_secs = _raw_sections(before, b_mod)
            a_secs = _raw_sections(after, a_mod)
            if len(b_secs) == len(a_secs) and b_secs:
                shown = 0
                for bs, as_ in zip(b_secs, a_secs):
                    if bs[0] != as_[0] or shown >= 3:
                        break
                    if bs[1] == as_[1] and bs[2] == as_[2]:
                        continue
                    rel = as_[0]
                    if not (in_window(a_mod.offset + rel,
                                      a_mod.offset + rel + 8)
                            or in_window(b_mod.offset + rel,
                                         b_mod.offset + rel + 8)):
                        continue
                    parts = []
                    if bs[1] != as_[1]:
                        parts.append(f"サイズ 0x{bs[1]:x} → 0x{as_[1]:x}")
                    if bs[2] != as_[2]:
                        parts.append(
                            f"種別 {_section_name(bs[2])} → "
                            f"{_section_name(as_[2])}")
                    lines.append(
                        f"  セクション 0x{a_mod.offset + rel:08x}: "
                        + " / ".join(parts))
                    shown += 1
                    specific += 1
        elif b_mod is not None and a_mod is not None:
            meta_a = _module_meta(
                after, a_mod, _DecompressBudget(4 << 20))
            meta_b = _module_meta(
                before, b_mod, _DecompressBudget(4 << 20))
            lines.append(
                f"FFSファイルが置換: 旧 {_ffs_desc(b_mod.ftype)}"
                f"「{_module_name(meta_b, b_mod)}」 → 新 "
                f"{_ffs_desc(a_mod.ftype)}"
                f"「{_module_name(meta_a, a_mod)}」")
            specific += 1
        elif a_mod is not None:
            meta_a = _module_meta(
                after, a_mod, _DecompressBudget(4 << 20))
            rel = focus - a_mod.offset
            where = (f"（モジュール内 +0x{rel:x}）"
                     if 0 <= rel < a_mod.size
                     else f"（位置 0x{a_mod.offset:08x}）")
            lines.append(
                f"新しく追加されたFFSモジュール: {_ffs_desc(a_mod.ftype)}"
                f"「{_module_name(meta_a, a_mod)}」 "
                f"GUID {a_mod.guid[:8]}…{where}")
            specific += 1
        else:
            assert b_mod is not None
            meta_b = _module_meta(
                before, b_mod, _DecompressBudget(4 << 20))
            lines.append(
                f"置き換え前のみにあったFFSモジュール: "
                f"{_ffs_desc(b_mod.ftype)}「{_module_name(meta_b, b_mod)}」"
                f" GUID {b_mod.guid[:8]}…（置換後は別データ/空き）")
            specific += 1
    else:
        fv = _fv_at(fvs_a, focus) or _fv_at(fvs_b, focus)
        if fv is not None:
            label = bb.KNOWN_FV_GUIDS.get(fv.guid, fv.guid[:8] + "…")
            lines.append(
                f"FV内のFFSファイル外（{label}のヘッダ/空き/パディング等）"
                f" {len(diffs)}バイトが変化")
        else:
            lines.append(
                f"FVに属さない領域（ブートブロック/パディング/区画ヘッダ等）"
                f"の {len(diffs)}バイトが変化")
        specific += 1

    # ------ microcode / ACPI table
    special = b_mc is not None or a_mc is not None
    if b_mc is not None or a_mc is not None:
        mc_line = _mc_line(b_mc, a_mc)
        if mc_line:
            lines.insert(0, mc_line)
            specific += 1
    b_tab = _module_acpi(before, b_mod)
    a_tab = _module_acpi(after, a_mod)
    if b_tab is not None or a_tab is not None:
        special = True
        tab_line = None
        if b_tab is None and a_tab is not None:
            tab_line = (f"ACPIテーブル追加: {a_tab.sig} rev "
                        f"{a_tab.revision}（長さ 0x{a_tab.length:x}）")
        elif b_tab is not None and a_tab is None:
            tab_line = (f"ACPIテーブル削除: {b_tab.sig} rev "
                        f"{b_tab.revision}（長さ 0x{b_tab.length:x}）")
        elif b_tab is not None and a_tab is not None \
                and (b_tab.sig != a_tab.sig
                     or b_tab.revision != a_tab.revision
                     or b_tab.length != a_tab.length
                     or b_tab.digest != a_tab.digest):
            if b_tab.sig != a_tab.sig:
                tab_line = (f"ACPIテーブルが置換: {b_tab.sig} → {a_tab.sig}")
            elif b_tab.revision != a_tab.revision:
                tab_line = (f"ACPIテーブル更新: {a_tab.sig} rev "
                            f"{b_tab.revision} → {a_tab.revision}"
                            f"（長さ 0x{b_tab.length:x} → 0x{a_tab.length:x}）")
            else:
                tab_line = (f"ACPIテーブル: {a_tab.sig} rev {a_tab.revision} "
                            "の内容が変化")
        if tab_line:
            lines.insert(0, tab_line)
            specific += 1

    # ------ string changes within the displayed window
    allowed_b = ([(b_mod.offset, b_mod.offset + b_mod.size)]
                 if b_mod is not None else None)
    allowed_a = ([(a_mod.offset, a_mod.offset + a_mod.size)]
                 if a_mod is not None else None)
    if not special:
        for sline in _string_change_lines(before, after, start, end, diffs,
                                          masked, allowed_b=allowed_b,
                                          allowed_a=allowed_a):
            lines.append(f"  {sline}")
            specific += 1

    if specific == 0:
        n = len(diffs)
        if b_mod is not None or a_mod is not None:
            lines.append(f"  モジュール内のコード/データ {n}バイトが変化"
                         "（バイト列だけでは機能名まで特定できない）")
        elif _fv_at(fvs_a, focus) or _fv_at(fvs_b, focus):
            lines.append(f"  FV内のFFSファイル外 {n}バイトが変化")
        else:
            lines.append(f"  FV構造外の {n}バイトが変化"
                         "（コード/ブートブロック/パディング等）")
    return lines[:8]
