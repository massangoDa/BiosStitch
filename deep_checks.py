#!/usr/bin/env python3
"""Deep dump-only checks: identity, ME/CSME, Boot Guard, compressed FFS
sections, and NVRAM variables.

These replace generic "cannot tell from a dump" statements with the
evidence that *is* in the dump: ME version/state, FIT/KM/BPM signature
chain, decompressed section streams, Secure Boot enrollment, password /
TPM variable presence. What remains genuinely external (PCH fuse state,
BitLocker state on disk, password value) is reported as a specific
finding, not a blanket limitation.
"""
from __future__ import annotations

import binascii
import hashlib
import lzma
import re
import struct
import uuid
from dataclasses import dataclass

import bios_builder as bb


@dataclass
class DeepFinding:
    severity: str
    area: str
    offset: int | None
    title: str
    detail: str
    recommendation: str


def _f(findings, sev, area, off, title, detail="", rec=""):
    findings.append(DeepFinding(sev, area, off, title, detail, rec))


# ------------------------------------------------------------------ identity

_MODEL_RE = re.compile(
    rb"(Inspiron|Latitude|XPS|Precision|Vostro|Alienware|OptiPlex|"
    rb"ThinkPad|IdeaPad|EliteBook|ProBook|Pavilion|ROG|TUF|"
    rb" Aspire|Swift|dynabook|VAIO|Surface|LIFEBOOK|MateBook)"
    rb"[\x20\-]?[A-Za-z0-9]{2,12}(?:[\x20\-][A-Za-z0-9]{1,8})?")
_VERSION_RE = re.compile(rb"(?<![0-9A-Za-z.])(\d{1,2}\.\d{1,2}\.\d{1,3})(?![0-9.])")
_VENDOR_RE = re.compile(
    rb"(Dell Inc\.|Dell|HP|Hewlett-Packard|Lenovo|American Megatrends|"
    rb"Insyde|Phoenix Technologies|ASUSTeK|ASUS|Acer|MSI|Gigabyte|"
    rb"Pegatron|Compal|Quanta|Wistron)")


def check_identity(data: bytes, findings: list[DeepFinding]) -> dict:
    """Extract model / vendor / BIOS version evidence from strings."""
    info: dict[str, str] = {}
    models = []
    for m in _MODEL_RE.finditer(data):
        text = m.group(0).decode(errors="replace").strip()
        text = re.sub(r"\s+(BIOS|Version|UEFI)$", "", text)
        if any(ch.isdigit() for ch in text) and text not in models:
            models.append(text)
        if len(models) >= 6:
            break
    if models:
        info["model_candidates"] = ", ".join(models)
        _f(findings, "情報", "機種", None, "機種名候補を検出",
           ", ".join(models),
           "公式ファイルの対象機種と一致するか、合成前に照合する")
    vendors = []
    for m in _VENDOR_RE.finditer(data):
        text = m.group(0).decode(errors="replace")
        if text not in vendors:
            vendors.append(text)
        if len(vendors) >= 4:
            break
    if vendors:
        info["vendor_candidates"] = ", ".join(vendors)
        _f(findings, "情報", "機種", None, "ベンダ文字列を検出",
           ", ".join(vendors), "")
    # BIOS version: prefer a version string near a BIOS/Dell marker.
    versions: list[str] = []
    for marker in (b"BIOS Version", b"System BIOS", b"Dell", b"BIOS"):
        pos = 0
        while len(versions) < 4:
            pos = data.find(marker, pos)
            if pos < 0:
                break
            window = data[pos:pos + 256]
            for vm in _VERSION_RE.finditer(window):
                v = vm.group(1).decode()
                if v not in versions and not v.startswith("0."):
                    versions.append(v)
            pos += len(marker)
        if versions:
            break
    if versions:
        info["bios_version_candidates"] = ", ".join(versions)
        _f(findings, "情報", "機種", None, "BIOS版数候補を検出",
           ", ".join(versions),
           "候補ファイル名・公式版数と一致するか確認する")
    if not models and not versions:
        _f(findings, "注意", "機種", None, "機種・版数の文字列が見つからない",
           "圧縮FV内か、DMIが消えている可能性",
           "公式ファイルとの比較で機種一致を取ること")
    return info


# ------------------------------------------------------------------ ME/CSME

def _parse_cpd(data: bytes, base: int, limit: int):
    """Parse a $CPD code partition. Returns (name, [(entry, off, size)])."""
    if data[base:base + 4] != b"$CPD" or base + 0x10 > limit:
        return None
    num = struct.unpack_from("<I", data, base + 4)[0]
    hdr_ver = data[base + 8]
    hdr_len = data[base + 0x0A]
    if num > 512 or hdr_len not in (0x10, 0x14):
        return None
    name = data[base + 0x0C:base + 0x10].decode(errors="replace").strip("\x00 ")
    entries = []
    pos = base + hdr_len
    for _ in range(num):
        if pos + 0x18 > limit:
            break
        ename = data[pos:pos + 12].split(b"\x00")[0].decode(errors="replace")
        off_attr, size = struct.unpack_from("<II", data, pos + 0x0C)
        entries.append((ename, off_attr & 0x1FFFFFF, size,
                        bool(off_attr & (1 << 25))))
        pos += 0x18
    return name, entries


def _manifest_version(data: bytes, start: int, limit: int):
    """Find a valid $MN2 in [start, limit); return (version, offset)."""
    pos = start
    while True:
        pos = data.find(b"$MN2", pos, limit)
        if pos < 0:
            return None
        base = pos - 0x1C
        if base >= start and base + 0x30 <= limit:
            ven = struct.unpack_from("<I", data, base + 0x10)[0]
            hdr_ver = struct.unpack_from("<I", data, base + 0x08)[0]
            if ven == 0x8086 and hdr_ver in (0x10000, 0x21000):
                major, minor, hotfix, build = struct.unpack_from(
                    "<HHHH", data, base + 0x24)
                if 1 <= major <= 30 and minor <= 99:
                    return f"{major}.{minor}.{hotfix}.{build}", pos
        pos += 4


FPT_MAX_ENTRIES = 128
FPT_ENTRY_SIZE = 0x20


def _validate_fpt(data: bytes, me: bb.Region,
                  fpt_abs: int) -> tuple[bool, str, dict | None]:
    """Structurally validate a $FPT header and its partition entries.

    A signature match alone is not enough: the header, entry count,
    header length and entry table must fit inside the ME region, and
    each used entry's offset/length must stay within the region.
    """
    end = me.base + me.size
    if fpt_abs < me.base or fpt_abs + 0x20 > end:
        return False, "ヘッダがME領域外", None
    num = struct.unpack_from("<I", data, fpt_abs + 4)[0]
    if not (1 <= num <= FPT_MAX_ENTRIES):
        return False, (f"エントリ数={num}"
                       f"（1〜{FPT_MAX_ENTRIES}の範囲外）"), None
    hdr_len = data[fpt_abs + 0x0A]
    if hdr_len < 0x20:
        return False, f"ヘッダ長={hdr_len:#x}（0x20未満）", None
    if fpt_abs + hdr_len > end:
        return False, f"ヘッダ長={hdr_len:#x}がME領域外", None
    if fpt_abs + hdr_len + num * FPT_ENTRY_SIZE > end:
        return False, f"エントリ表 {num}件がME領域外", None

    entries = []
    for i in range(num):
        e = fpt_abs + hdr_len + i * FPT_ENTRY_SIZE
        name = data[e:e + 4].decode(errors="replace").strip(" \x00")
        off, size = struct.unpack_from("<II", data, e + 8)
        flags = struct.unpack_from("<I", data, e + 0x1C)[0]
        if (flags >> 24) & 0xFF == 0xFF:
            continue  # invalid/unused entry: not a real partition
        if off == 0 and size == 0:
            continue  # placeholder (DLMP/ROMB/ISHC etc.): normal
        for label, value in (("offset", off), ("length", size)):
            if value in (0, 0xFFFFFFFF):
                continue
            if value > me.size:
                return False, (f"entry{i}({name or '?'}).{label}="
                               f"{value:#x} がME領域サイズ"
                               f"{me.size:#x}を超過"), None
        if off not in (0, 0xFFFFFFFF) and size not in (0, 0xFFFFFFFF) \
                and off + size > me.size:
            return False, (f"entry{i}({name or '?'}) offset+length="
                           f"{off + size:#x} がME領域サイズ"
                           f"{me.size:#x}を超過"), None
        entries.append({"name": name, "offset": off, "size": size,
                        "flags": flags})
    return True, "", {"num": num, "hdr_len": hdr_len, "entries": entries}


def find_fpt(data: bytes, me: bb.Region) -> dict:
    """Locate a structurally valid $FPT inside the ME/CSME region.

    Search order follows the region structure rather than one fixed
    layout: legacy offsets from the region start (0x00 / 0x10), the
    IFWI layout table's data partition offset p (p and p+0x10), then a
    full-region scan on 0x10 boundaries for generation differences.
    Every signature hit is validated; the first valid candidate wins
    and its position/format is recorded.
    """
    if me.size < 4:
        return {"found": False, "valid": False, "candidate": None,
                "candidates": [], "data_partition_offset": None}
    seen: set[int] = set()
    candidates: list[dict] = []

    def inspect(rel: int, fmt: str) -> dict | None:
        if rel in seen:
            return None
        seen.add(rel)
        if rel < 0 or rel + 4 > me.size:
            return None
        abs_off = me.base + rel
        if data[abs_off:abs_off + 4] != b"$FPT":
            return None
        ok, reason, parsed = _validate_fpt(data, me, abs_off)
        cand = {"offset": abs_off, "rel": rel, "format": fmt,
                "valid": ok, "reason": reason, "parsed": parsed}
        candidates.append(cand)
        return cand

    def result(data_part: int | None) -> dict:
        valid = next((c for c in candidates if c["valid"]), None)
        return {"found": bool(candidates), "valid": valid is not None,
                "candidate": valid, "candidates": candidates,
                "data_partition_offset": data_part}

    # 1. Legacy layout ($FPT at region start or after 16-byte bypass vector).
    for rel in (0x0, 0x10):
        c = inspect(rel, "従来形式")
        if c and c["valid"]:
            return result(None)

    # 2. IFWI layout table: data partition offset is stored at +0x10.
    data_part: int | None = None
    if me.size >= 0x14:
        p = struct.unpack_from("<I", data, me.base + 0x10)[0]
        if 0 < p < me.size:
            data_part = p
            for rel in (p, p + 0x10):
                c = inspect(rel, "IFWIデータパーティション")
                if c and c["valid"]:
                    return result(data_part)

    # 3. Generation fallback: scan the whole region on 0x10 boundaries.
    region = data[me.base:me.end]
    pos = region.find(b"$FPT")
    while pos >= 0:
        if pos % 0x10 == 0:
            c = inspect(pos, "ME領域走査")
            if c and c["valid"]:
                return result(data_part)
        pos = region.find(b"$FPT", pos + 1)
    return result(data_part)


def check_me(data: bytes, me: bb.Region, findings: list[DeepFinding]) -> dict:
    info: dict = {}
    region = data[me.base:me.end]
    if not region:
        return info

    ff = bb.ff_ratio(region)
    zero = region.count(0) / len(region)
    near_empty = ff >= 0.99 or zero >= 0.99

    # CSME 12+ layout table / BPDT?
    bpdt_sig = struct.unpack_from("<I", data, me.base)[0] if len(region) >= 4 else 0
    if bpdt_sig in (0xAA550000, 0xAA55AA00):
        _f(findings, "情報", "ME/CSME", me.base, "CSME 12+形式（BPDT）",
           "Boot Partition構成。$FPTはData側のみを記述する", "")
        info["generation"] = "CSME12+"
        info["me_status"] = "正常"
        # BPDT entries: type u16, flags u16, offset u32, size u32
        count = struct.unpack_from("<I", data, me.base + 8)[0] \
            if len(region) >= 12 else 0
        types = []
        for i in range(min(count, 64)):
            e = me.base + 0x18 + i * 0x0C
            if e + 12 > me.end:
                break
            ptype = struct.unpack_from("<H", data, e)[0]
            types.append(ptype)
            if ptype == 29:
                _f(findings, "情報", "PTT", e, "PTTパーティションあり",
                   "BPDT type 29", "ME初期化でTPM状態が消える可能性がある")
        info["bpdt_types"] = types
        return info

    loc = find_fpt(data, me)
    info["fpt_candidates"] = [
        {"offset": c["offset"], "rel": c["rel"], "format": c["format"],
         "valid": c["valid"], "reason": c["reason"]}
        for c in loc["candidates"]
    ]
    if not loc["valid"]:
        if near_empty:
            info["me_status"] = "重大"
            _f(findings, "重大", "ME/CSME", me.base,
               "ME領域がほぼ全てFF/00（$FPTを確認できない）",
               f"FF率{ff:.1%} / 00率{zero:.1%}",
               "公式ファイルからこのME regionを補う合成を検討"
               "（個体情報は保護）")
            return info
        if not loc["found"]:
            info["me_status"] = "未確認"
            _f(findings, "未確認", "ME/CSME", me.base,
               "MEパーティションテーブル($FPT)未確認",
               "ME領域にデータはあるが、$FPT署名が見つからない。"
               "破損とは判定できない",
               "ME領域は変更せず、ダンプの読み直しと公式ファイルとの"
               "構造比較で確認する")
            return info
        info["me_status"] = "注意"
        first = loc["candidates"][0]
        detail = "; ".join(
            f"ME+0x{c['rel']:x}（0x{c['offset']:08x}, {c['format']}）: "
            f"{c['reason']}" for c in loc["candidates"][:4])
        _f(findings, "注意", "ME/CSME", first["offset"],
           "$FPTの署名はあるが検証に失敗",
           detail,
           "ME領域は変更せず、ダンプの読み直しと公式ファイルとの"
           "構造比較で確認する")
        return info

    cand = loc["candidate"]
    parsed = cand["parsed"]
    fpt_abs = cand["offset"]
    info["me_status"] = "正常"
    info["fpt_offset"] = fpt_abs
    info["fpt_rel_offset"] = cand["rel"]
    info["fpt_format"] = cand["format"]

    partitions: dict[str, tuple[int, int]] = {}
    for e in parsed["entries"]:
        name, off, size = e["name"], e["offset"], e["size"]
        if size in (0, 0xFFFFFFFF) or off == 0xFFFFFFFF:
            continue
        partitions.setdefault(name, (off, size))
    info["partitions"] = sorted(partitions)
    _f(findings, "情報", "ME/CSME", fpt_abs, "$FPT正常",
       f"検出位置: ME+0x{cand['rel']:x}（0x{fpt_abs:08x}）, "
       f"形式: {cand['format']} / "
       "パーティション: " + ", ".join(sorted(partitions)), "")

    # Partition offsets may be relative to the ME region or, in IFWI
    # layout, to the data partition base.  Try the region base first.
    data_part = loc.get("data_partition_offset") or 0
    part_bases = [me.base]
    if 0 < data_part < me.size:
        part_bases.append(me.base + data_part)
    me_end = me.base + me.size

    # Version from FTPR (CSME<=11) / RBEP manifest via $CPD.
    version = None
    ptt_module = False
    fitc_present = False
    for part in ("FTPR", "RBEP", "NFTP"):
        if part not in partitions:
            continue
        off, size = partitions[part]
        cpd = None
        cpd_base = None
        for base in part_bases:
            if size <= 0 or base + off + size > me_end:
                continue
            cpd = _parse_cpd(data, base + off, base + off + size)
            if cpd:
                cpd_base = base + off
                break
        if not cpd or cpd_base is None:
            continue
        _, entries = cpd
        names = [n.lower() for n, _, _, _ in entries]
        if any(n in ("ptt", "ptt.met") or n.startswith("ptt.") for n in names):
            ptt_module = True
        if any("fitc" in n for n in names):
            fitc_present = True
        if version is None:
            for ename, eoff, esize, _ in entries:
                if ename.lower().endswith(".man"):
                    got = _manifest_version(
                        data, cpd_base + eoff,
                        cpd_base + eoff + max(esize, 0x400))
                    if got:
                        version = got[0]
                        break
            if version is None:
                got = _manifest_version(data, cpd_base, cpd_base + size)
                if got:
                    version = got[0]
    if version:
        info["me_version"] = version
        _f(findings, "情報", "ME/CSME", None, "ME版数を検出", version,
           "差し替える場合は同世代・同SKUのMEを使うこと")
    elif partitions:
        _f(findings, "注意", "ME/CSME", me.base, "ME版数を特定できない",
           "FTPR/RBEPマニフェストが読めない",
           "ME Analyzerで版数・SKUを確認してから触ること")

    # Configuration state from MFS.
    state = None
    sku_hint = None
    if "MFS" in partitions:
        off, size = partitions["MFS"]
        mfs = None
        for base in part_bases:
            if size < 0x10 or base + off + size > me_end:
                continue
            chunk = data[base + off:base + off + size]
            if len(chunk) >= 0x10 and (
                    struct.unpack_from("<I", chunk, 0)[0] == 0x877855AA
                    or chunk[:4] == b"MFSB"):
                mfs = chunk
                break
        if mfs is not None:
            sig = struct.unpack_from("<I", mfs, 0)[0]
            if sig == 0x877855AA:
                dict_byte = mfs[4]
                sku_hint = {0x0A: "Consumer", 0x0B: "Corporate",
                            0x0C: "Slim"}.get(dict_byte)
                body_ff = bb.ff_ratio(mfs[0x2000:]) if len(mfs) > 0x2000 else 1.0
                if body_ff < 0.98:
                    state = "初期化済み（稼働実績あり）"
                elif fitc_present:
                    state = "構成済み（OEM設定入り、未稼働の可能性）"
                else:
                    state = "未構成の可能性"
            elif mfs[:4] == b"MFSB":
                state = "MFSバックアップ形式"
    if state is None:
        state = "構成済みの可能性（fitc.cfgあり）" if fitc_present else "不明"
    info["me_state"] = state
    if sku_hint:
        info["me_sku_hint"] = sku_hint
    _f(findings, "情報", "ME/CSME", me.base, "ME構成状態",
       state + (f" / SKU候補: {sku_hint}" if sku_hint else ""),
       "初期化済みは使用中マシンでは正常。クリーンME化は症状があるときだけ")
    if ptt_module:
        info["ptt_module"] = True
        _f(findings, "情報", "PTT", me.base, "PTTモジュールあり",
           "ME内にpttモジュールを確認",
           "ME初期化・差し替えでTPM状態が消え、BitLocker回復キーを"
           "聞かれる可能性がある。先に回復キーを控えること")
    return info


# ------------------------------------------------------- FFS / sections

LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
TIANO_GUID = "a31280ad-481e-41b6-95e8-127f4c984779"
CRC32_GUID = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"
BROTLI_GUID = "3d532050-5cda-4fd0-879e-0f7f630d5afb"
LZMA_F86_GUID = "d42ae6bd-1352-4bfb-909a-ca72a6eae889"
LZMA_PARALLEL_GUID = "bd9921ea-ed91-404a-8b2f-b4d724747c8c"
FFS2_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
FFS3_GUID = "5473c07a-3dcb-4dca-bd6f-1e9689e7349a"
NV_FV_GUID = "fff12b8d-7696-4c8b-a985-2747075b4f50"
MAX_DECOMPRESSED = 256 << 20


def _try_lzma(payload: bytes, expected: int | None) -> bytes | None:
    for candidate in (payload, payload[4:] if len(payload) > 17 else b""):
        if len(candidate) < 14:
            continue
        try:
            out = lzma.decompress(candidate, format=lzma.FORMAT_ALONE)
        except lzma.LZMAError:
            continue
        if expected is not None and len(out) != expected:
            continue
        if len(out) > MAX_DECOMPRESSED:
            continue
        return out
    return None


def _walk_sections(data: bytes, start: int, end: int, depth: int,
                   stats: dict, findings: list[DeepFinding],
                   area: str) -> None:
    """Walk a section stream; recurse into encapsulation sections."""
    if depth > 6:
        stats["too_deep"] += 1
        return
    pos = start
    while pos + 4 <= end:
        tail = data[pos:end]
        if tail.strip(b"\xff\x00") == b"":
            return  # padding tail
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
            stats["bad_sections"] += 1
            _f(findings, "重大", area, pos, "セクション構造が壊れている",
               f"type={stype:#04x} size={size:#x} 残り={end - pos:#x}",
               "このファイル/FVが破損している。公式側と比較する")
            return
        body = pos + hdr
        stats["sections"] += 1
        if stype == 0x01 and size >= hdr + 5:  # compression
            unc_len = struct.unpack_from("<I", data, body)[0]
            ctype = data[body + 4]
            payload = data[body + 5:pos + size]
            if ctype == 0:
                _walk_sections(data, body + 5, pos + size, depth + 1,
                               stats, findings, area)
            elif ctype == 1:
                stats["tiano"] += 1
                import hii_ifr
                out = hii_ifr.efi_decompress(payload, version=1,
                                             expected=unc_len)
                if out is None:
                    stats["decompress_failed"] += 1
                    _f(findings, "重大", area, pos,
                       "EFI標準圧縮セクションを展開できない",
                       f"展開後サイズ宣言={unc_len}",
                       "圧縮データ破損。公式側の同ファイルと比較する")
                else:
                    stats["tiano_ok"] = stats.get("tiano_ok", 0) + 1
                    _walk_sections(out, 0, len(out), depth + 1,
                                   stats, findings, area)
            elif ctype == 2:
                out = _try_lzma(payload, unc_len)
                if out is None:
                    stats["decompress_failed"] += 1
                    _f(findings, "重大", area, pos,
                       "カスタム圧縮セクションを展開できない",
                       f"展開後サイズ宣言={unc_len}（LZMAとして失敗）",
                       "破損か未知の圧縮形式。公式側と比較する")
                else:
                    stats["lzma_ok"] += 1
                    _walk_sections(out, 0, len(out), depth + 1,
                                   stats, findings, area)
            else:
                stats["unknown_compression"] += 1
        elif stype == 0x02 and size >= hdr + 20:  # GUID-defined
            guid = str(uuid.UUID(bytes_le=data[body:body + 16]))
            data_off = struct.unpack_from("<H", data, body + 16)[0]
            attrs = struct.unpack_from("<H", data, body + 18)[0]
            payload_start = pos + data_off if hdr == 4 else pos + data_off
            if not (pos <= payload_start <= pos + size):
                stats["bad_sections"] += 1
                _f(findings, "重大", area, pos,
                   "GUID定義セクションのDataOffset異常",
                   f"guid={guid} DataOffset={data_off:#x} size={size:#x}",
                   "このファイルが破損している")
            elif guid == LZMA_GUID:
                payload = data[payload_start:pos + size]
                expected = None
                if len(payload) >= 13:
                    declared = struct.unpack_from("<Q", payload, 5)[0]
                    if declared != 0xFFFFFFFFFFFFFFFF:
                        expected = declared
                out = _try_lzma(payload, expected)
                if out is None:
                    stats["decompress_failed"] += 1
                    _f(findings, "重大", area, pos,
                       "LZMAセクションを展開できない",
                       f"宣言サイズ={expected}",
                       "圧縮データ破損。公式側の同ファイルと比較する")
                else:
                    stats["lzma_ok"] += 1
                    _walk_sections(out, 0, len(out), depth + 1,
                                   stats, findings, area)
            elif guid == TIANO_GUID:
                stats["tiano"] += 1
                import hii_ifr
                out = hii_ifr.efi_decompress(
                    data[payload_start:pos + size], version=2)
                if out is None:
                    stats["decompress_failed"] += 1
                    _f(findings, "重大", area, pos,
                       "Tiano圧縮セクションを展開できない",
                       "", "圧縮データ破損。公式側の同ファイルと比較する")
                else:
                    stats["tiano_ok"] = stats.get("tiano_ok", 0) + 1
                    _walk_sections(out, 0, len(out), depth + 1,
                                   stats, findings, area)
            elif guid == CRC32_GUID:
                crc_stored = struct.unpack_from(
                    "<I", data, payload_start - 4)[0]
                crc_actual = binascii.crc32(
                    data[payload_start:pos + size]) & 0xFFFFFFFF
                if crc_stored != crc_actual:
                    stats["crc_bad"] += 1
                    _f(findings, "重大", area, pos,
                       "CRC32セクションのチェックサム不一致",
                       f"格納={crc_stored:#010x} 実測={crc_actual:#010x}",
                       "このファイルが破損している")
                else:
                    stats["crc_ok"] += 1
                _walk_sections(data, payload_start, pos + size,
                               depth + 1, stats, findings, area)
            elif guid in (BROTLI_GUID, LZMA_F86_GUID, LZMA_PARALLEL_GUID):
                stats["other_compression"] += 1
            elif attrs & 0x0001:
                stats["unknown_guided"] += 1
            else:
                _walk_sections(data, payload_start, pos + size,
                               depth + 1, stats, findings, area)
        elif stype == 0x17:  # FV image section
            stats["fv_images"] += 1
            inner = bb.scan_fvs(data[body:pos + size])
            if not inner:
                _f(findings, "注意", area, pos,
                   "FVイメージセクション内にFVが見つからない",
                   "", "展開・配置がずれている可能性")
        pos += (size + 3) & ~3


def check_ffs(data: bytes, fvs: list[bb.Fv],
              findings: list[DeepFinding]) -> dict:
    """FFS header/file checksums, state lifecycle, section decompression."""
    stats = {"sections": 0, "lzma_ok": 0, "tiano": 0, "tiano_ok": 0,
             "decompress_failed": 0, "bad_sections": 0, "crc_ok": 0,
             "crc_bad": 0, "fv_images": 0, "unknown_compression": 0,
             "other_compression": 0, "unknown_guided": 0, "too_deep": 0,
             "files": 0, "header_bad": 0, "file_checksum_bad": 0}
    for fv in fvs:
        if fv.guid == NV_FV_GUID:
            continue  # variable store, handled separately
        attrs = struct.unpack_from("<I", data, fv.offset + 0x2C)[0] \
            if fv.offset + 0x30 <= len(data) else 0
        erase_ff = bool(attrs & 0x800) or True  # NOR flash default
        pos = fv.offset + fv.header_len
        pos = fv.offset + ((pos - fv.offset + 7) & ~7)
        states: dict[int, int] = {}
        while pos + 24 <= fv.end:
            header = data[pos:pos + 24]
            if header == b"\xff" * 24:
                break
            if header == b"\x00" * 24:
                # All-zero free space is normal only for 00-erased flash and
                # only when the rest of the FV is empty too. Zeroed data
                # followed by real content means a wiped FFS header.
                if data[pos:fv.end].strip(b"\x00\xff"):
                    _f(findings, "重大", "BIOS/FFS", pos,
                       "FFSファイルヘッダが壊れている（00で埋まっている）",
                       f"FV 0x{fv.offset:x} 内の先頭データが00",
                       "このFVが破損している。公式側の同FVと比較する")
                break
            ftype = header[0x12]
            fattrs = header[0x13]
            size = header[0x14] | (header[0x15] << 8) | (header[0x16] << 16)
            hdr_size = 24
            if fattrs & 0x01:  # large file
                if pos + 32 > fv.end:
                    break
                size = struct.unpack_from("<Q", data, pos + 0x18)[0]
                hdr_size = 32
            if size < hdr_size or pos + size > fv.end:
                _f(findings, "重大", "BIOS/FFS", pos,
                   "FFSファイルサイズ異常",
                   f"type={ftype:#04x} size={size:#x} FV残り={fv.end - pos:#x}",
                   "このFVが破損している。公式側と比較する")
                break
            stats["files"] += 1
            raw_state = header[0x17]
            state = (~raw_state & 0xFF) if erase_ff else raw_state
            states[state] = states.get(state, 0) + 1
            # Header checksum (state and file-checksum bytes excluded).
            h = bytearray(data[pos:pos + hdr_size])
            h[0x11] = 0
            h[0x17] = 0
            if state & 0x02 and sum(h) & 0xFF != 0:
                stats["header_bad"] += 1
                _f(findings, "重大", "BIOS/FFS", pos,
                   "FFSヘッダチェックサム不一致",
                   f"GUID={uuid.UUID(bytes_le=header[:16])} type={ftype:#04x}",
                   "ファイルヘッダ破損。公式側の同ファイルと比較する")
            # File data checksum.
            if fattrs & 0x40 and state & 0x04:
                body = data[pos + hdr_size:pos + size]
                if (sum(body) + header[0x11]) & 0xFF != 0:
                    stats["file_checksum_bad"] += 1
                    _f(findings, "重大", "BIOS/FFS", pos,
                       "FFSファイルチェックサム不一致",
                       f"GUID={uuid.UUID(bytes_le=header[:16])} type={ftype:#04x}",
                       "ファイル本体破損。公式側の同ファイルと比較する")
            # Section stream for module-like files.
            if ftype not in (0x01, 0xF0) and state & 0x04:
                _walk_sections(data, pos + hdr_size, pos + size, 0,
                               stats, findings, "BIOS/セクション")
            pos += (size + 7) & ~7
        odd = {s: c for s, c in states.items() if s not in (0x07,)}
        if odd:
            desc = ", ".join(
                f"{ {0x01:'書込途中',0x03:'データ未確定',0x0F:'更新マーク',0x17:'削除済み',0x1F:'更新+削除'}.get(s, hex(s)) }×{c}"
                for s, c in sorted(odd.items()))
            sev = "重大" if any(s in (0x01, 0x03) for s in odd) else "情報"
            _f(findings, sev, "BIOS/FFS", fv.offset,
               "通常以外のFFS状態のファイル", desc,
               "書込途中・データ未確定は更新中断の痕跡。"
               "削除済み・更新マークはNVRAM系では正常" if sev == "重大" else "")
    if stats["lzma_ok"] or stats["sections"]:
        _f(findings, "情報", "BIOS/セクション", None,
           "圧縮セクション展開検査",
           f"ファイル{stats['files']}件 セクション{stats['sections']}件 "
           f"LZMA展開成功{stats['lzma_ok']}件 "
           f"Tiano/EFI展開成功{stats.get('tiano_ok', 0)}件 "
           f"CRC32正常{stats['crc_ok']}件 "
           f"FVイメージ{stats['fv_images']}件",
           "")
    if stats["tiano"] and stats.get("tiano_ok", 0) < stats["tiano"]:
        _f(findings, "注意", "BIOS/セクション", None,
           "Tiano圧縮セクションの一部を展開できない",
           f"{stats['tiano']}件中{stats.get('tiano_ok', 0)}件展開成功",
           "公式側との比較で確認する")
    if stats["other_compression"] or stats["unknown_guided"]:
        _f(findings, "注意", "BIOS/セクション", None,
           "未対応形式のセクション",
           f"その他圧縮{stats['other_compression']}件 "
           f"未知GUID{stats['unknown_guided']}件",
           "UEFIExtractで展開確認する")
    return stats


# ------------------------------------------------------- NVRAM variables

VSS_NONAUTH = "ddcf3616-3275-4164-98b6-fe85707ffe7d"
VSS_AUTH = "aaf32c78-947b-439a-a180-2e144ec37792"
GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
IMAGE_SECURITY_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
TCG2_PP_GUID = "aeb9c5c1-94f1-4d02-bfd9-4602db2d3c54"
PASSWORD_NAMES = {"adminpassword", "userpassword", "supervisorpassword",
                  "password", "hddpassword", "systempassword"}
SETUP_NAMES = {"setup", "systemconfig", "amitseSetup".lower(), "pchsetup",
               "sas setup".replace(" ", ""), "cpusetup", "mesetup"}


def _siglist_count(blob: bytes) -> int | None:
    """Validate EFI_SIGNATURE_LIST chain; return entry count or None."""
    pos = 0
    total = 0
    while pos + 28 <= len(blob):
        list_size, hdr_size, sig_size = struct.unpack_from("<III", blob, pos + 16)
        if list_size < 28 + hdr_size or sig_size < 16 \
                or pos + list_size > len(blob):
            return None
        body = list_size - 28 - hdr_size
        if body % sig_size:
            return None
        total += body // sig_size
        pos += list_size
    if blob[pos:].strip(b"\xff\x00"):
        return None
    return total


def _parse_vss(data: bytes, start: int, auth: bool):
    """Parse one EDK2 variable store. Returns (variables, walk_status)."""
    if start + 0x1C > len(data):
        return [], "truncated"
    size = struct.unpack_from("<I", data, start + 0x10)[0]
    fmt, state = data[start + 0x14], data[start + 0x15]
    if size < 0x1C or start + size > len(data) or fmt != 0x5A:
        return [], "invalid"
    end = start + size
    pos = start + 0x1C
    variables = []
    hdr_size = 60 if auth else 32
    while pos + hdr_size <= end:
        if data[pos:pos + 2] == b"\xff\xff":
            return variables, "clean"
        if data[pos:pos + 2] != b"\xaa\x55":
            return variables, "corrupt"
        vstate = data[pos + 2]
        if auth:
            name_size, data_size = struct.unpack_from("<II", data, pos + 0x24)
            vendor = str(uuid.UUID(bytes_le=data[pos + 0x2C:pos + 0x3C]))
        else:
            name_size, data_size = struct.unpack_from("<II", data, pos + 8)
            vendor = str(uuid.UUID(bytes_le=data[pos + 0x10:pos + 0x20]))
        name_start = pos + hdr_size
        data_start = name_start + name_size
        nxt = data_start + data_size
        if name_size == 0 or name_size % 2 or nxt > end:
            return variables, "corrupt"
        try:
            name = data[name_start:name_start + name_size].decode(
                "utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            return variables, "corrupt"
        variables.append({
            "name": name, "vendor": vendor, "state": vstate,
            "offset": pos, "data_offset": data_start,
            "data": data[data_start:nxt],
        })
        pos = start + ((nxt - start + 3) & ~3)
    return variables, "clean" if data[pos:end].strip(b"\xff") == b"" else "corrupt"


def check_nvram(data: bytes, findings: list[DeepFinding],
                nvar_present: bool = False) -> dict:
    info: dict = {"stores": 0, "live_variables": 0}
    stores = []
    for guid_text, auth in ((VSS_AUTH, True), (VSS_NONAUTH, False)):
        needle = uuid.UUID(guid_text).bytes_le
        pos = 0
        while True:
            pos = data.find(needle, pos)
            if pos < 0:
                break
            variables, status = _parse_vss(data, pos, auth)
            if status != "invalid":
                stores.append((pos, auth, variables, status))
            pos += 16
    if not stores:
        # Fallback evidence: variable names in UTF-16.
        found = [n for n in ("SecureBoot", "SetupMode", "PK", "KEK")
                 if n.encode("utf-16-le") in data]
        _f(findings, "情報" if nvar_present else "注意", "NVRAM", None,
           "EDK2形式の変数ストアが見つからない",
           ("変数名の痕跡: " + ", ".join(found)) if found else
           "AMI NVAR形式として別途走査済み" if nvar_present else
           "ベンダ独自形式（AMI NVAR/Insyde等）の可能性",
           "" if nvar_present else
           "NVRAM初期化の判断は公式側との比較で行うこと")
        return info

    live: dict[tuple[str, str], dict] = {}
    for start, auth, variables, status in stores:
        info["stores"] += 1
        live_count = sum(1 for v in variables if v["state"] == 0x3F)
        deleted = sum(1 for v in variables if v["state"] in (0x3C, 0x3D))
        header_only = sum(1 for v in variables if v["state"] == 0x7F)
        _f(findings, "重大" if status == "corrupt" else "情報",
           "NVRAM", start,
           "変数ストア" + ("（認証付き）" if auth else ""),
           f"有効{live_count}件 削除済み{deleted}件 "
           f"書込途中{header_only}件 終端={status}",
           "変数ストア破損。NVRAM初期化か公式側との比較が必要"
           if status == "corrupt" else "")
        for v in variables:
            if v["state"] in (0x3F, 0x3E):
                live[(v["vendor"], v["name"])] = v
    info["live_variables"] = len(live)

    def get(name, vendor=GLOBAL_GUID):
        v = live.get((vendor, name))
        return v["data"] if v else None

    sb, setup_mode = get("SecureBoot"), get("SetupMode")
    pk, kek = get("PK"), get("KEK")
    db = get("db", IMAGE_SECURITY_GUID)
    dbx = get("dbx", IMAGE_SECURITY_GUID)
    enrolled = []
    for label, blob in (("PK", pk), ("KEK", kek), ("db", db), ("dbx", dbx)):
        if blob:
            count = _siglist_count(blob)
            enrolled.append(f"{label}={'不正形式' if count is None else str(count) + '件'}")
            if count is None:
                _f(findings, "重大", "SecureBoot", None,
                   f"{label}の署名リスト形式が不正",
                   f"{len(blob)}バイト", "SecureBootキー領域破損の疑い")
    if sb is not None or enrolled:
        state = []
        if sb is not None and sb:
            state.append("有効" if sb[0] == 1 else "無効")
        if setup_mode is not None and setup_mode:
            state.append("SetupMode" if setup_mode[0] == 1 else "UserMode")
        info["secure_boot"] = " ".join(state) + " " + ", ".join(enrolled)
        _f(findings, "情報", "SecureBoot", None, "SecureBoot状態",
           info["secure_boot"].strip() or "変数あり",
           "NVRAMを初期化するとキー登録状態が変わる")
    else:
        _f(findings, "情報", "SecureBoot", None,
           "SecureBoot変数が見つからない",
           "未登録か、実行時に生成される構成",
           "")

    pw = [v for v in live.values()
          if v["name"].lower() in PASSWORD_NAMES
          and v["data"].strip(b"\x00\xff")]
    setup_vars = [v["name"] for v in live.values()
                  if v["name"].lower() in SETUP_NAMES]
    if pw:
        info["password_variable"] = True
        _f(findings, "注意", "パスワード", pw[0]["offset"],
           "パスワード変数にデータあり",
           ", ".join(v["name"] for v in pw) + "（値は表示しない）",
           "BIOSパスワードが設定されている可能性が高い。"
           "NVRAM初期化で消えるかはベンダ依存")
    elif setup_vars:
        _f(findings, "情報", "パスワード", None,
           "セットアップ変数あり（パスワード有無は未確定）",
           ", ".join(sorted(set(setup_vars))),
           "パスワードはこの変数内のオフセットに格納される形式が多く、"
           "IFR解析なしでは有無を断定できない")
    pp = [v for v in live.values()
          if v["vendor"] == TCG2_PP_GUID or "physicalpresence" in v["name"].lower()]
    if pp:
        pending = any(v["data"] and v["data"][0] != 0 for v in pp)
        info["tpm_pp_pending"] = pending
        _f(findings, "注意" if pending else "情報", "TPM/PTT", pp[0]["offset"],
           "TPM物理プレゼンス変数あり",
           "保留中の要求あり" if pending else "保留中の要求なし",
           "TPM/PTT操作の痕跡。ME/NVRAM初期化前にBitLocker回復キーを控えること")
    return info


# ------------------------------------------------------- Boot Guard / FIT

_HASH_ALGS = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384"}
_DIGEST_INFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000410"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
}
_FIT_TYPES = {0x01: "マイクロコード", 0x02: "Startup ACM", 0x03: "Diagnostic ACM",
              0x07: "BIOS Startup Module", 0x08: "TPM Policy",
              0x0B: "Key Manifest", 0x0C: "Boot Policy Manifest",
              0x10: "CSE Secure Boot", 0x7F: "未使用"}


def _phys_to_off(data: bytes, phys: int) -> int:
    return len(data) - (0x100000000 - phys)


def _parse_hash_struct(data: bytes, pos: int):
    if pos + 4 > len(data):
        return None
    alg, size = struct.unpack_from("<HH", data, pos)
    if pos + 4 + size > len(data) or size > 64:
        return None
    return alg, data[pos + 4:pos + 4 + size], pos + 4 + size


def _parse_key_sig(data: bytes, pos: int):
    """KEY_AND_SIGNATURE_STRUCT (RSA). Returns dict or None."""
    try:
        if data[pos] != 0x10:
            return None
        key_alg = struct.unpack_from("<H", data, pos + 1)[0]
        p = pos + 3
        if data[p] != 0x10:
            return None
        key_bits = struct.unpack_from("<H", data, p + 1)[0]
        exponent = struct.unpack_from("<I", data, p + 3)[0]
        klen = key_bits // 8
        modulus = data[p + 7:p + 7 + klen]
        p += 7 + klen
        sig_scheme = struct.unpack_from("<H", data, p)[0]
        p += 2
        if data[p] != 0x10:
            return None
        sig_bits = struct.unpack_from("<H", data, p + 1)[0]
        hash_alg = struct.unpack_from("<H", data, p + 3)[0]
        slen = sig_bits // 8
        signature = data[p + 5:p + 5 + slen]
        if len(modulus) != klen or len(signature) != slen:
            return None
        return {"key_alg": key_alg, "key_bits": key_bits,
                "exponent": exponent, "modulus": modulus,
                "sig_scheme": sig_scheme, "hash_alg": hash_alg,
                "signature": signature, "end": p + 5 + slen}
    except (IndexError, struct.error):
        return None


def _rsa_pkcs1_verify(ks: dict, signed: bytes) -> bool | None:
    """True/False, or None when scheme/alg unsupported."""
    return _rsa_verify_variant(ks, signed, False, False, False)


def _rsa_verify_variant(ks: dict, signed: bytes, mod_big: bool,
                        sig_big: bool, raw_hash: bool) -> bool | None:
    if ks["sig_scheme"] != 0x0014:
        return None
    alg = _HASH_ALGS.get(ks["hash_alg"])
    if not alg:
        return None
    n = int.from_bytes(ks["modulus"], "big" if mod_big else "little")
    sig = int.from_bytes(ks["signature"], "big" if sig_big else "little")
    if sig >= n or n == 0:
        return False
    klen = ks["key_bits"] // 8
    em = pow(sig, ks["exponent"], n).to_bytes(klen, "big")
    digest = hashlib.new(alg, signed).digest()
    tail = b"\x00" + (digest if raw_hash
                       else _DIGEST_INFO[alg] + digest)
    if len(em) < len(tail) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (len(em) - len(tail) - 2) + tail
    return em == expected


def _verify_variants(ks: dict, variants: dict[str, bytes]):
    """Try signed-data range, endianness and padding variants.

    Intel manifests store modulus/signature little-endian, but vendor
    tools have shipped both orders and both DigestInfo and raw-hash
    PKCS#1 v1.5 padding, so a single assumed combination produces
    false "signature failure" warnings on healthy images.  Trying all
    combinations cannot create a false pass: each is a full RSA
    verification against the manifest's own key.
    """
    results = {}
    for name, blob in variants.items():
        for mod_big in (False, True):
            for sig_big in (False, True):
                for raw in (False, True):
                    label = name
                    if mod_big or sig_big:
                        label += (f"（鍵{'BE' if mod_big else 'LE'}/"
                                  f"署名{'BE' if sig_big else 'LE'}）")
                    if raw:
                        label += "（生ハッシュ）"
                    results[label] = _rsa_verify_variant(
                        ks, blob, mod_big, sig_big, raw)
    for name, result in results.items():
        if result is True:
            return True, name
    if all(r is None for r in results.values()):
        return None, ""
    return False, ""


def _key_hash_candidates(ks: dict) -> dict[str, bytes]:
    mod, exp = ks["modulus"], struct.pack("<I", ks["exponent"])
    return {
        "SHA256(modulus)": hashlib.sha256(mod).digest(),
        "SHA256(modulus+exponent)": hashlib.sha256(mod + exp).digest(),
        "SHA384(modulus+exponent)": hashlib.sha384(mod + exp).digest(),
    }


def check_boot_guard(data: bytes, findings: list[DeepFinding],
                     trust_address_map: bool = True) -> dict:
    info: dict = {}
    if len(data) < 0x100:
        return info
    if not trust_address_map:
        # Without a Flash Descriptor and with a non-chip size, the
        # physical-address <-> file-offset mapping cannot be established
        # (e.g. a BIOS update/partial file).  Checking FIT there produces
        # false "FIT header anomaly" claims.
        info["fit_skipped"] = True
        _f(findings, "情報", "Boot Guard", None,
           "FIT未検査（番地対応を確定できない）",
           "Descriptorが無く部分ファイルのため、物理番地と"
           "ファイル位置の対応を確定できない",
           "フルイメージまたはregion単体で再診断する")
        return info
    fit_ptr = struct.unpack_from("<I", data, len(data) - 0x40)[0]
    fit_off = _phys_to_off(data, fit_ptr) if fit_ptr > 0xFF000000 else -1
    if not (0 <= fit_off < len(data) - 16) \
            or data[fit_off:fit_off + 8] != b"_FIT_   ":
        # Fallback scan near the top.
        found = data.rfind(b"_FIT_   ", max(0, len(data) - (4 << 20)))
        if found < 0:
            _f(findings, "情報", "Boot Guard", None, "FITテーブルなし",
               "Boot Guard構造が無い構成か、BIOS region単体でない",
               "")
            return info
        fit_off = found
    size_field = int.from_bytes(data[fit_off + 8:fit_off + 11], "little")
    count = size_field  # header size field = entry count (16B units)
    if not (1 <= count <= 256) or fit_off + count * 16 > len(data):
        _f(findings, "重大", "FIT", fit_off, "FITヘッダが異常",
           f"エントリ数フィールド={count}", "FIT破損の疑い")
        return info
    entries = []
    for i in range(count):
        e = fit_off + i * 16
        addr = struct.unpack_from("<Q", data, e)[0]
        size = int.from_bytes(data[e + 8:e + 11], "little") << 4
        version = struct.unpack_from("<H", data, e + 12)[0]
        type_byte = data[e + 14]
        entries.append({"addr": addr, "size": size, "version": version,
                        "type": type_byte & 0x7F, "cv": bool(type_byte & 0x80),
                        "chksum": data[e + 15], "offset": e})
    # Header checksum over whole table when C_V set.
    if entries[0]["cv"]:
        table = data[fit_off:fit_off + count * 16]
        if sum(table) & 0xFF != 0:
            _f(findings, "重大", "FIT", fit_off, "FITテーブルチェックサム不一致",
               "", "FIT破損の疑い")
    kinds = [f"{_FIT_TYPES.get(e['type'], hex(e['type']))}×"
             f"{sum(1 for x in entries if x['type'] == e['type'])}"
             for e in entries[1:]
             if e is next(x for x in entries[1:] if x['type'] == e['type'])]
    info["fit_entries"] = count
    _f(findings, "情報", "FIT", fit_off, "FITテーブル正常",
       f"{count}エントリ: " + ", ".join(kinds), "")

    def component(entry):
        addr = entry["addr"] & 0xFFFFFFFF
        candidates = [_phys_to_off(data, addr), addr,
                      addr - 0xFF000000 if addr >= 0xFF000000 else -1]
        for off in candidates:
            if 0 <= off and off + min(entry["size"], 16) <= len(data):
                return off, data[off:off + entry["size"]]
        return None, b""

    # ACM structural check.  The FIT size field for a Startup ACM is
    # defined as 0 (not used), so the module size comes from the ACM
    # header itself; slicing entry["size"] bytes always yields empty
    # and used to report every healthy ACM as unlocatable.
    for e in entries:
        if e["type"] == 0x02:
            addr = e["addr"] & 0xFFFFFFFF
            off = _phys_to_off(data, addr)
            if not (0 <= off and off + 0x20 <= len(data)):
                _f(findings, "注意", "Boot Guard", e["offset"],
                   "Startup ACMの配置を特定できない",
                   f"FIT addr={e['addr']:#x} "
                   f"ダンプ内換算={off:#x} ダンプサイズ={len(data):#x}",
                   "FIT/ACM破損の疑い")
                continue
            mtype, = struct.unpack_from("<H", data, off)
            vendor, = struct.unpack_from("<I", data, off + 0x10)
            date, = struct.unpack_from("<I", data, off + 0x14)
            acm_size = struct.unpack_from("<I", data, off + 0x18)[0] * 4
            ok = mtype == 2 and vendor == 0x8086
            _f(findings, "情報" if ok else "注意", "Boot Guard", off,
               "Startup ACMあり" if ok else "Startup ACMヘッダが想定と違う",
               f"ModuleType={mtype} Vendor={vendor:#x} Date={date:08x} "
               f"Size={acm_size}B（FITのsize欄は仕様上0）",
               "" if ok else "ACM配置ずれか破損の疑い")

    km_entries = [e for e in entries if e["type"] == 0x0B]
    bpm_entries = [e for e in entries if e["type"] == 0x0C]
    if not km_entries and not bpm_entries:
        _f(findings, "情報", "Boot Guard", None,
           "Key/Boot Policy Manifestなし",
           "Boot Guard未使用構成の可能性（ヒューズ状態はダンプ外）", "")
        return info

    bpkey_digest = None
    for e in km_entries:
        off, blob = component(e)
        if off is None or blob[:8] != b"__KEYM__":
            _f(findings, "重大", "Boot Guard", e["offset"],
               "Key Manifestが読めない", "", "KM破損の疑い")
            continue
        struct_ver = blob[8]
        if struct_ver == 0x10:
            parsed = _parse_hash_struct(blob, 0x0C)
            if not parsed:
                continue
            _, bpkey_digest, after = parsed
            ks = _parse_key_sig(blob, after)
            signed = blob[:after]
            signed_variants = {"KM本体（鍵構造の手前まで）": signed,
                               "KM全体": blob}
        elif struct_ver == 0x21:
            ks_off = struct.unpack_from("<H", blob, 0x0C)[0]
            # Hash entries from 0x18: usage u64 + hash struct.
            pos = 0x18
            while pos + 8 < ks_off:
                usage = struct.unpack_from("<Q", blob, pos)[0]
                parsed = _parse_hash_struct(blob, pos + 8)
                if not parsed:
                    break
                _, digest, pos = parsed
                if usage & 1:
                    bpkey_digest = digest
            ks = _parse_key_sig(blob, ks_off)
            signed = blob[:ks_off]
            signed_variants = {"KeySignatureOffsetまで": signed}
        else:
            _f(findings, "注意", "Boot Guard", off,
               "未知のKey Manifest版数", f"StructVersion={struct_ver:#04x}", "")
            continue
        if ks:
            result, matched_range = _verify_variants(ks, signed_variants)
            info["km_self_signature"] = result
            _f(findings,
               "情報" if result else "注意",
               "Boot Guard", off, "Key Manifest自己署名",
               {True: f"検証成功（内部整合、範囲={matched_range}）",
                False: f"検証失敗（鍵{ks['key_bits']}bit "
                       f"方式={ks['sig_scheme']:#06x} "
                       f"ハッシュ={ks['hash_alg']:#06x}）",
                None: "未対応の署名方式"}[result],
               "署名検証に失敗。Boot Guard未強制機ではダミーのマニフェストもあり、""それ自体はダンプ破損ではない。公式同版と一致するかで切り分ける"
               if result is False else
               "信頼の起点（ヒューズ内の鍵ハッシュ）はダンプ外")
            root_hashes = _key_hash_candidates(ks)
            info["km_root_key_hash_sha256_mod_exp"] = \
                root_hashes["SHA256(modulus+exponent)"].hex()

    for e in bpm_entries[:1]:
        off, blob = component(e)
        if off is None or blob[:8] != b"__ACBP__":
            _f(findings, "重大", "Boot Guard", e["offset"],
               "Boot Policy Manifestが読めない", "", "BPM破損の疑い")
            continue
        struct_ver = blob[8]
        pmsg = blob.find(b"__PMSG__")
        if pmsg < 0:
            _f(findings, "重大", "Boot Guard", off,
               "BPM署名要素(__PMSG__)なし", "", "BPM破損の疑い")
            continue
        if struct_ver == 0x10:
            # __PMSG__ = tag(8) + version(1) + BG_RSA_ENTRY.
            ks = _parse_key_sig(blob, pmsg + 9)
            signed_variants = {"__PMSG__+versionまで": blob[:pmsg + 9],
                               "__PMSG__の手前まで": blob[:pmsg]}
            if not ks:  # tolerate tools that pad the element header
                ks = _parse_key_sig(blob, pmsg + 12)
                signed_variants["__PMSG__ヘッダまで"] = blob[:pmsg + 12]
        else:
            ks_off = struct.unpack_from("<H", blob, 0x0C)[0] \
                if len(blob) >= 0x0E else 0
            ks = _parse_key_sig(blob, ks_off) if ks_off else None
            signed = blob[:ks_off] if ks_off else b""
            signed_variants = {"KeySignatureOffsetまで": signed}
        if not ks:
            _f(findings, "注意", "Boot Guard", off,
               "BPM署名構造を解析できない",
               f"StructVersion={struct_ver:#04x}", "")
            continue
        if bpkey_digest:
            matched = [name for name, digest in
                       _key_hash_candidates(ks).items()
                       if digest == bpkey_digest]
            info["bpm_key_hash_match"] = matched
            _f(findings, "情報" if matched else "重大",
               "Boot Guard", off, "BPM鍵ハッシュとKMの照合",
               ("一致: " + ", ".join(matched)) if matched else "不一致",
               "" if matched else
               "KMとBPMの組み合わせが違う。Verified Boot有効機では起動しない")
        result, matched_range = _verify_variants(ks, signed_variants)
        info["bpm_signature"] = result
        _f(findings,
           "情報" if result else "注意",
           "Boot Guard", off, "Boot Policy Manifest署名",
           {True: f"検証成功（内部整合、範囲={matched_range}）",
            False: f"検証失敗（鍵{ks['key_bits']}bit "
                   f"方式={ks['sig_scheme']:#06x} "
                   f"ハッシュ={ks['hash_alg']:#06x}）",
            None: "未対応の署名方式"}[result],
           "署名検証に失敗。Boot Guard未強制機ではダミーのマニフェストもあり、""それ自体はダンプ破損ではない。公式同版と一致するかで切り分ける"
           if result is False else "")
        # IBB digest.  Two layouts exist in the wild:
        #  v1 (BG 1.x): __IBBS__ + 0x60 = IbbHash struct, then a
        #    descriptor count byte, then 12B descriptors.
        #  CBnT: __IBBS__ + 0x38 = PostIbbHash, +4 entry point, then
        #    IbbHash struct, segment count, 12B segments.
        # Only a structurally plausible layout (known hash alg,
        # 1..32 segments, all inside the dump) may report a mismatch.
        ibbs = blob.find(b"__IBBS__")
        if ibbs >= 0:
            layouts = []
            parsed = _parse_hash_struct(blob, ibbs + 0x60)
            if parsed:
                layouts.append(("v1", parsed, parsed[2]))
            parsed = _parse_hash_struct(blob, ibbs + 0x38)
            if parsed:
                digest_parsed = _parse_hash_struct(blob, parsed[2] + 4)
                if digest_parsed:
                    layouts.append(("CBnT", digest_parsed, digest_parsed[2]))
            verdict = None
            for layout_name, (alg, expected, _end), pos in layouts:
                alg_name = _HASH_ALGS.get(alg)
                if not alg_name or pos >= len(blob):
                    continue
                seg_count = blob[pos]
                pos += 1
                if not (0 < seg_count <= 32) \
                        or pos + seg_count * 12 > len(blob):
                    continue
                for flags_at in (2, 0):
                    h = hashlib.new(alg_name)
                    ok = True
                    for i in range(seg_count):
                        seg = pos + i * 12
                        flags = struct.unpack_from(
                            "<H", blob, seg + flags_at)[0]
                        base, size = struct.unpack_from(
                            "<II", blob, seg + 4)
                        if flags & 1:
                            continue  # non-hashed segment
                        soff = _phys_to_off(data, base)
                        if not (0 <= soff and soff + size <= len(data)) \
                                or size == 0:
                            ok = False
                            break
                        h.update(data[soff:soff + size])
                    if not ok:
                        continue
                    match = h.digest() == expected
                    if match:
                        verdict = (True, layout_name)
                        break
                    if verdict is None:
                        verdict = (False, layout_name)
                if verdict and verdict[0]:
                    break
            if verdict is not None:
                match, layout_name = verdict
                info["ibb_digest_match"] = match
                _f(findings,
                   "情報" if match else "重大",
                   "Boot Guard", off, "IBBダイジェスト照合",
                   f"{'一致' if match else '不一致'}（{layout_name}配置）",
                   "" if match else
                   "BIOS本体がBPM宣言と違う。"
                   "Verified Boot有効機では起動しない")
    return info


# ------------------------------------------------------- AMI NVAR / FF holes

def check_nvar(data: bytes, findings: list[DeepFinding]) -> dict:
    """Walk AMI NVAR entries: size u16@+4, next-distance u24@+6, attrs@+9."""
    info: dict = {"entries": 0, "valid": 0, "invalid": 0}
    starts = []
    pos = 0
    while True:
        pos = data.find(b"NVAR", pos)
        if pos < 0:
            break
        starts.append(pos)
        pos += 4
    if not starts:
        return info
    # Walk from the first plausible entry; entries are contiguous-ish.
    visited = set()
    pos = starts[0]
    names: dict[str, int] = {}
    free_tail = 0
    while pos + 10 <= len(data) and pos not in visited:
        if data[pos:pos + 4] != b"NVAR":
            break
        visited.add(pos)
        size = struct.unpack_from("<H", data, pos + 4)[0]
        next_off = int.from_bytes(data[pos + 6:pos + 9], "little")
        attrs = data[pos + 9]
        if size < 10 or pos + size > len(data):
            _f(findings, "重大", "NVRAM/NVAR", pos,
               "NVARエントリサイズ異常", f"size={size:#x}",
               "NVARストア破損の疑い")
            break
        info["entries"] += 1
        if attrs & 0x80:
            info["valid"] += 1
        else:
            info["invalid"] += 1  # old version: normal
        # Name: ASCII or UCS-2 after optional GUID/index.
        body = data[pos + 10:pos + size]
        if attrs & 0x04 and len(body) > 16:
            body = body[16:]
        elif len(body) > 1:
            body = body[1:]
        if attrs & 0x02:
            name = body.split(b"\x00")[0].decode(errors="replace")
        else:
            name = body.split(b"\x00\x00")[0].decode(
                "utf-16-le", errors="replace")
        if name and all(32 <= ord(c) < 127 for c in name):
            names[name] = names.get(name, 0) + 1
        if next_off == 0 or next_off == 0xFFFFFF:
            break
        nxt = pos + next_off
        if nxt <= pos or nxt + 4 > len(data):
            _f(findings, "重大", "NVRAM/NVAR", pos,
               "NVARの次エントリ距離が異常", f"next={next_off:#x}",
               "NVARストア破損の疑い")
            break
        pos = nxt
    if info["entries"]:
        rewritten = {k: v for k, v in names.items() if v > 1}
        _f(findings, "情報", "NVRAM/NVAR", starts[0], "AMI NVARストア",
           f"エントリ{info['entries']}件 有効{info['valid']}件 "
           f"旧版(Invalid){info['invalid']}件"
           + (f" 書き換え多い変数: {rewritten}" if rewritten else ""),
           "Invalid項目は古い版として正常")
        info["rewritten"] = rewritten
    return info


def check_ff_holes(data: bytes, bios: bb.Region | None,
                   fvs: list[bb.Fv],
                   findings: list[DeepFinding]) -> dict:
    """Large FF runs inside code FVs / BIOS region (erased-hole suspect)."""
    info: dict = {"holes": []}
    if bios is None:
        return info
    region = data[bios.base:bios.end]
    # Find FF runs >= 64KiB.
    runs = []
    pos = 0
    while True:
        pos = region.find(b"\xff" * 0x10000, pos)
        if pos < 0:
            break
        end = pos + 0x10000
        while end < len(region) and region[end] == 0xFF:
            end += 1
        runs.append((bios.base + pos, end - pos))
        pos = end
    for off, size in runs:
        inside = next((fv for fv in fvs if fv.offset <= off < fv.end), None)
        if inside and (inside.guid == NV_FV_GUID
                       or bb.is_nv_store_fv(data, inside)):
            continue  # NVRAM free space
        if inside:
            # Free tail of an FV is normal; a hole followed by more
            # non-FF data inside the same FV is suspicious.
            after = data[off + size:inside.end]
            if after.strip(b"\xff"):
                info["holes"].append([off, size])
                _f(findings, "注意", "BIOS/FF穴", off,
                   "コードFV内に大きなFFの穴",
                   f"{bb.fmt_size(size)} のFF連続の後にデータが続く",
                   "部分消去・書き込み失敗の疑い。公式側と比較する")
        elif size >= 0x40000:
            info["holes"].append([off, size])
            _f(findings, "情報", "BIOS/FF穴", off,
               "BIOS region内の大きなFF領域",
               f"{bb.fmt_size(size)}（FV外）",
               "パディングの可能性が高いが、公式側と位置を比べると分かる")
    return info
