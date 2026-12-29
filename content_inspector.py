#!/usr/bin/env python3
"""Content analysis for one address in a BIOS dump.

The far-right inspector pane answers "what is actually here, and how
did it change?" for a clicked segment/finding: containing region and
FV, the FFS file and its sections, known structure signatures near
the address, printable strings (secrets redacted), byte statistics,
and the before/after difference in the shown window.  It only reads;
judgments stay in diagnostics.py / bios_builder.py.
"""
from __future__ import annotations

import math
import re
import uuid
from collections import Counter

import bios_builder as bb

FFS_FILE_TYPES = {
    0x01: "RAW", 0x02: "FREEFORM", 0x03: "SECURITY_CORE",
    0x04: "PEI_CORE", 0x05: "DXE_CORE", 0x06: "PEIM", 0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER", 0x09: "APPLICATION", 0x0A: "MM",
    0x0B: "FIRMWARE_VOLUME_IMAGE", 0x0C: "COMBINED_MM_DXE",
    0x0D: "MM_CORE", 0x0E: "MM_STANDALONE", 0xF0: "FFS_PAD",
}
SECTION_TYPES = {
    0x01: "圧縮", 0x02: "GUID定義（圧縮等）", 0x10: "PE32実行ファイル",
    0x11: "PIC実行ファイル", 0x12: "TE実行ファイル",
    0x13: "DXE依存関係", 0x14: "バージョン", 0x15: "UI名",
    0x16: "互換16", 0x17: "FVイメージ", 0x18: "Freeform GUID",
    0x19: "RAW", 0x1B: "PEI依存関係", 0x1C: "MM依存関係",
}
SIGNATURES = [
    (b"\x5a\xa5\xf0\x0f", "Intel Flash Descriptor署名"),
    (b"$FPT", "ME $FPTパーティション表"),
    (b"$CPD", "ME $CPD（コードパーティション目録）"),
    (b"_FVH", "UEFI FVヘッダ"),
    (b"NVAR", "AMI NVAR変数"),
    (b"__KEYM__", "Boot Guard Key Manifest"),
    (b"__ACBP__", "Boot Guard Boot Policy Manifest"),
    (b"__IBBS__", "Boot Guard IBBセグメント"),
    (b"__PMSG__", "Boot Guard BPM署名"),
    (b"_FIT_", "FIT（Firmware Interface Table）"),
    (b"MSDM", "ACPI MSDM（Windowsキー格納）"),
    (b"SLIC", "ACPI SLIC（OEMライセンス）"),
    (b"LENV", "Lenovo LENV（個体情報/OA3キー）"),
    (b"EVSA", "Phoenix EVSA（NVRAM変数）"),
    (b"$DMI", "Insyde DMIストア（個体情報）"),
    (b"_SM3_", "SMBIOS 3.xアンカー"),
    (b"_SM_", "SMBIOSアンカー"),
    (b"MZ", "PE/COFF実行ファイル候補"),
    (b"\x1f\x8b", "gzip候補"),
    (b"\xfd7zXZ\x00", "XZ候補"),
]
_KEY_RE = bb.KEY_RE
_LABEL_VALUE_RE = re.compile(
    r"(?i)(service\s*tag|serial|asset\s*tag|uuid|mac\s*address)"
    r"(\W{0,24})([A-Za-z0-9][A-Za-z0-9\-]{5,35})")


def _entropy(chunk: bytes) -> float:
    if not chunk:
        return 0.0
    counts = Counter(chunk)
    n = len(chunk)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(text: str) -> str:
    """Mask key/serial-looking values before they reach the screen."""
    text = _KEY_RE.sub(lambda m: bb.mask(m.group(0).decode()).encode(),
                       text.encode(errors="ignore")).decode(errors="ignore")
    return _LABEL_VALUE_RE.sub(
        lambda m: m.group(1) + m.group(2) + bb.mask(m.group(3)), text)


def ffs_files(data: bytes, fv: bb.Fv) -> list[dict]:
    """Walk FFS files in one FV. Stops at erased free space."""
    out = []
    pos = (fv.offset + fv.header_len + 7) & ~7
    while pos + 24 <= fv.end:
        header = data[pos:pos + 24]
        if header == b"\xff" * 24:
            break
        size = header[20] | (header[21] << 8) | (header[22] << 16)
        if size < 24 or pos + size > fv.end:
            out.append({"offset": pos, "error": f"サイズ異常 size={size:#x}"})
            break
        out.append({
            "offset": pos, "size": size,
            "guid": str(uuid.UUID(bytes_le=header[:16])),
            "type": header[18], "state": header[23],
        })
        pos += (size + 7) & ~7
    return out


def ffs_sections(data: bytes, file_offset: int, file_size: int) -> list[dict]:
    """List sections of one FFS file (header is 24 bytes)."""
    out = []
    pos = file_offset + 24
    end = file_offset + file_size
    while pos + 4 <= end and len(out) < 16:
        size = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16)
        stype = data[pos + 3]
        if size < 4 or pos + size > end:
            break
        entry = {"offset": pos, "size": size, "type": stype, "name": ""}
        body = data[pos + 4:pos + size]
        if stype == 0x15:  # UI name, UTF-16LE
            entry["name"] = body.decode("utf-16le", errors="ignore") \
                .strip("\x00")
        elif stype == 0x14 and len(body) >= 2:  # version
            entry["name"] = body[2:].decode("utf-16le", errors="ignore") \
                .strip("\x00")
        elif stype == 0x02 and len(body) >= 16:  # GUID-defined
            entry["name"] = str(uuid.UUID(bytes_le=body[:16]))
        out.append(entry)
        pos += (size + 3) & ~3
    return out


def _strings(chunk: bytes, base: int, limit: int = 8,
             masked_ranges: list[tuple[int, int]] | None = None) -> list[str]:
    """Printable ASCII/UTF-16 strings in the window, secrets redacted.

    Any string overlapping a protected range (serial/MAC/key/NVRAM) is
    masked as a whole, matching the hex view's `**` masking.
    """
    ranges = masked_ranges or []
    found: list[str] = []

    def line_for(m: re.Match, text: str) -> str:
        text = redact(text)
        start, end = base + m.start(), base + m.end()
        if any(start < b and end > a for a, b in ranges):
            text = bb.mask(text) + "（保護範囲）"
        return f"0x{base + m.start():08x} {text[:72]}"

    for m in re.finditer(rb"[\x20-\x7e]{5,}", chunk):
        line = line_for(m, m.group(0).decode())
        if line not in found:
            found.append(line)
        if len(found) >= limit:
            return found
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}", chunk):
        text = m.group(0).decode("utf-16le", errors="ignore")
        if not text:
            continue
        line = line_for(m, text)
        if all(line not in f for f in found):
            found.append(line)
        if len(found) >= limit:
            break
    return found


def describe_address(data: bytes, offset: int,
                     regions: list[bb.Region] | None = None,
                     fvs: list[bb.Fv] | None = None,
                     protected: list[bb.ProtectedRange] | None = None,
                     after: bytes | None = None,
                     window: tuple[int, int] | None = None) -> list[str]:
    """Human-readable content analysis lines for one address."""
    offset = max(0, min(offset, max(len(data) - 1, 0)))
    regions = regions if regions is not None else (
        bb.parse_ifd(data) or bb.descriptor_regions(data)[0])
    fvs = fvs if fvs is not None else bb.scan_fvs(data)
    protected = protected or []
    start, end = window or (max(0, offset - 0x800),
                            min(len(data), offset + 0x800))
    chunk = data[start:end]
    lines: list[str] = []

    region = next((r for r in regions if r.base <= offset < r.end), None)
    fv = next((f for f in fvs if f.offset <= offset < f.end), None)
    summary = []
    if region:
        summary.append(f"{region.name}区画")
    if fv:
        summary.append(bb.KNOWN_FV_GUIDS.get(fv.guid, "FV"))
    if offset < 0x1000 and region and region.name == "Descriptor":
        summary.append("Flash Descriptor設定領域")
    if offset >= len(data) - 0x100:
        summary.append("チップ末尾（ブートブロック/リセットベクタ付近）")
    lines.append("ここは何か: " + (" / ".join(summary) if summary
                                    else "区画として特定できない場所"))
    lines.append(f"番地: 0x{offset:08x}（表示範囲 0x{start:08x} - 0x{end:08x}）")
    if region:
        lines.append(f"区画: {region.name} 0x{region.base:08x} から "
                     f"{bb.fmt_size(region.size)}"
                     f"（区画内 +0x{offset - region.base:x}）")
    if fv:
        lines.append(f"FV: 0x{fv.offset:08x} から {bb.fmt_size(fv.size)} "
                     f"{bb.KNOWN_FV_GUIDS.get(fv.guid, '')} GUID {fv.guid}")
        files = ffs_files(data, fv)
        hit = next((f for f in files
                    if "size" in f and f["offset"] <= offset
                    < f["offset"] + f["size"]), None)
        if hit:
            lines.append(
                f"FFSファイル: 0x{hit['offset']:08x} {bb.fmt_size(hit['size'])} "
                f"{FFS_FILE_TYPES.get(hit['type'], hex(hit['type']))} "
                f"GUID {hit['guid']}（ファイル内 +0x{offset - hit['offset']:x}）")
            for sec in ffs_sections(data, hit["offset"], hit["size"]):
                mark = " ←ここ" if sec["offset"] <= offset \
                    < sec["offset"] + sec["size"] else ""
                name = f" {redact(sec['name'])}" if sec["name"] else ""
                lines.append(
                    f"  セクション 0x{sec['offset']:08x} "
                    f"{bb.fmt_size(sec['size'])} "
                    f"{SECTION_TYPES.get(sec['type'], hex(sec['type']))}"
                    f"{name}{mark}")
        elif files:
            lines.append(f"FV内FFSファイル {len(files)}件。"
                         "この番地はファイル外（ヘッダ/空き/パディング）")

    # Known structures near the address.
    near_start = max(0, offset - 0x1000)
    near = data[near_start:min(len(data), offset + 0x1000)]
    hits = []
    for sig, label in SIGNATURES:
        pos = near.find(sig)
        while pos >= 0 and len(hits) < 8:
            hits.append(f"0x{near_start + pos:08x} {label}")
            pos = near.find(sig, pos + 1)
    if hits:
        lines.append("近くの構造:")
        lines += [f"  {h}" for h in hits]

    masked_ranges = [(p.offset, p.offset + p.size) for p in protected]
    for p in protected:
        if p.offset <= offset < p.offset + p.size:
            lines.append(f"保護範囲内: {p.kind}（確度{p.confidence}）"
                         "値はマスク表示する")
    if protected:
        in_window = [p for p in protected
                     if p.offset < end and p.offset + p.size > start]
        if in_window and not any(p.offset <= offset < p.offset + p.size
                                 for p in protected):
            lines.append("この表示範囲に含まれる保護範囲: "
                         + ", ".join(f"{p.kind}@0x{p.offset:08x}" for p in in_window[:4])
                         + ("…" if len(in_window) > 4 else ""))

    if chunk:
        ff = chunk.count(0xFF) / len(chunk)
        zero = chunk.count(0) / len(chunk)
        printable = sum(1 for b in chunk if 0x20 <= b < 0x7F) / len(chunk)
        ent = _entropy(chunk)
        kind = ("ほぼ消去済み/パディング" if ff > 0.95 else
                "圧縮・暗号化・コードらしい高エントロピー" if ent > 7.2 else
                "文字列・設定データが多い" if printable > 0.5 else
                "構造化データ/コード")
        lines.append(f"表示範囲の性質: {kind}")
        lines.append(f"  FF {ff:.1%} / 00 {zero:.1%} / "
                     f"印字可能 {printable:.1%} / エントロピー {ent:.2f}")

    def byte_text(value: int, pos: int) -> str:
        if any(a <= pos < b for a, b in masked_ranges):
            return "**"
        return f"{value:02x}"

    if after is not None and len(after) == len(data):
        after_chunk = after[start:end]
        diffs = [start + i for i, (a, b) in enumerate(zip(chunk, after_chunk))
                 if a != b]
        if diffs:
            lines.append(f"差分: 表示範囲で {len(diffs):,}バイト変化"
                         f"（置換前 → 置換後）")
            first, last = diffs[0], diffs[-1]
            lines.append(
                f"  最初の変化: 0x{first:08x} "
                f"{byte_text(data[first], first)}→{byte_text(after[first], first)}"
                f" / 最後の変化: 0x{last:08x} "
                f"{byte_text(data[last], last)}→{byte_text(after[last], last)}")
            shown = diffs[:10]
            parts = [f"0x{p:08x} {byte_text(data[p], p)}→{byte_text(after[p], p)}"
                     for p in shown]
            lines.append("  変化バイト: " + ", ".join(parts)
                         + (f" …他{len(diffs) - len(shown)}バイト"
                            if len(diffs) > len(shown) else ""))
            try:
                import change_predictor as cp
                meaning = cp.explain_window(
                    data, after, start, end, offset, protected=protected)
            except Exception:  # noqa: BLE001 - explanation is best-effort
                meaning = []
            if meaning:
                lines.append("変化の意味（推定）:")
                lines.extend(f"  {m}" for m in meaning)
            lines.append("  16進表示: 変化した16バイト行だけ『< 前』『> 後』の"
                         "2行、同じ行は1行で表示。色付きが変化したバイト")
        else:
            lines.append("差分: この表示範囲では変化しません"
                         "（置換対象外・保護範囲・または同一内容）")
    else:
        lines.append("差分: まだ比較・解析していないので置換前（ダンプ）のみ表示")

    strings = _strings(chunk, start, masked_ranges=masked_ranges)
    if strings:
        lines.append("文字列（秘密らしい値・保護範囲はマスク）:")
        lines += [f"  {s}" for s in strings]
    return lines
