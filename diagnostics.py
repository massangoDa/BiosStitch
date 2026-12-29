#!/usr/bin/env python3
"""Dump-only diagnosis: where does this BIOS dump look broken?

A single dump cannot prove a board will boot (version match, Boot Guard
keys, ME configuration state and hardware faults are invisible here).
What it *can* show is structural damage: erased/truncated regions, a bad
flash descriptor, broken firmware volumes, a missing reset vector/FIT,
an ME region without its partition table, a full/corrupt NVRAM, and
read-error patterns (all-FF, all-00, duplicated halves).
Every finding carries its evidence and a next action; severity is
致命 / 重大 / 注意 / 情報.
"""
from __future__ import annotations

import json
import math
import re
import struct
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

import bios_builder as bb
import deep_checks as dc

SEVERITY_ORDER = {"致命": 0, "重大": 1, "注意": 2, "未確認": 3, "情報": 4}
COMMON_CHIP_SIZES = {1 << n for n in range(20, 27)}  # 1..64 MiB


@dataclass
class Finding:
    severity: str
    area: str
    offset: int | None
    title: str
    detail: str
    recommendation: str


@dataclass
class RegionHealth:
    name: str
    offset: int
    size: int
    ff_ratio: float
    zero_ratio: float
    entropy: float
    status: str


@dataclass
class Diagnosis:
    path: str
    size: int
    sha256: str
    verdict: str
    score: int
    classification: str = "チップダンプ"
    findings: list[Finding] = field(default_factory=list)
    regions: list[RegionHealth] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    passed_checks: list[str] = field(default_factory=list)
    protected: list = field(default_factory=list)


@dataclass
class BootCheck:
    level: str      # ok | warn | bad | info
    title: str
    detail: str


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _malformed_fv_headers(data: bytes,
                          fvs: list[bb.Fv]) -> list[tuple[int, str, int, int, str]]:
    """Find plausible FV headers that scan_fvs rejected.

    A corrupted FV length/checksum makes the whole FV disappear from
    `scan_fvs`, which used to yield no finding at all even though every
    file in that volume is unreachable. Report them explicitly.
    """
    known_offsets = {fv.offset for fv in fvs}
    out: list[tuple[int, str, int, int, str]] = []
    pos = 0
    while True:
        pos = data.find(b"_FVH", pos)
        if pos < 0:
            break
        start = pos - 40
        pos += 4
        if start < 0 or start in known_offsets or start + 56 > len(data):
            continue
        try:
            guid = str(uuid.UUID(bytes_le=data[start + 16:start + 32]))
        except ValueError:
            continue
        if guid not in bb.KNOWN_FV_GUIDS:
            continue
        header_len = struct.unpack_from("<H", data, start + 48)[0]
        if not (0x38 <= header_len <= 0x1000):
            continue
        length = struct.unpack_from("<Q", data, start + 32)[0]
        reasons = []
        if length == 0 or length % 8 != 0:
            reasons.append(f"長さ {length:#x} が8の倍数でない/0")
        if start + length > len(data):
            reasons.append(f"FV末尾 {start + length:#x} がファイル範囲外")
        if start + header_len <= len(data) and header_len % 2 == 0:
            words = struct.unpack_from(f"<{header_len // 2}H", data, start)
            hsum = sum(words) & 0xFFFF
            if hsum != 0:
                reasons.append(f"ヘッダチェックサム不一致（合計={hsum:#06x}）")
        if reasons:
            hsum = 0
            if start + header_len <= len(data) and header_len % 2 == 0:
                hsum = sum(struct.unpack_from(
                    f"<{header_len // 2}H", data, start)) & 0xFFFF
            out.append((start, guid, length, hsum, "、".join(reasons)))
    return out


def verify_bootability(data: bytes) -> list[BootCheck]:
    """Structural checks on a synthesized image before/after saving.

    These are the checks that can be proven from the image itself:
    descriptor/regions, FV headers, reset vector, FFS/compressed sections,
    Boot Guard signature chain and IBB digest, NVRAM/NVAR integrity.
    Whether the board actually boots also depends on PCH fuses, ME
    configuration and hardware, which an image alone cannot prove.
    """
    checks: list[BootCheck] = []

    def add(level: str, title: str, detail: str = "") -> None:
        checks.append(BootCheck(level, title, detail))

    # ---- size / flash descriptor / regions
    regions = bb.parse_ifd(data)
    descriptor_ok = bool(regions)
    recovered: list[bb.Region] = []
    if not regions:
        recovered, _ev = bb.descriptor_regions(data)
    update_partial = (
        bool(data) and not regions and not recovered
        and len(data) not in COMMON_CHIP_SIZES)
    if update_partial:
        add("info", "入力分類",
            f"更新用/部分ファイル（Descriptorなし・{len(data)} B は"
            "チップ容量ではない）。容量・末尾位置を前提とする検査は行わない")
    elif len(data) in COMMON_CHIP_SIZES:
        add("ok", "サイズ", f"{len(data)} B（{bb.fmt_size(len(data))}）")
    else:
        add("warn", "サイズ", f"{len(data)} B は一般的なチップ容量ではない")

    if not regions:
        if recovered:
            regions = recovered
            add("bad", "Flash Descriptor",
                "署名が壊れている（FLREG表から区画は読めるが起動しない）")
        elif update_partial:
            add("info", "Flash Descriptor",
                "署名なし（更新用/部分ファイルのため検査対象外）")
        else:
            add("warn", "Flash Descriptor",
                "署名なし（BIOS region単体/AMD構成なら正常）")
    if regions:
        overlap = [(a.name, b.name) for a, b in zip(regions, regions[1:])
                   if b.base < a.end]
        out_of_range = [r.name for r in regions if r.end > len(data)]
        if overlap:
            add("bad", "区画の重なり",
                ", ".join(f"{a}×{b}" for a, b in overlap))
        elif out_of_range:
            add("bad", "区画が範囲外", ", ".join(out_of_range))
        elif descriptor_ok:
            names = ", ".join(r.name for r in regions)
            add("ok", "Flash Descriptor", f"署名あり・{len(regions)}区画（{names}）")

    bios = next((r for r in regions if r.name == "BIOS"), None)
    scope = bios or bb.Region(1, "BIOS", 0, len(data))
    fvs_all = bb.scan_fvs(data)
    fvs = [fv for fv in fvs_all if scope.base <= fv.offset < scope.end]

    # ---- FV headers
    malformed = _malformed_fv_headers(data, fvs_all)
    bad_hdr = []
    for fv in fvs:
        if fv.offset + fv.header_len <= len(data) and fv.header_len % 2 == 0:
            hsum = sum(struct.unpack_from(
                f"<{fv.header_len // 2}H", data, fv.offset)) & 0xFFFF
            if hsum != 0:
                bad_hdr.append(f"0x{fv.offset:x} 合計={hsum:#06x}")
    if malformed:
        detail = "; ".join(
            f"0x{off:x} {guid} {why}" for off, guid, _ln, _hs, why in malformed[:4])
        add("bad", "FVヘッダ破損",
            f"{len(malformed)}件のFVが認識できない（{detail}）")
    elif bad_hdr:
        add("bad", "FVヘッダチェックサム",
            f"{len(bad_hdr)}件不一致: " + ", ".join(bad_hdr[:4]))
    elif fvs:
        add("ok", "FVヘッダ", f"{len(fvs)}個すべて認識・チェックサム正常")
    elif update_partial:
        add("info", "FVヘッダ",
            "FVが見つからない（更新用/部分ファイルのため正常扱い）")
    else:
        add("bad", "FVヘッダ", "BIOS region内にFVが見つからない")

    # ---- reset vector
    top = scope.end
    if not update_partial and top >= 0x100:
        rv = data[top - 16:top]
        if rv == b"\xff" * 16 or rv == b"\x00" * 16:
            add("bad", "リセットベクタ",
                "末尾16バイトがFF/00（CPUが起動コードを読めない）")
        elif rv[0] in (0xE9, 0xEA, 0xEB) or b"\xe9" in rv[:4]:
            add("ok", "リセットベクタ",
                f"0x{top - 16:08x} にジャンプ命令あり")
        else:
            add("warn", "リセットベクタ",
                f"通常と違う先頭バイト {rv.hex()}")

    # ---- FFS / compressed sections
    ffs_findings: list[dc.DeepFinding] = []
    stats = dc.check_ffs(data, fvs_all, ffs_findings)
    ffs_bad = [f for f in ffs_findings if f.severity == "重大"]
    if ffs_bad:
        add("bad", "FFS/圧縮セクション",
            f"重大{len(ffs_bad)}件: " + "; ".join(
                f"{f.title}@{'-' if f.offset is None else hex(f.offset)}"
                for f in ffs_bad[:4]))
    else:
        add("ok", "FFS/圧縮セクション",
            f"ファイル{stats['files']}件 セクション{stats['sections']}件 "
            f"LZMA展開成功{stats['lzma_ok']}件 破損0件")
    if stats["tiano"]:
        add("ok" if stats.get("tiano_ok", 0) == stats["tiano"] else "bad",
            "Tiano圧縮セクション",
            f"{stats['tiano']}件中{stats.get('tiano_ok', 0)}件展開成功")

    # ---- Boot Guard / FIT
    bg_findings: list[dc.DeepFinding] = []
    bg_info = dc.check_boot_guard(
        data, bg_findings, trust_address_map=not update_partial)
    bg_bad = [f for f in bg_findings if f.severity == "重大"]
    bg_warn = [f for f in bg_findings if f.severity == "注意"]
    if bg_info.get("fit_skipped"):
        add("info", "Boot Guard", "FIT未検査（番地対応を確定できない）")
    elif bg_bad:
        add("bad", "Boot Guard",
            "; ".join(f"{f.title}: {f.detail}" for f in bg_bad[:3]))
    elif bg_info:
        parts = []
        if bg_info.get("km_self_signature") is True:
            parts.append("KM自己署名OK")
        elif bg_info.get("km_self_signature") is False:
            parts.append("KM自己署名NG")
        if bg_info.get("bpm_signature") is True:
            parts.append("BPM署名OK")
        elif bg_info.get("bpm_signature") is False:
            parts.append("BPM署名NG")
        if bg_info.get("bpm_key_hash_match"):
            parts.append("BPM鍵照合一致")
        if bg_info.get("ibb_digest_match") is True:
            parts.append("IBBダイジェスト一致")
        elif bg_info.get("ibb_digest_match") is False:
            parts.append("IBBダイジェスト不一致")
        if not parts:
            add("info", "Boot Guard",
                "FITテーブルあり（Key/Boot Policy Manifestなし。"
                "Boot Guard未使用構成の可能性）")
        elif bg_warn:
            add("warn", "Boot Guard",
                "; ".join(f.title for f in bg_warn[:3]) + "（" + " / ".join(parts) + "）")
        else:
            add("ok", "Boot Guard", " / ".join(parts))
    else:
        add("info", "Boot Guard", "FIT/マニフェストなし（対象外の可能性）")

    # ---- NVRAM / NVAR
    nvar_findings: list[dc.DeepFinding] = []
    nvar = dc.check_nvar(data, nvar_findings)
    nvar_bad = [f for f in nvar_findings if f.severity == "重大"]
    if nvar_bad:
        add("bad", "NVRAM/NVAR",
            "; ".join(f"{f.title}: {f.detail}" for f in nvar_bad[:3]))
    elif nvar.get("entries"):
        add("ok", "NVRAM/NVAR",
            f"エントリ{nvar['entries']}件（有効{nvar.get('valid', 0)}件）")

    # ---- ME $FPT presence / structural validation
    me = next((r for r in regions if r.name == "ME/CSME"), None)
    if me:
        chunk = data[me.base:me.end]
        near_empty = bool(chunk) and (
            bb.ff_ratio(chunk) >= 0.99
            or chunk.count(0) / len(chunk) >= 0.99)
        bpdt = struct.unpack_from("<I", data, me.base)[0] \
            if len(chunk) >= 4 else 0
        loc = dc.find_fpt(data, me)
        if bpdt in (0xAA550000, 0xAA55AA00):
            add("ok", "ME/CSME", "CSME 12+形式（BPDT）を確認")
        elif loc["valid"]:
            c = loc["candidate"]
            add("ok", "ME/CSME",
                f"$FPT正常（ME+0x{c['rel']:x}, 形式: {c['format']}）")
        elif near_empty:
            add("bad", "ME/CSME",
                "ME領域がほぼ全てFF/00（$FPTを確認できない）")
        elif loc["found"]:
            add("warn", "ME/CSME", "$FPTの署名はあるが検証に失敗（注意）")
        else:
            add("warn", "ME/CSME",
                "$FPT未確認（署名なし。ME破損とは判定しない）")

    return checks


def _ffs_files(data: bytes, fv: bb.Fv):
    """Yield (offset, guid, type, size, state) walking FFS files in an FV.
    Stops at erased free space; yields a final ('error', ...) marker tuple
    via returning it in the list when structure breaks."""
    out = []
    pos = fv.offset + fv.header_len
    pos = (pos + 7) & ~7
    end = fv.end
    while pos + 24 <= end:
        header = data[pos:pos + 24]
        if header == b"\xff" * 24:
            break  # erased free space
        guid = header[:16]
        ftype = header[18]
        size = header[20] | (header[21] << 8) | (header[22] << 16)
        state = header[23]
        if size < 24 or pos + size > end:
            out.append(("error", pos, f"FFSファイルサイズ異常 size={size:#x} type={ftype:#x}"))
            return out
        out.append(("file", pos, guid, ftype, size, state))
        pos += (size + 7) & ~7
    return out


def diagnose(path: str | Path, second_path: str | Path | None = None,
             official_path: str | Path | None = None) -> Diagnosis:
    data = Path(path).read_bytes()
    findings: list[Finding] = []

    def add(sev, area, off, title, detail, rec):
        findings.append(Finding(sev, area, off, title, detail, rec))

    # ---------------------------------------------------------- input class
    regions = bb.parse_ifd(data)
    descriptor_broken = False
    if not regions and data[0x10:0x14] != bb.IFD_SIGNATURE:
        recovered, _evidence = bb.descriptor_regions(data)
        if recovered:
            regions = recovered
            descriptor_broken = True
    update_partial = (
        bool(data) and not regions and not descriptor_broken
        and len(data) not in COMMON_CHIP_SIZES)
    classification = "更新用/部分ファイル" if update_partial else "チップダンプ"
    if update_partial:
        add("情報", "全体", None, "更新用/部分ファイルとして診断",
            f"Descriptorなし・{len(data)} B はチップ容量ではない。"
            "容量・末尾位置を前提とする検査（サイズ/リセットベクタ/"
            "FIT番地対応）は行わない", "")

    # ---------------------------------------------------------- whole file
    if len(data) == 0:
        add("致命", "全体", None, "空ファイル", "0バイト", "読み直す")
    elif not update_partial:
        if len(data) not in COMMON_CHIP_SIZES:
            add("重大", "全体", None, "チップ容量として不自然なサイズ",
                f"{len(data)}バイト ({bb.fmt_size(len(data))})。"
                "通常は1/2/4/8/16/32/64MiB",
                "途中で切れた読み取りか、2チップ結合・regionのみの可能性を確認")
        ff_all = bb.ff_ratio(data)
        zero_all = data.count(0) / len(data) if data else 0
        if ff_all == 1.0:
            add("致命", "全体", 0, "ほぼ全てFF（消去済み／読み取り失敗）",
                f"FF率{ff_all:.2%}", "チップ接触・電圧・型番設定を確認して読み直す")
        if zero_all == 1.0:
            add("致命", "全体", 0, "ほぼ全て00（読み取り失敗の典型）",
                f"00率{zero_all:.2%}", "プログラマの接続とチップ選択を確認して読み直す")
        if len(data) >= 2 and len(data) % 2 == 0:
            half = len(data) // 2
            if data[:half] == data[half:] and bb.ff_ratio(data[:half]) < 1.0 \
                    and data[:half].count(0) / half < 1.0:
                add("重大", "全体", half, "前半と後半が完全一致",
                    "アドレス線の接触不良で同じ範囲を2回読んだ疑い",
                    "クリップの接触を直して読み直し、2回読んで一致確認")

    fvs = bb.scan_fvs(data)
    for off, guid, length, _hsum, why in _malformed_fv_headers(data, fvs):
        add("重大", "BIOS/FV", off, "FVヘッダが壊れている（FVとして認識できない）",
            f"GUID={guid} 長さ={length:#x}（{why}）",
            "このFV内のファイルが全て読めなくなる。公式側の同FVと比較する")
    bios_region = next((r for r in regions if r.name == "BIOS"), None)
    me_region = next((r for r in regions if r.name == "ME/CSME"), None)
    gbe_region = next((r for r in regions if r.name == "GbE"), None)

    # ---------------------------------------------------------- descriptor
    if update_partial:
        pass  # update/partial file legitimately has no Flash Descriptor
    elif data[0x10:0x14] != bb.IFD_SIGNATURE:
        if descriptor_broken:
            add("重大", "Descriptor", 0x10, "Descriptor署名が壊れている",
                f"0x10の署名が {data[0x10:0x14].hex()}（期待 5aa5f00f）。"
                "FLREG表からは区画を復元できたので、BIOS regionのみではなく"
                "フルイメージのDescriptor破損",
                "公式フルイメージのDescriptorで置き換える合成をする")
        elif fvs:
            add("注意", "Descriptor", 0x10, "Flash Descriptor署名なし、FVはあり",
                "BIOS regionのみのダンプ、AMD構成、またはDescriptor破損",
                "チップ全体のダンプかどうか確認。全体なら公式regionで合成し直す")
        else:
            add("致命", "Descriptor", 0x10, "Flash DescriptorもFVも見つからない",
                "BIOSイメージとして読めない",
                "読み取り条件（電圧1.8V/3.3V、型番）を確認して読み直す")
    else:
        # Raw FLREG check: parse_ifd truncates, so verify limits here.
        flmap0 = struct.unpack_from("<I", data, 0x14)[0]
        frba = ((flmap0 >> 16) & 0xFF) << 4 or 0x40
        for i in range(16):
            if frba + i * 4 + 4 > len(data):
                break
            flreg = struct.unpack_from("<I", data, frba + i * 4)[0]
            base = (flreg & 0x7FFF) << 12
            limit = (((flreg >> 16) & 0x7FFF) << 12) | 0xFFF
            if base <= limit and limit >= len(data):
                essential = i in (0, 1, 2, 3)  # Descriptor/BIOS/ME/GbE
                if essential or base < len(data):
                    add("重大", "Descriptor", frba + i * 4,
                        f"{bb.REGION_NAMES.get(i, i)} regionがファイル範囲外を指す",
                        f"base={base:#x} limit={limit:#x} file={len(data):#x}",
                        "ダンプが途中で切れているか、Descriptorが壊れている")
                else:
                    add("情報", "Descriptor", frba + i * 4,
                        f"{bb.REGION_NAMES.get(i, i)} regionは範囲外宣言（未使用）",
                        f"base={base:#x} limit={limit:#x}",
                        "任意regionの範囲外宣言は未使用の印で、破損ではない")
        ordered = sorted(regions, key=lambda r: r.base)
        for prev, cur in zip(ordered, ordered[1:]):
            if cur.base < prev.end:
                add("重大", "Descriptor", cur.base, "region同士が重なっている",
                    f"{prev.name} {prev.base:#x}+{prev.size:#x} と "
                    f"{cur.name} {cur.base:#x} が重複",
                    "Descriptor破損。公式イメージのDescriptorと比較する")
            elif cur.base > prev.end:
                gap = data[prev.end:cur.base]
                if bb.ff_ratio(gap) < 0.99:
                    add("情報", "Descriptor", prev.end, "region外にデータがある",
                        f"{prev.end:#x}..{cur.base:#x} ({bb.fmt_size(len(gap))})、"
                        f"FF率{bb.ff_ratio(gap):.1%}",
                        "PDR/EC等の未宣言領域か、配置のずれ。公式と比較すると分かる")

    # ---------------------------------------------------------- region health
    health: list[RegionHealth] = []
    for r in regions:
        chunk = data[r.base:r.end]
        ff = bb.ff_ratio(chunk)
        zero = chunk.count(0) / len(chunk) if chunk else 0
        status = "署名異常" if (descriptor_broken and r.name == "Descriptor") \
            else "正常に見える"
        if r.name == "ME/CSME" and (ff >= 0.99 or zero >= 0.99):
            status = "消去済み"  # check_me reports this as 重大
        elif ff == 1.0 and r.name != "Descriptor":
            status = "消去済み"
            add("致命" if r.name == "BIOS" else "重大",
                r.name, r.base, f"{r.name} regionが全てFF",
                f"{r.base:#x}+{bb.fmt_size(r.size)} が消去状態",
                "公式ファイルからこのregionを補う合成が必要（個体情報は保護）")
        elif ff > 0.95 and r.name == "BIOS":
            status = "ほぼ空"
            add("重大", r.name, r.base, "BIOS regionがほぼFF",
                f"FF率{ff:.1%}", "BIOS本体が消えている可能性が高い")
        health.append(RegionHealth(
            r.name, r.base, r.size, ff, zero,
            round(entropy(chunk[::max(1, len(chunk) // (1 << 18))]), 3), status))

    # ---------------------------------------------------------- ME (deep)
    details: dict = {}
    deep_findings: list[dc.DeepFinding] = []
    details["identity"] = dc.check_identity(data, deep_findings)
    if me_region:
        details["me"] = dc.check_me(data, me_region, deep_findings)

    # ---------------------------------------------------------- GbE
    if gbe_region and gbe_region.size >= 0x80:
        gbe = data[gbe_region.base:gbe_region.end]
        mac = gbe[:6]
        if mac in (b"\xff" * 6, b"\x00" * 6) or mac[0] & 1:
            add("重大", "GbE", gbe_region.base, "MACアドレスが不正",
                f"先頭6バイト={mac.hex()}", "GbE破損。元のMACが分かれば書き戻す")
        else:
            add("情報", "GbE", gbe_region.base, "MACアドレスあり",
                ":".join(f"{b:02x}" for b in mac[:3]) + ":**:**:**",
                "合成時はGbEごと保持する")
            if gbe_region.size >= 0x1006 and gbe[0x1000:0x1006] not in (mac, b"\xff" * 6):
                add("注意", "GbE", gbe_region.base + 0x1000, "MACミラーが不一致",
                    "主MACとミラーの値が違う", "GbEの一部破損の可能性")
        # Intel GbE NVM checksum: sum of words 0x00..0x3F == 0xBABA
        words = struct.unpack_from("<64H", gbe, 0)
        if sum(words) & 0xFFFF != 0xBABA and bb.ff_ratio(gbe[:0x80]) < 0.9:
            add("注意", "GbE", gbe_region.base, "GbE NVMチェックサム不一致",
                f"合計={sum(words) & 0xFFFF:#06x}（期待0xbaba）",
                "GbE設定が壊れているか、非Intel LAN構成")

    # ---------------------------------------------------------- BIOS / FV / FFS
    if bios_region or fvs:
        scope = bios_region or bb.Region(1, "BIOS", 0, len(data))
        scope_fvs = [f for f in fvs if scope.base <= f.offset < scope.end]
        if not scope_fvs and bb.ff_ratio(data[scope.base:scope.end]) < 1.0:
            add("致命", "BIOS", scope.base, "BIOS regionにFVが1つも無い",
                "UEFIファームウェアとして読めない",
                "公式BIOS regionでの置き換え合成が必要")
        covered = 0
        for fv in scope_fvs:
            covered += fv.size
            header = data[fv.offset:fv.offset + fv.header_len]
            if len(header) == fv.header_len and fv.header_len % 2 == 0:
                total = sum(struct.unpack(f"<{len(header) // 2}H", header)) & 0xFFFF
                if total != 0:
                    add("重大", "BIOS/FV", fv.offset, "FVヘッダチェックサム不一致",
                        f"GUID={fv.guid} 合計={total:#06x}（期待0）",
                        "このFVが壊れている。公式側の同FVと比較する")
            files = [] if fv.guid == dc.NV_FV_GUID else _ffs_files(data, fv)
            errs = [f for f in files if f[0] == "error"]
            real = [f for f in files if f[0] == "file"]
            for _, off, msg in errs:
                add("重大", "BIOS/FFS", off, "FFSファイル構造が壊れている", msg,
                    "このFV内のファイル列が途中で破損。公式FVで置き換えを検討")
            label = bb.KNOWN_FV_GUIDS.get(fv.guid, "FV")
            fv_ff = bb.ff_ratio(data[fv.offset:fv.end])
            if label == "NVRAM":
                if fv_ff < 0.02:
                    add("重大", "NVRAM", fv.offset, "NVRAMがほぼ満杯",
                        f"FF率{fv_ff:.1%}。変数ストア溢れで起動しないことがある",
                        "個体情報を退避したうえでNVRAM初期化を検討")
                else:
                    add("情報", "NVRAM", fv.offset, "NVRAM FVあり",
                        f"{bb.fmt_size(fv.size)} FF率{fv_ff:.1%} FFSファイル{len(real)}件",
                        "シリアル/キー/設定を含む可能性。合成時は保持が既定")
            else:
                add("情報", "BIOS/FV", fv.offset, f"{label} {fv.guid[:8]}…",
                    f"{bb.fmt_size(fv.size)} FF率{fv_ff:.1%} FFSファイル{len(real)}件",
                    "")
        if scope_fvs and scope.size:
            ratio = covered / scope.size
            outside = bytearray(data[scope.base:scope.end])
            for fv in scope_fvs:
                s = fv.offset - scope.base
                outside[s:s + fv.size] = b"\xff" * fv.size
            outside_ff = bb.ff_ratio(bytes(outside))
            add("情報", "BIOS", scope.base, "FVカバー率",
                f"BIOS regionの{ratio:.1%}がFV、FV外のFF率{outside_ff:.1%}",
                "FV外に非FFが多い場合は未解析コードか配置ずれ")

    # ---------------------------------------------------------- reset vector / FIT
    top = bios_region.end if bios_region else len(data)
    if not update_partial and top >= 0x100:
        rv = data[top - 16:top]
        if rv == b"\xff" * 16:
            add("致命", "ブートブロック", top - 16, "リセットベクタがFF",
                "CPUが最初に読む末尾16バイトが消去状態。これでは起動しない",
                "公式BIOS regionで置き換える（末尾が欠けたダンプの可能性も）")
        elif rv[0] in (0xE9, 0xEA, 0xEB) or b"\xe9" in rv[:4]:
            add("情報", "ブートブロック", top - 16, "リセットベクタにジャンプ命令あり",
                f"末尾16バイト={rv.hex()}", "")
        else:
            add("注意", "ブートブロック", top - 16, "リセットベクタが通常と違う",
                f"末尾16バイト={rv.hex()}",
                "公式イメージの末尾と比較する")
    details["ffs"] = dc.check_ffs(data, fvs, deep_findings)
    details["nvar"] = dc.check_nvar(data, deep_findings)
    details["nvram"] = dc.check_nvram(
        data, deep_findings, nvar_present=details["nvar"]["entries"] > 0)
    details["ff_holes"] = dc.check_ff_holes(data, bios_region, fvs,
                                            deep_findings)
    details["boot_guard"] = dc.check_boot_guard(
        data, deep_findings, trust_address_map=not update_partial)
    for df in deep_findings:
        add(df.severity, df.area, df.offset, df.title, df.detail,
            df.recommendation)

    # ---------------------------------------------------------- identity data
    protected = bb.find_protected(data, b"", None, regions, fvs)
    details["protected"] = protected
    for p in protected:
        if p.confidence == "高":
            add("情報", "個体情報", p.offset, f"{p.kind} を検出",
                f"{p.preview}（{p.size}B）", "合成時は自動保護される")
    dates = re.findall(rb"(?:0[1-9]|1[0-2])/(?:0[1-9]|[12][0-9]|3[01])/(?:19|20)\d\d", data)
    if dates:
        add("情報", "文字列", None, "日付文字列あり",
            ", ".join(sorted({d.decode() for d in dates})[:5]),
            "BIOSビルド日の目安")

    # ---------------------------------------------------------- comparisons
    if second_path:
        second = Path(second_path).read_bytes()
        if bb.sha256(second) == bb.sha256(data):
            add("情報", "2回読み", None, "2回読みSHA-256一致",
                f"{bb.sha256(data)[:16]}…", "読み出しは安定している")
            details["second_read"] = "match"
        else:
            diffs = [i for i, (a, b) in enumerate(zip(data, second)) if a != b]
            add("重大", "2回読み", diffs[0] if diffs else None,
                "2回読みが一致しない",
                f"サイズ {len(data)} vs {len(second)}、"
                f"差分{len(diffs)}バイト"
                + (f"、最初は{diffs[0]:#x}" if diffs else ""),
                "接触・電圧・クリップを確認して読み直す。"
                "一致するまで書き込み判断に使わない")
            details["second_read"] = f"diff {len(diffs)} bytes"
    if official_path:
        try:
            analysis = bb.analyze(path, official_path)
            dump_ver = details.get("identity", {}).get(
                "bios_version_candidates", "").split(",")[0].strip()
            official_name = Path(official_path).name
            m = re.search(r"(\d+\.\d+\.\d+)", official_name)
            official_ver = m.group(1) if m else ""
            version_differs = bool(dump_ver and official_ver
                                   and dump_ver != official_ver)
            if dump_ver or official_ver:
                add("情報", "公式比較", None, "版数",
                    f"ダンプ側 {dump_ver or '不明'} / 公式側 "
                    f"{official_ver or '不明'}"
                    + ("（版が違う。差分は破損判定にしない）"
                       if version_differs else ""), "")
            details["official_version"] = official_ver
            details["dump_version"] = dump_ver
            details["official_classification"] = analysis.classification
            for seg in analysis.segments:
                if seg.official_offset is None or seg.diff_ratio is None:
                    continue
                n_diff = seg.diff_bytes
                if n_diff is None:
                    n_diff = 0 if seg.diff_ratio == 0 else 1
                diff_text = bb.fmt_diff(seg.diff_ratio, seg.diff_bytes)
                if n_diff == 0:
                    add("情報", "公式比較", seg.dump_offset,
                        f"{seg.name.strip()} は公式と一致",
                        f"差分: {diff_text}", "")
                elif seg.kind == "fv" and seg.protected:
                    add("情報", "公式比較", seg.dump_offset,
                        f"{seg.name.strip()} は公式と違う（想定内）",
                        f"差分: {diff_text}",
                        "NVRAM/個体情報は違って当たり前")
                elif seg.kind in ("region", "fv") \
                        and seg.name.strip() not in ("ME/CSME", "GbE",
                                                     "Descriptor"):
                    add("情報" if version_differs else "注意",
                        "公式比較", seg.dump_offset,
                        f"{seg.name.strip()} が公式と違う",
                        f"差分: {diff_text}",
                        "版が違うので差分は想定内" if version_differs else
                        "同版の公式なら破損か改変")
        except Exception as e:  # noqa: BLE001
            add("注意", "公式比較", None, "公式ファイルと比較できない",
                str(e), "展開済みregionファイルか確認する")

    # ---------------------------------------------------------- verdict
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.offset or 0))
    score = 100
    for f in findings:
        score -= {"致命": 40, "重大": 20, "注意": 5, "未確認": 0,
                  "情報": 0}[f.severity]
    score = max(score, 0)
    if any(f.severity == "致命" for f in findings):
        verdict = "異常あり（致命的。このままでは起動しない可能性が高い）"
    elif any(f.severity == "重大" for f in findings):
        verdict = "異常あり（破損の疑いが強い）"
    elif any(f.severity == "注意" for f in findings):
        verdict = "要注意（異常未検出だが疑わしい箇所あり）"
    elif any(f.severity == "未確認" for f in findings):
        verdict = "要確認（未確認項目あり。破損の証拠はない）"
    else:
        verdict = "異常未検出（通った検査は下記。起動保証ではない）"

    recs: list[str] = []
    for f in findings:
        if f.severity in ("致命", "重大", "注意", "未確認") \
                and f.recommendation and f.recommendation not in recs:
            recs.append(f.recommendation)
    if not recs:
        recs.append("ダンプ単体では異常が見えない。公式ファイルと比較するか、"
                    "電源・EC・メモリ等のハード側を疑う")

    return Diagnosis(
        path=str(path), size=len(data), sha256=bb.sha256(data),
        verdict=verdict, score=score, classification=classification,
        findings=findings, regions=health,
        recommendations=recs,
        limitations=[
            "Boot Guardの強制有無と信頼の起点はPCHヒューズ側にあり、"
            "ダンプからは署名チェーンの内部整合までしか判定できない",
            "BitLockerの有効状態はディスク側の情報。ここではPTT/TPM状態が"
            "消える操作かどうかを判定している",
            "BIOSパスワードの値そのものは表示しない（有無の根拠のみ）",
            "2回読んで一致したダンプで判定すること",
        ],
        details={k: v for k, v in details.items() if k != "protected"},
        protected=details.get("protected", []),
        passed_checks=sorted({f.title for f in findings
                              if f.severity == "情報"}))


def diagnosis_to_json(d: Diagnosis) -> str:
    obj = asdict(d)
    for p in obj.get("protected", []):
        p.pop("display_value", None)
    return json.dumps(obj, ensure_ascii=False, indent=2)


def format_diagnosis(d: Diagnosis) -> str:
    lines = [f"判定: {d.verdict}（スコア{d.score}/100）",
             f"分類: {d.classification}",
             f"サイズ: {bb.fmt_size(d.size)}  SHA-256: {d.sha256}"]
    for r in d.regions:
        lines.append(f"  {r.name:12s} {r.offset:#010x} {bb.fmt_size(r.size):>9s} "
                     f"FF{r.ff_ratio:.1%} 00{r.zero_ratio:.1%} "
                     f"エントロピー{r.entropy} {r.status}")
    for f in d.findings:
        off = "-" if f.offset is None else hex(f.offset)
        lines.append(f"[{f.severity}] {f.area} {off} {f.title}")
        if f.detail:
            lines.append(f"    {f.detail}")
        if f.recommendation and f.severity != "情報":
            lines.append(f"    → {f.recommendation}")
    if d.passed_checks:
        lines.append("通った検査:")
        lines += [f"  - {c}" for c in d.passed_checks]
    lines.append("次の一手:")
    lines += [f"  - {r}" for r in d.recommendations]
    lines.append("ダンプ外の条件:")
    lines += [f"  - {r}" for r in d.limitations]
    return "\n".join(lines)
