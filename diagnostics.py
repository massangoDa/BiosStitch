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
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

import bios_builder as bb

SEVERITY_ORDER = {"致命": 0, "重大": 1, "注意": 2, "情報": 3}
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
    findings: list[Finding] = field(default_factory=list)
    regions: list[RegionHealth] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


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


def diagnose(path: str | Path) -> Diagnosis:
    data = Path(path).read_bytes()
    findings: list[Finding] = []

    def add(sev, area, off, title, detail, rec):
        findings.append(Finding(sev, area, off, title, detail, rec))

    # ---------------------------------------------------------- whole file
    if len(data) == 0:
        add("致命", "全体", None, "空ファイル", "0バイト", "読み直す")
    elif len(data) not in COMMON_CHIP_SIZES:
        add("重大", "全体", None, "チップ容量として不自然なサイズ",
            f"{len(data)}バイト ({bb.fmt_size(len(data))})。通常は1/2/4/8/16/32/64MiB",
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

    regions = bb.parse_ifd(data)
    fvs = bb.scan_fvs(data)
    bios_region = next((r for r in regions if r.name == "BIOS"), None)
    me_region = next((r for r in regions if r.name == "ME/CSME"), None)
    gbe_region = next((r for r in regions if r.name == "GbE"), None)

    # ---------------------------------------------------------- descriptor
    if data[0x10:0x14] != bb.IFD_SIGNATURE:
        if fvs:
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
                add("重大", "Descriptor", frba + i * 4,
                    f"{bb.REGION_NAMES.get(i, i)} regionがファイル範囲外を指す",
                    f"base={base:#x} limit={limit:#x} file={len(data):#x}",
                    "ダンプが途中で切れているか、Descriptorが壊れている")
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
        status = "正常に見える"
        if ff == 1.0 and r.name != "Descriptor":
            status = "消去済み"
            add("致命" if r.name in ("BIOS", "ME/CSME") else "重大",
                r.name, r.base, f"{r.name} regionが全てFF",
                f"{r.base:#x}+{bb.fmt_size(r.size)} が消去状態",
                "公式ファイルからこのregionを補う合成が必要（個体情報は保護）")
        elif ff > 0.95 and r.name == "BIOS":
            status = "ほぼ空"
            add("重大", r.name, r.base, "BIOS regionがほぼFF",
                f"FF率{ff:.1%}", "BIOS本体が消えている可能性が高い")
        health.append(RegionHealth(
            r.name, r.base, r.size, ff,
            chunk.count(0) / len(chunk) if chunk else 0,
            round(entropy(chunk[::max(1, len(chunk) // (1 << 18))]), 3), status))

    # ---------------------------------------------------------- ME
    if me_region and bb.ff_ratio(data[me_region.base:me_region.end]) < 1.0:
        me = data[me_region.base:me_region.end]
        fpt = me.find(b"$FPT", 0, 0x1000)
        if fpt < 0:
            add("重大", "ME/CSME", me_region.base, "MEパーティションテーブル($FPT)なし",
                "ME region先頭付近に署名が無い。ME破損か、TXE等の別構成",
                "ME Analyzer等で版数確認。合う版の未構成MEへの差し替えを検討")
        else:
            num = struct.unpack_from("<I", me, fpt + 4)[0] if fpt + 8 <= len(me) else 0
            add("情報", "ME/CSME", me_region.base + fpt, "$FPTあり",
                f"パーティション数フィールド={num}",
                "版数・SKU・構成済み/未構成はME Analyzerで確認（ここでは判定しない）")
            # FPT entries: 32 bytes each after 32-byte header (name,offset,size...)
            bad = 0
            for i in range(min(num, 64)):
                e = fpt + 32 + i * 32
                if e + 32 > len(me):
                    bad += 1
                    break
                name = me[e:e + 4]
                off, size = struct.unpack_from("<II", me, e + 8)
                if name.strip(b"\x00\xff") and (off + size > len(me) or size == 0):
                    bad += 1
            if bad:
                add("重大", "ME/CSME", me_region.base + fpt,
                    "MEパーティション表に範囲外エントリ",
                    f"異常エントリ{bad}件", "ME region破損の疑い。クリーンME化を検討")
        if b"$MN2" not in me[:0x100000]:
            add("注意", "ME/CSME", me_region.base, "MEマニフェスト($MN2)が先頭1MiBに無い",
                "構成によっては正常な場合もある",
                "ME Analyzerで確認してから判断する")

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
            files = _ffs_files(data, fv)
            errs = [f for f in files if f[0] == "error"]
            real = [f for f in files if f[0] == "file"]
            for _, off, msg in errs:
                add("重大", "BIOS/FFS", off, "FFSファイル構造が壊れている", msg,
                    "このFV内のファイル列が途中で破損。公式FVで置き換えを検討")
            erased_state = [f for f in real if f[5] not in (0xF8, 0xFF, 0xFE, 0xFC)]
            if erased_state:
                add("注意", "BIOS/FFS", erased_state[0][1],
                    "FFSファイルの状態バイトが通常と違う",
                    f"{len(erased_state)}件（例 state={erased_state[0][5]:#04x}）",
                    "更新途中で電源が落ちた痕跡の可能性")
            label = bb.KNOWN_FV_GUIDS.get(fv.guid, "FV")
            fv_ff = bb.ff_ratio(data[fv.offset:fv.end])
            if label in ("NVRAM", "VariableStore"):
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
    if top >= 0x100:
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
        fit_ptr = struct.unpack_from("<I", data, top - 0x40)[0]
        fit_off = len(data) - (0x100000000 - fit_ptr) if fit_ptr > 0xFF000000 else -1
        if 0 <= fit_off < len(data) - 16 and data[fit_off:fit_off + 8] == b"_FIT_   ":
            count = struct.unpack_from("<I", data, fit_off + 8)[0] & 0xFFFFFF
            add("情報", "FIT", fit_off, "FITテーブルあり",
                f"エントリ数フィールド={count}（Boot Guard/マイクロコード表）",
                "Boot Guard有効機では署名の合わないBIOS regionは起動しない")
        elif fit_ptr not in (0, 0xFFFFFFFF):
            add("注意", "FIT", top - 0x40, "FITポインタが指す先に署名なし",
                f"ポインタ={fit_ptr:#010x}",
                "FIT破損か、FITを使わない構成。公式と比較する")

    # ---------------------------------------------------------- identity / strings
    protected = bb.find_protected(data, b"", None, regions, fvs)
    for p in protected:
        if p.confidence == "高":
            add("情報", "個体情報", p.offset, f"{p.kind} を検出",
                f"{p.preview}（{p.size}B）", "合成時は自動保護される")
    for vendor in (b"Dell", b"HP", b"Lenovo", b"American Megatrends",
                   b"Insyde", b"Phoenix", b"ASUS", b"Acer", b"MSI", b"Gigabyte"):
        if vendor in data:
            add("情報", "文字列", data.find(vendor),
                f"ベンダ文字列 {vendor.decode()} あり", "", "")
            break
    dates = re.findall(rb"(?:0[1-9]|1[0-2])/(?:0[1-9]|[12][0-9]|3[01])/(?:19|20)\d\d", data)
    if dates:
        add("情報", "文字列", None, "日付文字列あり",
            ", ".join(sorted({d.decode() for d in dates})[:5]),
            "BIOSビルド日の目安")

    # ---------------------------------------------------------- verdict
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.offset or 0))
    score = 100
    for f in findings:
        score -= {"致命": 40, "重大": 20, "注意": 5, "情報": 0}[f.severity]
    score = max(score, 0)
    if any(f.severity == "致命" for f in findings):
        verdict = "致命的な破損あり（このままでは起動しない可能性が高い）"
    elif any(f.severity == "重大" for f in findings):
        verdict = "破損の疑いが強い"
    elif any(f.severity == "注意" for f in findings):
        verdict = "要注意（構造は概ね読めるが疑わしい箇所あり）"
    else:
        verdict = "構造上は正常に見える（起動保証ではない）"

    recs: list[str] = []
    for f in findings:
        if f.severity in ("致命", "重大", "注意") and f.recommendation \
                and f.recommendation not in recs:
            recs.append(f.recommendation)
    if not recs:
        recs.append("ダンプ単体では異常が見えない。公式ファイルと比較するか、"
                    "電源・EC・メモリ等のハード側を疑う")

    return Diagnosis(
        path=str(path), size=len(data), sha256=bb.sha256(data),
        verdict=verdict, score=score, findings=findings, regions=health,
        recommendations=recs,
        limitations=[
            "ダンプ単体では、機種・版数の一致、Boot Guard署名、MEの構成状態、"
            "パスワードやBitLocker/PTTの状態は判定できない",
            "圧縮FV内部の破損は、展開しないと見えない場合がある",
            "「正常に見える」は起動保証ではない。2回読んで一致したダンプで判定すること",
        ])


def diagnosis_to_json(d: Diagnosis) -> str:
    return json.dumps(asdict(d), ensure_ascii=False, indent=2)


def format_diagnosis(d: Diagnosis) -> str:
    lines = [f"判定: {d.verdict}（スコア{d.score}/100）",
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
    lines.append("次の一手:")
    lines += [f"  - {r}" for r in d.recommendations]
    lines.append("限界:")
    lines += [f"  - {r}" for r in d.limitations]
    return "\n".join(lines)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="BIOSダンプ単体診断")
    ap.add_argument("dump")
    ap.add_argument("--json", help="診断レポートJSONの出力先")
    args = ap.parse_args()
    result = diagnose(args.dump)
    print(format_diagnosis(result))
    if args.json:
        Path(args.json).write_text(diagnosis_to_json(result), encoding="utf-8")
        print(f"レポート: {args.json}")
