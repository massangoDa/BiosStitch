#!/usr/bin/env python3
"""公式ファイルとダンプの対応位置を FV 単位で証明する(読み取り専用・機種非依存)。"""
import json
import struct
import sys
from collections import defaultdict


def files_in(b, s, hl, length):
    """FV 内の FFS ファイル GUID の集合"""
    ext = struct.unpack_from("<H", b, s + 0x34)[0]
    name, p = None, hl
    if ext and ext + 20 <= length:
        name = b[s + ext:s + ext + 16]
        p = ext + struct.unpack_from("<I", b, s + ext + 16)[0]
    found = set()
    p = (p + 7) & ~7
    while p + 24 <= length:
        h = b[s + p:s + p + 32]
        if h[:24] in (b"\xff" * 24, b"\0" * 24):
            break
        size = int.from_bytes(h[20:23], "little")
        hdr = 24
        if size == 0xFFFFFF and h[19] & 1:
            if p + 32 > length:
                break
            size = int.from_bytes(h[24:32], "little")
            hdr = 32
        if size < hdr or p + size > length:
            break
        if h[18] != 0xF0:          # パディングは除く
            found.add(bytes(h[:16]))
        p = (p + size + 7) & ~7
    return name, frozenset(found)


def volumes(b):
    out, last_end = [], 0
    i = b.find(b"_FVH")
    while i >= 0:
        s = i - 0x28
        i = b.find(b"_FVH", i + 1)
        if s < last_end or s < 0 or s + 0x38 > len(b):
            continue
        length = struct.unpack_from("<Q", b, s + 0x20)[0]
        hl = struct.unpack_from("<H", b, s + 0x30)[0]
        if hl < 0x38 or hl % 2 or not hl <= length <= len(b) - s:
            continue
        if sum(struct.unpack_from("<%dH" % (hl // 2), b, s)) & 0xFFFF:
            continue
        name, ids = files_in(b, s, hl, length)
        out.append({"off": s, "len": length, "fs": b[s + 16:s + 32],
                    "name": name, "ids": ids})
        last_end = s + length
    return out


def same(a, d):
    if (a["fs"], a["len"]) != (d["fs"], d["len"]) or not a["ids"] or not d["ids"]:
        return False
    if a["name"] and d["name"] and a["name"] != d["name"]:
        return False
    return len(a["ids"] & d["ids"]) / len(a["ids"] | d["ids"]) >= 0.6


def map_layout(official, dump, min_volumes=3):
    off_v, dmp_v = volumes(official), volumes(dump)
    votes = defaultdict(list)          # 差分 -> 対応した FV
    for a in off_v:
        for d in dmp_v:
            if same(a, d):
                votes[d["off"] - a["off"]].append(a)
    good = {k: v for k, v in votes.items() if len(v) >= min_volumes}
    segments, rejected = [], []
    for a in off_v:
        hits = [k for k, v in good.items() if a in v]
        if len(hits) == 1:
            segments.append({"official": hex(a["off"]),
                             "dump": hex(a["off"] + hits[0]),
                             "length": hex(a["len"])})
        elif a["ids"]:
            rejected.append({"official": hex(a["off"]),
                             "reason": "候補が複数" if hits else "対応を証明できない"})
    dst = sorted((int(s["dump"], 16), int(s["length"], 16)) for s in segments)
    overlap = any(o + n > p for (o, n), (p, _) in zip(dst, dst[1:]))
    return {"proven": bool(segments) and not overlap,
            "segments": [] if overlap else segments, "rejected": rejected,
            "official_volumes": len(off_v), "dump_volumes": len(dmp_v)}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: map_layout.py 公式ファイル ダンプ")
    with open(sys.argv[1], "rb") as a, open(sys.argv[2], "rb") as d:
        r = map_layout(a.read(), d.read())
    if not r["official_volumes"]:
        r["hint"] = "FVが見えません。先に公式ファイルを展開してください"
    print(json.dumps(r, indent=2, ensure_ascii=False))
    sys.exit(0 if r["proven"] else 1)
