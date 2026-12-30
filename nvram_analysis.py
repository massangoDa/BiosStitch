"""AMI NVAR (NVRAM) read-only analysis.

Structure (UEFITool AMI NVRAM format, verified against a real Dell
Inspiron 5370 dump):

Entry header (little endian):
  +0  'NVAR'
  +4  entry size u16 (whole entry)
  +6  distance to next version u24 (0xFFFFFF = no newer version)
  +9  attributes: 0x01 Runtime, 0x02 ASCII name, 0x04 GUID embedded,
      0x08 data only, 0x10 extended header, 0x20 HW error record,
      0x40 authenticated write, 0x80 valid (cleared = old version)

After the header comes either an embedded 16-byte GUID (0x04) or a
1-byte GUID index into the GUID table at the end of the store (index
0 is the last 16 bytes of the store, counting backwards), then the
NUL-terminated name (ASCII with 0x02, else UCS-2), then the data.
Data-only entries (0x08) have neither name nor GUID: they are the
newer versions of a variable, reached through the previous
version's next-distance link (verified on a real Dell dump: the
named entry is the first version, data-only entries follow it in
chronological order).  Extended-header entries (0x10) carry the
extended header at the END of the entry; its last 2 bytes are the
extended header length, excluded from the data.

This module never modifies anything.  Values of variables whose name
suggests a password/key/secret are never exposed.
"""
from __future__ import annotations

import re
import struct
import uuid
from dataclasses import dataclass, field
from typing import Any

import bios_builder as bb

SECRET_NAME_RE = re.compile(
    r"password|passwd|secret|token|credential|private|key|pin",
    re.IGNORECASE)

ATTR_NAMES = {
    0x01: "Runtime", 0x02: "ASCII名", 0x04: "GUID内蔵",
    0x08: "データのみ", 0x10: "拡張ヘッダ", 0x20: "HWエラー記録",
    0x40: "認証書き込み", 0x80: "有効",
}

SEV_BAD = "異常あり"
SEV_WARN = "注意"
SEV_OK = "異常未検出"
SEV_UNKNOWN = "未確認"
SEV_INFO = "情報"


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name or ""))


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    offset: int | None = None


@dataclass
class NvarEntry:
    offset: int            # absolute offset in image
    size: int              # whole entry size
    next_dist: int
    attrs: int
    name: str
    guid: str | None
    guid_index: int | None
    data_offset: int       # absolute offset of variable data
    data: bytes = field(default=b"", repr=False)
    store_index: int = 0
    nested: bool = False   # inside StdDefaults (default template)

    @property
    def valid(self) -> bool:
        return bool(self.attrs & 0x80)

    @property
    def secret(self) -> bool:
        return is_secret_name(self.name)

    def public_data(self) -> bytes | None:
        return None if self.secret else self.data


@dataclass
class NvarStore:
    index: int
    offset: int            # store body start (first entry)
    end: int               # store body end (GUID table ends here)
    fv_offset: int | None = None
    template: bool = False   # copy inside a code FV (defaults template)
    entries: list[NvarEntry] = field(default_factory=list)
    guid_table_size: int = 0

    @property
    def used(self) -> int:
        return sum(e.size for e in self.entries)

    @property
    def free(self) -> int:
        body = self.end - self.offset
        return max(0, body - self.used - self.guid_table_size)


@dataclass
class Variable:
    name: str
    guid: str | None
    versions: list[NvarEntry] = field(default_factory=list)

    @property
    def latest(self) -> NvarEntry:
        # Versions are chronological (named head first, then the
        # data-only newer versions), so the last one is current.
        return self.versions[-1]

    @property
    def valid(self) -> bool:
        return bool(self.versions) and self.versions[-1].valid


@dataclass
class ByteDiff:
    offset: int            # offset inside variable data
    old: int | None
    new: int | None


@dataclass
class NvramResult:
    stores: list[NvarStore] = field(default_factory=list)
    variables: list[Variable] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    setup_diffs: list[tuple[int, list[ByteDiff]]] = field(default_factory=list)
    defaults_diff: list[ByteDiff] = field(default_factory=list)
    defaults_diff_count: int = 0
    ifr_checked: int = 0
    ifr_out_of_range: list[dict[str, Any]] = field(default_factory=list)
    unknown_variables: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        sevs = {f.severity for f in self.findings}
        if SEV_BAD in sevs:
            return SEV_BAD
        if SEV_WARN in sevs:
            return SEV_WARN
        return SEV_OK

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary.  Secret values are never included."""
        return {
            "verdict": self.verdict,
            "checks": self.checks,
            "stores": [{
                "offset": s.offset, "end": s.end,
                "used": s.used, "free": s.free,
                "entries": len(s.entries),
            } for s in self.stores],
            "variables": [{
                "name": v.name, "guid": v.guid,
                "versions": len(v.versions),
                "latest_offset": v.latest.offset,
                "latest_size": v.latest.size,
                "data_size": len(v.latest.data),
            } for v in self.variables],
            "findings": [{
                "severity": f.severity, "title": f.title,
                "detail": f.detail, "offset": f.offset,
            } for f in self.findings],
            "setup_version_diffs": [
                {"version": i, "changed": len(d)} for i, d in
                self.setup_diffs],
            "defaults_diff_count": self.defaults_diff_count,
            "ifr_checked": self.ifr_checked,
            "ifr_out_of_range": self.ifr_out_of_range,
            "unknown_variables": self.unknown_variables,
        }


def _guid_table(data: bytes, end: int, floor: int) -> list[str]:
    """GUIDs at store end; index 0 is the last 16 bytes."""
    guids: list[str] = []
    pos = end
    while pos - 16 >= floor:
        raw = data[pos - 16:pos]
        if raw == b"\xff" * 16 or raw == b"\x00" * 16:
            break
        guids.append(str(uuid.UUID(bytes_le=raw)))
        pos -= 16
        if len(guids) > 255:
            break
    return guids


def _parse_entry(data: bytes, pos: int, store_end: int,
                 guids: list[str], findings: list[Finding],
                 store_index: int, nested: bool = False,
                 ) -> NvarEntry | None:
    if pos + 10 > store_end or data[pos:pos + 4] != b"NVAR":
        return None
    size = struct.unpack_from("<H", data, pos + 4)[0]
    next_dist = int.from_bytes(data[pos + 6:pos + 9], "little")
    attrs = data[pos + 9]
    if size < 10 or pos + size > store_end:
        findings.append(Finding(
            SEV_BAD, "NVARエントリサイズが範囲外",
            f"size={size:#x} ストア末尾まで {store_end - pos:#x} バイト",
            pos))
        return None
    body = pos + 10
    data_end = pos + size
    if attrs & 0x10:
        # Extended header sits at the end; its last 2 bytes are
        # the extended header length.
        if size >= 12:
            ext_len = struct.unpack_from("<H", data, pos + size - 2)[0]
            if 2 <= ext_len <= size - 10:
                data_end = pos + size - ext_len
            else:
                findings.append(Finding(
                    SEV_BAD, "NVAR拡張ヘッダ長が範囲外",
                    f"ext_len={ext_len:#x} size={size:#x}", pos))
                return None
    guid = None
    guid_index = None
    if attrs & 0x04:
        if body + 16 <= pos + size:
            guid = str(uuid.UUID(bytes_le=data[body:body + 16]))
        body += 16
    elif not attrs & 0x08:
        if body < pos + size:
            guid_index = data[body]
            if guid_index < len(guids):
                guid = guids[guid_index]
        body += 1
    name = ""
    if not attrs & 0x08:
        if attrs & 0x02:
            raw = data[body:data_end].split(b"\x00")[0]
            name = raw.decode("ascii", errors="replace")
            body += len(raw) + 1
        else:
            end = data.find(b"\x00\x00", body, data_end)
            if end < 0:
                end = data_end
            name = data[body:end].decode("utf-16-le", errors="replace")
            body = min(end + 2, data_end)
    if body > data_end:
        findings.append(Finding(
            SEV_BAD, "NVARエントリのヘッダがサイズを超えている",
            f"name={name!r}", pos))
        return None
    return NvarEntry(
        offset=pos, size=size, next_dist=next_dist, attrs=attrs,
        name=name, guid=guid, guid_index=guid_index,
        data_offset=body, data=data[body:data_end],
        store_index=store_index, nested=nested)


def _parse_store(data: bytes, start: int, end: int, store_index: int,
                 findings: list[Finding],
                 fv_offset: int | None = None,
                 template: bool = False) -> NvarStore:
    guids = _guid_table(data, end, start)
    store = NvarStore(index=store_index, offset=start, end=end,
                      fv_offset=fv_offset, template=template,
                      guid_table_size=len(guids) * 16)
    pos = start
    while pos + 10 <= end:
        if data[pos:pos + 4] != b"NVAR":
            # Free (FF) tail is normal; anything else is a broken link.
            tail = data[pos:end - store.guid_table_size]
            if tail.strip(b"\xff"):
                findings.append(Finding(
                    SEV_BAD, "NVARエントリのつながりが途切れている",
                    f"0x{pos:x} から先がNVARでもFFでもない", pos))
            break
        entry = _parse_entry(data, pos, end, guids, findings, store_index)
        if entry is None:
            break
        store.entries.append(entry)
        pos += entry.size
    # Validate next-version links: the target must be an entry in
    # this store, normally a valid data-only entry (the newer
    # version has no name/GUID of its own).
    by_offset = {e.offset: e for e in store.entries}
    for entry in store.entries:
        if entry.next_dist in (0, 0xFFFFFF):
            continue
        target = entry.offset + entry.next_dist
        nxt = by_offset.get(target)
        ok = nxt is not None and (
            (nxt.attrs & 0x08 and nxt.valid)
            or (entry.name and nxt.name == entry.name))
        if not ok:
            findings.append(Finding(
                SEV_BAD, "NVARの次版への距離が壊れている",
                f"{entry.name or '(データのみ)'}: "
                f"next={entry.next_dist:#x} 先(0x{target:x})が"
                + ("エントリでない" if nxt is None else
                   f"有効なデータのみエントリでない"
                   f"(attrs={nxt.attrs:#x})"),
                entry.offset))
    return store


def find_stores(data: bytes, findings: list[Finding]) -> list[NvarStore]:
    """Locate NVAR stores by scanning FVs / FFS files (no fixed addrs)."""
    stores: list[NvarStore] = []
    seen: set[int] = set()
    for fv in bb.scan_fvs(data):
        # FFS file whose body starts with NVAR.
        for pos, size in bb._iter_ffs_files(data, fv):
            body = pos + 24
            if data[body:body + 4] == b"NVAR" and body not in seen:
                seen.add(body)
                stores.append(_parse_store(
                    data, body, pos + size, len(stores), findings,
                    fv_offset=fv.offset,
                    template=not bb.is_nv_store_fv(data, fv)))
        # FV body directly holding NVAR (no FFS wrapper).
        start = (fv.offset + fv.header_len + 7) & ~7
        if data[start:start + 4] == b"NVAR" and start not in seen:
            seen.add(start)
            stores.append(_parse_store(
                data, start, fv.end, len(stores), findings,
                fv_offset=fv.offset,
                template=not bb.is_nv_store_fv(data, fv)))
    return stores


def _diff_bytes(old: bytes, new: bytes,
                cap: int = 200) -> tuple[list[ByteDiff], int]:
    diffs: list[ByteDiff] = []
    count = 0
    for i in range(max(len(old), len(new))):
        o = old[i] if i < len(old) else None
        n = new[i] if i < len(new) else None
        if o != n:
            count += 1
            if len(diffs) < cap:
                diffs.append(ByteDiff(i, o, n))
    return diffs, count


def _defaults_entries(data: bytes, entry: NvarEntry,
                      findings: list[Finding]) -> list[NvarEntry]:
    """StdDefaults data is itself an NVAR store template."""
    start = entry.data_offset
    end = start + len(entry.data)
    guids = _guid_table(data, end, start)
    out: list[NvarEntry] = []
    pos = start
    while pos + 10 <= end and data[pos:pos + 4] == b"NVAR":
        e = _parse_entry(data, pos, end, guids, findings,
                         entry.store_index, nested=True)
        if e is None:
            break
        out.append(e)
        pos += e.size
    return out


def analyze_nvram(data: bytes, free_warn_bytes: int = 8192,
                  rewrite_warn: int = 10,
                  ifr_items: list | None = None) -> NvramResult:
    """Read-only NVAR analysis of a whole BIOS image."""
    result = NvramResult()
    findings = result.findings
    result.checks = [
        "NVARエントリ構造（サイズ・次版距離・つながり）",
        "ストア使用量と空き容量",
        "変数の版数（書き換え回数）",
        "Setupの版間差分",
        "StdDefaultsとの差分",
    ]
    result.stores = find_stores(data, findings)
    if not result.stores:
        findings.append(Finding(
            SEV_UNKNOWN, "AMI NVARストアが見つからない",
            "EDK2形式やベンダ独自形式のNVRAMの可能性"))
        return result

    # Group live entries into variables (StdDefaults nested entries
    # are the default template, handled separately below).
    by_key: dict[tuple[str, str | None], Variable] = {}
    defaults: list[NvarEntry] = []
    for store in result.stores:
        for entry in store.entries:
            if entry.name == "StdDefaults":
                for d in _defaults_entries(data, entry, findings):
                    if not any(x.name == d.name and x.data == d.data
                               for x in defaults):
                        defaults.append(d)
        if store.template:
            continue
        # Reference model: entries that are a next-distance target
        # are history; named non-target entries are heads.  Follow
        # each head's chain (head, then data-only newer versions)
        # and merge chains of the same name+GUID in offset order.
        targets = {e.offset + e.next_dist for e in store.entries
                   if e.next_dist not in (0, 0xFFFFFF)}
        by_offset = {e.offset: e for e in store.entries}
        for entry in store.entries:
            if entry.offset in targets or not entry.name:
                continue
            chain = [entry]
            seen = {entry.offset}
            cur = entry
            while cur.next_dist not in (0, 0xFFFFFF):
                nxt = by_offset.get(cur.offset + cur.next_dist)
                if nxt is None or nxt.offset in seen:
                    break
                chain.append(nxt)
                seen.add(nxt.offset)
                cur = nxt
            key = (entry.name, entry.guid)
            var = by_key.setdefault(
                key, Variable(name=entry.name, guid=entry.guid))
            var.versions.extend(chain)
    # Variables that exist only as defaults (fresh / reset store):
    # list them from the template so IFR checks still run.
    live_names = {v.name for v in by_key.values()}
    for entry in defaults:
        if entry.name not in live_names:
            key = (entry.name, entry.guid)
            var = by_key.setdefault(
                key, Variable(name=entry.name, guid=entry.guid))
            if entry not in var.versions:
                var.versions.append(entry)
    result.variables = sorted(by_key.values(),
                              key=lambda v: (v.name.lower(), v.guid or ""))

    for store in result.stores:
        if not store.template and store.free < free_warn_bytes:
            findings.append(Finding(
                SEV_WARN, "NVRAMストアの空きが少ない",
                f"ストア{store.index + 1} (0x{store.offset:x}): "
                f"空き {store.free} バイト"
                f"（しきい値 {free_warn_bytes} バイト）",
                store.offset))
    for var in result.variables:
        if len(var.versions) >= rewrite_warn:
            findings.append(Finding(
                SEV_WARN, "書き換えが多い変数",
                f"{var.name}: {len(var.versions)}版", var.latest.offset))

    # Stage 2: Setup version diffs, oldest first.
    setup = next((v for v in result.variables if v.name == "Setup"),
                 None)
    if setup is not None and len(setup.versions) > 1:
        versions = sorted(setup.versions, key=lambda e: e.offset)
        for i in range(1, len(versions)):
            diffs, _count = _diff_bytes(versions[i - 1].data,
                                        versions[i].data)
            result.setup_diffs.append((i, diffs))

    # StdDefaults vs latest values.
    default_by_name = {e.name: e for e in defaults}
    if setup is not None and "Setup" in default_by_name \
            and not setup.latest.nested:
        diffs, count = _diff_bytes(default_by_name["Setup"].data,
                                   setup.latest.data)
        result.defaults_diff = diffs
        result.defaults_diff_count = count
        if count:
            findings.append(Finding(
                SEV_INFO, "Setupが初期値と違う",
                f"StdDefaultsと {count} バイト違う"
                "（設定変更として通常あり得る）", setup.latest.offset))

    # Stage 3: IFR cross-check.
    if ifr_items is None:
        try:
            import hidden_settings as hset
            ifr_items = hset.detect_hidden_settings(data).items
        except Exception as exc:  # noqa: BLE001 - report, don't guess
            findings.append(Finding(
                SEV_UNKNOWN, "IFR定義を取得できない",
                f"{type(exc).__name__}: {exc}（照合は未確認）"))
            ifr_items = []
    _ifr_cross_check(result, ifr_items, default_by_name)
    return result


def _ifr_cross_check(result: NvramResult, items: list,
                     default_by_name: dict[str, NvarEntry]) -> None:
    result.checks.append("IFR定義との照合（選択肢・最小値・最大値）")
    live = {(v.name, v.guid): v for v in result.variables}
    defined_names: set[str] = set()
    seen: set[tuple] = set()
    for item in items:
        if not item.var_name or item.offset is None or not item.width:
            continue
        defined_names.add(item.var_name)
        var = live.get((item.var_name, item.var_guid))
        if var is None:
            continue  # definition exists but variable not in store
        entry = var.latest
        if entry.secret:
            continue
        off, width = item.offset, item.width
        if width not in (1, 2, 4, 8) or off + width > len(entry.data):
            continue
        key = (item.var_name, off, width, item.prompt)
        if key in seen:
            continue
        seen.add(key)
        value = int.from_bytes(entry.data[off:off + width], "little")
        result.ifr_checked += 1
        allowed: str | None = None
        bad = False
        option_values = [o.get("value") for o in item.options
                         if isinstance(o.get("value"), int)]
        if option_values:
            allowed = "選択肢 " + "/".join(
                str(v) for v in sorted(set(option_values)))
            bad = value not in option_values
        elif item.range:
            lo, hi = item.range.get("min"), item.range.get("max")
            if lo is not None and hi is not None:
                allowed = f"{lo}〜{hi}"
                bad = not lo <= value <= hi
        if bad and allowed:
            rec = {
                "variable": item.var_name,
                "prompt": item.prompt,
                "offset": off, "width": width,
                "value": value, "allowed": allowed,
            }
            result.ifr_out_of_range.append(rec)
            result.findings.append(Finding(
                SEV_WARN, "設定値が許容範囲外",
                f"{item.prompt or '(項目名なし)'} "
                f"({item.var_name}+0x{off:x}): 値 {value}、"
                f"許される値 {allowed}", entry.data_offset + off))
    result.unknown_variables = sorted(
        v.name for v in result.variables
        if v.name not in defined_names and v.name != "StdDefaults")
    if result.unknown_variables:
        result.findings.append(Finding(
            SEV_UNKNOWN, "IFR定義が取れない変数",
            "、".join(result.unknown_variables)
            + "（推測では照合しない）"))
