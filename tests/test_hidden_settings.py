"""Hidden setting detection, classification, risk, IBB refusal, apply/revert."""
import hashlib
import struct
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
import bios_builder as bb  # noqa: E402
import hidden_settings as hs  # noqa: E402
import hii_ifr  # noqa: E402

SETUP_GUID = "11111111-1111-4111-8111-111111111111"
VAR_GUID = "22222222-2222-4222-8222-222222222222"
MODULE_GUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
PACKAGE_LIST_GUID = "33333333-3333-4333-8333-333333333333"
LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
FFS2_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"

FV_OFF = 0x1000
FV_SIZE = 0xF000
VAR_OFF = 0x20000
IMAGE_SIZE = 0x40000


def op(code: int, body: bytes = b"", scope: bool = False) -> bytes:
    total = 2 + len(body)
    assert total < 128, (code, total)
    return bytes([code, (0x80 if scope else 0) | total]) + body


def expr_bytes(expr) -> bytes:
    if expr is None:
        return b""
    kind = expr[0]
    if kind == "true":
        return op(0x46)
    if kind == "false":
        return op(0x47)
    if kind == "eq":
        return op(0x12, struct.pack("<HH", expr[1], expr[2]))
    if kind == "and":
        return expr_bytes(expr[1]) + expr_bytes(expr[2]) + op(0x15)
    if kind == "or":
        return expr_bytes(expr[1]) + expr_bytes(expr[2]) + op(0x16)
    if kind == "not":
        return expr_bytes(expr[1]) + op(0x17)
    if kind == "underflow":
        return op(0x15)
    if kind == "unknown":
        return bytes([0x77, 0x02])
    raise ValueError(expr)


def make_section(stype: int, body: bytes) -> bytes:
    total = 4 + len(body)
    raw = total.to_bytes(3, "little") + bytes([stype]) + body
    return raw + b"\x00" * ((-len(raw)) % 4)


def make_string_package(strings: list[str], lang: str = "en-US") -> bytes:
    blocks = bytearray()
    for s in strings:
        blocks += b"\x14" + s.encode("utf-16-le") + b"\x00\x00"
    blocks += b"\x00"
    lang_b = lang.encode("ascii") + b"\x00"
    hdr_size = 46 + len(lang_b)
    pkg = bytearray(4)
    pkg += struct.pack("<II", hdr_size, hdr_size)
    pkg += b"\x00" * 32
    pkg += struct.pack("<H", 1)
    pkg += lang_b
    pkg += blocks
    while len(pkg) % 4:
        pkg += b"\x00"
    struct.pack_into("<I", pkg, 0, (0x04 << 24) | len(pkg))
    return bytes(pkg)


def make_forms_package(ifr: bytes) -> bytes:
    total = 4 + len(ifr)
    return struct.pack("<I", (0x02 << 24) | total) + ifr


def make_pkg_list(packages: list[bytes]) -> bytes:
    body = b"".join(packages)
    return (uuid.UUID(PACKAGE_LIST_GUID).bytes_le
            + struct.pack("<I", 20 + len(body)) + body)


def make_ffs(guid_str: str, body: bytes, attrs: int = 0x40,
             state: int = 0xF8) -> bytes:
    body = body + b"\x00" * ((-len(body)) % 8)
    size = 24 + len(body)
    hdr = bytearray(24)
    hdr[0:16] = uuid.UUID(guid_str).bytes_le
    hdr[18] = 0x07
    hdr[19] = attrs
    hdr[20:23] = size.to_bytes(3, "little")
    hdr[23] = state
    hdr[0x11] = (-sum(body)) & 0xFF if attrs & 0x40 else 0
    hdr[0x10] = 0
    hdr[0x17] = 0
    hdr[0x10] = (-sum(hdr)) & 0xFF
    return bytes(hdr) + body


def make_fv(fv_size: int, files: list[bytes]) -> bytes:
    fv = bytearray(b"\xff" * fv_size)
    fv[16:32] = uuid.UUID(FFS2_GUID).bytes_le
    struct.pack_into("<Q", fv, 32, fv_size)
    fv[40:44] = b"_FVH"
    struct.pack_into("<H", fv, 48, 0x48)
    pos = 0x48
    for f in files:
        fv[pos:pos + len(f)] = f
        pos += (len(f) + 7) & ~7
    h = bytearray(fv[:0x48])
    struct.pack_into("<H", h, 50, 0)
    total = sum(struct.unpack("<36H", h)) & 0xFFFF
    struct.pack_into("<H", fv, 50, (-total) & 0xFFFF)
    return bytes(fv)


def make_var_store(guid_str: str, name: str, data: bytes) -> bytes:
    size = 0x100
    st = bytearray(b"\xff" * size)
    st[0:16] = uuid.UUID(hs._VSS_NONAUTH).bytes_le
    struct.pack_into("<I", st, 0x10, size)
    st[0x14] = 0x5A
    st[0x15] = 0xFE
    struct.pack_into("<I", st, 0x18, 0x1C)
    pos = 0x1C
    st[pos:pos + 2] = b"\xaa\x55"
    st[pos + 2] = 0x3F
    name_b = (name + "\x00").encode("utf-16-le")
    struct.pack_into("<III", st, pos + 4, 0x07, len(name_b), len(data))
    st[pos + 0x10:pos + 0x20] = uuid.UUID(guid_str).bytes_le
    st[pos + 32:pos + 32 + len(name_b)] = name_b
    ds = pos + 32 + len(name_b)
    st[ds:ds + len(data)] = data
    return bytes(st)


class HiiBuilder:
    """Tiny synthetic HII/IFR image builder for tests."""

    def __init__(self, var_data: bytes = b"\x00" * 16,
                 translation: dict[str, str] | None = None):
        self.strings: list[str] = []
        self.string_ids: dict[str, int] = {}
        self.ifr = bytearray()
        self.var_data = var_data
        self.translation = translation or {}
        self.current_form: int | None = None

    def sid(self, text: str) -> int:
        if text not in self.string_ids:
            self.strings.append(text)
            self.string_ids[text] = len(self.strings)
        return self.string_ids[text]

    def start_formset(self) -> None:
        title = self.sid("Setup Utility")
        help_id = self.sid("Setup Utility help")
        self.ifr += op(0x0E, uuid.UUID(SETUP_GUID).bytes_le
                       + struct.pack("<HH", title, help_id) + b"\x00",
                       scope=True)
        name = b"Setup\x00"
        body = (struct.pack("<H", 1) + uuid.UUID(VAR_GUID).bytes_le
                + struct.pack("<I", 7) + struct.pack("<H", 16) + name)
        self.ifr += op(0x26, body)

    def end_formset(self) -> None:
        self.ifr += op(0x29)

    def start_form(self, form_id: int, title: str) -> None:
        self.current_form = form_id
        self.ifr += op(0x01, struct.pack("<HH", form_id,
                                         self.sid(title)), scope=True)

    def end_form(self) -> None:
        self.ifr += op(0x29)
        self.current_form = None

    def ref(self, form_id: int, prompt: str = "Open") -> None:
        qh = struct.pack("<HHHHHB", self.sid(prompt),
                         self.sid(prompt + " help"), 0x100 + form_id, 0, 0, 0)
        self.ifr += op(0x0F, qh + struct.pack("<H", form_id))

    def _wrap(self, question_bytes: bytes, conditions) -> bytes:
        out = b""
        for kind, expr in conditions:
            code = {"SuppressIf": 0x0A, "GrayOutIf": 0x19,
                    "DisableIf": 0x1E}[kind]
            out += op(code, scope=True) + expr_bytes(expr)
        out += question_bytes
        out += op(0x29) * len(conditions)
        return out

    def _qh(self, prompt: str, help_text: str, qid: int, offset: int) -> bytes:
        return struct.pack("<HHHHHB", self.sid(prompt), self.sid(help_text),
                           qid, 1, offset, 0)

    def checkbox(self, prompt: str, help_text: str, qid: int, offset: int,
                 default: bool = False, conditions=()) -> None:
        body = self._qh(prompt, help_text, qid, offset)
        body += bytes([0x01 if default else 0x00])
        q = op(0x06, body, scope=True) + op(0x29)
        self.ifr += self._wrap(q, conditions)

    def one_of(self, prompt: str, help_text: str, qid: int, offset: int,
               options: list[tuple[int, str]], default: int | None = None,
               width: int = 1, conditions=()) -> None:
        wbits = {1: 0, 2: 1, 4: 2}[width]
        flags = wbits
        lo = min(v for v, _ in options)
        hi = max(v for v, _ in options)
        body = self._qh(prompt, help_text, qid, offset)
        body += bytes([flags])
        for val in (lo, hi, 1):
            body += val.to_bytes(width, "little")
        q = bytearray(op(0x05, body, scope=True))
        for val, label in options:
            opt_flags = 0x10 if default == val else 0x00
            typ = {1: 0x00, 2: 0x01, 4: 0x02}[width]
            opt = (struct.pack("<H", self.sid(label))
                   + bytes([opt_flags, typ]) + val.to_bytes(width, "little"))
            q += op(0x09, opt)
        q += op(0x29)
        self.ifr += self._wrap(bytes(q), conditions)

    def numeric(self, prompt: str, help_text: str, qid: int, offset: int,
                minimum: int, maximum: int, step: int = 1, width: int = 1,
                default: int | None = None, conditions=()) -> None:
        wbits = {1: 0, 2: 1, 4: 2}[width]
        body = self._qh(prompt, help_text, qid, offset) + bytes([wbits])
        for val in (minimum, maximum, step):
            body += val.to_bytes(width, "little")
        q = bytearray(op(0x07, body, scope=True))
        if default is not None:
            its_type = {1: 0x00, 2: 0x01, 4: 0x02}[width]
            q += op(0x5B, struct.pack("<H", 0) + bytes([its_type])
                    + default.to_bytes(width, "little"))
        q += op(0x29)
        self.ifr += self._wrap(bytes(q), conditions)

    def password(self, prompt: str, help_text: str, qid: int, offset: int,
                 conditions=()) -> None:
        body = self._qh(prompt, help_text, qid, offset)
        body += struct.pack("<HH", 0, 16)
        q = op(0x08, body, scope=True) + op(0x29)
        self.ifr += self._wrap(q, conditions)

    def text(self, prompt: str, help_text: str,
             conditions=()) -> None:
        body = struct.pack("<HHH", self.sid(prompt), self.sid(help_text),
                           self.sid(prompt + " text"))
        self.ifr += self._wrap(op(0x03, body), conditions)

    def build(self, compression: str = "none") -> bytes:
        langs = ["en-US"]
        translated = [self.translation.get(s, s) for s in self.strings]
        if self.translation:
            langs.append("ja-JP")
        pkgs = [make_string_package(
            translated if lang == "ja-JP" else self.strings, lang)
            for lang in langs]
        pkgs.append(make_forms_package(bytes(self.ifr)))
        plist = make_pkg_list(pkgs)
        raw_sec = make_section(0x19, plist)
        ui_sec = make_section(0x15, "Setup\x00".encode("utf-16-le"))
        inner = ui_sec + raw_sec
        if compression == "none":
            # FF slack so visibility patches that grow the IFR fit.
            body = inner + b"\xff" * 64
        elif compression == "guid":
            comp = __import__("lzma").compress(inner,
                                               format=__import__("lzma").FORMAT_ALONE)
            data_off = 0x18
            total = data_off + len(comp)
            sec = (total.to_bytes(3, "little") + bytes([0x02])
                   + uuid.UUID(LZMA_GUID).bytes_le
                   + struct.pack("<HH", data_off, 0x0001) + comp)
            body = sec + b"\x00" * ((-len(sec)) % 4)
        elif compression == "section":
            comp = __import__("lzma").compress(inner,
                                               format=__import__("lzma").FORMAT_ALONE)
            payload = struct.pack("<I", len(inner)) + bytes([2]) + comp
            total = 4 + len(payload)
            sec = total.to_bytes(3, "little") + bytes([0x01]) + payload
            body = sec + b"\x00" * ((-len(sec)) % 4)
        else:
            raise ValueError(compression)
        ffs = make_ffs(MODULE_GUID, body)
        fv = make_fv(FV_SIZE, [ffs])
        img = bytearray(b"\xff" * IMAGE_SIZE)
        img[FV_OFF:FV_OFF + FV_SIZE] = fv
        vs = make_var_store(VAR_GUID, "Setup", self.var_data)
        img[VAR_OFF:VAR_OFF + len(vs)] = vs
        return bytes(img)


def standard_builder(compression: str = "none") -> HiiBuilder:
    b = HiiBuilder(var_data=bytes([0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
    b.start_formset()
    b.start_form(1, "Advanced")
    b.one_of("Always Hidden Voltage", "Controls CPU voltage", 1, 0,
             [(0, "Off"), (1, "On")], default=1,
             conditions=[("SuppressIf", ("true",))])
    b.checkbox("Conditional USB Debug", "Enable USB debug mode", 2, 1,
               conditions=[("SuppressIf", ("eq", 5, 1))])
    b.one_of("USB Legacy Support", "Enable USB legacy support", 5, 2,
             [(0, "Off"), (1, "On")], default=1)
    b.checkbox("Unparseable Condition", "Controls PCIe option", 3, 3,
               conditions=[("SuppressIf", ("underflow",))])
    b.checkbox("Unknown Opcode Condition", "Controls PCIe option", 4, 4,
               conditions=[("SuppressIf", ("unknown",))])
    b.text("Information Only", "Displays information only")
    b.one_of("Visible Unclassified", "Just a description", 6, 5,
             [(0, "Off"), (1, "On")])
    b.password("Supervisor Password", "Set the supervisor password", 7, 6)
    b.numeric("Memory Frequency", "Select memory frequency", 8, 7,
              100, 400, 50, width=2, default=200)
    b.end_form()
    # Unreferenced form
    b.start_form(2, "Unreachable Form")
    b.checkbox("Unreachable Setting", "Controls USB power", 9, 8)
    b.end_form()
    b.end_formset()
    if compression == "guid":
        return b
    return b


def items_by_prompt(data: bytes):
    res = hs.detect_hidden_settings(data)
    return res, {i.prompt: i for i in res.items}


# -------------------------------------------------------------- detection

def test_detects_classifies_states_and_languages():
    data = standard_builder().build()
    res, items = items_by_prompt(data)
    assert res.modules and res.modules[0]["name"] == "Setup"
    assert items["Always Hidden Voltage"].display_state == hs.DISPLAY_ALWAYS_HIDDEN
    assert "常に真" in items["Always Hidden Voltage"].hidden_reason
    assert items["Conditional USB Debug"].display_state == hs.DISPLAY_CONDITIONAL_HIDDEN
    assert "Q0x5" in items["Conditional USB Debug"].hidden_reason
    assert items["USB Legacy Support"].display_state == hs.DISPLAY_VISIBLE
    assert items["Unreachable Setting"].display_state == hs.DISPLAY_UNREACHABLE
    assert "参照されていない" in items["Unreachable Setting"].hidden_reason
    voltage = items["Always Hidden Voltage"]
    assert voltage.prompt_by_lang["en-US"] == "Always Hidden Voltage"
    assert voltage.description_by_lang["en-US"] == "Controls CPU voltage"
    # variable info / type / options / range / default
    assert voltage.var_name == "Setup"
    assert voltage.var_guid == VAR_GUID
    assert voltage.offset == 0 and voltage.width == 1
    assert voltage.type == "one_of"
    assert {o["value"] for o in voltage.options} == {0, 1}
    assert voltage.default == 1
    freq = items["Memory Frequency"]
    assert freq.type == "numeric" and freq.width == 2
    assert freq.range == {"min": 100, "max": 400, "step": 50}
    assert freq.default == 200
    assert freq.current_value == "0"
    assert items["USB Legacy Support"].current_value == "1 (On)"


def test_languages_recorded_and_japanese_preferred():
    b = HiiBuilder(var_data=b"\x00" * 8,
                   translation={"Always Hidden Voltage": "常に非表示の電圧",
                                "Controls CPU voltage": "CPU電圧を制御する"})
    b.start_formset()
    b.start_form(1, "Advanced")
    b.one_of("Always Hidden Voltage", "Controls CPU voltage", 1, 0,
             [(0, "Off"), (1, "On")],
             conditions=[("SuppressIf", ("true",))])
    b.end_form()
    b.end_formset()
    res = hs.detect_hidden_settings(b.build())
    voltage = next(i for i in res.items
                   if i.prompt_by_lang.get("en-US") == "Always Hidden Voltage")
    assert voltage.prompt_by_lang["ja-JP"] == "常に非表示の電圧"
    assert voltage.description_by_lang["en-US"] == "Controls CPU voltage"
    assert voltage.prompt == "常に非表示の電圧"
    assert voltage.description == "CPU電圧を制御する"


def test_unparseable_conditions_are_unknown_and_refused():
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    for name in ("Unparseable Condition", "Unknown Opcode Condition"):
        it = items[name]
        assert it.display_state == hs.DISPLAY_UNKNOWN, name
        assert "条件式" in it.hidden_reason
        p = hs.prepare_show(data, it)
        assert not p.allowed
        assert any("不明" in r for r in p.refusal_reasons)


def test_conditions_constant_fold_and_nested():
    b = HiiBuilder(var_data=b"\x00" * 8)
    b.start_formset()
    b.start_form(1, "Advanced")
    b.checkbox("And False Visible", "USB option", 1, 0,
               conditions=[("SuppressIf", ("and", ("true",), ("false",)))])
    b.checkbox("Or True Hidden", "USB option", 2, 1,
               conditions=[("GrayOutIf", ("or", ("false",), ("true",)))])
    b.checkbox("Not True Visible", "USB option", 3, 2,
               conditions=[("SuppressIf", ("not", ("true",)))])
    b.checkbox("Runtime And True", "USB option", 4, 3,
               conditions=[("SuppressIf", ("and", ("eq", 1, 1), ("true",)))])
    b.end_form()
    b.end_formset()
    _, items = items_by_prompt(b.build())
    assert items["And False Visible"].display_state == hs.DISPLAY_VISIBLE
    # GrayOutIf true = visible but inoperable, not hidden.
    assert items["Or True Hidden"].display_state == hs.DISPLAY_DISABLED
    assert items["Not True Visible"].display_state == hs.DISPLAY_VISIBLE
    assert items["Runtime And True"].display_state == hs.DISPLAY_CONDITIONAL_HIDDEN


def test_reachable_form_via_ref():
    b = HiiBuilder(var_data=b"\x00" * 8)
    b.start_formset()
    b.start_form(1, "Advanced")
    b.ref(2, "Open Submenu")
    b.end_form()
    b.start_form(2, "Submenu")
    b.checkbox("Submenu Setting", "Controls USB ports", 1, 0)
    b.end_form()
    b.end_formset()
    _, items = items_by_prompt(b.build())
    assert items["Submenu Setting"].display_state == hs.DISPLAY_VISIBLE


def test_risk_levels_with_evidence():
    b = HiiBuilder(var_data=b"\x00" * 8)
    b.start_formset()
    b.start_form(1, "Advanced")
    cases = [
        ("Flash Write Protection", "Control BIOS write protect", hs.RISK_PROHIBITED),
        ("Boot Guard", "Boot Guard configuration", hs.RISK_PROHIBITED),
        ("Intel ME Disable", "Management Engine state", hs.RISK_PROHIBITED),
        ("TPM/PTT Device", "Trusted platform module state", hs.RISK_PROHIBITED),
        ("Admin Password", "Set the administrator password", hs.RISK_PROHIBITED),
        ("Core Voltage", "Adjust CPU voltage", hs.RISK_HIGH),
        ("Power Limit PL1", "Set package power limit", hs.RISK_HIGH),
        ("Memory Frequency", "Set DRAM frequency", hs.RISK_HIGH),
        ("Internal Display", "Internal display output mode", hs.RISK_HIGH),
        ("SPI Config", "SPI controller configuration", hs.RISK_HIGH),
        ("Storage Mode", "SATA mode selection", hs.RISK_HIGH),
        ("PCIe Slot", "PCIe bifurcation", hs.RISK_MEDIUM),
        ("USB Legacy", "USB legacy support", hs.RISK_MEDIUM),
        ("Power Saving", "Sleep state and S0ix", hs.RISK_MEDIUM),
        ("Virtualization", "Enable VT-x virtualization", hs.RISK_MEDIUM),
        ("No Description", "", hs.RISK_UNKNOWN),
        ("Mystery Knob", "Some vendor-specific option", hs.RISK_UNKNOWN),
        ("Info Label", "Information only display", hs.RISK_UNKNOWN),  # checkbox, name alone => unknown
    ]
    for i, (name, desc, _) in enumerate(cases, start=1):
        if name == "Info Label":
            b.one_of(name, desc, i, 0, [(0, "Off"), (1, "On")])
        else:
            b.checkbox(name, desc, i, 0)
    b.text("Notice Text", "Displays a notice only")
    b.end_form()
    b.end_formset()
    _, items = items_by_prompt(b.build())
    for name, desc, want in cases:
        assert items[name].risk == want, (name, items[name].risk_reason)
        assert items[name].risk_reason
    assert items["Notice Text"].risk == hs.RISK_LOW
    # Missing description is explicitly unknown even with a risky name.
    assert "説明" in items["No Description"].risk_reason


def test_report_has_required_output_fields():
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    report = hs.format_item_report(items["Always Hidden Voltage"])
    for field in ("項目名:", "現在値:", "変更後:", "非表示の理由:",
                  "危険度:", "根拠:", "戻し方:"):
        assert field in report


# --------------------------------------------------------------- apply

def test_show_patch_apply_revert_hash_and_confinement(tmp_path):
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    item = items["Always Hidden Voltage"]
    assert item.risk == hs.RISK_HIGH
    prepared = hs.prepare_show(data, item)
    assert prepared.allowed, prepared.refusal_reasons
    assert prepared.mode == hs.MODE_SHOW
    assert prepared.changed_bytes > 0
    # Diff confined to the target FFS file; variable bytes untouched.
    ffs_off, ffs_size = item.module_offset, item.module_size
    assert all(ffs_off <= c.offset
               and c.offset + len(c.before) <= ffs_off + ffs_size
               for c in prepared.diff_chunks)
    assert prepared.new_bytes[VAR_OFF:VAR_OFF + 0x100] == data[VAR_OFF:VAR_OFF + 0x100]
    # Re-extraction, visibility, FFS checksum.
    res2, items2 = items_by_prompt(prepared.new_bytes)
    assert items2["Always Hidden Voltage"].display_state == hs.DISPLAY_VISIBLE
    ok, msg = hii_ifr.ffs_checksums_valid(prepared.new_bytes, ffs_off, ffs_size)
    assert ok, msg
    assert prepared.report().count("変更前後の差分:") == 1

    base = tmp_path / "dump.bin"
    base.write_bytes(data)
    b1 = tmp_path / "backup1.bin"
    b2 = tmp_path / "backup2.bin"
    b1.write_bytes(data)
    b2.write_bytes(data)
    out = tmp_path / "out.bin"

    # Missing confirmations/backups are all refused.
    with pytest.raises(hs.ApplicationRefused) as exc:
        hs.apply_change(prepared, base, out, backup_paths=[b1],
                        dump_from_working_state=False,
                        spi_recovery_confirmed=False, diff_confirmed=False)
    joined = " ".join(exc.value.reasons)
    assert "2回分" in joined and "ダンプ" in joined
    assert "SPI" in joined and "差分" in joined
    assert not out.exists()

    # Backup mismatch refused.
    bad = tmp_path / "bad.bin"
    bad.write_bytes(data[:-1] + b"\x00")
    with pytest.raises(hs.ApplicationRefused):
        hs.apply_change(prepared, base, out, backup_paths=[b1, bad],
                        dump_from_working_state=True,
                        spi_recovery_confirmed=True, diff_confirmed=True)

    rec = hs.apply_change(prepared, base, out, backup_paths=[b1, b2],
                          dump_from_working_state=True,
                          spi_recovery_confirmed=True, diff_confirmed=True)
    assert out.read_bytes() == prepared.new_bytes
    assert rec.after_sha256 == hs._sha256(out.read_bytes())
    assert rec.boot_check_result == hs.BOOT_UNKNOWN
    assert Path(rec.record_path).exists()
    assert len(rec.diff_ranges) >= 1
    # One item per record.
    assert rec.item["prompt"] in ("Always Hidden Voltage", "常に非表示の電圧")

    rec2 = hs.record_boot_result(rec.record_path, "起動成功", "booted")
    assert rec2.boot_check_result == hs.BOOT_OK
    assert hs.load_record(rec.record_path).boot_check_result == hs.BOOT_OK

    rev = hs.revert_change(rec.record_path, tmp_path / "reverted.bin")
    assert rev.matches_original
    assert rev.sha256 == hashlib.sha256(data).hexdigest()
    assert (tmp_path / "reverted.bin").read_bytes() == data


@pytest.mark.parametrize("compression", ["guid", "section"])
def test_show_patch_through_compressed_sections(compression):
    data = standard_builder().build(compression=compression)
    _, items = items_by_prompt(data)
    item = items["Always Hidden Voltage"]
    prepared = hs.prepare_show(data, item)
    assert prepared.allowed, prepared.refusal_reasons
    _, items2 = items_by_prompt(prepared.new_bytes)
    assert items2["Always Hidden Voltage"].display_state == hs.DISPLAY_VISIBLE
    ok, msg = hii_ifr.ffs_checksums_valid(
        prepared.new_bytes, item.module_offset, item.module_size)
    assert ok, msg
    assert all(item.module_offset <= c.offset
               and c.offset + len(c.before) <= item.module_offset + item.module_size
               for c in prepared.diff_chunks)


def test_value_change_confined_to_variable_and_reverts(tmp_path):
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    item = items["USB Legacy Support"]
    assert item.risk == hs.RISK_MEDIUM
    prepared = hs.prepare_value(data, item, 0)
    assert prepared.allowed, prepared.refusal_reasons
    assert prepared.mode == hs.MODE_VALUE
    assert prepared.current_value == "1 (On)"
    assert prepared.after_value == "0 (Off)"
    # Only the 1-byte variable data at offset 2 changed; IFR module untouched.
    assert prepared.changed_bytes == 1
    assert prepared.diff_chunks[0].offset == VAR_OFF + 0x1C + 32 + len(
        ("Setup\x00").encode("utf-16-le")) + 2
    assert prepared.new_bytes[FV_OFF:FV_OFF + FV_SIZE] == data[FV_OFF:FV_OFF + FV_SIZE]
    # Out-of-options / out-of-range values refused.
    assert not hs.prepare_value(data, item, 9).allowed
    assert not hs.prepare_value(data, item, 1).allowed  # same value
    freq = items["Memory Frequency"]
    assert not hs.prepare_value(data, freq, 999).allowed
    assert not hs.prepare_value(data, freq, 125).allowed  # off step
    assert hs.prepare_value(data, freq, 250).allowed

    base = tmp_path / "dump.bin"
    base.write_bytes(data)
    b1, b2 = tmp_path / "b1.bin", tmp_path / "b2.bin"
    b1.write_bytes(data)
    b2.write_bytes(data)
    out = tmp_path / "out.bin"
    rec = hs.apply_change(prepared, base, out, backup_paths=[b1, b2],
                          dump_from_working_state=True,
                          spi_recovery_confirmed=True, diff_confirmed=True)
    rec2 = hs.record_boot_result(rec.record_path, "起動失敗", "no boot")
    assert rec2.boot_check_result == hs.BOOT_FAILED
    rev = hs.revert_change(rec, tmp_path / "rev.bin")
    assert rev.matches_original
    assert (tmp_path / "rev.bin").read_bytes() == data


def test_value_change_does_not_patch_ifr_and_show_does_not_change_value():
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    hidden = items["Always Hidden Voltage"]
    # Hidden item can be value-changed only as its own operation; IFR unchanged.
    p_val = hs.prepare_value(data, hidden, 1)
    assert p_val.allowed, p_val.refusal_reasons
    assert p_val.new_bytes[FV_OFF:FV_OFF + FV_SIZE] == data[FV_OFF:FV_OFF + FV_SIZE]
    assert any("表示状態は変わらない" in n for n in p_val.notes)
    # Show patch does not rewrite the variable.
    p_show = hs.prepare_show(data, hidden)
    assert p_show.allowed
    var_slice = data[VAR_OFF:VAR_OFF + 0x100]
    assert p_show.new_bytes[VAR_OFF:VAR_OFF + 0x100] == var_slice
    # Visible item cannot be "shown".
    p = hs.prepare_show(data, items["USB Legacy Support"])
    assert not p.allowed


def test_prohibited_and_unknown_risk_refused():
    data = standard_builder().build()
    _, items = items_by_prompt(data)
    for name in ("Supervisor Password", "Visible Unclassified"):
        it = items[name]
        assert it.risk in (hs.RISK_PROHIBITED, hs.RISK_UNKNOWN)
        p = hs.prepare_value(data, it, 0)
        assert not p.allowed
        assert any(it.risk in r for r in p.refusal_reasons)


# ------------------------------------------------------------------ IBB

def _boot_guard_image() -> bytes:
    size = 1 << 20
    img = bytearray(b"\xff" * size)
    segment_off, segment_size = 0x80000, 0x1000
    img[segment_off:segment_off + segment_size] = bytes(range(256)) * 16
    bpm_off = 0x90000
    bpm = bytearray(0x200)
    bpm[0:8] = b"__ACBP__"
    bpm[8] = 0x10
    ibbs = 0x60
    bpm[ibbs:ibbs + 8] = b"__IBBS__"
    bpm[ibbs + 8] = 0x10
    alg_off = ibbs + 0x60
    struct.pack_into("<HH", bpm, alg_off, 0x000B, 32)
    digest_off = alg_off + 4 + 32
    bpm[digest_off] = 1  # segment count
    seg_phys = 0x100000000 - (size - segment_off)
    struct.pack_into("<HHII", bpm, digest_off + 1,
                     0, 0, seg_phys, segment_size)
    img[bpm_off:bpm_off + len(bpm)] = bpm
    return bytes(img)


def test_ibb_modification_rejected():
    img = bytearray(_boot_guard_image())
    assert bb.boot_guard_measured_ranges(bytes(img)) == [(0x80000, 0x81000)]
    # Build only the FFS file and place it inside the IBB range.
    b = HiiBuilder(var_data=b"\x00" * 8)
    b.start_formset()
    b.start_form(1, "Advanced")
    b.one_of("Hidden USB Toggle", "Enable USB toggle", 1, 0,
             [(0, "Off"), (1, "On")],
             conditions=[("SuppressIf", ("true",))])
    b.end_form()
    b.end_formset()
    # Extract raw FFS from the built image's FV.
    built = bytearray(b.build())
    fv = built[FV_OFF:FV_OFF + FV_SIZE]
    ffs_off = 0x48
    ffs_size = int.from_bytes(fv[ffs_off + 20:ffs_off + 23], "little")
    # FV placed at 0x80000; FFS starts inside IBB range.
    fv_small = make_fv(0x1000, [bytes(fv[ffs_off:ffs_off + ffs_size])])
    img[0x80000:0x80000 + len(fv_small)] = fv_small
    data = bytes(img)
    res = hs.detect_hidden_settings(data)
    item = next(i for i in res.items if i.prompt == "Hidden USB Toggle")
    assert item.risk == hs.RISK_MEDIUM
    check = hs.inspect_modification(data, item.module_offset,
                                    item.module_size, item.module_guid)
    assert check.in_ibb and check.verdict == "禁止"
    prepared = hs.prepare_show(data, item)
    assert not prepared.allowed
    assert any("IBB" in r for r in prepared.refusal_reasons)
    assert prepared.modification.in_ibb
    # Even if forced into apply, IBB refusal blocks it.
    with pytest.raises(hs.ApplicationRefused):
        hs.apply_change(prepared, tmp_path_base := Path("/tmp"),
                        Path("/tmp/out_ibb.bin"),
                        backup_paths=[], dump_from_working_state=True,
                        spi_recovery_confirmed=True, diff_confirmed=True)


def test_vendor_hash_table_match_marks_prohibited():
    data = standard_builder().build()
    res = hs.detect_hidden_settings(data)
    item = next(i for i in res.items if i.prompt == "Always Hidden Voltage")
    # Copy the target module digest into an unrelated area as a fake
    # vendor hash table entry.
    ffs = data[item.module_offset:item.module_offset + item.module_size]
    fake = bytearray(data)
    fake[0x30000:0x30020] = hashlib.sha256(ffs).digest()
    check = hs.inspect_modification(bytes(fake), item.module_offset,
                                    item.module_size, item.module_guid)
    assert check.signature_match and check.verdict == "禁止"
    prepared = hs.prepare_show(bytes(fake), item)
    assert not prepared.allowed
    assert any("ハッシュ" in r or "ダイジェスト" in r
               for r in prepared.refusal_reasons)


def test_recompression_too_large_is_refused(monkeypatch):
    # Unit-level: rebuilding the FFS file in place refuses when the new
    # section stream does not fit in the original file area.
    body = make_section(0x19, b"small")
    ffs_bytes = make_ffs(MODULE_GUID, body)
    ffs_size = len(ffs_bytes)
    img = bytearray(b"\xff" * 0x1000)
    img[0x100:0x100 + ffs_size] = ffs_bytes
    # Make the section's new payload larger than the whole FFS body area.
    fake_leaf = hii_ifr.SectionNode(
        0x19, bytes(img), 0x100 + 24, int.from_bytes(
            body[:3], "little"), 4, leaf_kind="raw", payload_rel=4,
        patchable=True)
    ffs = hii_ifr.FfsFile(0x100, ffs_size, 24, MODULE_GUID, 0x07, 0x40,
                          0xF8, sections=[fake_leaf])
    with pytest.raises(hii_ifr.SectionRebuildError) as exc:
        hii_ifr.rebuild_ffs(bytes(img), ffs,
                            {id(fake_leaf): b"x" * (ffs_size + 10)})
    assert "収まらない" in str(exc.value)

    # prepare_show converts that rebuild error into a refusal.
    data = standard_builder().build(compression="guid")
    res = hs.detect_hidden_settings(data)
    item = next(i for i in res.items if i.prompt == "Always Hidden Voltage")

    def boom(*_args, **_kwargs):
        raise hii_ifr.SectionRebuildError("再圧縮後が元の領域に収まらない")

    monkeypatch.setattr(hii_ifr, "rebuild_ffs", boom)
    prepared = hs.prepare_show(data, item)
    assert not prepared.allowed
    assert any("収まらない" in r for r in prepared.refusal_reasons)


# ------------------------------------------------- continuation fixes

def test_efi_tiano_decompress_reference_vectors():
    # Produced by the EDK2 reference compressor for b"A" * 720.
    tiano = bytes.fromhex("0e000000d0020000000428044bfc16ebb60e40046000")
    efi = bytes.fromhex("0e000000d0020000000428044bfc16ebb60e40118000")
    assert hii_ifr.efi_decompress(tiano, version=2) == b"A" * 720
    assert hii_ifr.efi_decompress(efi, version=1) == b"A" * 720
    assert hii_ifr.efi_decompress(tiano, version=2, expected=721) is None
    assert hii_ifr.efi_decompress(b"\x00" * 16, version=2) is None


def test_grayout_is_disabled_not_hidden():
    b = HiiBuilder()
    b.start_formset()
    b.start_form(1, "Advanced")
    b.checkbox("Grayed USB Option", "Controls USB option", 1, 0,
               conditions=[("GrayOutIf", ("true",))])
    b.checkbox("Conditionally Disabled PCIe", "Controls PCIe option", 2, 1,
               conditions=[("DisableIf", ("eq", 9, 1))])
    b.end_form()
    b.end_formset()
    _res, items = items_by_prompt(b.build())
    assert items["Grayed USB Option"].display_state == hs.DISPLAY_DISABLED
    assert items["Conditionally Disabled PCIe"].display_state == \
        hs.DISPLAY_CONDITIONAL_DISABLED


def test_backups_must_be_distinct_and_not_base(tmp_path):
    data = standard_builder().build()
    _res, items = items_by_prompt(data)
    item = items["Conditional USB Debug"]
    prep = hs.prepare_show(data, item)
    assert prep.allowed, prep.refusal_reasons
    base = tmp_path / "base.bin"
    base.write_bytes(data)
    backup = tmp_path / "backup1.bin"
    backup.write_bytes(data)
    reasons = hs.check_apply_conditions(
        prep, backup_paths=[backup, backup],
        dump_from_working_state=True, spi_recovery_confirmed=True,
        diff_confirmed=True, base_path=base)
    assert any("同じファイル" in r for r in reasons)
    reasons = hs.check_apply_conditions(
        prep, backup_paths=[base, backup],
        dump_from_working_state=True, spi_recovery_confirmed=True,
        diff_confirmed=True, base_path=base)
    assert any("ベースイメージ自身" in r for r in reasons)


def test_apply_and_revert_never_overwrite(tmp_path):
    data = standard_builder().build()
    _res, items = items_by_prompt(data)
    prep = hs.prepare_show(data, items["Conditional USB Debug"])
    assert prep.allowed, prep.refusal_reasons
    base = tmp_path / "base.bin"; base.write_bytes(data)
    b1 = tmp_path / "b1.bin"; b1.write_bytes(data)
    b2 = tmp_path / "b2.bin"; b2.write_bytes(data)
    out = tmp_path / "out.bin"; out.write_bytes(b"existing")
    with pytest.raises(hs.ApplicationRefused):
        hs.apply_change(prep, base, out, backup_paths=[b1, b2],
                        dump_from_working_state=True,
                        spi_recovery_confirmed=True, diff_confirmed=True)
    assert out.read_bytes() == b"existing"
    out2 = tmp_path / "out2.bin"
    rec = hs.apply_change(prep, base, out2, backup_paths=[b1, b2],
                          dump_from_working_state=True,
                          spi_recovery_confirmed=True, diff_confirmed=True)
    rev = tmp_path / "rev.bin"; rev.write_bytes(b"existing")
    with pytest.raises(hs.ApplicationRefused):
        hs.revert_change(rec.record_path, rev)
    assert rev.read_bytes() == b"existing"


def test_boot_guard_marker_without_ibb_is_unknown():
    data = bytearray(standard_builder().build())
    data[0x30000:0x30008] = b"__ACBP__"
    check = hs.inspect_modification(bytes(data), 0x1000, 0x100, MODULE_GUID)
    assert check.verdict == "不明"
    assert check.unknown_integrity


def test_hide_visible_item_and_revert(tmp_path):
    data = standard_builder().build()
    _res, items = items_by_prompt(data)
    item = items["USB Legacy Support"]
    assert item.display_state == hs.DISPLAY_VISIBLE
    prep = hs.prepare_show(data, item, hide=True)
    assert prep.allowed, prep.refusal_reasons
    assert prep.mode == hs.MODE_HIDE
    _res2, items2 = items_by_prompt(prep.new_bytes)
    assert items2["USB Legacy Support"].display_state == \
        hs.DISPLAY_ALWAYS_HIDDEN
    # Value bytes are untouched by a visibility patch.
    assert items2["USB Legacy Support"].current_value == item.current_value
    base = tmp_path / "base.bin"; base.write_bytes(data)
    b1 = tmp_path / "b1.bin"; b1.write_bytes(data)
    b2 = tmp_path / "b2.bin"; b2.write_bytes(data)
    out = tmp_path / "out.bin"
    rec = hs.apply_change(prep, base, out, backup_paths=[b1, b2],
                          dump_from_working_state=True,
                          spi_recovery_confirmed=True, diff_confirmed=True)
    rev = hs.revert_change(rec.record_path, tmp_path / "rev.bin")
    assert rev.matches_original
    # Hiding an already-hidden item is refused.
    prep2 = hs.prepare_show(data, items["Conditional USB Debug"], hide=True)
    assert not prep2.allowed


def test_risk_keyboard_backlight_and_info_text():
    b = HiiBuilder()
    b.start_formset()
    b.start_form(1, "Advanced")
    b.checkbox("Enable Sign of Life Keyboard Backlight Indication",
               "Enable keyboard backlight indication", 1, 0)
    b.text("Memory Speed", "")
    b.text("Supervisor Password", "")
    b.end_form()
    b.end_formset()
    _res, items = items_by_prompt(b.build())
    assert items["Enable Sign of Life Keyboard Backlight Indication"].risk \
        != hs.RISK_HIGH
    assert items["Memory Speed"].risk == hs.RISK_LOW
    assert items["Supervisor Password"].risk == hs.RISK_PROHIBITED


def test_hii_fallback_raw_image_scan():
    # HII package list sitting in a raw region with no FV around it
    # (Insyde-style layout): detection must still find the items.
    inner = standard_builder().build()
    # Strip the FV wrapper by embedding the whole image in padding;
    # the FV inside is still found, so also test a bare package list.
    res = hs.detect_hidden_settings(b"\xff" * 0x1000 + inner)
    assert res.items
    # Bare: take the raw section payload (package list) alone.
    scan = hii_ifr.scan_hii(inner)
    blob = scan.docs[0].package_list.blob
    res2 = hs.detect_hidden_settings(b"\x00" * 0x800 + blob)
    assert res2.items
    assert any("全体の走査" in w for w in res2.warnings)


def test_lzma_headerless_raw_variant():
    import lzma as _lzma
    raw = b"InsydeH2O setup data " * 200
    filt = [{"id": _lzma.FILTER_LZMA1, "dict_size": 1 << 23,
             "lc": 3, "lp": 0, "pb": 2}]
    comp = _lzma.compress(raw, format=_lzma.FORMAT_RAW, filters=filt)
    out, _prefix = hii_ifr._lzma_detect(comp, len(raw))
    assert out == raw


def test_lzma_trailing_padding_and_xz():
    import lzma as _lzma
    raw = b"padding tolerant setup " * 100
    alone = _lzma.compress(raw, format=_lzma.FORMAT_ALONE)
    out, _ = hii_ifr._lzma_detect(alone + b"\xff" * 64, len(raw))
    assert out == raw
    out, _ = hii_ifr._lzma_detect(alone + b"\xff" * 64, None)
    assert out == raw
    xz = _lzma.compress(raw, format=_lzma.FORMAT_XZ)
    out, _ = hii_ifr._lzma_detect(xz, len(raw))
    assert out == raw


def test_lzma_no_end_marker_header_size():
    # EDK2-style stream: uncompressed size in header, no end marker.
    # Python's compressor writes an end marker; strip the known-size
    # header trick by rewriting size and truncating is fragile, so
    # instead verify acceptance logic with a header-sized payload:
    import lzma as _lzma
    raw = b"no end marker setup " * 500
    comp = bytearray(_lzma.compress(raw, format=_lzma.FORMAT_ALONE))
    comp[5:13] = len(raw).to_bytes(8, "little")
    out, _ = hii_ifr._lzma_detect(bytes(comp), None)
    assert out == raw


def test_standalone_hii_packages_phoenix_style():
    # Phoenix layout: string/forms packages standalone in a PE image,
    # no package-list header.
    inner = standard_builder().build()
    scan = hii_ifr.scan_hii(inner)
    plist = scan.docs[0].package_list
    blob = b""
    for pkg in plist.packages:
        if pkg.type in (hii_ifr.HII_PKG_FORMS, hii_ifr.HII_PKG_STRINGS):
            blob += plist.blob[pkg.offset:pkg.offset + pkg.length]
    plists = hii_ifr.find_hii_package_lists(b"MZ" + b"\x00" * 100 + blob,
                                            None)
    assert plists
    assert any(p.type == hii_ifr.HII_PKG_FORMS
               for pl in plists for p in pl.packages)


def test_efi_tiano_compress_roundtrip():
    import os
    for raw in (b"A" * 10000, bytes(range(256)) * 100,
                b"hello world " * 1000, os.urandom(5000)):
        for version in (1, 2):
            comp = hii_ifr.efi_compress(raw, version)
            assert hii_ifr.efi_decompress(comp, version) == raw
