"""Feature prediction from real before/after preview bytes."""
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402
import change_predictor as cp  # noqa: E402
import content_inspector as ci  # noqa: E402

FV_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
IMG_SIZE = 0x10000
FV_OFF = 0x1000
FV_SIZE = 0xF000

SETUP_GUID = "11111111-1111-4111-8111-111111111111"
ADDED_GUID = "22222222-2222-4222-8222-222222222222"
REMOVED_GUID = "33333333-3333-4333-8333-333333333333"
UCODE_GUID = "44444444-4444-4444-8444-444444444444"
ACPI_GUID = "55555555-5555-4555-8555-555555555555"


def _pad(blob: bytes, align: int) -> bytes:
    return blob + b"\x00" * ((-len(blob)) % align)


def make_section(stype: int, body: bytes) -> bytes:
    size = 4 + len(body)
    return _pad(size.to_bytes(3, "little") + bytes([stype]) + body, 4)


def ui_section(name: str) -> bytes:
    return make_section(0x15, name.encode("utf-16le") + b"\x00\x00")


def version_section(version: str, build: int = 1) -> bytes:
    return make_section(
        0x14, struct.pack("<H", build)
        + version.encode("utf-16le") + b"\x00\x00")


def make_ffs(guid: str, ftype: int, body: bytes) -> bytes:
    size = 24 + len(body)
    hdr = bytearray(24)
    hdr[:16] = uuid.UUID(guid).bytes_le
    hdr[16] = 0xAA
    hdr[18] = ftype
    hdr[19] = 0x00
    hdr[20:23] = size.to_bytes(3, "little")
    hdr[23] = 0x07
    return _pad(bytes(hdr) + body, 8)


def make_image(files: list[bytes]) -> bytes:
    fv = bytearray(b"\xff" * FV_SIZE)
    fv[16:32] = uuid.UUID(FV_GUID).bytes_le
    struct.pack_into("<Q", fv, 32, FV_SIZE)
    fv[40:44] = b"_FVH"
    struct.pack_into("<H", fv, 48, 0x48)
    pos = 0x48
    for f in files:
        fv[pos:pos + len(f)] = f
        pos += len(f)
    img = bytearray(b"\xff" * IMG_SIZE)
    img[FV_OFF:FV_OFF + FV_SIZE] = fv
    return bytes(img)


def make_microcode(sig: int, rev: int, date_bcd: int,
                   payload_len: int = 64) -> bytes:
    total = 48 + payload_len
    blob = bytearray(total)
    struct.pack_into("<9I", blob, 0,
                     1, rev, date_bcd, sig, 0, 1, 0, payload_len, total)
    for i in range(48, total):
        blob[i] = (i * 37 + 11) & 0xFF
    total_sum = sum(w[0] for w in struct.iter_unpack("<I", blob))
    struct.pack_into("<I", blob, 16, (-total_sum) & 0xFFFFFFFF)
    return bytes(blob)


def make_acpi(sig: bytes, rev: int, body: bytes = b"\x00" * 16) -> bytes:
    length = 36 + len(body)
    table = bytearray(length)
    table[0:4] = sig
    struct.pack_into("<I", table, 4, length)
    table[8] = rev
    table[10:16] = b"TEST  "
    table[16:24] = b"TESTTBL "
    struct.pack_into("<I", table, 24, 1)
    table[28:32] = b"TEST"
    struct.pack_into("<I", table, 32, 1)
    table[36:] = body
    table[9] = (-sum(table)) & 0xFF
    return bytes(table)


def setup_file(version: str, payload: bytes) -> bytes:
    return make_ffs(SETUP_GUID, 0x07,
                    ui_section("Setup") + version_section(version)
                    + make_section(0x19, payload))


def added_file() -> bytes:
    return make_ffs(
        ADDED_GUID, 0x07,
        ui_section("Thunderbolt Controller") + version_section("1.0")
        + make_section(0x19,
                       b"Thunderbolt Configuration\x00Hot Plug\x00"))


def removed_file() -> bytes:
    return make_ffs(
        REMOVED_GUID, 0x06,
        ui_section("Legacy Serial") + version_section("1.0")
        + make_section(0x19, b"Legacy Serial Port\x00COM1\x00"))


def ucode_file(rev: int, date_bcd: int) -> bytes:
    return make_ffs(UCODE_GUID, 0x01,
                    make_microcode(0x000906EA, rev, date_bcd))


def acpi_file(rev: int) -> bytes:
    return make_ffs(ACPI_GUID, 0x01, make_acpi(b"FACP", rev))


SECRET = b"Service Tag: ABC1234"


def build_pair():
    before_payload = b"Boot Settings\x00Old Feature\x00"
    after_payload = (
        b"NVMe Settings\x00Thunderbolt Mode\x00" + SECRET
        + b"\x00Legacy Serial Port\x00")
    before = make_image([
        setup_file("1.0", before_payload),
        removed_file(),
        ucode_file(0xF0, 0x20210808),
        acpi_file(4),
    ])
    after = make_image([
        setup_file("2.0", after_payload),
        added_file(),
        ucode_file(0x100, 0x20220203),
        acpi_file(5),
    ])
    return before, after


def test_predict_changes_facts_and_estimates():
    before, after = build_pair()
    res = cp.predict_changes(before, after)
    assert res.changed_bytes > 0
    facts = "\n".join(f"[{i.category}] {i.text}"
                      for i in res.insights if i.level == "確実")
    ests = "\n".join(f"[{i.category}] {i.text}"
                     for i in res.insights if i.level == "推定")
    # Deterministic structural facts from the bytes.
    assert "CPUID 0x000906ea" in facts
    assert "rev 0xf0 → 0x100" in facts
    assert "2021-08-08 → 2022-02-03" in facts
    assert "FACP" in facts and "rev 4 → 5" in facts
    assert "モジュール追加" in facts and "Thunderbolt Controller" in facts
    assert "モジュール更新" in facts and "Setup" in facts
    assert "版 1.0 → 2.0" in facts
    assert "モジュール削除" in facts and "Legacy Serial" in facts
    # Function-level guesses carry evidence and stay labelled 推定.
    assert "NVMe" in ests
    assert "Thunderbolt" in ests
    assert "設定項目/UI文字列" in ests
    text = "\n".join(cp.format_predictions(res))
    assert "【機能予測（実バイト差分からの推定）】" in text
    assert "確実な変化" in text and "推定される機能変化" in text
    assert "断定ではない" in text
    # Secrets never reach the screen.
    assert "ABC1234" not in text


def test_predict_changes_identical_and_different_size():
    before, _after = build_pair()
    res = cp.predict_changes(before, before)
    assert res.identical
    lines = cp.format_predictions(res)
    assert "変化するバイトが無い" in "\n".join(lines)
    res2 = cp.predict_changes(before, before[:-2])
    assert any("サイズが異なる" in n for n in res2.notes)


def test_explain_window_string_and_version_changes():
    before, after = build_pair()
    pos = after.find(b"NVMe Settings")
    assert pos > 0
    lines = cp.explain_window(before, after, pos - 64, pos + 160, pos)
    text = "\n".join(lines)
    assert "FFSモジュール" in text and "Setup" in text
    assert "版数が変化: 1.0 → 2.0" in text
    assert "文字列変化" in text
    assert "Boot Settings" in text and "NVMe Settings" in text
    # Secret string in a changed window is redacted.
    secret_pos = after.find(SECRET)
    lines2 = cp.explain_window(before, after, secret_pos - 32,
                               secret_pos + len(SECRET) + 32, secret_pos)
    text2 = "\n".join(lines2)
    assert "ABC1234" not in text2


def test_explain_window_microcode_and_acpi():
    before, after = build_pair()
    mc = next(m for m in cp.find_microcodes(after) if m.sig == 0x000906EA)
    lines = cp.explain_window(before, after, mc.offset, mc.offset + mc.size,
                              mc.offset + 4)
    text = "\n".join(lines)
    assert "マイクロコード更新" in text
    assert "CPUID 0x000906ea" in text
    assert "rev 0xf0 → 0x100" in text

    tab = next(t for t in cp.find_acpi_tables(after) if t.sig == "FACP")
    lines = cp.explain_window(before, after, tab.offset,
                              tab.offset + tab.length, tab.offset + 8)
    text = "\n".join(lines)
    assert "ACPIテーブル更新" in text and "FACP rev 4 → 5" in text


def test_explain_window_section_header_and_padding():
    body_old = make_section(0x19, b"12345678")
    body_new = make_section(0x18, b"12345678")
    before = make_image([make_ffs(SETUP_GUID, 0x07, body_old)])
    after = make_image([make_ffs(SETUP_GUID, 0x07, body_new)])
    focus = FV_OFF + 0x48 + 24 + 3  # section type byte
    lines = cp.explain_window(before, after, focus - 16, focus + 16, focus)
    text = "\n".join(lines)
    assert "セクション" in text
    assert "RAW" in text and "Freeform GUID" in text

    # Change outside any FV: explained as non-FV bytes, not guessed.
    before2 = bytearray(before)
    after2 = bytearray(after)
    before2[0x40] = 0x11
    after2[0x40] = 0x22
    lines2 = cp.explain_window(bytes(before2), bytes(after2),
                               0x30, 0x50, 0x40)
    text2 = "\n".join(lines2)
    assert "FV" in text2


def test_predict_changes_hides_strings_in_protected_range():
    before, _after = build_pair()
    # Unlabeled value placed inside a small protected range in the after
    # image must never be echoed as an added string.
    payload = (b"NVMe Settings\x00UNLABELED99\x00"
               b"Thunderbolt Mode\x00")
    after = make_image([
        setup_file("2.0", payload),
        added_file(),
        ucode_file(0x100, 0x20220203),
        acpi_file(5),
    ])
    pos = after.find(b"UNLABELED99")
    assert pos > 0
    protected = [bb.ProtectedRange(
        "個体情報", pos, len(b"UNLABELED99"), "高", "**")]
    res = cp.predict_changes(before, after, protected=protected)
    text = "\n".join(cp.format_predictions(res))
    assert "UNLABELED99" not in text


def test_describe_address_includes_meaning():
    before, after = build_pair()
    pos = after.find(b"NVMe Settings")
    lines = ci.describe_address(
        before, pos, after=after, window=(pos - 64, pos + 160))
    text = "\n".join(lines)
    assert "変化の意味（推定）" in text
    assert "文字列変化" in text
    assert "Boot Settings" in text and "NVMe Settings" in text
