"""Far-right inspector: content analysis for one address."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402
import content_inspector as ci  # noqa: E402
from test_bios_builder import DUMP, OFFICIAL_BIOS  # noqa: E402


def test_describe_descriptor_address():
    lines = ci.describe_address(DUMP, 0x10)
    text = "\n".join(lines)
    assert "Descriptor" in text
    assert "Flash Descriptor署名" in text


def test_describe_fv_and_diff_and_redaction():
    # NVRAM-ish FV in the synthetic dump holds a serial and a key.
    fv_off = 0x400000 + 0x300000
    after = bytearray(DUMP)
    after[fv_off + 0x100] ^= 0xFF
    lines = ci.describe_address(
        DUMP, fv_off + 0x100, after=bytes(after),
        window=(fv_off, fv_off + 0x1000))
    text = "\n".join(lines)
    assert "FV:" in text
    assert "差分:" in text and "1バイト変化" in text
    assert "置換前 → 置換後" in text
    assert "変化バイト:" in text
    # The raw serial/key must never reach the screen.
    assert "ABC1234" not in text
    assert "BCDFG-HJKMP" not in text


def test_redact_key_and_serial():
    assert "VWXYP" not in ci.redact("key VWXYP-QRTVW-XY234-6789B-CDFGH end")
    assert "ABC1234" not in ci.redact("Service Tag: ABC1234")


def test_protected_range_strings_are_masked():
    from test_bios_builder import DUMP
    fv_off = 0x400000 + 0x300000
    protected = [bb.ProtectedRange(
        "個体情報", fv_off + 0x100, 48, "高", "**")]
    lines = ci.describe_address(
        DUMP, fv_off + 0x100, protected=protected,
        window=(fv_off, fv_off + 0x1000))
    text = "\n".join(lines)
    assert "ABC1234" not in text
    assert "保護範囲" in text
