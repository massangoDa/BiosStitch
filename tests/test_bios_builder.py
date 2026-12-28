"""Synthetic-image tests: no real BIOS dump needed."""
import hashlib
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402

SIZE = 8 << 20  # 8 MiB chip
# Descriptor 0x0, GbE 0x1000, ME 0x10000..0x400000, BIOS 0x400000..0x800000
REGIONS = [(0, 0x0, 0x1000), (3, 0x1000, 0x2000),
           (2, 0x10000, 0x3F0000), (1, 0x400000, 0x400000)]


def make_image(bios_fill: int, serial: bytes, key: bytes) -> bytes:
    img = bytearray(b"\xff" * SIZE)
    # Flash descriptor
    img[0x10:0x14] = bb.IFD_SIGNATURE
    struct.pack_into("<I", img, 0x14, 0x40 << 12)  # FRBA=0x40 (<<4 => 0x400)? set below
    # FLMAP0: FRBA field is bits16-23, address = FRBA<<4. Want table at 0x40 => FRBA=4
    struct.pack_into("<I", img, 0x14, 4 << 16)
    for idx, base, size in REGIONS:
        flreg = (base >> 12) | (((base + size - 1) >> 12) << 16)
        struct.pack_into("<I", img, 0x40 + idx * 4, flreg)
    for idx in range(16):
        if idx not in {r[0] for r in REGIONS}:
            struct.pack_into("<I", img, 0x40 + idx * 4, 0x00007FFF)
    # GbE MAC
    img[0x1000:0x1006] = bytes.fromhex("aabbccddeeff")
    img[0x2000:0x2006] = bytes.fromhex("aabbccddeeff")
    # ME filler (configured-looking, board-unique-ish)
    img[0x10000:0x11000] = b"$FPT" + bytes([0x11]) * 0xFFC
    # BIOS region: per-block-varying filler (unique 4KiB blocks, like real
    # code) + one NVRAM FV holding serial/key
    bios = bytearray(0x400000)
    for i in range(0x400000 // 0x1000):
        block = hashlib.sha256(bytes([bios_fill]) + i.to_bytes(4, "little")).digest()
        bios[i * 0x1000:(i + 1) * 0x1000] = block * 128
    fv_off = 0x300000  # within BIOS region
    fv_size = 0x10000
    guid = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
    bios[fv_off + 16:fv_off + 32] = guid.bytes_le
    struct.pack_into("<Q", bios, fv_off + 32, fv_size)
    bios[fv_off + 40:fv_off + 44] = b"_FVH"
    struct.pack_into("<H", bios, fv_off + 48, 0x48)
    body = b"Service Tag: " + serial + b"\x00 Windows " + key + b"\x00"
    bios[fv_off + 0x100:fv_off + 0x100 + len(body)] = body
    # MSDM table elsewhere in BIOS region, valid checksum
    msdm = bytearray(56)
    msdm[0:4] = b"MSDM"
    struct.pack_into("<I", msdm, 4, 56)
    msdm[36:36 + len(key)] = key[:20]
    msdm[8] = (-sum(msdm)) % 256
    bios[0x200000:0x200000 + 56] = msdm
    img[0x400000:0x800000] = bios
    return bytes(img)


DUMP = make_image(0xAA, b"ABC1234", b"VWXYZ-12345-ABCDE-67890-FGHIJ")
OFFICIAL_BIOS = make_image(0xBB, b"To Be Filled By O.E.M.",
                           b"XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")[0x400000:]


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_parse_ifd():
    regions = {r.name: r for r in bb.parse_ifd(DUMP)}
    assert regions["BIOS"].base == 0x400000 and regions["BIOS"].size == 0x400000
    assert regions["ME/CSME"].base == 0x10000
    assert regions["GbE"].size == 0x2000


def test_bios_region_only_classification_and_protection(tmp_path):
    dump = write(tmp_path, "dump.bin", DUMP)
    off = write(tmp_path, "official_bios.bin", OFFICIAL_BIOS)
    a = bb.analyze(dump, off)
    assert a.classification.startswith("BIOS regionのみ")
    assert a.synthesizable
    bios_seg = next(s for s in a.segments if s.name == "BIOS")
    assert bios_seg.replace and bios_seg.diff_ratio > 0.9
    me_seg = next(s for s in a.segments if s.name == "ME/CSME")
    assert not me_seg.replace and me_seg.official_offset is None
    kinds = [p.kind for p in a.protected]
    assert any("MSDM" in k for k in kinds)
    assert any("MAC" in k for k in kinds)
    # The raw key must never appear in a preview.
    assert all("VWXYZ" not in p.preview for p in a.protected)

    out = tmp_path / "repaired.bin"
    built = bb.synthesize(a, out)
    data = out.read_bytes()
    assert len(data) == SIZE
    assert built.sha256 == bb.sha256(data)
    # BIOS code replaced, identity FV + MSDM + ME + GbE kept from dump.
    assert data[0x400000] == OFFICIAL_BIOS[0] != DUMP[0x400000]
    assert b"ABC1234" in data
    assert b"To Be Filled" not in data
    assert data[0x1000:0x1006] == bytes.fromhex("aabbccddeeff")
    assert data[0x10000:0x11000] == DUMP[0x10000:0x11000]
    assert Path(str(out) + ".sha256").exists()
    assert Path(str(out) + ".report.json").exists()


def test_full_image(tmp_path):
    dump = write(tmp_path, "dump.bin", DUMP)
    off = write(tmp_path, "official_full.bin",
                make_image(0xBB, b"ZZZ9999", b"QQQQQ-11111-WWWWW-22222-EEEEE"))
    a = bb.analyze(dump, off)
    assert a.classification == "フルSPIイメージ"
    # Descriptor/ME/GbE default to keep even in a full image.
    for name in ("Descriptor", "ME/CSME", "GbE"):
        seg = next(s for s in a.segments if s.name == name)
        assert not seg.replace, name
    out = tmp_path / "out.bin"
    bb.synthesize(a, out)
    data = out.read_bytes()
    assert b"ABC1234" in data and b"ZZZ9999" not in data


def test_partial_slice_block_matched(tmp_path):
    # Official = a 512KiB slice of the BIOS region with a small change.
    start = 0x500000
    slice_data = bytearray(DUMP[start:start + 0x80000])
    slice_data[0x1000:0x2000] = b"\x42" * 0x1000
    dump = write(tmp_path, "dump.bin", DUMP)
    off = write(tmp_path, "slice.bin", bytes(slice_data))
    a = bb.analyze(dump, off)
    assert "差分スライス" in a.classification
    seg = a.segments[0]
    assert seg.dump_offset == start
    out = tmp_path / "out.bin"
    bb.synthesize(a, out)
    assert out.read_bytes()[start + 0x1000] == 0x42


def test_unknown_refuses_synthesis(tmp_path):
    dump = write(tmp_path, "dump.bin", DUMP)
    off = write(tmp_path, "mystery.bin", b"\x01\x02\x03" * 100000)
    a = bb.analyze(dump, off)
    assert not a.synthesizable
    try:
        bb.synthesize(a, tmp_path / "out.bin")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown placement must refuse synthesis")


def test_container_needs_extraction(tmp_path):
    dump = write(tmp_path, "dump.bin", DUMP)
    off = write(tmp_path, "update.exe", b"MZ" + b"\x00" * 100000)
    a = bb.analyze(dump, off)
    assert "展開が必要" in a.classification
    assert not a.synthesizable


def test_preview_matches_synthesize(tmp_path):
    # The GUI before/after preview must be the exact bytes synthesize
    # saves, not an estimate.
    dump = write(tmp_path, "dump.bin", DUMP)
    official = write(tmp_path, "official.bin", OFFICIAL_BIOS)
    a = bb.analyze(dump, official)
    for seg in a.segments:
        seg.replace = seg.recommendation.startswith("置き換え") or \
            "置き換え候補" in seg.recommendation
    preview, _checks = bb.build_output_bytes(a)
    out = tmp_path / "out.bin"
    built = bb.synthesize(a, out)
    assert preview == out.read_bytes()
    assert bb.sha256(preview) == built.sha256
    ranges = bb.changed_ranges(DUMP, preview)
    assert ranges and all(0 <= s < e <= len(DUMP) for s, e in ranges)
    # Protected identity bytes survive in the preview too.
    assert b"ABC1234" in preview


def test_destroyed_descriptor_regions_recovered_for_synthesis(tmp_path):
    broken = bytearray(DUMP)
    broken[0x10:0x14] = b"\xde\xad\xbe\xef"
    dump = write(tmp_path, "03_descriptor.bin", bytes(broken))
    official = write(tmp_path, "official_full.bin",
                     make_image(0xBB, b"XYZ9876",
                                b"XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"))
    a = bb.analyze(dump, official)
    assert a.classification == "フルSPIイメージ" and a.synthesizable
    desc = next(s for s in a.segments if s.name == "Descriptor")
    assert "署名が壊れている" in desc.recommendation
    desc.replace = True
    preview, _ = bb.build_output_bytes(a)
    assert preview[0x10:0x14] == bb.IFD_SIGNATURE
