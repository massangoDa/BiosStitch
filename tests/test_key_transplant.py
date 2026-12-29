"""License/identity key detection and transplant tests (full-bin official)."""
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
import bios_builder as bb
import test_bios_builder as tbb

FV_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
NS_DMI = bytes.fromhex("55570ec26911564ca48a9824ab43")
KEY = b"VWXYP-QRTVW-XY234-6789B-CDFGH"


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(bytes(data))
    return p


# ------------------------------------------------------------- containers

def lenv_block(generation, entries, key=0x43):
    body = bytearray()
    for etype, payload in entries:
        body += NS_DMI
        body += struct.pack("<H", etype)
        body += struct.pack("<I", len(payload))
        body += bytes([1, 0]) + struct.pack("<H", 0)
        body += payload
    body += b"\x00" * (0x1000 - 0x10 - len(body))
    enc = bytes(b ^ key for b in body)
    checksum = sum(enc) & 0xFFFF
    return struct.pack("<4sIIBBH", b"LENV", generation, len(entries),
                       1, key, checksum) + enc


def lenv_store(serial=b"PF27SLDS", key=KEY):
    ldbg = b"LDBG" + struct.pack("<I", 0x40) + b"\x00" * 0x18
    ldbg += b"\x00" * (0x2000 - len(ldbg))
    entries = [(0x0400, serial), (0x0001, key)]
    return ldbg + lenv_block(31, entries) + lenv_block(30, entries)


def evsa_entry(etype, body):
    hsize = 4 + len(body)
    raw = bytearray(b"\x00" * hsize)
    raw[0] = etype
    struct.pack_into("<H", raw, 2, hsize)
    raw[4:] = body
    raw[1] = (-sum(raw[2:hsize])) & 0xFF
    return bytes(raw)


def evsa_store():
    guid = uuid.UUID("11111111-2222-3333-4444-555555555555")
    entries = evsa_entry(0xED, struct.pack("<H", 0) + guid.bytes_le)
    store_size = 0x14 + len(entries)
    store = bytearray(0x14)
    store[0] = 0xEC
    struct.pack_into("<H", store, 2, 0x14)
    store[4:8] = b"EVSA"
    struct.pack_into("<I", store, 8, 1)
    struct.pack_into("<I", store, 12, store_size)
    store[1] = (-sum(store[2:0x14])) & 0xFF
    return bytes(store) + entries


def insyde_dmi_store(serial=b"ABC1234"):
    buf = bytearray(b"\xff" * 0x1000)
    buf[0:4] = b"$DMI"
    p = 4
    for stype, foff, value in ((1, 0x07, serial),):
        size = 5 + len(value)
        buf[p] = stype
        buf[p + 1] = foff
        buf[p + 2] = 0xFF
        struct.pack_into("<H", buf, p + 3, size)
        buf[p + 5:p + 5 + len(value)] = value
        p += size
    buf[p] = 0xFF
    return bytes(buf)


def slic_table():
    tbl = bytearray(56)
    tbl[0:4] = b"SLIC"
    struct.pack_into("<I", tbl, 4, len(tbl))
    tbl[8] = 1
    tbl[10:16] = b"LENOVO"
    tbl[16:24] = b"SLIC    "
    tbl[9] = (-sum(tbl)) & 0xFF
    return bytes(tbl)


def make_ffs_file(guid, ftype, body):
    size = 24 + len(body)
    hdr = bytearray(24)
    hdr[:16] = uuid.UUID(guid).bytes_le
    hdr[18] = ftype
    hdr[20:23] = size.to_bytes(3, "little")
    hdr[23] = 0xF8
    blob = bytes(hdr) + body
    return blob + b"\x00" * ((-len(blob)) % 8)


def make_fv(offset, size, files):
    fv = bytearray(b"\xff" * size)
    fv[16:32] = uuid.UUID(FV_GUID).bytes_le
    struct.pack_into("<Q", fv, 32, size)
    fv[40:44] = b"_FVH"
    struct.pack_into("<H", fv, 48, 0x48)
    pos = 0x48
    for f in files:
        fv[pos:pos + len(f)] = f
        pos += len(f)
    return offset, bytes(fv)


def seal_gbe(img, mac):
    img = bytearray(img)
    img[0x1000:0x1006] = mac
    img[0x2000:0x2006] = mac
    struct.pack_into("<H", img, 0x1000 + 0x3F * 2, 0)
    total = sum(struct.unpack_from("<64H", img, 0x1000)) & 0xFFFF
    struct.pack_into("<H", img, 0x1000 + 0x3F * 2,
                     (0xBABA - total) & 0xFFFF)
    return bytes(img)


# ----------------------------------------------------------------- tests

def test_lenv_store_detected_and_transplanted_in_full_bin(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    store = lenv_store()
    off = 0x500000
    dump[off:off + len(store)] = store
    official = tbb.make_image(0xBB, b"ZZZ9999",
                              b"PPPPP-22222-WWWWW-33333-BBBBB")
    d = write(tmp_path, "dump.bin", dump)
    o = write(tmp_path, "official_full.bin", official)
    a = bb.analyze(d, o)
    assert a.classification == "フルSPIイメージ"
    lenv = [p for p in a.protected if "LENV" in p.kind]
    assert len(lenv) == 1
    assert lenv[0].offset == off and lenv[0].size == 0x4000
    assert lenv[0].confidence == "高"
    assert "PF27SLDS" not in lenv[0].preview
    assert KEY.decode() not in lenv[0].preview
    out, _checks = bb.build_output_bytes(a)
    assert out[off:off + len(store)] == store
    # The rest of the BIOS code still comes from the official image.
    assert out[0x400000] == official[0x400000] != dump[0x400000]


def test_asus_smbios_flash_data_ffs_file_transplanted(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    fv_off = 0x480000
    identity_blob = b"Serial Number: ASUS12345\x00MAC: 001122334455\x00"
    ffs = make_ffs_file(bb.ASUS_SMBIOS_GUID, 0x01, identity_blob)
    _, fv = make_fv(fv_off, 0x10000, [ffs])
    dump[fv_off:fv_off + len(fv)] = fv
    official = tbb.make_image(0xBB, b"ZZZ9999",
                              b"PPPPP-22222-WWWWW-33333-BBBBB")
    d = write(tmp_path, "dump.bin", dump)
    o = write(tmp_path, "official_full.bin", official)
    a = bb.analyze(d, o)
    fsize = 24 + len(identity_blob)
    ps = [p for p in a.protected if "SMBiosFlashData" in p.kind]
    assert len(ps) == 1
    assert ps[0].offset == fv_off + 0x48 and ps[0].size == fsize
    assert ps[0].file_level
    assert "ASUS12345" not in ps[0].preview
    out, _checks = bb.build_output_bytes(a)
    pos = fv_off + 0x48
    assert out[pos:pos + fsize] == ffs[:fsize]
    # The rest of the FV comes from the official image.
    assert out[fv_off + 0x48 + fsize + 8:fv_off + 0x1000] == \
        official[fv_off + 0x48 + fsize + 8:fv_off + 0x1000]


def test_phoenix_evsa_store_detected(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    store = evsa_store()
    off = 0x520000
    dump[off:off + len(store)] = store
    d = write(tmp_path, "dump.bin", dump)
    a = bb.analyze(d, write(tmp_path, "official.bin",
                            tbb.OFFICIAL_BIOS))
    evsa = [p for p in a.protected if "EVSA" in p.kind]
    assert len(evsa) == 1
    assert evsa[0].offset == off and evsa[0].size == len(store)
    out, _checks = bb.build_output_bytes(a)
    assert out[off:off + len(store)] == store


def test_insyde_dmi_store_detected(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    store = insyde_dmi_store()
    off = 0x530000
    dump[off:off + len(store)] = store
    d = write(tmp_path, "dump.bin", dump)
    a = bb.analyze(d, write(tmp_path, "official.bin",
                            tbb.OFFICIAL_BIOS))
    dmi = [p for p in a.protected if "Insyde DMI" in p.kind]
    assert len(dmi) == 1
    assert dmi[0].offset == off and dmi[0].size == 0x1000
    out, _checks = bb.build_output_bytes(a)
    assert out[off:off + 0x1000] == store


def test_slic_license_table_detected(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    table = slic_table()
    off = 0x540000
    dump[off:off + len(table)] = table
    d = write(tmp_path, "dump.bin", dump)
    a = bb.analyze(d, write(tmp_path, "official.bin",
                            tbb.OFFICIAL_BIOS))
    slic = [p for p in a.protected if "SLIC" in p.kind]
    assert len(slic) == 1
    assert slic[0].offset == off and slic[0].size == len(table)


def test_utf16le_windows_key_detected(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    raw = KEY.decode().encode("utf-16le")
    off = 0x550000
    dump[off - 2:off + len(raw) + 2] = b"\x00" * (len(raw) + 4)
    dump[off:off + len(raw)] = raw
    d = write(tmp_path, "dump.bin", dump)
    a = bb.analyze(d, write(tmp_path, "official.bin",
                            tbb.OFFICIAL_BIOS))
    found = [p for p in a.protected if "UTF-16" in p.kind]
    assert any(p.offset == off and p.size == len(raw) for p in found)
    assert all(KEY.decode() not in p.preview for p in a.protected)


def test_select_official_full_base_transplants_keys(tmp_path):
    dump = bytearray(tbb.make_image(0xAA, b"ABC1234", KEY))
    dump = bytearray(seal_gbe(dump, bytes.fromhex("aabbccddeeff")))
    official = bytearray(tbb.make_image(
        0xBB, b"ZZZ9999", b"PPPPP-22222-WWWWW-33333-BBBBB"))
    official = bytearray(seal_gbe(official, bytes.fromhex("112233445566")))
    official[0x10000:0x11000] = b"$FPT" + bytes([0x77]) * 0xFFC
    d = write(tmp_path, "dump.bin", dump)
    o = write(tmp_path, "official_full.bin", official)
    a = bb.analyze(d, o)
    assert a.classification == "フルSPIイメージ"
    # Default: board regions stay from the dump.
    me = next(s for s in a.segments if s.name == "ME/CSME")
    assert not me.replace
    bb.select_official_full_base(a)
    me = next(s for s in a.segments if s.name == "ME/CSME")
    gbe = next(s for s in a.segments if s.name == "GbE")
    desc = next(s for s in a.segments if s.name == "Descriptor")
    assert me.replace and gbe.replace and desc.replace
    # Identity FVs stay from the dump.
    fv_rows = [s for s in a.segments if s.kind == "fv"]
    assert fv_rows and all(s.protected and not s.replace for s in fv_rows)
    out, _checks = bb.build_output_bytes(a)
    # Official ME region is used as the base...
    assert out[0x10000:0x11000] == official[0x10000:0x11000]
    # ...while the dump's keys/identity are transplanted.
    assert b"ABC1234" in out and b"ZZZ9999" not in out
    assert KEY in out
    assert out[0x600000:0x600000 + 56] == dump[0x600000:0x600000 + 56]
    assert out[0x1000:0x1006] == bytes.fromhex("aabbccddeeff")
    assert out[0x2000:0x2006] == bytes.fromhex("aabbccddeeff")
    assert bb.gbe_nvm_checksum_valid(out[0x1000:0x1080])
    # The official code outside identity FVs is used.
    assert out[0x400000] == official[0x400000] != dump[0x400000]


def test_select_official_full_base_requires_full_bin(tmp_path):
    d = write(tmp_path, "dump.bin", tbb.DUMP)
    o = write(tmp_path, "official_bios.bin", tbb.OFFICIAL_BIOS)
    a = bb.analyze(d, o)
    assert a.classification != "フルSPIイメージ"
    try:
        bb.select_official_full_base(a)
    except ValueError as e:
        assert "フルSPI" in str(e)
    else:
        raise AssertionError("full base selection must require a full image")


def test_key_alphabet_rejects_invalid_characters():
    # Windows keys only use BCDFGHJKMPQRTVWXY2346789.
    bad = [b"ABCDE-FGHIJ-KLMNO-PQRST-UVWXY",
           b"VWXYZ-12345-ABCDE-67890-FGHIJ",
           b"QQQQQ-11111-WWWWW-22222-EEEEE"]
    for key in bad:
        assert not bb.KEY_RE.search(key)
        assert not bb.KEY16_RE.search(key.decode().encode("utf-16le"))
    good = b"BCDFG-HJKMP-QRTVW-XY234-6789B"
    assert bb.KEY_RE.search(good)
    assert bb.KEY16_RE.search(good.decode().encode("utf-16le"))
