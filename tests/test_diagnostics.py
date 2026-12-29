"""Dump-only diagnosis tests on synthetic images."""
import lzma
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402
import diagnostics as dg  # noqa: E402

SIZE = 8 << 20
REGIONS = [(0, 0x0, 0x1000), (3, 0x1000, 0x2000),
           (2, 0x10000, 0x3F0000), (1, 0x400000, 0x400000)]


def healthy() -> bytearray:
    img = bytearray(b"\xff" * SIZE)
    img[0x10:0x14] = bb.IFD_SIGNATURE
    struct.pack_into("<I", img, 0x14, 4 << 16)  # FRBA table at 0x40
    for idx in range(16):
        struct.pack_into("<I", img, 0x40 + idx * 4, 0x00007FFF)
    for idx, base, size in REGIONS:
        struct.pack_into("<I", img, 0x40 + idx * 4,
                         (base >> 12) | (((base + size - 1) >> 12) << 16))
    # GbE: MAC + mirror + 0xBABA checksum
    mac = bytes.fromhex("aabbccddeeff")
    img[0x1000:0x1006] = mac
    img[0x2000:0x2006] = mac
    words = list(struct.unpack_from("<64H", img, 0x1000))
    words[0x3F] = 0
    struct.pack_into("<H", img, 0x1000 + 0x3F * 2,
                     (0xBABA - (sum(words) & 0xFFFF)) & 0xFFFF)
    # Fill ME/BIOS with code-like data so FF ratios are realistic.
    img[0x10000:0x400000] = (bytes(range(256)) * 0x4000)[:0x3F0000]
    img[0x400000:0x700000] = (bytes(range(255, -1, -1)) * 0x4000)[:0x300000]
    # ME (CSME11): $FPT at +0x10, FTPR with $CPD manifest, MFS, placeholders
    me = 0x10000
    fpt = me + 0x10
    img[fpt:fpt + 4] = b"$FPT"
    struct.pack_into("<I", img, fpt + 4, 4)          # partitions
    img[fpt + 8] = 0x20                              # header version
    img[fpt + 9] = 0x10                              # entry version
    img[fpt + 0x0A] = 0x20                           # header length
    entries = [("FTPR", 0x1000, 0x20000, 0),
               ("MFS ", 0x21000, 0x40000, 0),
               ("DLMP", 0, 0, 0),                    # placeholder: normal
               ("XXXX", 0x999000, 0x1000, 0xFF000000)]  # invalid: skip
    for i, (name, off, size, flags) in enumerate(entries):
        e = fpt + 0x20 + i * 0x20
        img[e:e + 32] = b"\x00" * 32
        img[e:e + 4] = name.encode()
        struct.pack_into("<I", img, e + 4, 0xFFFFFFFF)  # owner
        struct.pack_into("<II", img, e + 8, off, size)
        struct.pack_into("<I", img, e + 0x1C, flags)
    # FTPR $CPD with manifest + ptt + fitc.cfg entries
    ftpr = me + 0x1000
    img[ftpr:ftpr + 4] = b"$CPD"
    struct.pack_into("<I", img, ftpr + 4, 3)
    img[ftpr + 8] = 1
    img[ftpr + 9] = 1
    img[ftpr + 0x0A] = 0x10
    img[ftpr + 0x0C:ftpr + 0x10] = b"FTPR"
    cpd_entries = [("FTPR.man", 0x1000, 0x400), ("ptt", 0x2000, 0x100),
                   ("fitc.cfg", 0x3000, 0x100)]
    for i, (name, off, size) in enumerate(cpd_entries):
        e = ftpr + 0x10 + i * 0x18
        img[e:e + 24] = b"\x00" * 24
        img[e:e + len(name)] = name.encode()
        struct.pack_into("<II", img, e + 0x0C, off, size)
    man = ftpr + 0x1000
    img[man:man + 0x400] = b"\x00" * 0x400
    struct.pack_into("<I", img, man + 8, 0x10000)    # header version R1
    struct.pack_into("<I", img, man + 0x10, 0x8086)  # VEN_ID
    img[man + 0x1C:man + 0x20] = b"$MN2"
    struct.pack_into("<HHHH", img, man + 0x24, 11, 8, 50, 3425)
    # MFS volume header, Consumer dictionary, runtime data present
    mfs = me + 0x21000
    struct.pack_into("<I", img, mfs, 0x877855AA)
    img[mfs + 4] = 0x0A
    # Identity strings
    ident = b"Dell Inc. Inspiron 5370 BIOS Version 1.22.0\x00"
    img[0x500000:0x500000 + len(ident)] = ident
    # BIOS: FFS2 FV with one FFS file holding an LZMA section
    fv = 0x700000
    fv_size = 0x10000
    guid = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
    img[fv:fv + fv_size] = b"\xff" * fv_size
    img[fv + 16:fv + 32] = guid.bytes_le
    struct.pack_into("<Q", img, fv + 32, fv_size)
    img[fv + 40:fv + 44] = b"_FVH"
    struct.pack_into("<I", img, fv + 44, 0x800)      # erase polarity FF
    struct.pack_into("<H", img, fv + 48, 0x48)
    struct.pack_into("<II", img, fv + 56, fv_size // 0x1000, 0x1000)
    header = bytearray(img[fv:fv + 0x48])
    struct.pack_into("<H", header, 50, 0)
    total = sum(struct.unpack("<36H", header)) & 0xFFFF
    struct.pack_into("<H", img, fv + 50, (-total) & 0xFFFF)
    # Inner section stream: UI section, LZMA-compressed
    ui_name = "TestModule\x00".encode("utf-16-le")
    ui = struct.pack("<I", 4 + len(ui_name))[:3] + b"\x15" + ui_name
    ui += b"\x00" * (-len(ui) % 4)
    comp = lzma.compress(ui, format=lzma.FORMAT_ALONE)
    sec_size = 0x18 + len(comp)
    section = bytearray(sec_size)
    section[0:3] = sec_size.to_bytes(3, "little")
    section[3] = 0x02
    section[4:20] = uuid.UUID(
        "ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
    struct.pack_into("<HH", section, 20, 0x18, 0x0001)
    section[0x18:] = comp
    ffs = fv + 0x48
    file_size = 24 + len(section)
    img[ffs:ffs + 24] = b"\x00" * 24
    img[ffs:ffs + 16] = uuid.UUID(int=12345).bytes_le
    img[ffs + 0x12] = 0x07                           # DXE driver
    img[ffs + 0x13] = 0x40                           # data checksum present
    img[ffs + 0x14:ffs + 0x17] = file_size.to_bytes(3, "little")
    img[ffs + 0x17] = 0xF8                           # valid state
    img[ffs + 24:ffs + file_size] = section
    img[ffs + 0x11] = (-sum(section)) & 0xFF
    h = bytearray(img[ffs:ffs + 24])
    h[0x10] = 0
    h[0x11] = 0
    h[0x17] = 0
    img[ffs + 0x10] = (-sum(h)) & 0xFF
    # NVRAM FV with EDK2 variable store: SecureBoot on, PK enrolled
    nv = 0x710000
    img[nv:nv + fv_size] = b"\xff" * fv_size
    img[nv + 16:nv + 32] = uuid.UUID(
        "fff12b8d-7696-4c8b-a985-2747075b4f50").bytes_le
    struct.pack_into("<Q", img, nv + 32, fv_size)
    img[nv + 40:nv + 44] = b"_FVH"
    struct.pack_into("<I", img, nv + 44, 0x800)
    struct.pack_into("<H", img, nv + 48, 0x48)
    struct.pack_into("<II", img, nv + 56, fv_size // 0x1000, 0x1000)
    header = bytearray(img[nv:nv + 0x48])
    struct.pack_into("<H", header, 50, 0)
    total = sum(struct.unpack("<36H", header)) & 0xFFFF
    struct.pack_into("<H", img, nv + 50, (-total) & 0xFFFF)
    store = nv + 0x48
    img[store:store + 16] = uuid.UUID(
        "ddcf3616-3275-4164-98b6-fe85707ffe7d").bytes_le
    struct.pack_into("<I", img, store + 0x10, fv_size - 0x48)
    img[store + 0x14] = 0x5A
    img[store + 0x15] = 0xFE
    pos = store + 0x1C
    global_guid = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
    pk_list = bytearray(28 + 16 + 8)
    pk_list[0:16] = uuid.UUID(
        "a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
    struct.pack_into("<III", pk_list, 16, len(pk_list), 0, 24)
    for name, blob in (("SecureBoot", b"\x01"), ("SetupMode", b"\x00"),
                       ("PK", bytes(pk_list))):
        name_b = (name + "\x00").encode("utf-16-le")
        img[pos:pos + 32] = b"\x00" * 32
        img[pos:pos + 2] = b"\xaa\x55"
        img[pos + 2] = 0x3F
        struct.pack_into("<III", img, pos + 4, 0x07, len(name_b), len(blob))
        img[pos + 0x10:pos + 0x20] = global_guid.bytes_le
        img[pos + 32:pos + 32 + len(name_b)] = name_b
        img[pos + 32 + len(name_b):pos + 32 + len(name_b) + len(blob)] = blob
        pos += (32 + len(name_b) + len(blob) + 3) & ~3
    # FIT (header only) + reset vector at the very top
    fit = SIZE - 0x100
    img[fit:fit + 16] = b"\x00" * 16
    img[fit:fit + 8] = b"_FIT_   "
    img[fit + 8:fit + 11] = (1).to_bytes(3, "little")
    struct.pack_into("<H", img, fit + 12, 0x0100)
    img[fit + 14] = 0x00
    struct.pack_into("<I", img, SIZE - 0x40,
                     0x100000000 - (SIZE - fit))
    img[SIZE - 16] = 0xE9
    img[SIZE - 15:SIZE - 11] = struct.pack("<i", -0x1000)
    return img


def run(tmp_path, data: bytes):
    p = tmp_path / "dump.bin"
    p.write_bytes(bytes(data))
    return dg.diagnose(p)


def severities(d):
    return [f.severity for f in d.findings]


def test_healthy_has_no_fatal_or_major(tmp_path):
    d = run(tmp_path, healthy())
    assert "致命" not in severities(d), dg.format_diagnosis(d)
    assert "重大" not in severities(d), dg.format_diagnosis(d)
    assert d.score >= 90


def test_erased_bios_is_fatal(tmp_path):
    img = healthy()
    img[0x400000:] = b"\xff" * 0x400000
    d = run(tmp_path, img)
    assert "致命" in severities(d)
    assert any("BIOS" in f.title or "リセットベクタ" in f.title
               for f in d.findings if f.severity == "致命")


def test_blank_chip(tmp_path):
    d = run(tmp_path, b"\xff" * SIZE)
    assert "致命" in severities(d)


def test_truncated_size(tmp_path):
    d = run(tmp_path, healthy()[:SIZE - 0x100000])
    assert any("サイズ" in f.title for f in d.findings)


def test_me_without_fpt_signature_is_unconfirmed(tmp_path):
    img = healthy()
    img[0x10010:0x10014] = b"\x00" * 4  # erase the $FPT signature only
    d = run(tmp_path, img)
    assert any("$FPT" in f.title and f.severity == "未確認"
               for f in d.findings), dg.format_diagnosis(d)
    assert not any("$FPT" in f.title and f.severity == "重大"
                   for f in d.findings)
    assert d.details["me"]["me_status"] == "未確認"


def test_me_all_ff_is_major(tmp_path):
    img = healthy()
    img[0x10000:0x400000] = b"\xff" * 0x3F0000
    d = run(tmp_path, img)
    assert any(f.severity == "重大" and f.area == "ME/CSME"
               for f in d.findings), dg.format_diagnosis(d)
    assert not any(f.severity == "致命" and f.area == "ME/CSME"
                   for f in d.findings)


def test_me_ifwi_layout_fpt_on_data_partition(tmp_path):
    # IFWI layout: 16-byte ROM bypass vector at +0x00, data partition
    # offset at +0x10, $FPT inside the data partition at +0x1000.
    img = healthy()
    me = 0x10000
    me_size = 0x3F0000
    img[me:me + me_size] = (bytes(range(256)) * (me_size // 256 + 1))[:me_size]
    img[me:me + 0x10] = b"\xff" * 0x10
    struct.pack_into("<I", img, me + 0x10, 0x1000)   # data partition offset
    struct.pack_into("<I", img, me + 0x14, 0x60000)  # data partition size
    struct.pack_into("<I", img, me + 0x18, 0x2000)   # boot partition offset
    struct.pack_into("<I", img, me + 0x1C, 0x20000)  # boot partition size
    fpt = me + 0x1000
    img[fpt:fpt + 4] = b"$FPT"
    struct.pack_into("<I", img, fpt + 4, 2)
    img[fpt + 8] = 0x20
    img[fpt + 9] = 0x10
    img[fpt + 0x0A] = 0x20
    entries = [("FTPR", 0x1000, 0x20000),
               ("MFS ", 0x21000, 0x40000)]
    for i, (name, off, size) in enumerate(entries):
        e = fpt + 0x20 + i * 0x20
        img[e:e + 32] = b"\x00" * 32
        img[e:e + 4] = name.encode()
        struct.pack_into("<I", img, e + 4, 0xFFFFFFFF)
        struct.pack_into("<II", img, e + 8, off, size)
    # Partition offsets are relative to the data partition base (+0x1000).
    ftpr = me + 0x1000 + 0x1000
    img[ftpr:ftpr + 4] = b"$CPD"
    struct.pack_into("<I", img, ftpr + 4, 1)
    img[ftpr + 8] = 1
    img[ftpr + 9] = 1
    img[ftpr + 0x0A] = 0x10
    img[ftpr + 0x0C:ftpr + 0x10] = b"FTPR"
    e = ftpr + 0x10
    img[e:e + 24] = b"\x00" * 24
    img[e:e + 8] = b"FTPR.man"
    struct.pack_into("<II", img, e + 0x0C, 0x1000, 0x400)
    man = ftpr + 0x1000
    img[man:man + 0x400] = b"\x00" * 0x400
    struct.pack_into("<I", img, man + 8, 0x10000)
    struct.pack_into("<I", img, man + 0x10, 0x8086)
    img[man + 0x1C:man + 0x20] = b"$MN2"
    struct.pack_into("<HHHH", img, man + 0x24, 11, 8, 50, 3425)
    mfs = me + 0x1000 + 0x21000
    struct.pack_into("<I", img, mfs, 0x877855AA)
    img[mfs + 4] = 0x0A
    d = run(tmp_path, img)
    normal = [f for f in d.findings if f.title == "$FPT正常"]
    assert normal, dg.format_diagnosis(d)
    assert "ME+0x1000" in normal[0].detail and "IFWI" in normal[0].detail
    assert d.details["me"]["me_status"] == "正常"
    assert d.details["me"]["me_version"] == "11.8.50.3425"
    assert d.details["me"]["me_sku_hint"] == "Consumer"
    assert not any(f.severity == "重大" for f in d.findings), \
        dg.format_diagnosis(d)


def test_fpt_entry_count_abnormal_is_warning(tmp_path):
    img = healthy()
    struct.pack_into("<I", img, 0x10010 + 4, 200)
    d = run(tmp_path, img)
    fpt = [f for f in d.findings if "$FPT" in f.title]
    assert any(f.severity == "注意" for f in fpt), dg.format_diagnosis(d)
    assert not any(f.severity == "重大" for f in fpt)
    warn = next(f for f in fpt if f.severity == "注意")
    assert "差し替え" not in warn.recommendation
    assert "置き換え" not in warn.recommendation
    assert d.details["me"]["me_status"] == "注意"


def test_region_one_byte_diff_shows_count():
    from test_bios_builder import DUMP
    import bios_builder as bb
    official = bytearray(DUMP[0x400000:])
    official[0x100] ^= 0xFF
    assert bb.count_changed_bytes(DUMP[0x400000:], bytes(official)) == 1
    # Formatting helper used by the GUI/diagnosis: shows bytes, not 0.00%.
    ratio = 1 / len(official)
    assert bb.fmt_diff(ratio, 1) == "1 B (<0.01%)"
    assert bb.fmt_diff(0.0, 0) == "一致"


def test_update_file_without_descriptor_skips_capacity_fit(tmp_path):
    size = 0x180000 + 0x123  # not a chip capacity
    img = bytearray((bytes(range(256)) * (size // 256 + 1))[:size])
    fit = size - 0x100
    img[fit:fit + 8] = b"_FIT_   "
    img[fit + 8:fit + 11] = (0).to_bytes(3, "little")  # bogus count
    d = run(tmp_path, img)
    assert d.classification == "更新用/部分ファイル"
    assert not any(f.severity in ("致命", "重大") for f in d.findings), \
        dg.format_diagnosis(d)
    assert not any("チップ容量" in f.title for f in d.findings)
    assert not any("FITヘッダが異常" in f.title for f in d.findings)
    assert not any("リセットベクタ" in f.title for f in d.findings)
    assert "更新用/部分ファイル" in dg.format_diagnosis(d)


def test_bad_fv_checksum(tmp_path):
    img = healthy()
    img[0x700000 + 52] ^= 0xFF  # inside FV header, breaks checksum
    d = run(tmp_path, img)
    assert any("FVヘッダチェックサム" in f.title for f in d.findings)


def test_duplicated_halves(tmp_path):
    img = healthy()
    img[SIZE // 2:] = img[:SIZE // 2]
    d = run(tmp_path, img)
    assert any("前半と後半" in f.title for f in d.findings)


def test_serial_masked_in_findings(tmp_path):
    d = run(tmp_path, healthy())
    assert all("ABC1234" not in f.detail for f in d.findings)


def test_destroyed_descriptor_signature_is_major(tmp_path):
    # 03_descriptor case: full image, only the IFD signature bytes are
    # destroyed. That is a Descriptor abnormality, not a mild warning,
    # and regions must still be recovered from the FLREG table.
    from test_bios_builder import DUMP
    broken = bytearray(DUMP)
    broken[0x10:0x14] = b"\x00\x00\x00\x00"
    p = tmp_path / "03_descriptor.bin"
    p.write_bytes(bytes(broken))
    d = dg.diagnose(p)
    desc = [f for f in d.findings if f.area == "Descriptor"]
    assert any(f.severity == "重大" and "署名が壊れている" in f.title
               for f in desc), [(f.severity, f.title) for f in d.findings]
    assert d.verdict.startswith("異常あり")
    assert {r.name for r in d.regions} >= {"Descriptor", "ME/CSME", "BIOS"}
    assert next(r for r in d.regions
                if r.name == "Descriptor").status == "署名異常"


def test_corrupt_fv_length_is_major(tmp_path):
    # 06_fv_header case: one byte in the FV length breaks scan_fvs, so
    # the FV vanishes from the list; diagnostics must still flag it.
    img = healthy()
    img[0x700000 + 32] ^= 0x01  # FV length no longer a multiple of 8
    d = run(tmp_path, img)
    assert any(f.severity == "重大" and "FVヘッダが壊れている" in f.title
               for f in d.findings), dg.format_diagnosis(d)
    checks = dg.verify_bootability(bytes(img))
    assert any(c.level == "bad" and "FVヘッダ破損" in c.title for c in checks)


def test_zeroed_ffs_header_detected(tmp_path):
    img = healthy()
    ffs = 0x700000 + 0x48
    img[ffs:ffs + 24] = b"\x00" * 24
    d = run(tmp_path, img)
    assert any(f.severity == "重大" and "FFSファイルヘッダ" in f.title
               for f in d.findings), dg.format_diagnosis(d)
    checks = dg.verify_bootability(bytes(img))
    assert any(c.level == "bad" and "FFS" in c.title for c in checks)


def test_verify_bootability_healthy_and_tampered():
    checks = dg.verify_bootability(bytes(healthy()))
    assert not any(c.level == "bad" for c in checks), checks
    img = bytearray(healthy())
    img[0x700000 + 52] ^= 0xFF  # FV header checksum
    checks = dg.verify_bootability(bytes(img))
    assert any(c.level == "bad" and "FVヘッダ" in c.title for c in checks)
