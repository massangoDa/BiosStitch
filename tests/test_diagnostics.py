"""Dump-only diagnosis tests on synthetic images."""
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
    # ME: $FPT with one sane entry + $MN2
    me = 0x10000
    img[me:me + 4] = b"$FPT"
    struct.pack_into("<I", img, me + 4, 1)          # one partition
    entry = me + 32
    img[entry:entry + 4] = b"FTPR"
    struct.pack_into("<II", img, entry + 8, 0x1000, 0x10000)
    img[me + 0x1000:me + 0x1004] = b"$MN2"
    # BIOS: one NVRAM FV with one FFS file, rest FF
    fv = 0x700000
    fv_size = 0x10000
    guid = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
    img[fv + 16:fv + 32] = guid.bytes_le
    struct.pack_into("<Q", img, fv + 32, fv_size)
    img[fv + 40:fv + 44] = b"_FVH"
    struct.pack_into("<H", img, fv + 48, 0x48)
    # block map: one block
    struct.pack_into("<II", img, fv + 56, fv_size // 0x1000, 0x1000)
    # FV header checksum: 16-bit word sum == 0
    header = bytearray(img[fv:fv + 0x48])
    struct.pack_into("<H", header, 50, 0)
    total = sum(struct.unpack("<36H", header)) & 0xFFFF
    struct.pack_into("<H", img, fv + 50, (-total) & 0xFFFF)
    # FFS file
    ffs = fv + 0x48
    img[ffs:ffs + 16] = uuid.UUID(int=12345).bytes_le
    img[ffs + 18] = 0x0B
    struct.pack_into("<I", img, ffs + 20, 0x200)
    img[ffs + 23] = 0xF8
    body = b"Service Tag: ABC1234\x00"
    img[ffs + 24:ffs + 24 + len(body)] = body
    # FIT + reset vector at the very top
    fit = SIZE - 0x100
    img[fit:fit + 8] = b"_FIT_   "
    struct.pack_into("<I", img, fit + 8, 1)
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


def test_me_without_fpt(tmp_path):
    img = healthy()
    img[0x10000:0x400000] = b"\x5a" * 0x3F0000
    d = run(tmp_path, img)
    assert any("$FPT" in f.title and f.severity == "重大" for f in d.findings)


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
