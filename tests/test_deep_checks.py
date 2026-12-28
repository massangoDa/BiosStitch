"""Deep-check tests: ME state, identity, LZMA sections, NVRAM, Boot Guard."""
import hashlib
import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
import deep_checks as dc  # noqa: E402
import diagnostics as dg  # noqa: E402
from test_diagnostics import healthy, run  # noqa: E402


def titles(findings):
    return [f.title for f in findings]


def test_identity_and_me_deep(tmp_path):
    d = run(tmp_path, healthy())
    assert d.details["identity"]["model_candidates"].startswith("Inspiron 5370")
    assert d.details["identity"]["bios_version_candidates"] == "1.22.0"
    assert d.details["me"]["me_version"] == "11.8.50.3425"
    assert "初期化済み" in d.details["me"]["me_state"]
    assert d.details["me"]["me_sku_hint"] == "Consumer"
    assert d.details["me"]["ptt_module"] is True
    # Placeholder DLMP and invalid entry must not be flagged as corruption.
    assert not any("範囲外エントリ" in f.title for f in d.findings)


def test_lzma_and_secureboot(tmp_path):
    d = run(tmp_path, healthy())
    assert d.details["ffs"]["lzma_ok"] == 1
    assert d.details["ffs"]["header_bad"] == 0
    assert d.details["ffs"]["file_checksum_bad"] == 0
    assert "有効" in d.details["nvram"]["secure_boot"]
    assert "PK=1件" in d.details["nvram"]["secure_boot"]


def test_no_generic_limitations(tmp_path):
    d = run(tmp_path, healthy())
    joined = " ".join(d.limitations)
    assert "判定できない" not in joined or "ヒューズ" in joined
    assert "圧縮FV内部の破損は" not in joined


# ---------------------------------------------------------- Boot Guard RSA

def _prime(rng: random.Random, bits: int) -> int:
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if any(cand % p == 0 for p in small):
            continue
        d, r = cand - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for a in (2, 3, 5, 7, 11):
            x = pow(a, d, cand)
            if x in (1, cand - 1):
                continue
            for _ in range(r - 1):
                x = x * x % cand
                if x == cand - 1:
                    break
            else:
                break
        else:
            return cand


def _rsa_key(seed: int):
    rng = random.Random(seed)
    p, q = _prime(rng, 512), _prime(rng, 512)
    n, phi, e = p * q, (p - 1) * (q - 1), 65537
    d = pow(e, -1, phi)
    return n, e, d


def _key_sig(n: int, e: int, d: int, signed: bytes) -> bytes:
    klen = (n.bit_length() + 7) // 8
    digest = hashlib.sha256(signed).digest()
    tail = b"\x00" + bytes.fromhex(
        "3031300d060960864801650304020105000420") + digest
    em = b"\x00\x01" + b"\xff" * (klen - len(tail) - 2) + tail
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(klen, "little")
    out = bytearray()
    out += b"\x10" + struct.pack("<H", 0x0001)          # version, RSA
    out += b"\x10" + struct.pack("<H", klen * 8)        # key version, bits
    out += struct.pack("<I", e)
    out += n.to_bytes(klen, "little")
    out += struct.pack("<H", 0x0014)                    # PKCS#1 v1.5
    out += b"\x10" + struct.pack("<HH", klen * 8, 0x000B)
    out += sig
    return bytes(out)


def _boot_guard_image(tamper: bool = False) -> bytes:
    size = 1 << 20
    img = bytearray(b"\xff" * size)
    seg_off, seg_size = 0x80000, 0x1000
    img[seg_off:seg_off + seg_size] = bytes(range(256)) * 16
    if tamper:
        img[seg_off] ^= 0xFF
    seg_phys = 0x100000000 - (size - seg_off)
    root_n, root_e, root_d = _rsa_key(1)
    bpm_n, bpm_e, bpm_d = _rsa_key(2)
    bpm_mod = bpm_n.to_bytes(128, "little")
    bpkey = hashlib.sha256(bpm_mod + struct.pack("<I", bpm_e)).digest()

    km = bytearray()
    km += b"__KEYM__" + bytes([0x10, 0, 0, 0])
    km += struct.pack("<HH", 0x000B, len(bpkey)) + bpkey
    km += _key_sig(root_n, root_e, root_d, bytes(km))

    bpm = bytearray()
    bpm += b"__ACBP__" + bytes([0x10, 0x01, 0, 0, 0, 0])
    bpm += struct.pack("<H", 1)                          # NEM pages
    # Real BG 1.x IBBS: tag, 4 version bytes, flags, 20 unknown dwords,
    # then the IbbHash struct at +0x60, descriptor count, descriptors.
    ibbs = bytearray(0x60)
    ibbs[0:8] = b"__IBBS__"
    ibbs[8] = 0x10
    bpm += ibbs
    digest = hashlib.sha256(
        bytes(range(256)) * 16).digest()
    bpm += struct.pack("<HH", 0x000B, len(digest)) + digest
    bpm += bytes([1])                                    # segment count
    bpm += struct.pack("<HHII", 0, 0, seg_phys, seg_size)
    # __PMSG__ = tag + 1 version byte + BG_RSA_ENTRY.
    bpm += b"__PMSG__" + bytes([0x10])
    bpm += _key_sig(bpm_n, bpm_e, bpm_d, bytes(bpm))

    km_off, bpm_off, acm_off = 0x90000, 0x91000, 0x88000
    img[km_off:km_off + len(km)] = km
    img[bpm_off:bpm_off + len(bpm)] = bpm
    # Startup ACM header; its FIT size field is 0 by specification.
    struct.pack_into("<H", img, acm_off, 2)              # ModuleType
    struct.pack_into("<I", img, acm_off + 0x10, 0x8086)  # Vendor
    struct.pack_into("<I", img, acm_off + 0x14, 0x20200101)
    struct.pack_into("<I", img, acm_off + 0x18, 0x8000 // 4)
    fit = size - 0x100
    entries = [(0, 4, 0x00), (acm_off, 0, 0x02), (km_off, len(km), 0x0B),
               (bpm_off, len(bpm), 0x0C)]
    for i, (off, comp_size, ftype) in enumerate(entries):
        e = fit + i * 16
        img[e:e + 16] = b"\x00" * 16
        if i == 0:
            img[e:e + 8] = b"_FIT_   "
            img[e + 8:e + 11] = (4).to_bytes(3, "little")
        else:
            phys = 0x100000000 - (size - off)
            struct.pack_into("<Q", img, e, phys)
            img[e + 8:e + 11] = ((comp_size + 15) // 16).to_bytes(3, "little")
        struct.pack_into("<H", img, e + 12, 0x0100)
        img[e + 14] = ftype
    struct.pack_into("<I", img, size - 0x40, 0x100000000 - (size - fit))
    return bytes(img)


def test_boot_guard_chain_verifies():
    findings: list[dc.DeepFinding] = []
    info = dc.check_boot_guard(_boot_guard_image(), findings)
    assert info["km_self_signature"] is True
    assert info["bpm_signature"] is True
    assert info["bpm_key_hash_match"]
    assert info["ibb_digest_match"] is True
    assert not any(f.severity == "重大" for f in findings), titles(findings)
    # ACM with FIT size 0 is normal and must not warn.
    assert any(f.title == "Startup ACMあり" for f in findings)
    assert not any(f.severity == "注意" for f in findings), titles(findings)


def test_boot_guard_ibb_tamper_detected():
    findings: list[dc.DeepFinding] = []
    info = dc.check_boot_guard(_boot_guard_image(tamper=True), findings)
    assert info["ibb_digest_match"] is False
    assert any(f.severity == "重大" and "IBB" in f.title for f in findings)


def test_second_read_mismatch(tmp_path):
    img = healthy()
    p1 = tmp_path / "a.bin"
    p2 = tmp_path / "b.bin"
    p1.write_bytes(bytes(img))
    img[0x500000] ^= 0x01  # 1-bit flip
    p2.write_bytes(bytes(img))
    d = dg.diagnose(p1, second_path=p2)
    assert any("2回読みが一致しない" in f.title for f in d.findings)


def test_nvar_walk():
    data = bytearray(b"\xff" * 0x10000)
    # Two NVAR entries: valid Setup, invalid (old) Setup.
    pos = 0x1000
    for attrs in (0x80 | 0x02, 0x02):
        name = b"Setup\x00"
        size = 10 + 1 + len(name) + 16
        data[pos:pos + 4] = b"NVAR"
        struct.pack_into("<H", data, pos + 4, size)
        data[pos + 6:pos + 9] = (size).to_bytes(3, "little")
        data[pos + 9] = attrs
        data[pos + 11:pos + 11 + len(name)] = name
        pos += size
    findings: list[dc.DeepFinding] = []
    info = dc.check_nvar(bytes(data), findings)
    assert info["entries"] == 2
    assert info["valid"] == 1 and info["invalid"] == 1
    assert info["rewritten"] == {"Setup": 2}
    assert not any(f.severity == "重大" for f in findings)


def test_tools_hash_mismatch_refused(tmp_path):
    import tools_setup
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not the pinned file")
    try:
        tools_setup._verify_sha256(bad, "0" * 64)
        raise AssertionError("hash mismatch must be refused")
    except ValueError:
        pass
    assert not bad.exists()


def test_safe_extract_rejects_traversal(tmp_path):
    import tools_setup
    import zipfile
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../evil.txt", "x")
    try:
        tools_setup._safe_extract(zpath, tmp_path / "out")
        raise AssertionError("traversal must be refused")
    except ValueError:
        pass
    assert not (tmp_path / "evil.txt").exists()


def test_extracted_bin_not_extracted(tmp_path):
    import bios_builder as bb
    f = tmp_path / "official.bin"
    f.write_bytes(b"\xff" * 16)
    files, log = bb.run_biosutilities(f, tmp_path / "work")
    assert files == [f]
    assert "展開しない" in log


def test_protection_skips_boot_guard_measured_range():
    import bios_builder as bb
    img = bytearray(_boot_guard_image())
    # DVAR-looking block inside the IBB measured segment: restoring old
    # bytes there would fail the Boot Guard digest, so it must not be
    # offered as a protected range.
    img[0x80000:0x80010] = b"DVAR" + b"\x22" * 12
    ps = bb.find_protected(bytes(img), b"", None, [], [])
    assert not any(p.offset <= 0x80000 < p.offset + p.size for p in ps)


def test_verify_bootability_boot_guard_tamper():
    good = _boot_guard_image()
    checks = dg.verify_bootability(good)
    bg = [c for c in checks if c.title == "Boot Guard"]
    assert bg and bg[0].level == "ok" and "IBBダイジェスト一致" in bg[0].detail
    bad = _boot_guard_image(tamper=True)
    checks = dg.verify_bootability(bad)
    bg = [c for c in checks if c.title == "Boot Guard"]
    assert bg and bg[0].level == "bad"
