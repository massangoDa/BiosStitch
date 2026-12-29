"""Integration tests: generic FV layout proof inside analyze()/synthesis."""
import hashlib
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402

FV_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
NVRAM_FS_GUID = "fff12b8d-7696-4c8b-a985-2747075b4f50"
FV_LEN = 0x4000


def pattern(seed: str, n: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < n:
        out.extend(hashlib.sha256(f"{seed}:{i}".encode()).digest())
        i += 1
    return bytes(out[:n])


def new_guid() -> str:
    return str(uuid.uuid4())


def make_ffs(guid: str, body: bytes, ftype: int = 0x02) -> bytes:
    size = 24 + len(body)
    hdr = bytearray(24)
    hdr[:16] = uuid.UUID(guid).bytes_le
    hdr[16] = 0xAA
    hdr[17] = 0xAA
    hdr[18] = ftype
    hdr[20:23] = size.to_bytes(3, "little")
    hdr[23] = 0x07
    blob = bytes(hdr) + body
    return blob + b"\x00" * ((-len(blob)) % 8)


def make_fv(files, length: int = FV_LEN,
            fs_guid: str = FV_GUID) -> bytes:
    hl = 0x48
    b = bytearray(b"\xff" * length)
    b[:hl] = b"\x00" * hl
    b[16:32] = uuid.UUID(fs_guid).bytes_le
    struct.pack_into("<Q", b, 0x20, length)
    b[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", b, 0x2C, 0x0004FEFF)
    struct.pack_into("<H", b, 0x30, hl)
    struct.pack_into("<II", b, 0x38, 1, length)
    struct.pack_into("<II", b, 0x40, 0, 0)
    p = (hl + 7) & ~7
    for f in files:
        b[p:p + len(f)] = f
        p = (p + len(f) + 7) & ~7
    words = struct.unpack_from(f"<{hl // 2}H", b, 0)
    struct.pack_into("<H", b, 0x32, (-sum(words)) & 0xFFFF)
    return bytes(b)


def make_fv_variant(guids, seed: str, fs_guid: str = FV_GUID) -> bytes:
    files = [make_ffs(g, pattern(f"{seed}:{i}", 0x1200))
             for i, g in enumerate(guids)]
    return make_fv(files, fs_guid=fs_guid)


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_generic_fv_proof_enables_amd_style_synthesis(tmp_path):
    # No Intel Flash Descriptor: the dump is just an AMD-style image with
    # three FVs at 0x2000/0x6000/0xA000.  The official file is a partial
    # BIOS file holding the same three FVs at 0/0x4000/0x8000 with updated
    # bodies (all 4KiB blocks differ, so block_match_delta finds nothing).
    guids = [[new_guid()] for _ in range(3)]
    dump_fvs = [make_fv_variant(guids[i], f"dump-{i}") for i in range(3)]
    off_fvs = [make_fv_variant(guids[i], f"official-{i}") for i in range(3)]
    dump = bytearray(b"\xff" * 0x10000)
    for i, fv in enumerate(dump_fvs):
        dump[0x2000 + i * 0x4000:0x2000 + (i + 1) * 0x4000] = fv
    official = b"".join(off_fvs)
    dump_p = write(tmp_path, "amd_dump.bin", bytes(dump))
    off_p = write(tmp_path, "official_partial.bin", official)

    a = bb.analyze(dump_p, off_p)
    assert a.synthesizable is True
    assert "FV単位で配置証明" in a.classification
    assert any("汎用FV照合" in r for r in a.reasons)
    assert any("証明できなかった公式FV" not in r for r in a.reasons)
    segs = [s for s in a.segments if s.kind == "fv"]
    assert len(segs) == 3
    bios = next(s for s in a.segments if s.kind == "region")
    assert bios.name == "BIOS" and bios.official_offset is None
    assert not bios.replace and not bios.recommend_replace
    assert [s.dump_offset for s in segs] == [0x2000, 0x6000, 0xA000]
    assert [s.official_offset for s in segs] == [0, 0x4000, 0x8000]
    assert all(s.recommend_replace and s.replace for s in segs)

    expected = bytearray(dump)
    for s in segs:
        expected[s.dump_offset:s.dump_offset + s.size] = \
            official[s.official_offset:s.official_offset + s.size]
    out, _checks = bb.build_output_bytes(a)
    assert out == bytes(expected)
    # Untouched areas outside the proven FVs stay exactly the dump.
    assert out[:0x2000] == bytes(dump[:0x2000])
    assert out[0xE000:] == bytes(dump[0xE000:])
    assert out[0x2000:0x6000] == off_fvs[0]
    assert out[0x6000:0xA000] == off_fvs[1]
    assert out[0xA000:0xE000] == off_fvs[2]


def test_generic_proof_keeps_nvram_fv_from_dump(tmp_path):
    guids = [[new_guid()] for _ in range(3)]
    fs_guids = [FV_GUID, FV_GUID, NVRAM_FS_GUID]
    dump_fvs = [make_fv_variant(guids[i], f"dump-{i}", fs_guids[i])
                for i in range(3)]
    off_fvs = [make_fv_variant(guids[i], f"official-{i}", fs_guids[i])
               for i in range(3)]
    dump = bytearray(b"\xff" * 0x10000)
    for i, fv in enumerate(dump_fvs):
        dump[0x2000 + i * 0x4000:0x2000 + (i + 1) * 0x4000] = fv
    official = b"".join(off_fvs)
    dump_p = write(tmp_path, "dump.bin", bytes(dump))
    off_p = write(tmp_path, "off.bin", official)

    a = bb.analyze(dump_p, off_p)
    assert a.synthesizable
    nv = next(s for s in a.segments if s.dump_offset == 0xA000)
    assert nv.protected is True
    assert nv.replace is False and nv.recommend_replace is False
    assert "NVRAM" in nv.name
    code = [s for s in a.segments if s.kind == "fv" and s.dump_offset != 0xA000]
    assert len(code) == 2 and all(s.replace for s in code)

    out, _ = bb.build_output_bytes(a)
    assert out[0xA000:0xE000] == bytes(dump[0xA000:0xE000])
    assert out[0x2000:0x6000] == off_fvs[0]
    assert out[0x6000:0xA000] == off_fvs[1]


def test_generic_proof_restores_ffs_file_inside_replaced_fv(tmp_path):
    # A code FV contains one NVAR store FFS file and one normal FFS file.
    # The FV is replaced as a whole, but the NVAR file must be transplanted
    # from the dump afterwards so its checksum/contents survive.
    nvar_guid, code_guid = new_guid(), new_guid()
    guids = [[new_guid()] for _ in range(2)]

    def build_special(seed: str, nvar_fill: int) -> bytes:
        nvar_body = b"NVAR" + bytes([nvar_fill]) * 0x100
        code_body = pattern(seed, 0x1200)
        # Normal file first so the FV itself is not classified as a
        # dedicated NVRAM FV; only the second file is the variable store.
        return make_fv([make_ffs(code_guid, code_body),
                        make_ffs(nvar_guid, nvar_body)])

    dump_fvs = [build_special("dump-0", 0x11)] + [
        make_fv_variant(guids[i], f"dump-{i + 1}") for i in range(2)]
    off_fvs = [build_special("official-0", 0x77)] + [
        make_fv_variant(guids[i], f"official-{i + 1}") for i in range(2)]
    dump = bytearray(b"\xff" * 0x10000)
    for i, fv in enumerate(dump_fvs):
        dump[0x2000 + i * 0x4000:0x2000 + (i + 1) * 0x4000] = fv
    official = b"".join(off_fvs)
    dump_p = write(tmp_path, "dump.bin", bytes(dump))
    off_p = write(tmp_path, "off.bin", official)

    a = bb.analyze(dump_p, off_p)
    assert a.synthesizable
    fv_seg = next(s for s in a.segments if s.dump_offset == 0x2000)
    assert fv_seg.replace is True  # whole FV can still be replaced
    file_prot = [p for p in a.protected
                 if p.file_level and 0x2000 <= p.offset < 0x6000]
    assert len(file_prot) == 1
    p = file_prot[0]
    out, _ = bb.build_output_bytes(a)
    # The NVAR FFS file bytes come from the dump; the rest of the FV is
    # the official version.
    assert out[p.offset:p.offset + p.size] == bytes(dump[p.offset:p.offset + p.size])
    assert out[p.offset:p.offset + p.size] != \
        official[p.offset - 0x2000:p.offset - 0x2000 + p.size]
    code_rel = p.offset + p.size - 0x2000
    assert out[p.offset + p.size:0x6000] == official[code_rel:0x4000]
    # Other FVs are replaced too.
    assert out[0x6000:0xA000] == off_fvs[1]
    assert out[0xA000:0xE000] == off_fvs[2]


def test_generic_proof_handles_different_deltas_per_fv_group(tmp_path):
    guid_groups = [[new_guid()] for _ in range(6)]
    off_fvs = [make_fv_variant(guid_groups[i], f"off-{i}") for i in range(6)]
    dump_fvs = [make_fv_variant(guid_groups[i], f"dump-{i}") for i in range(6)]
    official = b"".join(off_fvs)
    dump = bytearray(b"\xff" * 0x20000)
    # First three FVs sit at official_offset + 0x2000, last three at
    # official_offset + 0x6000.
    dump_offsets = [0x2000, 0x6000, 0xA000, 0x12000, 0x16000, 0x1A000]
    for d_off, fv in zip(dump_offsets, dump_fvs):
        dump[d_off:d_off + FV_LEN] = fv
    dump_p = write(tmp_path, "dump.bin", bytes(dump))
    off_p = write(tmp_path, "off.bin", official)

    a = bb.analyze(dump_p, off_p)
    assert a.synthesizable
    segs = sorted((s for s in a.segments if s.kind == "fv"),
                  key=lambda s: s.dump_offset)
    assert [s.official_offset for s in segs] == \
        [0, 0x4000, 0x8000, 0xC000, 0x10000, 0x14000]
    assert [s.dump_offset for s in segs] == dump_offsets
    out, _ = bb.build_output_bytes(a)
    expected = bytearray(dump)
    for s in segs:
        expected[s.dump_offset:s.dump_offset + FV_LEN] = \
            official[s.official_offset:s.official_offset + FV_LEN]
    assert out == bytes(expected)
    assert out[:0x2000] == bytes(dump[:0x2000])
    assert out[0x1E000:] == bytes(dump[0x1E000:])


def test_generic_proof_requires_three_matching_fvs(tmp_path):
    guids = [[new_guid()] for _ in range(2)]
    dump_fvs = [make_fv_variant(guids[i], f"dump-{i}") for i in range(2)]
    off_fvs = [make_fv_variant(guids[i], f"official-{i}") for i in range(2)]
    dump = bytearray(b"\xff" * 0x10000)
    for i, fv in enumerate(dump_fvs):
        dump[0x2000 + i * 0x4000:0x2000 + (i + 1) * 0x4000] = fv
    official = b"".join(off_fvs)
    dump_p = write(tmp_path, "dump.bin", bytes(dump))
    off_p = write(tmp_path, "off.bin", official)

    a = bb.analyze(dump_p, off_p)
    assert not a.synthesizable
    assert not [s for s in a.segments if s.kind == "fv"]
    try:
        bb.build_output_bytes(a)
    except ValueError:
        pass
    else:
        raise AssertionError("unproven generic layout must refuse synthesis")
