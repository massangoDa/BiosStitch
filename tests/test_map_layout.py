"""Generic (FV GUID set) placement proof tests on synthetic images."""
import json
import struct
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import map_layout as ml  # noqa: E402

FV_GUID = "8c8ce578-8a3d-4f1c-9935-896185c32dd3"
FV_NAME = "11111111-2222-3333-4444-555555555555"

_counter = 0


def new_guid() -> str:
    global _counter
    _counter += 1
    return str(uuid.UUID(int=0x1000000000000000000000000000 + _counter))


def make_ffs(guid, ftype=0x02, body=b"", large=False):
    hdr_size = 32 if large else 24
    size = hdr_size + len(body)
    hdr = bytearray(hdr_size)
    hdr[:16] = uuid.UUID(guid).bytes_le
    hdr[16] = 0xAA
    hdr[17] = 0xAA
    hdr[18] = ftype
    hdr[19] = 0x01 if large else 0x00
    if large:
        hdr[20:23] = b"\xff\xff\xff"
        struct.pack_into("<Q", hdr, 24, size)
    else:
        hdr[20:23] = size.to_bytes(3, "little")
    hdr[23] = 0x07
    blob = bytes(hdr) + body
    return blob + b"\x00" * ((-len(blob)) % 8)


def make_fv(files, length=0x1000, fs_guid=FV_GUID, ext_name=None):
    hl = 0x48
    b = bytearray(b"\xff" * length)
    b[:hl] = b"\x00" * hl
    b[16:32] = uuid.UUID(fs_guid).bytes_le
    struct.pack_into("<Q", b, 0x20, length)
    b[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", b, 0x2C, 0x0004FEFF)
    struct.pack_into("<H", b, 0x30, hl)
    ext_off = 0
    if ext_name is not None:
        ext_off = hl
        b[hl:hl + 16] = uuid.UUID(ext_name).bytes_le
        struct.pack_into("<I", b, hl + 16, 20)
        b[hl + 20:hl + 24] = b"\x00" * 4
        p = (hl + 20 + 7) & ~7
    else:
        p = (hl + 7) & ~7
    for f in files:
        if p + len(f) > length:
            raise ValueError("FV too small")
        b[p:p + len(f)] = f
        p = (p + len(f) + 7) & ~7
    struct.pack_into("<H", b, 0x34, ext_off)
    struct.pack_into("<II", b, 0x38, 1, length)
    struct.pack_into("<II", b, 0x40, 0, 0)
    words = struct.unpack_from("<%dH" % (hl // 2), b, 0)
    struct.pack_into("<H", b, 0x32, (-sum(words)) & 0xFFFF)
    return bytes(b)


def make_image(size, placements):
    img = bytearray(b"\xff" * size)
    for off, blob in placements:
        img[off:off + len(blob)] = blob
    return bytes(img)


def fv_with_n_files(n, length=0x1000):
    return make_fv([make_ffs(new_guid(), body=b"x") for _ in range(n)],
                   length=length)


def test_volumes_parse_files_padding_ext_header_and_checksum():
    g1, g2, gpad = new_guid(), new_guid(), new_guid()
    files = [make_ffs(g1, body=b"one"),
             make_ffs(gpad, ftype=0xF0, body=b"\xff" * 32),
             make_ffs(g2, body=b"two")]
    fv = make_fv(files, length=0x800, ext_name=FV_NAME)
    img = make_image(0x2000, [(0x400, fv)])
    vols = ml.volumes(img)
    assert len(vols) == 1
    v = vols[0]
    assert v["off"] == 0x400 and v["len"] == 0x800
    assert v["name"] == uuid.UUID(FV_NAME).bytes_le
    assert v["ids"] == frozenset({uuid.UUID(g1).bytes_le,
                                  uuid.UUID(g2).bytes_le})
    # A wrong header checksum disqualifies the whole FV.
    bad = bytearray(img)
    bad[0x400 + 0x32] ^= 0x01
    assert ml.volumes(bytes(bad)) == []


def test_volumes_large_file_and_bad_structure():
    g = new_guid()
    fv = make_fv([make_ffs(g, large=True, body=b"y" * 64)], length=0x400)
    vols = ml.volumes(make_image(0x800, [(0, fv)]))
    assert len(vols) == 1
    assert vols[0]["ids"] == frozenset({uuid.UUID(g).bytes_le})
    # Header length/checksum sanity: corrupting signature removes the FV.
    assert ml.volumes(fv.replace(b"_FVH", b"_XXX")) == []


def test_proves_three_volumes_with_same_delta():
    official_fvs = []
    dump_fvs = []
    for i in range(3):
        fv = fv_with_n_files(4 + i)
        official_fvs.append((0x1000 + i * 0x2000, fv))
        # Same file sets in the dump, shifted by +0x4000; dump content is
        # otherwise different (extra non-matching bytes around it).
        dump_fvs.append((0x5000 + i * 0x2000, fv))
    official = make_image(0x8000, official_fvs)
    dump = make_image(0xC000, dump_fvs)
    r = ml.map_layout(official, dump)
    assert r["proven"] is True
    assert r["official_volumes"] == 3 and r["dump_volumes"] == 3
    assert r["rejected"] == []
    assert r["segments"] == [
        {"official": hex(0x1000), "dump": hex(0x5000), "length": hex(0x1000)},
        {"official": hex(0x3000), "dump": hex(0x7000), "length": hex(0x1000)},
        {"official": hex(0x5000), "dump": hex(0x9000), "length": hex(0x1000)},
    ]


def test_fewer_than_min_volumes_rejected():
    fvs = [fv_with_n_files(3) for _ in range(3)]
    official = make_image(0x8000, [
        (0x1000 + i * 0x2000, fvs[i]) for i in range(3)])
    dump = make_image(0x8000, [
        (0x1000 + i * 0x2000, fvs[i]) for i in range(2)])
    r = ml.map_layout(official, dump)
    assert r["proven"] is False
    assert r["segments"] == []
    assert len(r["rejected"]) == 3
    assert all(x["reason"] == "対応を証明できない" for x in r["rejected"])
    # With min_volumes lowered, the same pair proves those two FVs.
    r2 = ml.map_layout(official, dump, min_volumes=2)
    assert r2["proven"] is True
    assert len(r2["segments"]) == 2


def test_same_requires_guid_overlap_name_fs_and_length():
    ids3 = frozenset({b"1", b"2", b"3"})
    a = {"off": 0, "len": 0x1000, "fs": b"fs", "name": None, "ids": ids3}
    d5 = {"off": 0, "len": 0x1000, "fs": b"fs", "name": None,
          "ids": frozenset({b"1", b"2", b"3", b"4", b"5"})}
    d4 = {"off": 0, "len": 0x1000, "fs": b"fs", "name": None,
          "ids": frozenset({b"1", b"2", b"4"})}
    assert ml.same(a, d5) is True           # 3/5 == 0.6
    assert ml.same(a, d4) is False          # 2/4 == 0.5
    assert ml.same({**a, "name": b"n1"}, {**d5, "name": b"n2"}) is False
    assert ml.same({**a, "name": b"n1"}, d5) is True   # one-sided name
    assert ml.same(a, {**d5, "fs": b"other"}) is False
    assert ml.same(a, {**d5, "len": 0x2000}) is False
    assert ml.same(a, {**d5, "ids": frozenset()}) is False


def test_name_mismatch_prevents_matching_volume():
    g = new_guid()
    fv = make_fv([make_ffs(g)], ext_name=FV_NAME)
    official = make_image(0x4000, [(0x1000, fv)])
    dump = make_image(0x4000, [(0x1000, fv)])
    assert ml.same(ml.volumes(official)[0], ml.volumes(dump)[0]) is True
    other_name = make_fv([make_ffs(g)], ext_name=
                         "99999999-2222-3333-4444-555555555555")
    dump2 = make_image(0x4000, [(0x1000, other_name)])
    assert ml.same(ml.volumes(official)[0], ml.volumes(dump2)[0]) is False


def test_same_official_fv_matching_two_deltas_is_ambiguous():
    # Identical layout duplicated at two offsets in the dump: each delta
    # gets 3 votes, so every official FV has two candidate positions.
    fvs = [fv_with_n_files(3, length=0x1000) for _ in range(3)]
    official = make_image(0x8000, [
        (0x1000 + i * 0x2000, fvs[i]) for i in range(3)])
    dump = make_image(0x10000, [
        (0x3000 + i * 0x2000, fvs[i]) for i in range(3)] +
        [(0x9000 + i * 0x2000, fvs[i]) for i in range(3)])
    r = ml.map_layout(official, dump)
    assert r["proven"] is False
    assert r["segments"] == []
    assert len(r["rejected"]) == 3
    assert all(x["reason"] == "候補が複数" for x in r["rejected"])


def test_overlapping_dump_placements_are_not_proven():
    # O1 and O4 share the same file set; dump FV D matches both. Two
    # deltas each collect 3 votes, but O1 and O4 resolve to the same
    # dump range -> overlap -> refuse to report any segment.
    def fv_fixed(ids):
        return make_fv([make_ffs(g, body=b"z") for g in ids])

    o1_ids = [new_guid() for _ in range(4)]
    o4_ids = list(o1_ids)  # same file set as O1
    o2_ids = [new_guid() for _ in range(4)]
    o3_ids = [new_guid() for _ in range(4)]
    o1, o2, o3, o4 = (fv_fixed(x) for x in (o1_ids, o2_ids, o3_ids, o4_ids))
    official = make_image(0x8000, [
        (0x0000, o1), (0x2000, o2), (0x4000, o3), (0x6000, o4)])
    d_fv = o1  # matches both O1 and O4
    dump = make_image(0xE000, [
        (0x5000, o2), (0x7000, o3), (0x9000, d_fv),
        (0xB000, o2), (0xD000, o3)])
    r = ml.map_layout(official, dump)
    assert r["proven"] is False
    assert r["segments"] == []
    reasons = {x["official"]: x["reason"] for x in r["rejected"]}
    assert reasons[hex(0x2000)] == "候補が複数"
    assert reasons[hex(0x4000)] == "候補が複数"


def test_cli_json_exit_codes_and_hint(tmp_path):
    official_fvs = [(0x1000 + i * 0x2000, fv_with_n_files(3))
                    for i in range(3)]
    official = make_image(0x8000, official_fvs)
    dump = make_image(0x8000, [
        (0x1000 + i * 0x2000, official_fvs[i][1]) for i in range(3)])
    off_p = tmp_path / "official.bin"
    dmp_p = tmp_path / "dump.bin"
    off_p.write_bytes(official)
    dmp_p.write_bytes(dump)
    script = Path(ml.__file__)
    proc = subprocess.run(
        [sys.executable, str(script), str(off_p), str(dmp_p)],
        check=False, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["proven"] is True and len(out["segments"]) == 3
    assert "hint" not in out

    # Not provable -> exit 1.
    one_fv = make_image(0x2000, [(0x1000, official_fvs[0][1])])
    one_p = tmp_path / "one.bin"
    one_p.write_bytes(one_fv)
    proc = subprocess.run(
        [sys.executable, str(script), str(off_p), str(one_p)],
        check=False, capture_output=True, text=True)
    assert proc.returncode == 1
    assert json.loads(proc.stdout)["proven"] is False

    # No FV in the official file -> hint to unpack first.
    plain_p = tmp_path / "plain.bin"
    plain_p.write_bytes(b"\xff" * 0x1000)
    proc = subprocess.run(
        [sys.executable, str(script), str(plain_p), str(dmp_p)],
        check=False, capture_output=True, text=True)
    assert proc.returncode == 1
    out = json.loads(proc.stdout)
    assert out["official_volumes"] == 0 and "hint" in out

    # Wrong argument count -> usage error.
    proc = subprocess.run([sys.executable, str(script)], check=False,
                          capture_output=True, text=True)
    assert proc.returncode != 0 and "usage" in proc.stderr.lower()
