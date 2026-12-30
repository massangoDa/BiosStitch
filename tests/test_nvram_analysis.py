"""AMI NVAR analysis tests (synthetic stores, read-only)."""
from __future__ import annotations

import hashlib
import struct
import uuid
from types import SimpleNamespace

import nvram_analysis as nv

NV_FV_GUID = "fff12b8d-7696-4c8b-a985-2747075b4f50"
SETUP_GUID = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9"
OTHER_GUID = "11111111-2222-3333-4444-555555555555"


def entry(name: str, data: bytes, guid_index: int = 0,
          valid: bool = True, next_dist: int = 0xFFFFFF,
          size_override: int | None = None) -> bytes:
    name_b = name.encode() + b"\x00"
    size = size_override or (10 + 1 + len(name_b) + len(data))
    attrs = 0x03 | (0x80 if valid else 0)
    hdr = (b"NVAR" + struct.pack("<H", size)
           + next_dist.to_bytes(3, "little") + bytes([attrs, guid_index]))
    return hdr + name_b + data


def store_body(entries: list[bytes], guids: list[str],
               total: int = 0x4000) -> bytes:
    body = bytearray(b"\xff" * total)
    pos = 0
    for e in entries:
        body[pos:pos + len(e)] = e
        pos += len(e)
    # GUID table at the end, index 0 = last 16 bytes.
    for i, g in enumerate(guids):
        off = total - (i + 1) * 16
        body[off:off + 16] = uuid.UUID(g).bytes_le
    return bytes(body)


def image(body: bytes) -> bytes:
    # One FFS file holding the store, inside an NVRAM FV.
    ffs = bytearray(24)
    ffs[0:16] = uuid.UUID(OTHER_GUID).bytes_le
    ffs[18] = 0x07
    size = 24 + len(body)
    ffs[20:23] = size.to_bytes(3, "little")
    ffs[23] = 0xF8
    fv_size = 0x48 + ((size + 7) & ~7)
    fv = bytearray(b"\xff" * fv_size)
    fv[16:32] = uuid.UUID(NV_FV_GUID).bytes_le
    struct.pack_into("<Q", fv, 32, fv_size)
    fv[40:44] = b"_FVH"
    struct.pack_into("<H", fv, 48, 0x48)
    fv[0x48:0x48 + 24] = ffs
    fv[0x48 + 24:0x48 + 24 + len(body)] = body
    return bytes(fv)


def normal_image() -> bytes:
    setup_v1 = entry("Setup", bytes([1, 2, 3, 4]), valid=False)
    setup_v2 = entry("Setup", bytes([1, 9, 3, 4]))
    other = entry("Timeout", b"\x05\x00", guid_index=1)
    defaults_inner = store_body(
        [entry("Setup", bytes([1, 2, 3, 4]))], [SETUP_GUID],
        total=0x200)
    std = entry("StdDefaults", defaults_inner.rstrip(b"\xff"))
    return image(store_body(
        [std, setup_v1, setup_v2, other],
        [SETUP_GUID, OTHER_GUID]))


def test_normal_store_no_false_warnings():
    r = nv.analyze_nvram(normal_image(), ifr_items=[])
    assert r.verdict == nv.SEV_OK
    assert len(r.stores) == 1 and not r.stores[0].template
    assert r.stores[0].free > 8192
    setup = next(v for v in r.variables if v.name == "Setup")
    assert setup.guid == SETUP_GUID
    assert len(setup.versions) == 2
    assert setup.latest.data == bytes([1, 9, 3, 4])
    # Version diff: one byte at offset 1.
    assert len(r.setup_diffs) == 1
    diffs = r.setup_diffs[0][1]
    assert [(d.offset, d.old, d.new) for d in diffs] == [(1, 2, 9)]
    # StdDefaults diff is information, not a warning.
    assert r.defaults_diff_count == 1
    assert all(f.severity != nv.SEV_WARN for f in r.findings)


def test_oversized_entry_is_bad():
    bad = entry("Setup", b"\x01\x02", size_override=0xFF00)
    r = nv.analyze_nvram(image(store_body([bad], [SETUP_GUID])),
                         ifr_items=[])
    assert r.verdict == nv.SEV_BAD
    assert any("サイズが範囲外" in f.title for f in r.findings)


def test_broken_next_distance_is_bad():
    e1 = entry("Setup", b"\x01", next_dist=0x100)
    e2 = entry("Timeout", b"\x02", guid_index=1)
    r = nv.analyze_nvram(
        image(store_body([e1, e2], [SETUP_GUID, OTHER_GUID])),
        ifr_items=[])
    assert r.verdict == nv.SEV_BAD
    assert any("次版への距離" in f.title for f in r.findings)


def test_broken_link_is_bad():
    body = bytearray(store_body(
        [entry("Setup", b"\x01")], [SETUP_GUID]))
    pos = len(entry("Setup", b"\x01"))
    body[pos:pos + 8] = b"GARBAGE!"
    r = nv.analyze_nvram(image(bytes(body)), ifr_items=[])
    assert r.verdict == nv.SEV_BAD
    assert any("つながりが途切れている" in f.title for f in r.findings)


def _ifr_item(value_options=None, rng=None):
    return SimpleNamespace(
        var_name="Setup", var_guid=SETUP_GUID, offset=0, width=1,
        prompt="Test Setting",
        options=[{"value": v} for v in (value_options or [])],
        range=rng)


def test_ifr_out_of_range_value():
    img = image(store_body(
        [entry("Setup", bytes([7, 0, 0, 0]))], [SETUP_GUID]))
    r = nv.analyze_nvram(img, ifr_items=[_ifr_item([0, 1, 2])])
    assert r.ifr_checked == 1
    assert len(r.ifr_out_of_range) == 1
    rec = r.ifr_out_of_range[0]
    assert rec["prompt"] == "Test Setting"
    assert rec["value"] == 7 and "0/1/2" in rec["allowed"]
    assert any(f.severity == nv.SEV_WARN for f in r.findings)


def test_ifr_in_range_value_ok():
    img = image(store_body(
        [entry("Setup", bytes([1, 0, 0, 0]))], [SETUP_GUID]))
    r = nv.analyze_nvram(
        img, ifr_items=[_ifr_item(rng={"min": 0, "max": 10})])
    assert r.ifr_checked == 1
    assert r.ifr_out_of_range == []


def test_unknown_variable_reported_not_guessed():
    r = nv.analyze_nvram(normal_image(), ifr_items=[])
    assert "Timeout" in r.unknown_variables
    assert any(f.severity == nv.SEV_UNKNOWN for f in r.findings)


def test_secret_values_never_exposed():
    secret = entry("AdminPassword", b"hunter2-secret", guid_index=1)
    img = image(store_body(
        [entry("Setup", b"\x01"), secret], [SETUP_GUID, OTHER_GUID]))
    r = nv.analyze_nvram(img, ifr_items=[])
    var = next(v for v in r.variables if v.name == "AdminPassword")
    assert var.latest.public_data() is None
    import json
    assert "hunter2" not in json.dumps(r.to_dict())


def test_free_space_threshold_configurable():
    img = normal_image()
    r = nv.analyze_nvram(img, free_warn_bytes=10 ** 9, ifr_items=[])
    assert any("空きが少ない" in f.title for f in r.findings)
    r2 = nv.analyze_nvram(img, free_warn_bytes=0, ifr_items=[])
    assert not any("空きが少ない" in f.title for f in r2.findings)


def test_source_bytes_unchanged(tmp_path):
    img = normal_image()
    path = tmp_path / "dump.bin"
    path.write_bytes(img)
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    nv.analyze_nvram(path.read_bytes(), ifr_items=[])
    after = hashlib.sha256(path.read_bytes()).hexdigest()
    assert before == after


def data_only(data: bytes, next_dist: int = 0xFFFFFF) -> bytes:
    size = 10 + len(data)
    return (b"NVAR" + struct.pack("<H", size)
            + next_dist.to_bytes(3, "little") + bytes([0x88]) + data)


def ext_entry(name: str, data: bytes, guid_index: int = 0,
              ext_len: int = 40) -> bytes:
    # Authenticated variable: ASCII name, extended header at the end
    # whose last 2 bytes are the extended header length.
    name_b = name.encode() + b"\x00"
    size = 10 + 1 + len(name_b) + len(data) + ext_len
    attrs = 0x80 | 0x40 | 0x10 | 0x02 | 0x01
    hdr = (b"NVAR" + struct.pack("<H", size)
           + (0xFFFFFF).to_bytes(3, "little")
           + bytes([attrs, guid_index]))
    ext = b"\x00" * (ext_len - 2) + struct.pack("<H", ext_len)
    return hdr + name_b + data + ext


def test_extended_header_at_end_name_and_data():
    img = image(store_body(
        [ext_entry("dbx", b"\x01\x02\x03"),
         ext_entry("CurrentPolicy", b"\x05")],
        [SETUP_GUID]))
    r = nv.analyze_nvram(img, ifr_items=[])
    names = {v.name: v for v in r.variables}
    assert names["dbx"].latest.data == b"\x01\x02\x03"
    assert names["CurrentPolicy"].latest.data == b"\x05"
    assert not any(f.severity == nv.SEV_BAD for f in r.findings)


def test_data_only_history_chain_matches_reference_model():
    # Named head -> data-only newer versions via next distance.
    head = entry("Setup", bytes([1]), valid=True)
    hist1 = data_only(bytes([2]))
    head = entry("Setup", bytes([1]), valid=True,
                 next_dist=len(head))
    hist1 = data_only(bytes([2]), next_dist=len(hist1))
    hist2 = data_only(bytes([3]))
    img = image(store_body([head, hist1, hist2], [SETUP_GUID]))
    r = nv.analyze_nvram(img, ifr_items=[])
    setup = next(v for v in r.variables if v.name == "Setup")
    assert [e.data for e in setup.versions] == [
        bytes([1]), bytes([2]), bytes([3])]
    assert setup.latest.data == bytes([3])
    assert setup.valid
    assert not any("次版への距離" in f.title for f in r.findings)
    # No unnamed data-only variable is listed.
    assert all(v.name for v in r.variables)


def test_next_distance_to_non_data_only_is_bad():
    head = entry("Setup", bytes([1]))
    head = entry("Setup", bytes([1]), next_dist=len(head))
    other = entry("Timeout", bytes([2]), guid_index=1)
    img = image(store_body([head, other], [SETUP_GUID, OTHER_GUID]))
    r = nv.analyze_nvram(img, ifr_items=[])
    assert any("次版への距離" in f.title for f in r.findings)
