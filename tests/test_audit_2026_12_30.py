"""Regression tests for the 2026-12-29 v0.9 audit high defects.

1. Sorting segment/protected tables desyncing checked rows.
2. FV-crossing slice saving a byte-identical output as "replaced".
3. Size-only placement classification (full image with a different
   layout, ME-like file matching the BIOS region size, .rcv size
   match beating container detection).
4. Changing the official-file field after analysis not invalidating
   it (including a field changed while the analysis job was running).

Synthetic images only; no real dumps, no identity values asserted.
"""
import hashlib
import os
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))
import bios_builder as bb  # noqa: E402
import test_bios_builder as tbb  # noqa: E402


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(bytes(data))
    return p


def set_flreg(img: bytearray, idx: int, base: int, size: int) -> None:
    flreg = (base >> 12) | (((base + size - 1) >> 12) << 16)
    struct.pack_into("<I", img, 0x40 + idx * 4, flreg)


def me_like(size: int) -> bytes:
    data = bytearray(size)
    for i in range(size // 0x1000):
        block = hashlib.sha256(b"ME" + i.to_bytes(4, "little")).digest()
        data[i * 0x1000:(i + 1) * 0x1000] = block * 128
    data[0:4] = b"$FPT"
    return bytes(data)


# ---------------------------------------------------------- defect 2

def fv_crossing_slice(tmp_path):
    """Slice covering a gap tail + the whole identity FV.

    The only change is in the gap part outside the fully-contained FV
    child, and the FV child is identity/identical, so no child is
    recommended for replacement.
    """
    start, size = 0x6F0000, 0x20000  # FV is at 0x700000, size 0x10000
    slice_data = bytearray(tbb.DUMP[start:start + size])
    slice_data[0x1000:0x2000] = b"\x42" * 0x1000
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, "slice.bin", slice_data)
    return dump, off, start


def test_fv_crossing_slice_parent_not_counted(tmp_path):
    dump, off, _start = fv_crossing_slice(tmp_path)
    a = bb.analyze(dump, off)
    assert a.synthesizable
    seg = next(s for s in a.segments if s.kind == "slice")
    # The slice row is a parent: child checkboxes decide, it is not
    # itself one replaced segment.
    assert not seg.replace and not seg.recommend_replace
    assert not any(s.replace for s in a.segments)
    out, _checks = bb.build_output_bytes(a)
    assert out == tbb.DUMP
    # ...and the identical result must not be saved as "repaired".
    target = tmp_path / "out.bin"
    with pytest.raises(ValueError):
        bb.synthesize(a, target)
    assert not target.exists()


def test_fv_crossing_slice_child_copy_only_copies_child(tmp_path):
    start, size = 0x6F0000, 0x20000
    slice_data = bytearray(tbb.DUMP[start:start + size])
    slice_data[0x1000:0x2000] = b"\x42" * 0x1000       # gap part (crossed)
    slice_data[0x10000 + 0x8000] ^= 0xFF               # inside the FV
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, "slice.bin", slice_data)
    a = bb.analyze(dump, off)
    fv = next(s for s in a.segments if s.kind == "fv")
    fv.replace = True  # user checks the FV child row
    out, _checks = bb.build_output_bytes(a)
    # Child range copied, crossed gap part kept from the dump.
    assert out[0x700000 + 0x8000] == slice_data[0x10000 + 0x8000]
    assert out[start + 0x1000:start + 0x2000] == \
        tbb.DUMP[start + 0x1000:start + 0x2000]


def test_synthesize_refuses_identical_output(tmp_path):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    same = write(tmp_path, "same_bios.bin", tbb.DUMP[0x400000:])
    a = bb.analyze(dump, same)
    assert not any(s.replace for s in a.segments)
    # Preview bytes stay available; saving them as repaired does not.
    preview, _checks = bb.build_output_bytes(a)
    assert preview == tbb.DUMP
    target = tmp_path / "out.bin"
    with pytest.raises(ValueError):
        bb.synthesize(a, target)
    assert not target.exists()


# ---------------------------------------------------------- defect 3

def test_full_image_different_layout_not_synthesizable(tmp_path):
    official = bytearray(tbb.make_image(
        0xBB, b"ZZZ9999", b"PPPPP-22222-WWWWW-33333-BBBBB"))
    # Same total size, but ME/BIOS layout differs (BIOS 0x300000).
    set_flreg(official, 2, 0x10000, 0x4F0000)   # ME
    set_flreg(official, 1, 0x500000, 0x300000)  # BIOS
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, "official_full.bin", official)
    a = bb.analyze(dump, off)
    assert a.classification != "フルSPIイメージ"
    assert a.confidence == "低"
    assert not a.synthesizable
    # Descriptor/GbE sizes match, but they must not become replaceable.
    assert all(s.official_offset is None for s in a.segments)
    with pytest.raises(ValueError):
        bb.synthesize(a, tmp_path / "out.bin")
    with pytest.raises(ValueError):
        bb.select_official_full_base(a)


def test_full_image_partial_layout_diff_is_medium(tmp_path):
    official = bytearray(tbb.make_image(
        0xBB, b"ZZZ9999", b"PPPPP-22222-WWWWW-33333-BBBBB"))
    set_flreg(official, 3, 0x1000, 0x1000)  # GbE smaller; BIOS same
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, "official_full.bin", official)
    a = bb.analyze(dump, off)
    assert a.classification == "フルSPIイメージ"
    assert a.confidence == "中"  # not 高: layout is not identical
    assert a.synthesizable
    gbe = next(s for s in a.segments if s.name == "GbE")
    assert gbe.official_offset is None and not gbe.replace
    bios = next(s for s in a.segments if s.name == "BIOS")
    assert bios.official_offset is not None


def test_me_like_file_matching_bios_size_rejected(tmp_path):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, "me_region.bin", me_like(0x400000))  # = BIOS size
    a = bb.analyze(dump, off)
    assert not a.classification.startswith("BIOS region")
    assert not a.synthesizable
    assert any("ME" in r for r in a.reasons)
    with pytest.raises(ValueError):
        bb.synthesize(a, tmp_path / "out.bin")


def test_bios_like_file_matching_me_size_rejected(tmp_path):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    # BIOS content (FV inside) cut to exactly the ME region size.
    off = write(tmp_path, "bios_as_me.bin", tbb.OFFICIAL_BIOS[:0x3F0000])
    a = bb.analyze(dump, off)
    assert not a.classification.startswith("ME/CSME region")
    assert not a.synthesizable


def test_ambiguous_region_size_content_decides(tmp_path):
    # Dump where ME and BIOS regions share one size: content, not the
    # BIOS-first size preference, must decide which region a file is.
    dump_img = bytearray(tbb.DUMP)
    set_flreg(dump_img, 1, 0x400000, 0x3F0000)  # BIOS = ME size
    dump = write(tmp_path, "dump.bin", dump_img)
    off_me = write(tmp_path, "me.bin", me_like(0x3F0000))
    a = bb.analyze(dump, off_me)
    assert a.classification.startswith("ME/CSME region")
    assert a.synthesizable
    off_bios = write(tmp_path, "bios.bin", tbb.OFFICIAL_BIOS[:0x3F0000])
    a2 = bb.analyze(dump, off_bios)
    assert a2.classification.startswith("BIOS region")
    assert a2.synthesizable


@pytest.mark.parametrize("name", ["update.rcv", "update.exe", "update.cap"])
def test_container_suffix_beats_region_size_match(tmp_path, name):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    # Exactly BIOS-region-sized, BIOS content -- still a container.
    off = write(tmp_path, name, tbb.OFFICIAL_BIOS)
    a = bb.analyze(dump, off)
    assert "コンテナ" in a.classification
    assert not a.synthesizable
    with pytest.raises(ValueError):
        bb.synthesize(a, tmp_path / "out.bin")


def test_container_suffix_beats_full_size_match(tmp_path):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    full = tbb.make_image(0xBB, b"ZZZ9999",
                          b"PPPPP-22222-WWWWW-33333-BBBBB")
    off = write(tmp_path, "update.rcv", full)
    a = bb.analyze(dump, off)
    assert "コンテナ" in a.classification
    assert not a.synthesizable


# ------------------------------------------------------- defects 1, 4
# GUI tests: skipped where PySide6 is unavailable.

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import Qt  # noqa: E402
    from PySide6.QtWidgets import QApplication  # noqa: E402
    _app = QApplication.instance() or QApplication([])
    HAS_PYSIDE6 = True
except Exception:  # noqa: BLE001 - no Qt / no display libs: GUI tests skip
    HAS_PYSIDE6 = False

gui_only = pytest.mark.skipif(not HAS_PYSIDE6,
                              reason="GUI tests need PySide6")


@pytest.fixture()
def window(monkeypatch):
    import gui as gui_mod
    monkeypatch.setattr(gui_mod.tools_setup, "tools_ready", lambda: True)
    win = gui_mod.MainWindow()
    yield win
    win.close()
    win.deleteLater()


def fill_window(window, tmp_path, official_data, official_name="official.bin"):
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off = write(tmp_path, official_name, official_data)
    window.dump_edit.setText(str(dump))
    window.official_edit.setText(str(off))
    a = bb.analyze(dump, off)
    window.analysis = a
    window._analysis_key = window._source_key(a.dump_path, a.official_path)
    window._fill_segments()
    window._update_build_state()
    return dump, off, a


@gui_only
def test_gui_sorting_tables_keeps_checkbox_mapping(window, tmp_path):
    full = tbb.make_image(0xBB, b"ZZZ9999",
                          b"PPPPP-22222-WWWWW-33333-BBBBB")
    _dump, _off, a = fill_window(window, tmp_path, full)
    before = [s.name for _r, s, _i in window._segment_rows()]
    window.seg_table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
    window.prot_table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
    rows = window._segment_rows()
    assert [s.name for _r, s, _i in rows] != before  # sort really moved rows
    # Checked visual rows are exactly the segments synthesis will use.
    chosen = window._selected_replacements()
    checked_visual = {id(s) for _r, s, item in rows
                      if item.checkState() == Qt.CheckState.Checked
                      and s.kind in ("fv", "gap")}
    assert {id(s) for s in chosen if s.kind in ("fv", "gap")} == checked_visual
    assert not any(s.kind == "region" for s in chosen)
    # Checking the visual ME/CSME row flips only the ME segment.
    for _r, seg, item in rows:
        if seg.name.strip() == "ME/CSME":
            item.setCheckState(Qt.CheckState.Checked)
    chosen = window._selected_replacements()
    assert [s.name.strip() for s in chosen if s.kind == "region"] == ["ME/CSME"]
    # Unchecking the first visual protected row disables exactly it.
    prows = window._protected_rows()
    assert len(prows) >= 2
    _r, first_prot, first_item = prows[0]
    first_item.setCheckState(Qt.CheckState.Unchecked)
    window._selected_replacements()
    assert [p for p in a.protected if not p.enabled] == [first_prot]


@gui_only
def test_gui_official_change_clears_analysis(window, tmp_path):
    _dump, _off, _a = fill_window(window, tmp_path, tbb.OFFICIAL_BIOS)
    other = write(tmp_path, "other.bin", tbb.OFFICIAL_BIOS)
    window.official_edit.setText(str(other))
    assert window.analysis is None
    assert not window.build_btn.isEnabled()


@gui_only
def test_gui_stale_analysis_result_dropped(window, tmp_path):
    # Field changed while the analysis job was running: the finishing
    # job must not install a result for the previous official file.
    dump = write(tmp_path, "dump.bin", tbb.DUMP)
    off_a = write(tmp_path, "a.bin", tbb.OFFICIAL_BIOS)
    off_b = write(tmp_path, "b.bin", tbb.OFFICIAL_BIOS)
    window.dump_edit.setText(str(dump))
    window.official_edit.setText(str(off_a))
    stale = bb.analyze(dump, off_a)
    window.official_edit.setText(str(off_b))
    window._analyzed(stale)
    assert window.analysis is None
    assert not window.build_btn.isEnabled()


@gui_only
def test_gui_fv_crossing_slice_build_disabled(window, tmp_path):
    dump, off, _start = fv_crossing_slice(tmp_path)
    window.dump_edit.setText(str(dump))
    window.official_edit.setText(str(off))
    a = bb.analyze(dump, off)
    window.analysis = a
    window._analysis_key = window._source_key(a.dump_path, a.official_path)
    window._fill_segments()
    window._update_build_state()
    assert window._selected_replacements() == []
    assert not window.build_btn.isEnabled()
    for _r, seg, item in window._segment_rows():
        if seg.kind == "slice":
            assert not (item.flags() & Qt.ItemFlag.ItemIsEnabled)
