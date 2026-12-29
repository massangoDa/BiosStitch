"""Inspector address inspector methods of MainWindow."""
from __future__ import annotations

import copy
import html
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGroupBox,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QProgressBar, QPushButton, QSplitter, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
    QWidget,
)

import bios_builder as bb
import change_predictor as cp
import content_inspector as ci
import diagnostics as dg
import hidden_settings as hset
import tools_setup

from gui_widgets import STATES, state_text


class InspectorMixin:
    def set_inspector(self, offset: int, title: str = "") -> None:
        self.inspector_address = offset
        self.inspector_title = title
        self.inspector_addr_edit.setText(f"0x{offset:08x}")
        self._refresh_inspector()

    def on_inspector_go(self) -> None:
        text = self.inspector_addr_edit.text().strip()
        try:
            offset = int(text, 0)
        except ValueError:
            QMessageBox.warning(self, "番地が読めない",
                                "0x00700000 のような16進数で入れてください")
            return
        self.set_inspector(offset, "指定番地")

    def _first_diff_in(self, start: int, size: int) -> int:
        """First byte that actually changes inside [start, start+size).

        The preview ranges are 4 KiB-granular; clicking a segment should
        land on the exact changed byte (not the head of a whole 4 KiB
        block, and not a possibly identical segment start such as
        Descriptor offset 0 when the broken signature is at 0x10).
        """
        before = self._dump_bytes()
        after = self._preview_bytes
        if before and after and len(before) == len(after) and size > 0:
            end = min(start + size, len(before))
            pos = max(0, start)
            while pos < end:
                blk_end = min((pos // 0x1000 + 1) * 0x1000, end)
                if before[pos:blk_end] != after[pos:blk_end]:
                    for i in range(pos, blk_end):
                        if before[i] != after[i]:
                            return i
                pos = blk_end
            # No actual byte changed in the segment: keep its start.
            return max(0, start)
        for range_start, range_end in self._preview_ranges:
            if range_start < start + size and range_end > start:
                return max(range_start, start)
        return start

    def _jump_diff(self, direction: int) -> None:
        if not self._preview_ranges:
            return
        current = self.inspector_address or 0
        starts = [self._first_diff_in(s, max(e - s, 1))
                  for s, e in self._preview_ranges]
        if direction > 0:
            targets = [x for (s, _e), x in zip(self._preview_ranges, starts)
                       if s > current]
            target = targets[0] if targets else starts[0]
        else:
            targets = [x for (s, _e), x in zip(self._preview_ranges, starts)
                       if s < current]
            target = targets[-1] if targets else starts[-1]
        self.set_inspector(target, "差分箇所")

    def _dump_bytes(self) -> bytes | None:
        path = (self.analysis.dump_path if self.analysis else
                self.diagnosis.path if self.diagnosis else
                self.dump_edit.text().strip())
        if not path:
            return None
        if self._dump_cache and self._dump_cache[0] == path:
            return self._dump_cache[1]
        try:
            data = Path(path).read_bytes()
        except OSError:
            return None
        self._dump_cache = (path, data)
        return data

    def _inspector_regions_fvs_protected(self, data: bytes):
        if self.analysis:
            return (self.analysis.dump_regions, self.analysis.dump_fvs,
                    self.analysis.protected)
        regions = bb.parse_ifd(data) or bb.descriptor_regions(data)[0]
        fvs = bb.scan_fvs(data)
        key = bb.sha256(data)
        if not self._protected_cache or self._protected_cache[0] != key:
            self._protected_cache = (
                key, bb.find_protected(data, b"", None, regions, fvs))
        return regions, fvs, self._protected_cache[1]

    def _refresh_inspector(self) -> None:
        if not hasattr(self, "inspector_info"):
            return
        self.prev_diff_btn.setEnabled(bool(self._preview_ranges))
        self.next_diff_btn.setEnabled(bool(self._preview_ranges))
        if self.inspector_address is None:
            return
        data = self._dump_bytes()
        if data is None:
            self.inspector_info.setPlainText("ダンプが開かれていない")
            self.inspector_hex.clear()
            return
        offset = max(0, min(self.inspector_address, len(data) - 1))
        context = self.inspector_context.currentData() or 4096
        start = max(0, (offset - context // 2) & ~0xF)
        end = min(len(data), start + context)
        start = max(0, end - context)
        after = self._preview_bytes
        regions, fvs, protected = self._inspector_regions_fvs_protected(data)
        lines = []
        if self.inspector_title:
            lines.append(self.inspector_title)
        lines += ci.describe_address(
            data, offset, regions=regions, fvs=fvs, protected=protected,
            after=after, window=(start, end))
        self.inspector_info.setPlainText("\n".join(lines))
        self.inspector_hex.setHtml(self._hex_diff_html(
            data, after, start, end, offset, protected))

    def _hex_diff_html(self, before: bytes, after: bytes | None,
                       start: int, end: int, focus: int,
                       protected: list) -> str:
        """Readable hex diff: one line for unchanged 16-byte rows, and
        `<` (before) / `>` (after) lines for rows that actually change.

        Changed bytes are highlighted red (old) / green (new); the
        selected address is yellow; protected identity bytes show `**`
        so serials/keys never reach the screen.
        """
        dark = self.palette().window().color().lightness() < 128
        old_bg = "#7A1F1F" if dark else "#FFD7D7"
        new_bg = "#1E5A2A" if dark else "#D7F5DC"
        focus_bg = "#5A4A00" if dark else "#FFF3B0"
        mask_fg = "#8A8F98"
        masked = [(p.offset, p.offset + p.size) for p in protected]

        def is_masked(pos: int) -> bool:
            return any(a <= pos < b for a, b in masked)

        def span(text: str, bg: str | None = None, fg: str | None = None) -> str:
            style = []
            if bg:
                style.append(f"background:{bg}")
            if fg:
                style.append(f"color:{fg}")
            if not style:
                return html.escape(text)
            return f'<span style="{" ;".join(style)}">{html.escape(text)}</span>'

        def row(data: bytes, other: bytes | None, pos: int, side: str,
                row_changed: bool) -> str:
            cells, ascii_cells = [], []
            for i in range(16):
                p = pos + i
                if p >= end:
                    cells.append("  ")
                    ascii_cells.append(" ")
                    continue
                changed = (row_changed and other is not None
                           and data[p] != other[p])
                if is_masked(p):
                    text, ch = "**", "*"
                else:
                    text = f"{data[p]:02x}"
                    ch = chr(data[p]) if 0x20 <= data[p] < 0x7F else "."
                bg = None
                fg = mask_fg if is_masked(p) else None
                if changed:
                    bg = old_bg if side == "before" else new_bg
                if p == focus:
                    bg = focus_bg
                cells.append(span(text, bg, fg))
                ascii_cells.append(span(ch, bg, fg))
            marker = "&lt; " if side == "before" and row_changed else (
                "&gt; " if side == "after" and row_changed else "  ")
            return (marker + f"0x{pos:08x}  " + " ".join(cells)
                    + "  |" + "".join(ascii_cells) + "|")

        out = []
        for pos in range(start, end, 16):
            if after is not None:
                row_changed = any(
                    pos + i < end and before[pos + i] != after[pos + i]
                    for i in range(16))
            else:
                row_changed = False
            if row_changed:
                out.append(row(before, after, pos, "before", True))
                out.append(row(after, before, pos, "after", True))
            else:
                out.append(row(before, after, pos, "before", False))
        return ('<pre style="margin:0;">' + "\n".join(out) + "</pre>")

    def on_protected_selected(self) -> None:
        if not self.analysis:
            return
        p = None
        for item in self.prot_table.selectedItems():
            data = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(data, bb.ProtectedRange):
                p = data
                break
        if p is None:
            return
        self.detail.setPlainText(
            f"保護範囲: {p.kind}\n番地: 0x{p.offset:08x} から {p.size} B\n"
            f"確度: {p.confidence}\nプレビュー: {p.preview}\n"
            f"備考: {p.note or '（なし）'}")
        self.set_inspector(p.offset, f"保護範囲 {p.kind}")

    # ------------------------------------------------------------- workflow
    def on_copy_log(self) -> None:
        QApplication.clipboard().setText(self.log.toPlainText())
        self.log_copy_btn.setText("コピーした")
        QTimer.singleShot(
            1500, lambda: self.log_copy_btn.setText("ログをコピー"))

