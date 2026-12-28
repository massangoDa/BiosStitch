#!/usr/bin/env python3
"""BiosStitch GUI (PySide6).

Design: bios-tool-gui-design skill. The region map is the main actor;
conclusion counts, per-item evidence, and next action are always
visible. The GUI never invents verdicts -- it displays what
diagnostics.py / bios_builder.py computed. Originals are read-only;
synthesis defaults to keeping every segment.
"""
from __future__ import annotations

import html
import operator
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGroupBox,
    QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QProgressBar,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QTextEdit,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

import bios_builder as bb
import content_inspector as ci
import diagnostics as dg
import tools_setup

# state -> (symbol, label, light color, dark color)
STATES = {
    "bad": ("✕", "異常あり", "#B3261E", "#F2B8B5"),
    "warn": ("!", "注意", "#8A5A00", "#FFD479"),
    "ok": ("✓", "異常未検出", "#1E6B3A", "#8FD0A5"),
    "unknown": ("?", "未確認", "#5F6368", "#B8BDC4"),
    "info": ("i", "情報", "#1F5AA6", "#9CC2F2"),
}
SEVERITY_STATE = {"致命": "bad", "重大": "bad", "注意": "warn", "情報": "info"}


def state_text(state: str) -> str:
    symbol, label, _, _ = STATES[state]
    return f"{symbol} {label}"


class Worker(QThread):
    """Run one job off the UI thread.

    The job receives (cancel_event, progress) where progress(text)
    is safe to call from the worker thread (it goes through a Qt
    signal).  External-tool jobs watch cancel_event and kill their
    child process; pure-Python jobs cannot be interrupted mid-call,
    so a cancel during one discards its result instead of applying it.
    """
    done = Signal(object)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn
        self.cancel_event = threading.Event()

    def run(self) -> None:
        try:
            result = self._fn(self.cancel_event, self.progress.emit)
        except Exception as e:  # noqa: BLE001
            self.failed.emit(str(e))
            return
        if self.cancel_event.is_set():
            self.failed.emit("中止した")
            return
        self.done.emit(result)


class RegionMap(QWidget):
    """Address-ordered band of regions/segments. Small regions keep a
    minimum clickable width; real size is always shown as text."""
    selected = Signal(int)

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(64)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.items: list[dict] = []  # name, offset, size, state
        self.current = -1
        self._rects: list[tuple[int, int]] = []

    def set_items(self, items: list[dict]) -> None:
        self.items = items
        self.current = -1
        self.update()

    def _layout(self) -> list[tuple[int, int]]:
        width = max(self.width() - 16, 100)
        total = sum(max(i["size"], 1) for i in self.items) or 1
        min_w = 72
        widths = [max(min_w, int(width * i["size"] / total))
                  for i in self.items]
        scale = width / max(sum(widths), 1)
        rects, x = [], 8
        for w in widths:
            w = max(24, int(w * scale))
            rects.append((x, w))
            x += w
        return rects

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        dark = self.palette().window().color().lightness() < 128
        if not self.items:
            painter.drawText(8, 24, "区画マップ（診断または解析で表示）")
            return
        self._rects = self._layout()
        mono = QFont("monospace")
        mono.setPointSize(8)
        for idx, (item, (x, w)) in enumerate(zip(self.items, self._rects)):
            symbol, _label, light, dark_c = STATES[item["state"]]
            color = QColor(dark_c if dark else light)
            painter.setPen(QPen(color, 2 if idx == self.current else 1))
            painter.setBrush(color.lighter(185 if not dark else 45))
            painter.drawRoundedRect(x, 8, w - 4, 40, 4, 4)
            painter.setPen(QPen(self.palette().text().color()))
            painter.setFont(QFont())
            painter.drawText(x + 4, 24, f"{symbol} {item['name']}"[:max(4, w // 9)])
            painter.setFont(mono)
            painter.drawText(x + 4, 40, bb.fmt_size(item["size"]))
        painter.setFont(mono)
        painter.drawText(8, 62, "番地順。クリックか←→キーで選択")

    def mousePressEvent(self, event) -> None:
        x = event.position().x()
        for idx, (rx, w) in enumerate(self._rects):
            if rx <= x < rx + w:
                self.current = idx
                self.selected.emit(idx)
                self.update()
                return

    def keyPressEvent(self, event) -> None:
        if not self.items:
            return
        if event.key() == Qt.Key.Key_Right:
            self.current = min(len(self.items) - 1, self.current + 1)
        elif event.key() == Qt.Key.Key_Left:
            self.current = max(0, self.current - 1)
        else:
            return
        self.selected.emit(self.current)
        self.update()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("BiosStitch — BIOS診断・比較・合成")
        self.resize(1680, 880)
        self.setMinimumWidth(1280)
        self.analysis: bb.Analysis | None = None
        self.diagnosis: dg.Diagnosis | None = None
        self.worker: Worker | None = None
        self.extracted_candidates: list[Path] = []
        self.output_path: str | None = None
        self._filling = False
        self._auto_diag_key = None
        self.inspector_address: int | None = None
        self.inspector_title = ""
        self._preview_bytes: bytes | None = None
        self._preview_ranges: list[tuple[int, int]] = []
        self._dump_cache: tuple[str, bytes] | None = None
        self._protected_cache: tuple[str, list] | None = None

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        self.file_info = QLabel("ダンプを開いてください")
        self.file_info.setFont(QFont("monospace"))
        layout.addWidget(self.file_info)

        tools_row = QHBoxLayout()
        self.tools_status = QLabel("外部ツール: 確認中…")
        self.tools_retry_btn = QPushButton("外部ツールを再試行")
        self.tools_retry_btn.setVisible(False)
        self.tools_retry_btn.clicked.connect(self.on_tools_retry)
        tools_row.addWidget(self.tools_status, stretch=1)
        tools_row.addWidget(self.tools_retry_btn)
        layout.addLayout(tools_row)

        # Three panes: left = file tree, center = the existing
        # conclusion / region map / tables, right = before/after
        # replacement preview plus the selected item's evidence.
        main_splitter = QSplitter(Qt.Orientation.Horizontal)

        # ---- left: file tree ----
        left = QWidget()
        left.setMinimumWidth(260)
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(6)
        files_title = QLabel("ファイル")
        files_title.setFont(QFont("", -1, QFont.Weight.Bold))
        left_layout.addWidget(files_title)
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["ファイル / 区画", "サイズ"])
        self.file_tree.setColumnWidth(0, 210)
        self.file_tree.itemClicked.connect(self.on_tree_clicked)
        self.file_tree.itemDoubleClicked.connect(self.on_tree_double_clicked)
        left_layout.addWidget(self.file_tree, stretch=1)
        self.dump_edit = self._path_field(
            left_layout, "ダンプ",
            "チップから読み出した元ファイル。読み取り専用で扱う")
        self.official_edit = self._path_field(
            left_layout, "公式ファイル（任意）",
            "メーカー配布のBIOS。診断の比較と合成の置き換え元になる")
        self.dump_edit.textChanged.connect(
            lambda _t: (self._refresh_tree(), self._schedule_preview(),
                        self._schedule_auto_diagnose(),
                        self._update_next_step()))
        self.official_edit.textChanged.connect(
            lambda _t: (self._refresh_tree(), self._schedule_preview(),
                        self._update_next_step()))
        open_row = QHBoxLayout()
        open_dump_btn = QPushButton("ダンプを開く")
        open_dump_btn.clicked.connect(lambda: self._pick(
            self.dump_edit, "BIOSダンプ (*.bin *.rom);;すべて (*)"))
        open_official_btn = QPushButton("公式ファイルを開く")
        open_official_btn.clicked.connect(lambda: self._pick(
            self.official_edit,
            "公式ファイル (*.rcv *.exe *.bin *.rom *.cap);;すべて (*)"))
        open_row.addWidget(open_dump_btn)
        open_row.addWidget(open_official_btn)
        left_layout.addLayout(open_row)
        self.detail_box = QGroupBox("詳細設定（外部ツールのパス上書き）")
        self.detail_box.setCheckable(True)
        self.detail_box.setChecked(False)
        detail_layout = QVBoxLayout(self.detail_box)
        self.biosutil_edit = self._path_field(
            detail_layout, "BIOSUtilities main.py",
            "通常は tools/ に自動取得した固定版を使う")
        self.uefiextract_edit = self._path_field(
            detail_layout, "UEFIExtract",
            "通常は tools/ に自動取得した固定版を使う")
        def _toggle_detail(on):
            for edit in (self.biosutil_edit, self.uefiextract_edit):
                for widget in edit.row_widgets:
                    widget.setVisible(on)
            self.detail_box.setMaximumHeight(16777215 if on else 30)
        self.detail_box.toggled.connect(_toggle_detail)
        _toggle_detail(False)
        left_layout.addWidget(self.detail_box)
        main_splitter.addWidget(left)

        # ---- center: as before ----
        center = QWidget()
        center.setMinimumWidth(520)
        center_layout = QVBoxLayout(center)
        center_layout.setContentsMargins(0, 0, 0, 0)
        center_layout.setSpacing(8)
        # All workflow actions live in this one numbered bar, in the
        # order they are used. The next recommended one is outlined
        # and named in the line below; file opening stays on the left.
        buttons = QHBoxLayout()
        self.diagnose_btn = QPushButton("1. 診断（自動）")
        self.diagnose_btn.setToolTip("ダンプを入れると自動で診断する。"
                                     "これは再診断用")
        self.extract_btn = QPushButton("2. 公式を展開")
        self.analyze_btn = QPushButton("3. 比較・解析")
        self.apply_rec_btn = QPushButton("4. 推奨を適用")
        self.apply_rec_btn.setEnabled(False)
        self.build_btn = QPushButton("5. 合成を保存")
        self.build_btn.setEnabled(False)
        self.cancel_btn = QPushButton("中止")
        self.cancel_btn.setEnabled(False)
        self.workflow_buttons = [
            self.diagnose_btn, self.extract_btn, self.analyze_btn,
            self.apply_rec_btn, self.build_btn]
        for btn, slot in (
                (self.diagnose_btn, self.on_diagnose),
                (self.extract_btn, self.on_extract),
                (self.analyze_btn, self.on_analyze),
                (self.apply_rec_btn, self.on_apply_recommendations),
                (self.build_btn, self.on_build),
                (self.cancel_btn, self.on_cancel)):
            btn.clicked.connect(slot)
            buttons.addWidget(btn)
        center_layout.addLayout(buttons)
        self.next_step = QLabel("")
        self.next_step.setFont(QFont("", -1, QFont.Weight.Bold))
        self.next_step.setWordWrap(True)
        center_layout.addWidget(self.next_step)

        self.build_reason = QLabel("合成ファイルを保存できない理由: まだ比較・解析していない")
        self.build_reason.setWordWrap(True)
        center_layout.addWidget(self.build_reason)

        self.job_status = QLabel("")
        self.job_status.setVisible(False)
        center_layout.addWidget(self.job_status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        center_layout.addWidget(self.progress)
        self._job_label = ""
        self._job_started = 0.0
        self._job_timer = QTimer(self)
        self._job_timer.setInterval(500)
        self._job_timer.timeout.connect(self._tick_job_status)

        self.conclusion = QLabel("結論: まだ診断していない")
        self.conclusion.setWordWrap(True)
        font = self.conclusion.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 2)
        self.conclusion.setFont(font)
        center_layout.addWidget(self.conclusion)

        self.region_map = RegionMap()
        self.region_map.selected.connect(self.on_map_selected)
        center_layout.addWidget(self.region_map)

        self.show_info = QCheckBox("情報(i)も表示する")
        self.show_info.toggled.connect(lambda _v: self._fill_findings())
        center_layout.addWidget(self.show_info)
        self.diag_table = self._table(
            ["状態", "検査名", "番地", "詳細", "次の一手"])
        self.diag_table.itemSelectionChanged.connect(self.on_finding_selected)
        center_layout.addWidget(self.diag_table, stretch=1)
        self.seg_table = self._table(
            ["置き換える", "区画", "番地", "サイズ", "差分", "推奨", "保護"])
        self.seg_table.itemChanged.connect(self._on_selection_changed)
        self.seg_table.itemSelectionChanged.connect(self.on_segment_selected)
        self.seg_table.setVisible(False)
        center_layout.addWidget(self.seg_table, stretch=1)
        self.prot_table = self._table(
            ["保護する", "種類", "番地", "サイズ", "確度", "プレビュー"])
        self.prot_table.itemChanged.connect(self._on_selection_changed)
        self.prot_table.itemSelectionChanged.connect(
            self.on_protected_selected)
        self.prot_table.setVisible(False)
        center_layout.addWidget(self.prot_table, stretch=1)

        log_header = QHBoxLayout()
        self.log_box = QCheckBox("ログ")
        self.log_box.setChecked(False)
        log_header.addWidget(self.log_box)
        log_header.addStretch(1)
        self.log_copy_btn = QPushButton("ログをコピー")
        self.log_copy_btn.clicked.connect(self.on_copy_log)
        log_header.addWidget(self.log_copy_btn)
        center_layout.addLayout(log_header)
        self.log = QTextEdit(readOnly=True)
        self.log.setMaximumHeight(160)
        self.log.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.log_box.toggled.connect(self.log.setVisible)
        self.log.setVisible(False)
        center_layout.addWidget(self.log)
        main_splitter.addWidget(center)

        # ---- right: before/after + evidence ----
        right = QWidget()
        right.setMinimumWidth(280)
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(6)
        preview_title = QLabel("置き換え前／後")
        preview_title.setFont(QFont("", -1, QFont.Weight.Bold))
        right_layout.addWidget(preview_title)
        self.preview = QTextEdit(readOnly=True)
        self.preview.setFont(QFont("monospace", 9))
        right_layout.addWidget(self.preview, stretch=3)
        detail_title = QLabel("選択項目の詳細")
        detail_title.setFont(QFont("", -1, QFont.Weight.Bold))
        right_layout.addWidget(detail_title)
        self.detail = QTextEdit(readOnly=True)
        self.detail.setPlainText(
            "左のツリー、区画マップ、表の項目を選ぶと、"
            "判定・番地・根拠・次の一手を表示する")
        right_layout.addWidget(self.detail, stretch=2)
        main_splitter.addWidget(right)

        # ---- far right: address inspector (content + hex diff) ----
        inspector = QWidget()
        inspector.setMinimumWidth(340)
        inspector_layout = QVBoxLayout(inspector)
        inspector_layout.setContentsMargins(0, 0, 0, 0)
        inspector_layout.setSpacing(6)
        inspector_title = QLabel("アドレス詳細 / 差分")
        inspector_title.setFont(QFont("", -1, QFont.Weight.Bold))
        inspector_layout.addWidget(inspector_title)
        addr_row = QHBoxLayout()
        self.inspector_addr_edit = QLineEdit()
        self.inspector_addr_edit.setPlaceholderText("0x00700000")
        self.inspector_addr_edit.setFont(QFont("monospace"))
        self.inspector_addr_edit.returnPressed.connect(
            self.on_inspector_go)
        addr_row.addWidget(self.inspector_addr_edit, stretch=1)
        go_btn = QPushButton("表示")
        go_btn.clicked.connect(self.on_inspector_go)
        addr_row.addWidget(go_btn)
        self.inspector_context = QComboBox()
        for label, size in (("前後256B", 256), ("前後1KiB", 1024),
                            ("前後4KiB", 4096), ("前後16KiB", 16384)):
            self.inspector_context.addItem(label, size)
        self.inspector_context.setCurrentIndex(2)
        self.inspector_context.currentIndexChanged.connect(
            lambda _i: self._refresh_inspector())
        addr_row.addWidget(self.inspector_context)
        inspector_layout.addLayout(addr_row)
        diff_row = QHBoxLayout()
        self.prev_diff_btn = QPushButton("◀ 前の差分")
        self.prev_diff_btn.clicked.connect(lambda: self._jump_diff(-1))
        self.next_diff_btn = QPushButton("次の差分 ▶")
        self.next_diff_btn.clicked.connect(lambda: self._jump_diff(1))
        diff_row.addWidget(self.prev_diff_btn)
        diff_row.addWidget(self.next_diff_btn)
        inspector_layout.addLayout(diff_row)
        self.inspector_info = QTextEdit(readOnly=True)
        self.inspector_info.setPlainText(
            "区画・所見・比較表の行を押すと、その番地の前後の内容と、"
            "置き換えでどう変わるかをここに表示する")
        inspector_layout.addWidget(self.inspector_info, stretch=2)
        self.inspector_hex = QTextEdit(readOnly=True)
        self.inspector_hex.setFont(QFont("monospace", 8))
        self.inspector_hex.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        inspector_layout.addWidget(self.inspector_hex, stretch=3)
        main_splitter.addWidget(inspector)

        main_splitter.setSizes([280, 700, 320, 420])
        main_splitter.setStretchFactor(0, 0)
        main_splitter.setStretchFactor(1, 1)
        main_splitter.setStretchFactor(2, 0)
        main_splitter.setStretchFactor(3, 0)
        layout.addWidget(main_splitter, stretch=1)

        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(200)
        self._preview_timer.timeout.connect(self._refresh_preview)
        self._auto_diag_timer = QTimer(self)
        self._auto_diag_timer.setSingleShot(True)
        self._auto_diag_timer.setInterval(500)
        self._auto_diag_timer.timeout.connect(self._maybe_auto_diagnose)

        self.setCentralWidget(root)
        self._refresh_tree()
        self._refresh_preview()
        self._update_next_step()
        self._start_tools_setup()

    # ------------------------------------------------------------- tools
    def _start_tools_setup(self) -> None:
        if tools_setup.tools_ready():
            self.tools_status.setText(
                f"外部ツール: 準備完了（UEFIExtract "
                f"{tools_setup.UEFIEXTRACT_VERSION} / BIOSUtilities固定版 / "
                f"7-Zip {tools_setup.SEVENZIP_VERSION} / .venv）")
            return
        self.tools_status.setText("外部ツール: 取得中…（tools/ と .venv を用意）")
        self.tools_retry_btn.setVisible(False)
        self.progress.setVisible(True)
        worker = Worker(lambda _cancel, progress:
                        tools_setup.ensure_tools(progress=progress))
        self.tools_worker = worker
        worker.progress.connect(self.say)
        worker.done.connect(self._tools_done)
        worker.failed.connect(self._tools_failed)
        worker.start()

    def _tools_done(self, _result) -> None:
        self.progress.setVisible(False)
        self.tools_status.setText(
            f"外部ツール: 準備完了（UEFIExtract "
            f"{tools_setup.UEFIEXTRACT_VERSION} / BIOSUtilities固定版 / "
                f"7-Zip {tools_setup.SEVENZIP_VERSION} / .venv）")

    def _tools_failed(self, message: str) -> None:
        self.progress.setVisible(False)
        self.tools_status.setText(f"外部ツール: 取得失敗。{message}")
        self.tools_retry_btn.setVisible(True)
        self.say(f"外部ツール取得失敗: {message}")

    def on_tools_retry(self) -> None:
        self._start_tools_setup()

    # ------------------------------------------------------------- helpers
    def _path_field(self, layout, label, tooltip) -> QLineEdit:
        name = QLabel(label)
        name.setToolTip(tooltip)
        edit = QLineEdit()
        edit.setToolTip(tooltip)
        layout.addWidget(name)
        layout.addWidget(edit)
        edit.row_widgets = [name, edit]
        return edit

    def _pick(self, edit: QLineEdit, filt: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "ファイルを開く", "", filt)
        if path:
            edit.setText(path)

    @staticmethod
    def _table(headers: list[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents)
        t.horizontalHeader().setStretchLastSection(True)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.setSortingEnabled(True)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        return t

    def say(self, text: str) -> None:
        self.log.append(text)

    def _tick_job_status(self) -> None:
        elapsed = int(time.monotonic() - self._job_started)
        self.job_status.setText(f"{self._job_label}… {elapsed}秒経過"
                                "（中止ボタンで止められる）")

    def _run(self, fn, on_done, label: str = "実行中") -> None:
        self._job_label = label
        self._job_started = time.monotonic()
        self.job_status.setVisible(True)
        self._tick_job_status()
        self._job_timer.start()
        self.progress.setVisible(True)
        self.cancel_btn.setEnabled(True)
        for btn in self.workflow_buttons:
            btn.setEnabled(False)
        self.worker = Worker(fn)
        self.worker.progress.connect(self.say)
        self.worker.done.connect(lambda result: self._job_done(on_done, result))
        self.worker.failed.connect(self._job_failed)
        self.worker.start()

    def _job_finished_ui(self) -> None:
        self._job_timer.stop()
        self.job_status.setVisible(False)
        self.progress.setVisible(False)
        self.cancel_btn.setEnabled(False)
        self._update_build_state()
        self._update_next_step()

    def _job_done(self, on_done, result) -> None:
        self._job_finished_ui()
        on_done(result)

    def _job_failed(self, message: str) -> None:
        self._job_finished_ui()
        if message == "中止した":
            self.say("中止した")
            return
        QMessageBox.critical(self, "失敗", message)

    def on_cancel(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.cancel_event.set()
            self.cancel_btn.setEnabled(False)
            self.job_status.setText("中止中…（子プロセスを終了させている）")
            self.say("中止を要求した")


    # ------------------------------------------------------------- file tree
    def _tree_node(self, parent, text, size="", data=None, tooltip="",
                   bold=False):
        item = QTreeWidgetItem(parent, [text, size])
        if data is not None:
            item.setData(0, Qt.ItemDataRole.UserRole, data)
        if tooltip:
            item.setToolTip(0, tooltip)
        if bold:
            item.setFont(0, QFont("", -1, QFont.Weight.Bold))
        return item

    @staticmethod
    def _file_size_text(path_text: str) -> str:
        try:
            return bb.fmt_size(Path(path_text).stat().st_size)
        except OSError:
            return ""

    def _refresh_tree(self) -> None:
        """Left pane: dump / official / output as a file tree.

        Regions (and FVs under BIOS) hang under their file once
        diagnosis or analysis has run; extracted candidates hang
        under the official file and can be clicked to select them.
        """
        if not hasattr(self, "file_tree"):
            return
        tree = self.file_tree
        tree.clear()
        dump_text = self.dump_edit.text().strip()
        official_text = self.official_edit.text().strip()

        dump_root = self._tree_node(tree, "ダンプ", bold=True)
        if dump_text:
            self._tree_node(dump_root, Path(dump_text).name,
                            self._file_size_text(dump_text),
                            data=("dump", dump_text), tooltip=dump_text)
        else:
            self._tree_node(dump_root, "未選択（ダブルクリックで開く）",
                            data=("dump", ""))
        regions = []
        if self.analysis:
            regions = [(r.name, r.base, r.size)
                       for r in self.analysis.dump_regions]
        elif self.diagnosis:
            regions = [(r.name, r.offset, r.size)
                       for r in self.diagnosis.regions]
        for name, offset, size in regions:
            node = self._tree_node(
                dump_root, f"{name}  0x{offset:08x}", bb.fmt_size(size),
                data=("region", name, offset, size))
            if name == "BIOS" and self.analysis:
                for fv in self.analysis.dump_fvs:
                    if offset <= fv.offset < offset + size:
                        self._tree_node(
                            node, f"FV 0x{fv.offset:08x} {fv.guid[:8]}…",
                            bb.fmt_size(fv.size),
                            data=("region", "FV", fv.offset, fv.size),
                            tooltip=fv.guid)
        dump_root.setExpanded(True)

        official_root = self._tree_node(tree, "公式ファイル", bold=True)
        if official_text:
            self._tree_node(official_root, Path(official_text).name,
                            self._file_size_text(official_text),
                            data=("official", official_text),
                            tooltip=official_text)
        else:
            self._tree_node(official_root, "未選択（ダブルクリックで開く）",
                            data=("official", ""))
        if self.extracted_candidates:
            cand_root = self._tree_node(official_root, "展開候補",
                                        bold=True)
            for cand in self.extracted_candidates:
                mark = "● " if str(cand) == official_text else ""
                self._tree_node(
                    cand_root, mark + cand.name,
                    self._file_size_text(str(cand)),
                    data=("candidate", str(cand)), tooltip=str(cand))
            cand_root.setExpanded(True)
        if self.analysis:
            for r in self.analysis.official_regions:
                self._tree_node(
                    official_root, f"{r.name}  0x{r.base:08x}",
                    bb.fmt_size(r.size),
                    data=("official-region", r.name, r.base, r.size))
        official_root.setExpanded(True)

        if self.output_path:
            output_root = self._tree_node(tree, "出力", bold=True)
            self._tree_node(output_root, Path(self.output_path).name,
                            self._file_size_text(self.output_path),
                            data=("output", self.output_path),
                            tooltip=self.output_path)
            output_root.setExpanded(True)

    def on_tree_clicked(self, item, _col) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return
        kind = data[0]
        if kind == "candidate":
            self.official_edit.setText(data[1])
            self.say(f"公式ファイルを展開候補から選んだ: {Path(data[1]).name}")
        elif kind == "region":
            _kind, name, offset, size = data
            for idx, m in enumerate(self.region_map.items):
                if m["offset"] == offset and m["size"] == size:
                    self.region_map.current = idx
                    self.region_map.update()
                    self.on_map_selected(idx)
                    return
            self.detail.setPlainText(
                f"区画: {name}\n番地: 0x{offset:08x} から {bb.fmt_size(size)}")
        elif kind in ("dump", "official", "output") and data[1]:
            self.detail.setPlainText(
                f"{Path(data[1]).name}\n{data[1]}\n"
                f"サイズ: {self._file_size_text(data[1]) or '不明'}")
        elif kind == "official-region":
            _kind, name, offset, size = data
            self.detail.setPlainText(
                f"公式側の区画: {name}\n"
                f"公式ファイル内番地: 0x{offset:08x} から {bb.fmt_size(size)}")

    def on_tree_double_clicked(self, item, _col) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return
        if data[0] == "dump":
            self._pick(self.dump_edit, "BIOSダンプ (*.bin *.rom);;すべて (*)")
        elif data[0] in ("official", "candidate"):
            if data[0] == "candidate":
                self.official_edit.setText(data[1])
            else:
                self._pick(self.official_edit,
                           "公式ファイル (*.rcv *.exe *.bin *.rom *.cap);;すべて (*)")

    # ------------------------------------------------------------- preview
    def _on_selection_changed(self, _item) -> None:
        if self._filling:
            return
        self._update_build_state()

    def _schedule_preview(self) -> None:
        if hasattr(self, "_preview_timer"):
            self._preview_timer.start()

    def on_segment_selected(self) -> None:
        if not self.analysis:
            return
        rows = {i.row() for i in self.seg_table.selectedItems()}
        if not rows:
            return
        seg = self.analysis.segments[min(rows)]
        self.set_inspector(self._first_diff_in(seg.dump_offset, seg.size),
                           f"区画 {seg.name.strip()}")
        self.detail.setPlainText(
            f"区画: {seg.name.strip()}\n"
            f"番地: 0x{seg.dump_offset:08x} から {bb.fmt_size(seg.size)}\n"
            f"公式側: {'対応なし' if seg.official_offset is None else f'0x{seg.official_offset:08x}'}\n"
            f"差分: {'-' if seg.diff_ratio is None else f'{seg.diff_ratio:.2%}'}\n"
            f"推奨: {seg.recommendation}\n"
            f"保護: {'あり' if seg.protected else 'なし'}\n"
            f"備考: {seg.note or '（なし）'}")

    def _refresh_preview(self) -> None:
        """Right pane: what the image looks like before vs after.

        After-analysis this computes the exact output bytes in memory
        (same code path as saving), so the SHA-256 and changed ranges
        shown are the real ones for the current checkbox selection.
        """
        if not hasattr(self, "preview"):
            return
        dump_text = self.dump_edit.text().strip()
        official_text = self.official_edit.text().strip()
        lines: list[str] = []
        a = self.analysis
        if a is None:
            self._preview_bytes = None
            self._preview_ranges = []
            lines.append("【置き換え前】")
            lines.append(f"ダンプ: {Path(dump_text).name if dump_text else '未選択'}"
                         + (f"  {self._file_size_text(dump_text)}" if dump_text else ""))
            if self.diagnosis:
                lines.append(f"診断: {self.diagnosis.verdict}")
                lines.append(f"SHA-256: {self.diagnosis.sha256}")
            lines.append("")
            lines.append("【置き換え後】")
            lines.append(f"公式: {Path(official_text).name if official_text else '未選択'}"
                         + (f"  {self._file_size_text(official_text)}" if official_text else ""))
            lines.append("比較・解析すると、置き換え後の"
                         "SHA-256と変化範囲をここに表示する")
            self.preview.setPlainText("\n".join(lines))
            return

        chosen = self._selected_replacements()
        lines.append("【置き換え前】")
        lines.append(f"ダンプ: {Path(a.dump_path).name}  {bb.fmt_size(a.dump_size)}")
        lines.append(f"SHA-256: {a.dump_sha256}")
        lines.append(f"公式: {Path(a.official_path).name}  {bb.fmt_size(a.official_size)}")
        lines.append(f"判定: {a.classification}（確度{a.confidence}）")
        lines.append("")
        lines.append("【置き換え後（予定）】")
        if not a.synthesizable:
            lines.append("✕ 合成できない（配置を証明できていない）")
            self.preview.setPlainText("\n".join(lines))
            return
        if chosen:
            lines.append(f"置き換える区画 {len(chosen)}件:")
            for seg in chosen:
                lines.append(f"  0x{seg.dump_offset:08x} {bb.fmt_size(seg.size)}"
                             f"  {seg.name.strip().lstrip(chr(0x2514)).strip()}")
        else:
            lines.append("置き換える区画なし（ダンプのまま）")
        kept_prot = [p for p in a.protected if p.enabled]
        off_prot = [p for p in a.protected if not p.enabled]
        lines.append(f"保護復元: {len(kept_prot)}件"
                     + (f" / ✕ 保護を外した範囲 {len(off_prot)}件: "
                        + ", ".join(p.kind for p in off_prot) if off_prot else ""))
        risky = [s.name.strip() for s in chosen
                 if s.protected and s.kind == "region"]
        if risky:
            lines.append(f"✕ 保護区画を置き換える: {', '.join(risky)}")
        try:
            out, _checks = bb.build_output_bytes(a)
            dump_bytes = Path(a.dump_path).read_bytes()
        except (OSError, ValueError, AssertionError) as e:
            lines.append(f"✕ プレビューできない: {e}")
            self.preview.setPlainText("\n".join(lines))
            return
        changed = sum(map(operator.ne, dump_bytes, out))
        ranges = bb.changed_ranges(dump_bytes, out)
        self._preview_bytes = out
        self._preview_ranges = ranges
        lines.append(f"出力サイズ: {bb.fmt_size(len(out))}（ダンプと同じ）")
        lines.append(f"変化するバイト: {changed:,} B"
                     f"（{changed / max(len(out), 1):.2%}）")
        lines.append(f"SHA-256: {bb.sha256(out)}")
        if self.output_path:
            lines.append(f"保存済み: {self.output_path}")
        if ranges:
            lines.append("変化範囲（4KiB単位、右端で前後の差分へ移動できる）:")
            for start, end in ranges[:12]:
                lines.append(f"  0x{start:08x} - 0x{end:08x}"
                             f"  {bb.fmt_size(end - start)}")
            if len(ranges) > 12:
                lines.append(f"  …他{len(ranges) - 12}範囲")
        self.preview.setPlainText("\n".join(lines))
        self._refresh_inspector()



    # ------------------------------------------------------------- inspector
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
        """First changed address inside a segment, else its start.

        Clicking a segment should land where it actually changes,
        not at a possibly identical head (e.g. Descriptor at 0x0
        while the broken signature is at 0x10).
        """
        for range_start, range_end in self._preview_ranges:
            if range_start < start + size and range_end > start:
                return max(range_start, start)
        return start

    def _jump_diff(self, direction: int) -> None:
        if not self._preview_ranges:
            return
        current = self.inspector_address or 0
        if direction > 0:
            targets = [start for start, _end in self._preview_ranges
                       if start > current]
            target = targets[0] if targets else self._preview_ranges[0][0]
        else:
            targets = [start for start, _end in self._preview_ranges
                       if start < current]
            target = targets[-1] if targets else self._preview_ranges[-1][0]
        self.set_inspector(target, "差分範囲")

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
        """Two lines per 16 bytes: before, then after (→).

        Changed bytes are highlighted; protected identity bytes are
        masked as ** so serials/keys never reach the screen.
        """
        dark = self.palette().window().color().lightness() < 128
        changed_bg = "#7A1F1F" if dark else "#FFD7D7"
        focus_bg = "#5A4A00" if dark else "#FFF3B0"
        masked = [(p.offset, p.offset + p.size) for p in protected]

        def is_masked(pos: int) -> bool:
            return any(a <= pos < b for a, b in masked)

        def row(data: bytes, pos: int, other: bytes | None) -> str:
            cells, ascii_cells = [], []
            for i in range(16):
                p = pos + i
                if p >= end:
                    cells.append("  ")
                    ascii_cells.append(" ")
                    continue
                if is_masked(p):
                    text, ch = "**", "*"
                else:
                    text = f"{data[p]:02x}"
                    ch = chr(data[p]) if 0x20 <= data[p] < 0x7F else "."
                changed = other is not None and data[p] != other[p]
                if p == focus:
                    text = (f'<span style="background:{focus_bg}">'
                            f"{text}</span>")
                elif changed:
                    text = (f'<span style="background:{changed_bg}">'
                            f"{text}</span>")
                cells.append(text)
                ascii_cells.append(html.escape(ch))
            return " ".join(cells) + "  |" + "".join(ascii_cells) + "|"

        out = []
        for pos in range(start, end, 16):
            out.append(f"0x{pos:08x}  " + row(before, pos, after))
            if after is not None:
                out.append("          → " + row(after, pos, before))
        return "<pre>" + "\n".join(out) + "</pre>"

    def on_protected_selected(self) -> None:
        if not self.analysis:
            return
        rows = {i.row() for i in self.prot_table.selectedItems()}
        if not rows:
            return
        p = self.analysis.protected[min(rows)]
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

    def _schedule_auto_diagnose(self) -> None:
        if hasattr(self, "_auto_diag_timer"):
            self._auto_diag_timer.start()

    def _maybe_auto_diagnose(self) -> None:
        """Diagnose automatically when a dump file is put in.

        Debounced and keyed by (path, size, mtime) so typing a path
        or re-selecting the same file does not rerun it, and a job
        already running defers instead of colliding.
        """
        dump = self.dump_edit.text().strip()
        if not dump:
            return
        try:
            stat = Path(dump).stat()
        except OSError:
            return
        if not Path(dump).is_file():
            return
        key = (str(Path(dump).resolve()), stat.st_size, stat.st_mtime_ns)
        if key == self._auto_diag_key:
            return
        if self.worker and self.worker.isRunning():
            self._auto_diag_timer.start()
            return
        self._auto_diag_key = key
        self.say(f"ダンプを検出したので自動で診断する: {Path(dump).name}")
        self.on_diagnose()

    def _reset_results(self) -> None:
        """Drop stale results so an old file's detail never lingers."""
        self.diagnosis = None
        self.analysis = None
        self.output_path = None
        self.conclusion.setText("結論: 診断中…")
        self.region_map.set_items([])
        self.diag_table.setRowCount(0)
        self.seg_table.setRowCount(0)
        self.prot_table.setRowCount(0)
        self.seg_table.setVisible(False)
        self.prot_table.setVisible(False)
        self.apply_rec_btn.setEnabled(False)
        self.detail.setPlainText("診断が終わると、ここに根拠を表示する")
        self.inspector_address = None
        self._preview_bytes = None
        self._preview_ranges = []
        self._dump_cache = None
        self.inspector_info.setPlainText(
            "区画・所見・比較表の行を押すと、その番地の前後の内容と、"
            "置き換えでどう変わるかをここに表示する")
        self.inspector_hex.clear()
        self._refresh_tree()
        self._schedule_preview()

    def _update_next_step(self) -> None:
        """One line naming the next action, and outline that button."""
        if not hasattr(self, "next_step"):
            return
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        running = bool(self.worker and self.worker.isRunning())
        nxt = None
        if running:
            text = "次: 実行中。終わるまで待つか、中止する"
        elif not dump:
            text = "次: 左でダンプを開く（入れると自動で診断する）"
        elif self.diagnosis is None:
            text = "次: 1. 診断（自動で始まらなければ押す）"
            nxt = self.diagnose_btn
        elif not official:
            text = ("次: 左で公式ファイルを開く"
                    "（.rcv/.exeなら開いたあと 2. 公式を展開）")
        elif self.analysis is None:
            if Path(official).suffix.lower() in (".rcv", ".exe", ".cap") \
                    and official not in [str(c) for c in
                                         self.extracted_candidates]:
                text = "次: 2. 公式を展開"
                nxt = self.extract_btn
            else:
                text = "次: 3. 比較・解析"
                nxt = self.analyze_btn
        elif not self.build_btn.isEnabled():
            text = "次: 置き換える区画を選ぶか、4. 推奨を適用"
            nxt = self.apply_rec_btn
        else:
            text = "次: 右で置き換え前／後を確認して、5. 合成を保存"
            nxt = self.build_btn
        self.next_step.setText(text)
        for btn in self.workflow_buttons:
            btn.setStyleSheet(
                "QPushButton { border: 2px solid palette(highlight);"
                " font-weight: bold; }" if btn is nxt else "")
        # Enable only what can actually run now.
        if not running:
            self.diagnose_btn.setEnabled(bool(dump))
            self.extract_btn.setEnabled(bool(official))
            self.analyze_btn.setEnabled(bool(dump and official))
            self.apply_rec_btn.setEnabled(
                bool(self.analysis and self.analysis.synthesizable))

    # ------------------------------------------------------------- diagnose
    def on_diagnose(self) -> None:
        dump = self.dump_edit.text().strip()
        if not dump:
            QMessageBox.warning(self, "未選択",
                                "ダンプが選ばれていない。先にダンプを開いてください")
            return
        official = self.official_edit.text().strip() or None
        self._reset_results()
        self._update_next_step()
        self._run(lambda _cancel, _progress: dg.diagnose(
                      dump, official_path=official),
                  self._diagnosed, label="診断中")

    def _diagnosed(self, d: dg.Diagnosis) -> None:
        self.diagnosis = d
        self.file_info.setText(
            f"{Path(d.path).name}  {bb.fmt_size(d.size)}  SHA-256 {d.sha256}")
        counts = {"bad": 0, "warn": 0, "ok": len(d.passed_checks),
                  "unknown": len(d.limitations), "info": 0}
        for f in d.findings:
            counts[SEVERITY_STATE[f.severity]] += 1
        self.conclusion.setText(
            f"結論: {d.verdict}　"
            + "　".join(f"{state_text(s)} {counts[s]}"
                        for s in ("bad", "warn", "ok", "unknown")))
        # Region map from diagnosis regions; state from findings inside.
        items = []
        for r in d.regions:
            state = "ok"
            for f in d.findings:
                if f.offset is not None and r.offset <= f.offset < r.offset + r.size:
                    s = SEVERITY_STATE[f.severity]
                    if s == "bad":
                        state = "bad"
                    elif s == "warn" and state == "ok":
                        state = "warn"
            if r.status != "正常に見える":
                state = "bad"
            items.append({"name": r.name, "offset": r.offset,
                          "size": r.size, "state": state})
        self.region_map.set_items(items)
        self._fill_findings()
        for r in d.regions:
            self.say(f"{r.name}: 0x{r.offset:08x} {bb.fmt_size(r.size)} "
                     f"FF{r.ff_ratio:.1%} エントロピー{r.entropy} {r.status}")
        if d.passed_checks:
            self.say("通った検査: " + " / ".join(d.passed_checks))
        for lim in d.limitations:
            self.say(f"? 未確認: {lim}")
        report = Path(d.path + ".diagnosis.json")
        report.write_text(dg.diagnosis_to_json(d), encoding="utf-8")
        self.say(f"診断レポート: {report}")
        self._refresh_tree()
        self._schedule_preview()
        self._update_next_step()
        if self.diag_table.rowCount():
            self.diag_table.selectRow(0)
        else:
            self.detail.setPlainText(
                "表示する所見はない（情報(i)を表示すると通った検査も出る）")

    def _fill_findings(self) -> None:
        if not self.diagnosis:
            return
        rows = [f for f in self.diagnosis.findings
                if self.show_info.isChecked() or f.severity != "情報"]
        self.diag_table.setSortingEnabled(False)
        self.diag_table.setRowCount(len(rows))
        dark = self.palette().window().color().lightness() < 128
        for row, f in enumerate(rows):
            state = SEVERITY_STATE[f.severity]
            values = [state_text(state), f"{f.area}: {f.title}",
                      "-" if f.offset is None else f"0x{f.offset:08x}",
                      f.detail, f.recommendation]
            for col, v in enumerate(values):
                item = QTableWidgetItem(v)
                if col == 0:
                    item.setForeground(QColor(
                        STATES[state][3] if dark else STATES[state][2]))
                if col == 2:
                    item.setFont(QFont("monospace"))
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight
                                          | Qt.AlignmentFlag.AlignVCenter)
                item.setData(Qt.ItemDataRole.UserRole, f)
                self.diag_table.setItem(row, col, item)
        self.diag_table.setSortingEnabled(True)

    def on_finding_selected(self) -> None:
        items = self.diag_table.selectedItems()
        if not items:
            return
        f = items[0].data(Qt.ItemDataRole.UserRole)
        if f is None:
            return
        state = SEVERITY_STATE[f.severity]
        if f.offset is not None:
            self.set_inspector(f.offset, f"{f.area}: {f.title}")
        self.detail.setPlainText(
            f"{state_text(state)}\n"
            f"検査名: {f.area}: {f.title}\n"
            f"番地: {'-' if f.offset is None else f'0x{f.offset:08x}'}\n"
            f"根拠: {f.detail or '（詳細なし）'}\n"
            f"次の一手: {f.recommendation or '（なし）'}")

    def on_map_selected(self, idx: int) -> None:
        if idx >= len(self.region_map.items):
            return
        item = self.region_map.items[idx]
        self.set_inspector(self._first_diff_in(item["offset"], item["size"]),
                           f"区画 {item['name']}")
        text = (f"{state_text(item['state'])}\n区画: {item['name']}\n"
                f"番地: 0x{item['offset']:08x} から {bb.fmt_size(item['size'])}\n")
        if self.diagnosis:
            inside = [f for f in self.diagnosis.findings
                      if f.offset is not None
                      and (self.show_info.isChecked()
                           or f.severity != "情報")
                      and item["offset"] <= f.offset < item["offset"] + item["size"]]
            for f in inside:
                text += (f"\n{state_text(SEVERITY_STATE[f.severity])} "
                         f"{f.title}\n  {f.detail}\n  次の一手: {f.recommendation}")
            if not inside:
                text += "\nこの区画内の所見はない（実施した検査は通った）"
        self.detail.setPlainText(text)

    # ------------------------------------------------------------- extract
    def on_extract(self) -> None:
        official = self.official_edit.text().strip()
        if not official:
            QMessageBox.warning(self, "未選択",
                                "公式ファイルが選ばれていない。先に開いてください")
            return
        work = Path(official).parent / (Path(official).stem + "_extracted")
        if work.exists() and any(work.rglob("*")):
            # Never mix a new run into a previous run's leftovers
            # (a hung v0.5 run may already have extracted files here).
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            work = work.with_name(work.name + "_" + stamp)
        tool = self.biosutil_edit.text().strip() or None
        self.log_box.setChecked(True)
        self.say(f"展開先: {work}")
        self._run(lambda cancel, progress: bb.run_biosutilities(
                      official, work, tool, cancel_event=cancel,
                      progress=progress),
                  self._extracted, label="公式ファイルを展開中")

    def _extracted(self, result) -> None:
        files, log = result
        self.say(log)
        if not files:
            tail = "\n".join(log.splitlines()[-8:])
            QMessageBox.warning(
                self, "展開できなかった",
                f"最後の出力:\n{tail}\n\n"
                "展開済みの.binを直接選んでもよい")
            return
        dump_size, region_sizes = 0, []
        if self.dump_edit.text().strip():
            data = Path(self.dump_edit.text().strip()).read_bytes()
            dump_size = len(data)
            region_sizes = [r.size for r in bb.parse_ifd(data)]
        ranked = sorted(files, key=lambda p: bb.score_extracted_candidate(
            p, dump_size, region_sizes), reverse=True)
        self.extracted_candidates = ranked
        for p in ranked:
            self.say(f"展開候補: {p} ({bb.fmt_size(p.stat().st_size)})")
        self.official_edit.setText(str(ranked[0]))
        self.say(f"→ 公式ファイル欄を最有力候補に差し替えた: {ranked[0].name}"
                 "（違う場合は左のツリーで選び直す）")
        self._refresh_tree()
        self._update_next_step()

    # ------------------------------------------------------------- analyze
    def on_analyze(self) -> None:
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        if not dump or not official:
            QMessageBox.warning(self, "未選択",
                                "ダンプと公式ファイルの両方が必要")
            return
        self._run(lambda _cancel, _progress: bb.analyze(dump, official),
                  self._analyzed, label="比較・解析中")

    def _analyzed(self, a: bb.Analysis) -> None:
        self.analysis = a
        self.file_info.setText(
            f"{Path(a.dump_path).name}  {bb.fmt_size(a.dump_size)}  "
            f"SHA-256 {a.dump_sha256}")
        self.conclusion.setText(
            f"比較判定: {a.classification}（確度{a.confidence}）　"
            + ("合成できる" if a.synthesizable
               else "✕ 合成できない（配置を証明できていない）"))
        for r in a.reasons:
            self.say(f"- {r}")
        items = []
        for s in a.segments:
            if s.kind != "region":
                continue
            state = "info" if s.protected else "ok"
            if s.diff_ratio is not None and s.diff_ratio > 0.5 \
                    and not s.protected:
                state = "warn"
            items.append({"name": s.name.strip(), "offset": s.dump_offset,
                          "size": s.size, "state": state})
        self.region_map.set_items(items)
        self.seg_table.setVisible(True)
        self.prot_table.setVisible(True)
        self.detail.setPlainText(
            "区画の行を選ぶと詳細を表示する。"
            "置き換え前／後は右側で確認できる")
        self._fill_segments()
        self.apply_rec_btn.setEnabled(a.synthesizable)
        self._refresh_tree()
        self._update_build_state()

    def _fill_segments(self) -> None:
        a = self.analysis
        assert a is not None
        # Item changes while filling must not read back half-filled
        # tables (that would clear protected flags before their
        # table exists).
        self._filling = True
        try:
            self._fill_segments_inner(a)
        finally:
            self._filling = False

    def _fill_segments_inner(self, a) -> None:
        self.seg_table.setSortingEnabled(False)
        self.seg_table.setRowCount(len(a.segments))
        for row, s in enumerate(a.segments):
            # Safety default: keep everything until the user chooses.
            s.replace = False
            check = QTableWidgetItem()
            check.setCheckState(Qt.CheckState.Unchecked)
            has_children = s.kind == "region" and any(
                c.kind in ("fv", "gap") and s.dump_offset <= c.dump_offset
                < s.dump_offset + s.size for c in a.segments)
            if has_children:
                check.setFlags(check.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                check.setToolTip("子の区画の選択を表示するだけ。合成は子の選択で決まる")
            if s.official_offset is None:
                check.setFlags(check.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                check.setToolTip("公式側に対応する区画が無いので置き換えられない")
            self.seg_table.setItem(row, 0, check)
            values = [s.name, f"0x{s.dump_offset:08x}", bb.fmt_size(s.size),
                      "-" if s.diff_ratio is None else f"{s.diff_ratio:.2%}",
                      s.recommendation, "保護" if s.protected else ""]
            for col, v in enumerate(values, start=1):
                item = QTableWidgetItem(v)
                if col == 2:
                    item.setFont(QFont("monospace"))
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight
                                          | Qt.AlignmentFlag.AlignVCenter)
                self.seg_table.setItem(row, col, item)
        self.seg_table.setSortingEnabled(True)
        self.prot_table.setSortingEnabled(False)
        self.prot_table.setRowCount(len(a.protected))
        for row, p in enumerate(a.protected):
            check = QTableWidgetItem()
            check.setCheckState(Qt.CheckState.Checked if p.enabled
                                else Qt.CheckState.Unchecked)
            self.prot_table.setItem(row, 0, check)
            for col, v in enumerate(
                    [p.kind, f"0x{p.offset:08x}", f"{p.size} B",
                     p.confidence, p.preview], start=1):
                item = QTableWidgetItem(v)
                if col == 2:
                    item.setFont(QFont("monospace"))
                self.prot_table.setItem(row, col, item)
        self.prot_table.setSortingEnabled(True)

    def on_apply_recommendations(self) -> None:
        a = self.analysis
        if not a:
            return
        # Recompute recommended defaults from analysis segment flags:
        # recommendation text carries 残す/置き換える wording.
        self._filling = True
        try:
            for row, s in enumerate(a.segments):
                want = s.official_offset is not None and (
                    "置き換え" in s.recommendation and "残す" not in s.recommendation)
                item = self.seg_table.item(row, 0)
                if item and item.flags() & Qt.ItemFlag.ItemIsEnabled:
                    item.setCheckState(Qt.CheckState.Checked if want
                                       else Qt.CheckState.Unchecked)
        finally:
            self._filling = False
        self._update_build_state()

    def _selected_replacements(self) -> list[bb.Segment]:
        a = self.analysis
        if not a:
            return []
        chosen = []
        for row, s in enumerate(a.segments):
            item = self.seg_table.item(row, 0)
            has_children = s.kind == "region" and any(
                c.kind in ("fv", "gap") and s.dump_offset <= c.dump_offset
                < s.dump_offset + s.size for c in a.segments)
            if has_children:
                children = [c for c in a.segments if c.kind in ("fv", "gap")
                            and s.dump_offset <= c.dump_offset
                            < s.dump_offset + s.size]
                # child replace flags are read below; display from table
                states = []
                for c in children:
                    crow = a.segments.index(c)
                    citem = self.seg_table.item(crow, 0)
                    states.append(bool(citem) and
                                  citem.checkState() == Qt.CheckState.Checked)
                s.replace = False
                if item:
                    item.setCheckState(
                        Qt.CheckState.Checked if all(states) else
                        Qt.CheckState.PartiallyChecked if any(states) else
                        Qt.CheckState.Unchecked)
                continue
            s.replace = bool(item) and \
                item.checkState() == Qt.CheckState.Checked
            if s.replace:
                chosen.append(s)
        for row, p in enumerate(a.protected):
            item = self.prot_table.item(row, 0)
            p.enabled = bool(item) and \
                item.checkState() == Qt.CheckState.Checked
        return chosen

    def _update_build_state(self) -> None:
        self._schedule_preview()
        a = self.analysis
        if not a:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: まだ比較・解析していない")
            self._update_next_step()
            return
        if not a.synthesizable:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: 公式ファイルの配置を"
                "証明できていない（推測では合成しない）")
            return
        chosen = self._selected_replacements()
        if not chosen:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: 置き換える区画が"
                "選ばれていない（初期値は全て「残す」）")
            self._update_next_step()
            return
        self.build_btn.setEnabled(True)
        total = sum(s.size for s in chosen)
        self.build_reason.setText(
            f"置き換える区画 {len(chosen)}件 / {bb.fmt_size(total)}。"
            "保存前に確認画面を出す")
        self._update_next_step()

    # ------------------------------------------------------------- build
    def on_build(self) -> None:
        a = self.analysis
        if not a:
            return
        chosen = self._selected_replacements()
        risky = [s.name.strip() for s in chosen
                 if s.protected and s.kind == "region"]
        off_prot = [p.kind for p in a.protected if not p.enabled]
        lines = ["変わる範囲:"]
        for s in chosen:
            lines.append(f"  0x{s.dump_offset:08x} から {bb.fmt_size(s.size)}"
                         f"  {s.name.strip()}")
        lines.append(f"合計 {bb.fmt_size(sum(s.size for s in chosen))}、"
                     f"出力サイズはダンプと同じ {bb.fmt_size(a.dump_size)}")
        lines.append("元のダンプは変更しない。別ファイルに保存する。")
        if risky:
            lines.append(f"✕ 保護区画を置き換える: {', '.join(risky)}")
        if off_prot:
            lines.append(f"✕ 保護を外した範囲: {', '.join(off_prot)}")
        if risky or off_prot:
            lines.append("個体情報（シリアル/キー/MAC/ME設定）が"
                         "消える可能性がある。")
        dialog = QDialog(self)
        dialog.setWindowTitle("保存前の確認")
        dlg_layout = QVBoxLayout(dialog)
        dlg_layout.addWidget(QLabel("\n".join(lines)))
        row = QHBoxLayout()
        ok_btn = QPushButton("合成ファイルを保存")
        cancel_btn = QPushButton("やめる")
        ok_btn.clicked.connect(dialog.accept)
        cancel_btn.clicked.connect(dialog.reject)
        row.addWidget(ok_btn)
        row.addWidget(cancel_btn)
        dlg_layout.addLayout(row)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        default = str(Path(a.dump_path).parent /
                      f"{Path(a.dump_path).stem}_repaired_{stamp}.bin")
        output, _ = QFileDialog.getSaveFileName(
            self, "合成ファイルを保存", default, "BIOSイメージ (*.bin)")
        if not output:
            return
        if Path(output).resolve() in (Path(a.dump_path).resolve(),
                                      Path(a.official_path).resolve()):
            QMessageBox.critical(
                self, "上書き禁止",
                "入力ファイルへの上書きはできない。別の名前で保存してください")
            return
        uefi = self.uefiextract_edit.text().strip() or None
        self._run(lambda cancel, progress: bb.synthesize(
                      a, output, uefi, cancel_event=cancel,
                      progress=progress),
                  self._built, label="合成中")

    def _built(self, built: bb.BuildResult) -> None:
        self.output_path = built.output_path
        self._refresh_tree()
        self._schedule_preview()
        # Re-read the output and verify its hash before reporting.
        data = Path(built.output_path).read_bytes()
        digest = bb.sha256(data)
        self.say(f"出力: {built.output_path} ({bb.fmt_size(len(data))})")
        self.say(f"SHA-256: {digest}")
        for c in built.checks:
            self.say(f"- {c}")
        dialog = QDialog(self)
        dialog.setWindowTitle("保存完了")
        dlg_layout = QVBoxLayout(dialog)
        dlg_layout.addWidget(QLabel(
            f"{built.output_path}\n{bb.fmt_size(len(data))}\n"
            f"SHA-256: {digest}\nレポート: {built.report_path}"))
        row = QHBoxLayout()
        copy_btn = QPushButton("SHA-256をコピー")
        copy_btn.clicked.connect(
            lambda: QApplication.clipboard().setText(digest))
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(dialog.accept)
        row.addWidget(copy_btn)
        row.addWidget(close_btn)
        dlg_layout.addLayout(row)
        dialog.exec()


def main() -> int:
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
