#!/usr/bin/env python3
"""BiosStitch GUI (PySide6).

Design: bios-tool-gui-design skill. The region map is the main actor;
conclusion counts, per-item evidence, and next action are always
visible. The GUI never invents verdicts -- it displays what
diagnostics.py / bios_builder.py computed. Originals are read-only;
synthesis defaults to keeping every segment.
"""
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

# state -> (symbol, label, light color, dark color)
STATES = {
    "bad": ("✕", "異常あり", "#B3261E", "#F2B8B5"),
    "warn": ("!", "注意", "#8A5A00", "#FFD479"),
    "ok": ("✓", "異常未検出", "#1E6B3A", "#8FD0A5"),
    "unknown": ("?", "未確認", "#5F6368", "#B8BDC4"),
    "info": ("i", "情報", "#1F5AA6", "#9CC2F2"),
}
SEVERITY_STATE = {"致命": "bad", "重大": "bad", "注意": "warn",
                  "未確認": "unknown", "情報": "info"}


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


class PreviewJob(QThread):
    """Compute the exact before/after preview bytes off the UI thread.

    The job works on a deep copy of the analysis taken on the UI thread,
    so toggling checkboxes while it runs cannot race with it.  Each job
    carries a generation number; stale results are ignored by the window.
    """
    done = Signal(int, object)
    failed = Signal(int, str)

    def __init__(self, generation: int, fn):
        super().__init__()
        self.generation = generation
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn()
        except Exception as e:  # noqa: BLE001
            self.failed.emit(self.generation, str(e))
            return
        self.done.emit(self.generation, result)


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
        self.resize(1440, 860)
        self.setMinimumWidth(1100)
        self.setStyleSheet("""
            QPushButton { padding: 8px 16px; border: 1px solid palette(mid);
                          border-radius: 6px; }
            QPushButton:hover:enabled { border-color: palette(highlight); }
            QPushButton:disabled { color: palette(mid); }
            QPushButton[primary="true"] {
                background: palette(highlight); color: palette(highlighted-text);
                border-color: palette(highlight); font-weight: bold; }
            QPushButton[primary="true"]:disabled {
                background: palette(button); color: palette(mid);
                border-color: palette(mid); }
            QLineEdit, QComboBox { padding: 7px 10px;
                border: 1px solid palette(mid); border-radius: 6px; }
            QGroupBox { border: 1px solid palette(mid); border-radius: 8px;
                        margin-top: 12px; padding: 14px 12px 12px 12px; }
            QGroupBox::title { subcontrol-origin: margin; left: 8px;
                               padding: 0 4px; font-weight: bold; }
            QTabWidget::pane { border: 1px solid palette(mid);
                               border-radius: 6px; top: -1px; }
            QTabBar::tab { padding: 9px 18px; border: 1px solid palette(mid);
                           border-bottom: none; border-top-left-radius: 6px;
                           border-top-right-radius: 6px; }
            QTabBar::tab:selected { font-weight: bold;
                                    background: palette(base); }
            QTabBar::tab:disabled { color: palette(mid); }
            QTableWidget, QTreeWidget, QTextEdit {
                border: 1px solid palette(mid); border-radius: 6px;
                alternate-background-color: palette(alternate-base); }
            QHeaderView::section { padding: 8px 10px; font-weight: bold;
                border: none; border-bottom: 1px solid palette(mid); }
            QSplitter::handle { width: 6px; }
            QCheckBox { spacing: 8px; }
            QTableWidget::item { padding: 4px 8px; }
        """)
        self.analysis: bb.Analysis | None = None
        self.diagnosis: dg.Diagnosis | None = None
        self.hidden_result: hset.HiddenSettingsResult | None = None
        self.hidden_prepared: hset.PreparedChange | None = None
        self.worker: Worker | None = None
        self.tools_worker: Worker | None = None
        self.extracted_candidates: list[Path] = []
        self.output_path: str | None = None
        self._filling = False
        self._auto_diag_key = None
        self._auto_analysis_key = None
        self._analysis_key = None
        self.inspector_address: int | None = None
        self.inspector_title = ""
        self._preview_bytes: bytes | None = None
        self._preview_ranges: list[tuple[int, int]] = []
        self._preview_gen = 0
        self._preview_job: PreviewJob | None = None
        self._preview_job_key: tuple | None = None
        self._preview_pending: tuple | None = None
        self._preview_key_done: tuple | None = None
        self._preview_result: tuple | None = None
        self._file_cache: dict[str, tuple[int, int, bytes]] = {}
        self._dump_cache: tuple[str, bytes] | None = None
        self._protected_cache: tuple[str, list] | None = None

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(10)
        title = QLabel("BiosStitch")
        title_font = title.font()
        title_font.setBold(True)
        title_font.setPointSize(title_font.pointSize() + 4)
        title.setFont(title_font)
        top_bar.addWidget(title)
        self.file_info = QLabel("ダンプ未選択")
        self.file_info.setFont(QFont("monospace", 9))
        top_bar.addWidget(self.file_info, stretch=1)
        self.tools_status = QLabel("外部ツール: 確認中…")
        self.tools_status.setStyleSheet("color: gray;")
        top_bar.addWidget(self.tools_status)
        self.tools_retry_btn = QPushButton("外部ツールを再試行")
        self.tools_retry_btn.setVisible(False)
        self.tools_retry_btn.clicked.connect(self.on_tools_retry)
        top_bar.addWidget(self.tools_retry_btn)
        layout.addLayout(top_bar)

        # Three panes: left = file tree, center = the existing
        # conclusion / region map / tables, right = before/after
        # replacement preview plus the selected item's evidence.
        main_splitter = QSplitter(Qt.Orientation.Horizontal)

        # ---- left: file tree ----
        left = QWidget()
        left.setMinimumWidth(220)
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(10)
        files_title = QLabel("1. ファイルを選ぶ")
        files_title.setFont(QFont("", -1, QFont.Weight.Bold))
        left_layout.addWidget(files_title)
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["ファイル / 区画", "サイズ"])
        self.file_tree.setColumnWidth(0, 165)
        self.file_tree.setColumnWidth(1, 70)
        self.file_tree.header().setStretchLastSection(False)
        self.file_tree.itemClicked.connect(self.on_tree_clicked)
        self.file_tree.itemDoubleClicked.connect(self.on_tree_double_clicked)
        left_layout.addWidget(self.file_tree, stretch=1)
        self.dump_edit = self._path_field(
            left_layout, "ダンプ（チップから読んだ元ファイル）",
            "チップから読み出した元ファイル。読み取り専用で扱う")
        self.official_edit = self._path_field(
            left_layout, "公式ファイル（合成するときだけ）",
            "メーカー配布のBIOS。合成で置き換える元になる。"
            "ダンプ単体の診断だけなら空のままでよい")
        self.dump_edit.textChanged.connect(self._on_dump_changed)
        self.official_edit.textChanged.connect(self._on_official_changed)
        open_row = QHBoxLayout()
        open_row.setSpacing(10)
        open_dump_btn = QPushButton("ダンプを開く")
        open_dump_btn.setProperty("primary", True)
        open_dump_btn.clicked.connect(lambda: self._pick(
            self.dump_edit, "BIOSダンプ (*.bin *.rom);;すべて (*)"))
        open_official_btn = QPushButton("公式ファイルを開く")
        open_official_btn.clicked.connect(lambda: self._pick(
            self.official_edit,
            "公式ファイル (*.rcv *.exe *.bin *.rom *.cap);;すべて (*)"))
        open_row.addWidget(open_dump_btn)
        open_row.addWidget(open_official_btn)
        left_layout.addLayout(open_row)
        self.detail_box = QGroupBox("詳細設定")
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
        center.setMinimumWidth(460)
        center_layout = QVBoxLayout(center)
        center_layout.setContentsMargins(0, 0, 0, 0)
        center_layout.setSpacing(12)
        # All workflow actions live in this one numbered bar, in the
        # order they are used. The next recommended one is outlined
        # and named in the line below; file opening stays on the left.
        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        self.diagnose_btn = QPushButton("1. 診断（自動）")
        self.diagnose_btn.setToolTip("ダンプを入れると自動で診断します。"
                                     "これは再診断用のボタンです")
        self.extract_btn = QPushButton("2. 公式を展開")
        self.extract_btn.setToolTip(
            "公式ファイル（.rcv/.exe等）をBIOSUtilitiesで展開し、"
            "合成に使えるBIOSファイルを見つけます。展開済みの.binなら不要です")
        self.analyze_btn = QPushButton("3. 比較・解析")
        self.analyze_btn.setToolTip(
            "ダンプと公式ファイルを比較して置き換え区間を判定し、"
            "推奨どおりの区間を自動で選択します")
        self.apply_rec_btn = QPushButton("推奨を選び直す")
        self.apply_rec_btn.setEnabled(False)
        self.apply_rec_btn.setToolTip(
            "解析時に自動選択された推奨区間をもう一度適用します"
            "（あとから表のチェックで個別に変更できます）")
        self.clear_rec_btn = QPushButton("すべて残す")
        self.clear_rec_btn.setEnabled(False)
        self.clear_rec_btn.setToolTip(
            "置き換える区画のチェックをすべて外し、ダンプのままにします")
        self.full_base_btn = QPushButton("公式を土台にキーを移植")
        self.full_base_btn.setEnabled(False)
        self.full_base_btn.setToolTip(
            "公式ファイルがフルSPIイメージのとき、Descriptor/ME/GbE等も"
            "含めて公式の内容を土台にし、ダンプから検出した個体情報・"
            "ライセンスキー（シリアル・MAC・Windowsキー・LENV/EVSA/DMI等）"
            "だけを移植します。個体情報FVはダンプのまま保持します")
        self.build_btn = QPushButton("4. 合成を保存")
        self.build_btn.setProperty("primary", True)
        self.build_btn.setEnabled(False)
        self.build_btn.setToolTip(
            "変わる範囲と起動チェックを確認画面で見てから、"
            "別ファイルとして保存します（元のファイルは変更しません）")
        self.cancel_btn = QPushButton("中止")
        self.cancel_btn.setEnabled(False)
        self.workflow_buttons = [
            self.diagnose_btn, self.extract_btn, self.analyze_btn,
            self.build_btn]
        self._step_labels = {
            self.diagnose_btn: "診断（自動）",
            self.extract_btn: "公式を展開",
            self.analyze_btn: "比較・解析（推奨を自動選択）",
            self.build_btn: "合成を保存",
        }
        self._step_numbers = {btn: i for i, btn in
                              enumerate(self.workflow_buttons, 1)}
        for btn, slot in (
                (self.diagnose_btn, self.on_diagnose),
                (self.extract_btn, self.on_extract),
                (self.analyze_btn, self.on_analyze),
                (self.apply_rec_btn, self.on_apply_recommendations),
                (self.clear_rec_btn, self.on_clear_recommendations),
                (self.full_base_btn, self.on_use_full_base),
                (self.build_btn, self.on_build),
                (self.cancel_btn, self.on_cancel)):
            btn.clicked.connect(slot)
        buttons.addWidget(self.diagnose_btn)
        buttons.addWidget(self.extract_btn)
        buttons.addWidget(self.analyze_btn)
        buttons.addWidget(self.build_btn)
        buttons.addWidget(self.cancel_btn)
        center_layout.addLayout(buttons)
        self.next_step = QLabel("")
        self.next_step.setFont(QFont("", -1, QFont.Weight.Bold))
        self.next_step.setWordWrap(True)
        self.next_step.setStyleSheet(
            "QLabel { border: 1px solid palette(highlight);"
            " border-radius: 6px; padding: 10px 14px; }")
        center_layout.addWidget(self.next_step)

        self.build_reason = QLabel("")
        self.build_reason.setWordWrap(True)
        self.build_reason.setStyleSheet("color: gray;")
        self.build_reason.setVisible(False)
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

        self.conclusion = QLabel("ダンプを選ぶと自動で診断します")
        self.conclusion.setWordWrap(True)
        font = self.conclusion.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 2)
        self.conclusion.setFont(font)
        center_layout.addWidget(self.conclusion)
        self.conclusion_legend = QLabel(
            "✕異常あり / !注意 / ✓異常未検出 / ?未確認 / i情報")
        self.conclusion_legend.setWordWrap(True)
        self.conclusion_legend.setStyleSheet("color: gray;")
        center_layout.addWidget(self.conclusion_legend)

        self.region_map = RegionMap()
        self.region_map.selected.connect(self.on_map_selected)
        center_layout.addWidget(self.region_map)

        # Three tabs keep the workflow readable: diagnosis findings,
        # the replacement decision table, and the protected identity
        # ranges. Tabs 2/3 unlock once comparison/analysis has run.
        self.center_tabs = QTabWidget()
        self.center_tabs.setDocumentMode(True)

        diag_tab = QWidget()
        diag_layout = QVBoxLayout(diag_tab)
        diag_layout.setContentsMargins(12, 12, 12, 12)
        diag_layout.addWidget(self._hint_label(
            "行を選ぶと右に根拠と次の一手が出ます。"))
        self.show_info = QCheckBox("情報(i)の項目も表示する")
        self.show_info.toggled.connect(lambda _v: self._fill_findings())
        diag_layout.addWidget(self.show_info)
        self.diag_table = self._table(
            ["状態", "検査名", "番地", "詳細", "次の一手"])
        self._set_header_tooltips(self.diag_table, {
            "状態": "✕異常あり / !注意 / ✓異常未検出 / ?未確認 / i情報",
            "検査名": "検査した領域と項目",
            "番地": "ダンプ内の位置（行を選ぶと右端に内容を表示）",
            "詳細": "判定の根拠",
            "次の一手": "おすすめの対応",
        })
        dh = self.diag_table.horizontalHeader()
        for col in (0, 1, 2):
            dh.setSectionResizeMode(
                col, QHeaderView.ResizeMode.ResizeToContents)
        dh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        dh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.diag_table.setColumnWidth(4, 170)
        dh.setStretchLastSection(False)
        self.diag_table.setWordWrap(True)
        self.diag_table.itemSelectionChanged.connect(self.on_finding_selected)
        diag_layout.addWidget(self.diag_table, stretch=1)
        self.center_tabs.addTab(diag_tab, "診断")

        seg_tab = QWidget()
        seg_layout = QVBoxLayout(seg_tab)
        seg_layout.setContentsMargins(12, 12, 12, 12)
        seg_layout.addWidget(self._hint_label(
            "チェックした区画だけ公式の内容に置き換えます。"
            "解析直後は推奨区間が自動で選ばれています。"))
        rec_row = QHBoxLayout()
        rec_row.setSpacing(10)
        rec_row.addWidget(self.apply_rec_btn)
        rec_row.addWidget(self.clear_rec_btn)
        rec_row.addWidget(self.full_base_btn)
        rec_row.addStretch(1)
        seg_layout.addLayout(rec_row)
        self.seg_table = self._table(
            ["置き換える", "区画", "番地", "サイズ", "公式との差分", "推奨", "保護"])
        self._set_header_tooltips(self.seg_table, {
            "置き換える": "チェックした行を公式ファイルの内容に置き換える",
            "区画": "区画名／FV名。BIOSの下の子行はFVやFV以外の領域",
            "番地": "ダンプ内の開始位置（行を選ぶと右端に内容を表示）",
            "サイズ": "置き換える範囲の大きさ",
            "公式との差分": "公式ファイルと異なるバイト数と割合（完全一致は「一致」）",
            "推奨": "ツールのおすすめ（解析時に自動選択。「推奨を選び直す」で再適用）",
            "保護": "個体情報を含む位置（ME/GbE/NVRAM等）は既定で保持",
        })
        sh = self.seg_table.horizontalHeader()
        sh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        sh.setStretchLastSection(False)
        self.seg_table.itemChanged.connect(self._on_selection_changed)
        self.seg_table.itemSelectionChanged.connect(self.on_segment_selected)
        seg_layout.addWidget(self.seg_table, stretch=1)
        self.center_tabs.addTab(seg_tab, "置き換えを選ぶ")

        prot_tab = QWidget()
        prot_layout = QVBoxLayout(prot_tab)
        prot_layout.setContentsMargins(12, 12, 12, 12)
        prot_layout.addWidget(self._hint_label(
            "チェックした範囲は合成時にダンプの値へ戻します。"
            "通常は全てチェックのまま。"))
        self.prot_show_values = QCheckBox(
            "値を表示する（キー・シリアル等の実値。画面表示のみで"
            "ログやレポートには出ない）")
        self.prot_show_values.toggled.connect(self._refresh_prot_values)
        prot_layout.addWidget(self.prot_show_values)
        self.prot_table = self._table(
            ["保護する", "種類", "番地", "サイズ", "確度", "プレビュー"])
        self._set_header_tooltips(self.prot_table, {
            "保護する": "チェックを外すと公式の内容で上書きされる（非推奨）",
            "種類": "検出した個体情報の種類",
            "番地": "ダンプ内の位置（行を選ぶと右端に内容を表示）",
            "サイズ": "保護するバイト数",
            "確度": "検出の確かさ（高／中／低）",
            "プレビュー": "マスク表示した値の例（秘密は表示しない）",
        })
        ph = self.prot_table.horizontalHeader()
        ph.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        ph.setStretchLastSection(False)
        self.prot_table.itemChanged.connect(self._on_selection_changed)
        self.prot_table.itemSelectionChanged.connect(
            self.on_protected_selected)
        prot_layout.addWidget(self.prot_table, stretch=1)
        self.center_tabs.addTab(prot_tab, "個体情報")

        # ---- hidden settings (detection + guarded enabling) ----
        hidden_tab = QWidget()
        hidden_layout = QVBoxLayout(hidden_tab)
        hidden_layout.setContentsMargins(12, 12, 12, 12)
        hidden_layout.addWidget(self._hint_label(
            "危険度は「変更したとき」の危険度で、表示中かどうかとは別。"
            "「禁止」はこのツールでは変更しない項目です。"))
        hidden_btn_row = QHBoxLayout()
        hidden_btn_row.setSpacing(10)
        self.hidden_detect_btn = QPushButton("ダンプから隠し設定を検出")
        self.hidden_detect_btn.setToolTip(
            "ダンプ内のFV/FFSを展開し、HII forms/stringsを解析します"
            "（読み取り専用。元ファイルは変更しません）")
        self.hidden_detect_btn.clicked.connect(self.on_detect_hidden)
        hidden_btn_row.addWidget(self.hidden_detect_btn)
        self.hidden_status = QLabel("未検出")
        self.hidden_status.setWordWrap(True)
        hidden_btn_row.addWidget(self.hidden_status, stretch=1)
        hidden_layout.addLayout(hidden_btn_row)
        filter_row = QHBoxLayout()
        filter_row.setSpacing(10)
        self.hidden_search = QLineEdit()
        self.hidden_search.setPlaceholderText("項目名・フォームで検索")
        self.hidden_search.textChanged.connect(self._filter_hidden)
        filter_row.addWidget(self.hidden_search, stretch=1)
        self.hidden_state_filter = QComboBox()
        self.hidden_state_filter.addItems(
            ["状態:すべて", "非表示", "表示中",
             "操作不可", "到達不能", "不明"])
        self.hidden_state_filter.currentIndexChanged.connect(
            self._filter_hidden)
        filter_row.addWidget(self.hidden_state_filter)
        self.hidden_risk_filter = QComboBox()
        self.hidden_risk_filter.addItems(
            ["危険度:すべて", "変更可",
             "禁止", "高", "中", "低", "不明"])
        self.hidden_risk_filter.currentIndexChanged.connect(
            self._filter_hidden)
        filter_row.addWidget(self.hidden_risk_filter)
        self.hidden_unnamed_chk = QCheckBox("名前なしも表示")
        self.hidden_unnamed_chk.setToolTip(
            "項目名が空の項目（区切り・空のTextなど）も表示する")
        self.hidden_unnamed_chk.stateChanged.connect(self._filter_hidden)
        filter_row.addWidget(self.hidden_unnamed_chk)
        self.hidden_count = QLabel("")
        filter_row.addWidget(self.hidden_count)
        hidden_layout.addLayout(filter_row)
        self.hidden_table = self._table(
            ["表示状態", "変更時の危険度", "種類", "項目名"])
        self._set_header_tooltips(self.hidden_table, {
            "表示状態": "表示中／常に非表示／条件つき非表示／表示中（操作不可）／到達不能／不明",
            "変更時の危険度": "その項目を表示／非表示／値変更したときの危険度。"
                              "表示中かどうかとは別。禁止＝このツールでは変更しない",
            "項目名": "HIIのPrompt文字列（優先言語）。理由・根拠・変数は右の詳細に出る",
        })
        header = self.hidden_table.horizontalHeader()
        for col in (0, 1, 2):
            header.setSectionResizeMode(
                col, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setStretchLastSection(False)
        self.hidden_table.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.hidden_table.setWordWrap(True)
        self.hidden_table.itemSelectionChanged.connect(
            self.on_hidden_selected)
        self.hidden_table.horizontalHeader().sectionClicked.connect(
            self._hidden_header_clicked)
        hidden_layout.addWidget(self.hidden_table, stretch=1)
        self.hidden_selected_label = QLabel("項目を選んでください")
        self.hidden_selected_label.setFont(
            QFont("", -1, QFont.Weight.Bold))
        self.hidden_selected_label.setWordWrap(True)
        hidden_layout.addWidget(self.hidden_selected_label)
        change_box = QGroupBox("変更する（1回に1項目だけ）")
        change_layout = QVBoxLayout(change_box)
        change_layout.setSpacing(10)
        prep_row = QHBoxLayout()
        prep_row.setSpacing(10)
        prep_row.addWidget(QLabel("操作:"))
        self.hidden_mode = QComboBox()
        self.hidden_mode.addItem("表示する", hset.MODE_SHOW)
        self.hidden_mode.addItem("非表示にする", hset.MODE_HIDE)
        self.hidden_mode.addItem("値を変える", hset.MODE_VALUE)
        self.hidden_mode.setToolTip(
            "表示する=IFR条件をパッチ / 非表示にする=SuppressIf追加 / "
            "値を変える=NVRAMだけを書き換え。同時には行わない")
        self.hidden_mode.currentIndexChanged.connect(
            lambda _i: self.hidden_value_edit.setEnabled(
                self.hidden_mode.currentData() == hset.MODE_VALUE))
        prep_row.addWidget(self.hidden_mode)
        prep_row.addWidget(QLabel("変更後の値:"))
        self.hidden_value_edit = QLineEdit()
        self.hidden_value_edit.setPlaceholderText(
            "値を変えるときだけ入力（例: 1 / Off / 有効）")
        self.hidden_value_edit.setEnabled(False)
        prep_row.addWidget(self.hidden_value_edit, stretch=1)
        self.hidden_prepare_btn = QPushButton("変更を作って確認する")
        self.hidden_prepare_btn.setProperty("primary", True)
        self.hidden_prepare_btn.setEnabled(False)
        self.hidden_prepare_btn.clicked.connect(self.on_prepare_hidden)
        prep_row.addWidget(self.hidden_prepare_btn)
        change_layout.addLayout(prep_row)
        hidden_layout.addWidget(change_box)
        apply_box = QGroupBox("適用条件（全部必須）")
        apply_layout = QVBoxLayout(apply_box)
        apply_layout.setSpacing(10)
        backup_row = QHBoxLayout()
        backup_row.setSpacing(10)
        backup_row.addWidget(QLabel("バックアップ1:"))
        self.hidden_backup1_edit = QLineEdit()
        self.hidden_backup1_edit.setPlaceholderText(
            "1回目に読んだダンプ（元ファイルとは別に保存したもの）")
        self.hidden_backup1_edit.setToolTip(
            "適用条件: 同じチップを2回読んで一致したダンプが2ファイル必要。"
            "読み取りミスで壊れたダンプを元にしないため。"
            "元ファイル自身や同じファイルの2回指定は不可")
        backup_row.addWidget(self.hidden_backup1_edit, stretch=1)
        b1_btn = QPushButton("…")
        b1_btn.clicked.connect(lambda: self._pick(
            self.hidden_backup1_edit, "BIOSダンプ (*.bin *.rom);;すべて (*)"))
        backup_row.addWidget(b1_btn)
        backup_row.addWidget(QLabel("バックアップ2:"))
        self.hidden_backup2_edit = QLineEdit()
        self.hidden_backup2_edit.setPlaceholderText(
            "2回目に読んだダンプ（1と内容が一致するもの）")
        self.hidden_backup2_edit.setToolTip(
            "適用条件: 同じチップを2回読んで一致したダンプが2ファイル必要。"
            "読み取りミスで壊れたダンプを元にしないため。"
            "元ファイル自身や同じファイルの2回指定は不可")
        backup_row.addWidget(self.hidden_backup2_edit, stretch=1)
        b2_btn = QPushButton("…")
        b2_btn.clicked.connect(lambda: self._pick(
            self.hidden_backup2_edit, "BIOSダンプ (*.bin *.rom);;すべて (*)"))
        backup_row.addWidget(b2_btn)
        apply_layout.addLayout(backup_row)
        confirm_row = QHBoxLayout()
        confirm_row.setSpacing(10)
        self.hidden_working_chk = QCheckBox(
            "正常に起動する状態で取得したダンプである")
        self.hidden_spi_chk = QCheckBox(
            "SPIプログラマで復旧できることを確認した")
        confirm_row.addWidget(self.hidden_working_chk)
        confirm_row.addWidget(self.hidden_spi_chk)
        confirm_row.addStretch(1)
        apply_layout.addLayout(confirm_row)
        hidden_layout.addWidget(apply_box)
        hidden_layout.addWidget(self._hint_label(
            "行を選ぶと右に詳細が出ます。1回の適用は1項目、"
            "別ファイルとして保存します。"))
        self.center_tabs.addTab(hidden_tab, "隠し設定")

        self.center_tabs.setTabEnabled(1, False)
        self.center_tabs.setTabEnabled(2, False)
        center_layout.addWidget(self.center_tabs, stretch=1)
        self._synth_header = [
            self.diagnose_btn, self.extract_btn, self.analyze_btn,
            self.build_btn, self.cancel_btn, self.next_step,
            self.build_reason, self.conclusion, self.conclusion_legend,
            self.region_map]
        self.center_tabs.currentChanged.connect(
            self._on_center_tab_changed)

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

        # ---- right: one tabbed side pane (detail / preview / address).
        # Three always-visible text panes made the center unusable.
        side = QWidget()
        side.setMinimumWidth(320)
        side_layout = QVBoxLayout(side)
        side_layout.setContentsMargins(0, 0, 0, 0)
        side_layout.setSpacing(10)
        self.side_tabs = QTabWidget()
        self.side_tabs.setDocumentMode(True)

        detail_tab = QWidget()
        detail_layout = QVBoxLayout(detail_tab)
        detail_layout.setContentsMargins(12, 12, 12, 12)
        self.detail = QTextEdit(readOnly=True)
        self.detail.setPlainText(
            "左のツリー、区画マップ、表の項目を選ぶと、"
            "判定・番地・根拠・次の一手を表示する")
        detail_layout.addWidget(self.detail)
        self.side_tabs.addTab(detail_tab, "詳細")

        preview_tab = QWidget()
        preview_layout = QVBoxLayout(preview_tab)
        preview_layout.setContentsMargins(12, 12, 12, 12)
        preview_layout.addWidget(self._hint_label(
            "合成すると何が変わるかの要約。保存される内容と同じ計算です。"))
        self.preview = QTextEdit(readOnly=True)
        self.preview.setFont(QFont("monospace", 9))
        preview_layout.addWidget(self.preview)
        self.side_tabs.addTab(preview_tab, "置き換え前後")

        inspector_tab = QWidget()
        inspector_layout = QVBoxLayout(inspector_tab)
        inspector_layout.setContentsMargins(12, 12, 12, 12)
        inspector_layout.setSpacing(10)
        addr_row = QHBoxLayout()
        addr_row.setSpacing(10)
        self.inspector_addr_edit = QLineEdit()
        self.inspector_addr_edit.setPlaceholderText("番地 0x00700000")
        self.inspector_addr_edit.setFont(QFont("monospace"))
        self.inspector_addr_edit.returnPressed.connect(
            self.on_inspector_go)
        addr_row.addWidget(self.inspector_addr_edit, stretch=1)
        go_btn = QPushButton("表示")
        go_btn.clicked.connect(self.on_inspector_go)
        addr_row.addWidget(go_btn)
        self.inspector_context = QComboBox()
        for label, size in (("前後256B", 256), ("前後512B", 512),
                            ("前後1KiB", 1024), ("前後4KiB", 4096),
                            ("前後16KiB", 16384)):
            self.inspector_context.addItem(label, size)
        self.inspector_context.setCurrentIndex(2)
        self.inspector_context.setToolTip(
            "選択中の番地を中心に表示する範囲の大きさ")
        self.inspector_context.currentIndexChanged.connect(
            lambda _i: self._refresh_inspector())
        addr_row.addWidget(self.inspector_context)
        inspector_layout.addLayout(addr_row)
        diff_row = QHBoxLayout()
        diff_row.setSpacing(10)
        self.prev_diff_btn = QPushButton("◀ 前の差分")
        self.prev_diff_btn.clicked.connect(lambda: self._jump_diff(-1))
        self.next_diff_btn = QPushButton("次の差分 ▶")
        self.next_diff_btn.clicked.connect(lambda: self._jump_diff(1))
        diff_row.addWidget(self.prev_diff_btn)
        diff_row.addWidget(self.next_diff_btn)
        inspector_layout.addLayout(diff_row)
        self.inspector_legend = QLabel(
            "赤=置換前 / 緑=置換後 / 黄=選択中の番地 / **=保護範囲")
        self.inspector_legend.setWordWrap(True)
        self.inspector_legend.setStyleSheet("color: gray;")
        inspector_layout.addWidget(self.inspector_legend)
        self.inspector_info = QTextEdit(readOnly=True)
        self.inspector_info.setPlainText(
            "区画・所見・比較表の行を押すと、その番地の前後の内容と、"
            "置き換えでどう変わるかをここに表示する")
        inspector_layout.addWidget(self.inspector_info, stretch=2)
        self.inspector_hex = QTextEdit(readOnly=True)
        self.inspector_hex.setFont(QFont("monospace", 8))
        self.inspector_hex.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        inspector_layout.addWidget(self.inspector_hex, stretch=3)
        self.side_tabs.addTab(inspector_tab, "アドレス・差分")

        side_layout.addWidget(self.side_tabs)
        main_splitter.addWidget(side)

        main_splitter.setSizes([240, 780, 400])
        main_splitter.setStretchFactor(0, 0)
        main_splitter.setStretchFactor(1, 1)
        main_splitter.setStretchFactor(2, 0)
        layout.addWidget(main_splitter, stretch=1)

        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(200)
        self._preview_timer.timeout.connect(self._refresh_preview)
        self._auto_diag_timer = QTimer(self)
        self._auto_diag_timer.setSingleShot(True)
        self._auto_diag_timer.setInterval(500)
        self._auto_diag_timer.timeout.connect(self._maybe_auto_diagnose)
        self._auto_analyze_timer = QTimer(self)
        self._auto_analyze_timer.setSingleShot(True)
        self._auto_analyze_timer.setInterval(400)
        self._auto_analyze_timer.timeout.connect(self._maybe_auto_analyze)

        self.setCentralWidget(root)
        self._refresh_tree()
        self._refresh_preview()
        self._update_next_step()
        self._start_tools_setup()

    # ------------------------------------------------------------- tools
    def _start_tools_setup(self) -> None:
        if tools_setup.tools_ready():
            self.tools_status.setText("外部ツール: 準備完了")
            self.tools_status.setToolTip(
                f"UEFIExtract {tools_setup.UEFIEXTRACT_VERSION} / "
                "BIOSUtilities固定版 / "
                f"7-Zip {tools_setup.SEVENZIP_VERSION} / .venv")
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
        self.tools_status.setText("外部ツール: 準備完了")

    def _tools_failed(self, message: str) -> None:
        self.progress.setVisible(False)
        self.tools_status.setText(f"外部ツール: 取得失敗。{message}")
        self.tools_retry_btn.setVisible(True)
        self.say(f"外部ツール取得失敗: {message}")

    def on_tools_retry(self) -> None:
        self._start_tools_setup()

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _hint_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setWordWrap(True)
        label.setStyleSheet("color: #6b7280;")
        return label

    @staticmethod
    def _set_header_tooltips(table: QTableWidget,
                             tips: dict[str, str]) -> None:
        for col in range(table.columnCount()):
            item = table.horizontalHeaderItem(col)
            if item is not None and item.text() in tips:
                item.setToolTip(tips[item.text()])

    def _update_tab_titles(self) -> None:
        if not hasattr(self, "center_tabs"):
            return
        if self.diagnosis is not None:
            self.center_tabs.setTabText(
                0, f"診断（{self.diag_table.rowCount()}件）")
        else:
            self.center_tabs.setTabText(0, "診断")
        if self.analysis is not None:
            self.center_tabs.setTabText(
                1, f"置き換えを選ぶ（{len(self.analysis.segments)}件）")
            self.center_tabs.setTabText(
                2, f"個体情報（{len(self.analysis.protected)}件）")
        elif self.diagnosis is not None and self.diagnosis.protected:
            self.center_tabs.setTabText(1, "置き換えを選ぶ")
            self.center_tabs.setTabText(
                2, f"個体情報（{len(self.diagnosis.protected)}件）")
        else:
            self.center_tabs.setTabText(1, "置き換えを選ぶ")
            self.center_tabs.setTabText(2, "個体情報")
        if self.hidden_result is not None:
            self.center_tabs.setTabText(
                3, f"隠し設定（{len(self.hidden_result.items)}件）")
        else:
            self.center_tabs.setTabText(3, "隠し設定")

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
        t.verticalHeader().setDefaultSectionSize(32)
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
        self.full_base_btn.setEnabled(False)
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

    def _segment_rows(self) -> list[tuple[int, bb.Segment, QTableWidgetItem]]:
        """Table rows in display order paired with their Segment object.

        The comparison table is sortable, so visual row N is not
        analysis.segments[N].  Each item carries its Segment in UserRole,
        which keeps checkbox/protected flags mapped to the right segment
        even after the user sorts by clicking a column header.
        """
        rows = []
        for row in range(self.seg_table.rowCount()):
            item = self.seg_table.item(row, 0)
            if item is None:
                continue
            seg = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(seg, bb.Segment):
                rows.append((row, seg, item))
        return rows

    def _protected_rows(
            self) -> list[tuple[int, bb.ProtectedRange, QTableWidgetItem]]:
        rows = []
        for row in range(self.prot_table.rowCount()):
            item = self.prot_table.item(row, 0)
            if item is None:
                continue
            prot = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(prot, bb.ProtectedRange):
                rows.append((row, prot, item))
        return rows

    def on_segment_selected(self) -> None:
        if not self.analysis:
            return
        seg = None
        for item in self.seg_table.selectedItems():
            data = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(data, bb.Segment):
                seg = data
                break
        if seg is None:
            return
        self.set_inspector(self._first_diff_in(seg.dump_offset, seg.size),
                           f"区画 {seg.name.strip()}")
        self.detail.setPlainText(
            f"区画: {seg.name.strip()}\n"
            f"番地: 0x{seg.dump_offset:08x} から {bb.fmt_size(seg.size)}\n"
            f"公式側: {'対応なし' if seg.official_offset is None else f'0x{seg.official_offset:08x}'}\n"
            f"差分: {bb.fmt_diff(seg.diff_ratio, seg.diff_bytes)}\n"
            f"推奨: {seg.recommendation}\n"
            f"保護: {'あり' if seg.protected else 'なし'}\n"
            f"備考: {seg.note or '（なし）'}")

    # ------------------------------------------------ before/after preview
    @staticmethod
    def _preview_selection_key(a: bb.Analysis) -> tuple:
        return (a.dump_sha256, a.official_sha256,
                tuple((i, s.replace) for i, s in enumerate(a.segments)),
                tuple((i, p.enabled) for i, p in enumerate(a.protected)))

    def _invalidate_preview(self) -> None:
        """Drop cached preview results and make in-flight jobs stale."""
        self._preview_gen += 1
        self._preview_pending = None
        self._preview_key_done = None
        self._preview_result = None
        self._preview_bytes = None
        self._preview_ranges = []

    def _read_file_cached(self, path: str) -> bytes:
        stat = Path(path).stat()
        cached = self._file_cache.get(path)
        if cached and cached[0] == stat.st_size \
                and cached[1] == stat.st_mtime_ns:
            return cached[2]
        data = Path(path).read_bytes()
        self._file_cache[path] = (stat.st_size, stat.st_mtime_ns, data)
        return data

    @staticmethod
    def _preview_header_lines(a: bb.Analysis) -> list[str]:
        return [
            "【置き換え前】（ダンプ）",
            f"  ファイル: {Path(a.dump_path).name}  {bb.fmt_size(a.dump_size)}",
            f"  SHA-256: {a.dump_sha256}",
            (f"【公式ファイル】{Path(a.official_path).name}  "
             f"{bb.fmt_size(a.official_size)}"),
            f"【判定】{a.classification}（確度{a.confidence}）",
            "",
        ]

    def _refresh_preview(self) -> None:
        """Right pane: what the image looks like before vs after.

        After-analysis the exact output bytes are computed off the UI
        thread with the same bb.build_output_bytes() the save path uses,
        so the SHA-256 and changed ranges shown are the real ones for
        the current checkbox selection.
        """
        if not hasattr(self, "preview"):
            return
        dump_text = self.dump_edit.text().strip()
        official_text = self.official_edit.text().strip()
        a = self.analysis
        if a is None:
            self._invalidate_preview()
            lines = ["【置き換え前】（ダンプ）",
                     f"ダンプ: {Path(dump_text).name if dump_text else '未選択'}"
                     + (f"  {self._file_size_text(dump_text)}" if dump_text else "")]
            if self.diagnosis:
                lines.append(f"診断: {self.diagnosis.verdict}")
                lines.append(f"SHA-256: {self.diagnosis.sha256}")
            lines += ["",
                      "【置き換え後（予定）】",
                      (f"公式: {Path(official_text).name if official_text else '未選択'}"
                       + (f"  {self._file_size_text(official_text)}"
                          if official_text else "")),
                      ("「3. 比較・解析」を実行すると、置き換え後の"
                       "正確なSHA-256と変化範囲をここに表示します")]
            self.preview.setPlainText("\n".join(lines))
            return

        # Sync the analysis flags with the table check states first.
        self._selected_replacements()
        key = self._preview_selection_key(a)
        if not a.synthesizable:
            self._invalidate_preview()
            self._preview_key_done = key
            lines = self._preview_header_lines(a)
            lines += [
                "【置き換え後（予定）】",
                "✕ 合成できない（公式ファイルの配置を証明できていない）",
                ("  展開済みのBIOS regionファイルか、公式フルイメージを"
                 "「公式ファイル」に選び直してください。"),
            ]
            self.preview.setPlainText("\n".join(lines))
            self._refresh_inspector()
            return
        if key == self._preview_key_done and self._preview_result is not None:
            self._render_preview_from_result(a)
            return
        try:
            dump_bytes = self._read_file_cached(a.dump_path)
            official_bytes = self._read_file_cached(a.official_path)
        except OSError as e:
            self._preview_bytes = None
            self._preview_ranges = []
            self._preview_result = None
            self._preview_key_done = None
            lines = self._preview_header_lines(a) + [
                "【置き換え後（予定）】", f"✕ プレビューできない: {e}"]
            self.preview.setPlainText("\n".join(lines))
            self._refresh_inspector()
            return
        # Snapshot the selection on the UI thread; the worker only sees
        # this deep copy and the cached input bytes.
        snapshot = copy.deepcopy(a)
        self._preview_gen += 1
        gen = self._preview_gen

        def work():
            out, _checks = bb.build_output_bytes(
                snapshot, dump=dump_bytes, official=official_bytes)
            try:
                predictions = cp.predict_changes(
                    dump_bytes, out, protected=snapshot.protected)
            except Exception as e:  # noqa: BLE001 - never break preview
                predictions = cp.PredictionResult(
                    notes=[f"予測の計算に失敗: {e}"])
            return (out,
                    bb.count_changed_bytes(dump_bytes, out),
                    bb.changed_ranges(dump_bytes, out),
                    bb.sha256(out),
                    dg.verify_bootability(out),
                    predictions)

        request = (gen, key, work)
        if self._preview_job is not None and self._preview_job.isRunning():
            self._preview_pending = request
            return
        self._preview_pending = None
        self._start_preview_job(request)

    def _start_preview_job(self, request: tuple) -> None:
        gen, key, work = request
        self._preview_job_key = key
        job = PreviewJob(gen, work)
        job.done.connect(self._preview_done)
        job.failed.connect(self._preview_failed)
        job.finished.connect(lambda j=job: self._preview_job_finished(j))
        self._preview_job = job
        job.start()

    @staticmethod
    def _boot_check_lines(checks) -> list[str]:
        symbols = {"ok": "✓", "warn": "!", "bad": "✕", "info": "i"}
        n_bad = sum(1 for c in checks if c.level == "bad")
        n_warn = sum(1 for c in checks if c.level == "warn")
        n_ok = sum(1 for c in checks if c.level == "ok")
        if n_bad:
            head = (f"起動チェック: ✕ 問題あり {n_bad}件"
                    + (f" / ! 注意 {n_warn}件" if n_warn else ""))
        else:
            head = f"起動チェック: ✓ 構造チェック合格 {n_ok}件"
            if n_warn:
                head += f" / ! 注意 {n_warn}件"
        lines = [head]
        for c in checks:
            lines.append(f"  {symbols.get(c.level, '?')} {c.title}: {c.detail}")
        if not n_bad:
            lines.append("  ※ 構造上は起動できる形。実際の起動はヒューズ・ME・"
                         "ハード側でも決まります")
        return lines

    def _render_preview_from_result(self, a: bb.Analysis) -> None:
        result = self._preview_result
        if result is None:
            return
        out, changed, ranges, digest, boot_checks, predictions = result
        chosen = sorted((s for s in a.segments if s.replace),
                        key=lambda s: s.dump_offset)
        lines = self._preview_header_lines(a)
        lines.append("【置き換え後（予定）】")
        if chosen:
            lines.append(f"置き換える区画: {len(chosen)}件")
            for seg in chosen:
                lines.append(
                    f"  - 0x{seg.dump_offset:08x}  {bb.fmt_size(seg.size)}"
                    f"  {seg.name.strip().lstrip('└').strip()}")
        else:
            lines.append("置き換える区画: 0件（ダンプのまま。内容は変わりません）")
        kept_prot = [p for p in a.protected if p.enabled]
        off_prot = [p for p in a.protected if not p.enabled]
        lines.append(f"保護してダンプの値に戻す範囲: {len(kept_prot)}件"
                     + (f" / 保護を外した範囲: {len(off_prot)}件 ("
                        + ", ".join(p.kind for p in off_prot) + ")"
                        if off_prot else ""))
        risky = [s.name.strip() for s in chosen
                 if s.protected and s.kind == "region"]
        if risky:
            lines.append(f"✕ 保護区画を置き換える: {', '.join(risky)}")
        lines.append(f"出力サイズ: {bb.fmt_size(len(out))}（ダンプと同じ）")
        changed_ratio = changed / max(len(out), 1)
        changed_pct = ("<0.01%" if 0 < changed_ratio < 0.0001
                       else f"{changed_ratio:.2%}")
        lines.append(f"変化するバイト: {changed:,} B"
                     + ("（一致）" if changed == 0 else f"（{changed_pct}）"))
        lines.append(f"出力のSHA-256: {digest}")
        if self.output_path:
            lines.append(f"保存済み: {self.output_path}")
        if ranges:
            lines.append(f"変化範囲（4KiB単位、{len(ranges)}箇所。"
                         "右端の◀ ▶で移動）:")
            for start, end in ranges[:12]:
                lines.append(f"  0x{start:08x} - 0x{end:08x}"
                             f"  {bb.fmt_size(end - start)}")
            if len(ranges) > 12:
                lines.append(f"  …他{len(ranges) - 12}箇所")
        else:
            lines.append("変化する範囲: なし")
        lines.append("")
        lines.extend(self._boot_check_lines(boot_checks))
        lines.append("")
        lines.extend(cp.format_predictions(predictions))
        lines.append("")
        lines.append("この内容で保存するには「4. 合成を保存」を押します。"
                     if chosen else
                     "置き換える区画を選ぶと、変化する内容がここに表示されます。")
        self.preview.setPlainText("\n".join(lines))
        self._refresh_inspector()

    def _preview_done(self, gen: int, result: tuple) -> None:
        if gen != self._preview_gen or self.analysis is None:
            return
        key = self._preview_job_key
        if key != self._preview_selection_key(self.analysis):
            # The selection changed while this job was running; the
            # debounced refresh will compute the newer selection.
            self._schedule_preview()
            return
        out, _changed, ranges, _digest, _boot, _pred = result
        self._preview_bytes = out
        self._preview_ranges = ranges
        self._preview_result = result
        self._preview_key_done = key
        self._render_preview_from_result(self.analysis)

    def _preview_failed(self, gen: int, message: str) -> None:
        if gen != self._preview_gen:
            return
        self._preview_bytes = None
        self._preview_ranges = []
        self._preview_result = None
        self._preview_key_done = None
        a = self.analysis
        if a is None:
            return
        lines = self._preview_header_lines(a) + [
            "【置き換え後（予定）】",
            f"✕ プレビューできない: {message}",
            ("  入力ファイルが変わった可能性があります。"
             "「3. 比較・解析」をやり直してください。"),
        ]
        self.preview.setPlainText("\n".join(lines))
        self._refresh_inspector()

    def _preview_job_finished(self, job: PreviewJob) -> None:
        if job is not self._preview_job:
            return
        self._preview_job = None
        pending = self._preview_pending
        self._preview_pending = None
        if pending is not None and pending[0] == self._preview_gen:
            self._start_preview_job(pending)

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

    def _schedule_auto_diagnose(self) -> None:
        if hasattr(self, "_auto_diag_timer"):
            self._auto_diag_timer.start()

    # --------------------------------------------------- auto analyze flow
    def _source_key(self, dump: str, official: str):
        """Stat-based key for (dump, official) so stale results are dropped."""
        out = []
        for text in (dump, official):
            if not text:
                out.append(None)
                continue
            try:
                st = Path(text).stat()
                out.append((str(Path(text).resolve()), st.st_size,
                            st.st_mtime_ns))
            except OSError:
                out.append(None)
        return tuple(out)

    def _on_dump_changed(self, _text=None) -> None:
        self._refresh_tree()
        self._schedule_preview()
        self._update_next_step()
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        dump_key = self._source_key(dump, official)[0]
        if not dump:
            self._auto_diag_key = None
        if self.hidden_result is not None and (
                not dump or Path(self.hidden_result.path).resolve()
                != Path(dump).resolve()):
            self.hidden_result = None
            self.hidden_prepared = None
            if hasattr(self, "hidden_table"):
                self.hidden_table.setRowCount(0)
                self.hidden_status.setText("未検出")
            self._update_tab_titles()
        if self.diagnosis is not None:
            same = (dump_key is not None
                    and Path(self.diagnosis.path).resolve()
                    == Path(dump).resolve())
            if not same:
                self._auto_diag_key = None
                self._reset_results()
        elif self.analysis is not None and self._analysis_key is not None \
                and self._analysis_key[0] != dump_key:
            self._clear_analysis()
        self._schedule_auto_diagnose()

    def _on_official_changed(self, _text=None) -> None:
        self._refresh_tree()
        self._schedule_preview()
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        if self.analysis is not None:
            key = self._analysis_key
            if key is None or key[1] != self._source_key(dump, official)[1]:
                self._clear_analysis()
        if self.diagnosis is not None and self.analysis is None:
            self._schedule_auto_analyze()
        self._update_next_step()

    def _clear_analysis(self) -> None:
        """Drop only analysis results (keeping the diagnosis)."""
        self.analysis = None
        self._analysis_key = None
        self._auto_analysis_key = None
        self._filling = True
        try:
            self.seg_table.setRowCount(0)
            self.prot_table.setRowCount(0)
        finally:
            self._filling = False
        self.center_tabs.setTabEnabled(1, False)
        self.center_tabs.setTabEnabled(2, False)
        self.apply_rec_btn.setEnabled(False)
        self.clear_rec_btn.setEnabled(False)
        self.full_base_btn.setEnabled(False)
        self._invalidate_preview()
        self._update_tab_titles()
        self._refresh_tree()
        self._update_build_state()

    def _schedule_auto_analyze(self) -> None:
        if hasattr(self, "_auto_analyze_timer"):
            self._auto_analyze_timer.start()

    def _maybe_auto_analyze(self) -> None:
        """Run comparison automatically once dump + .bin/.rom official exist.

        Containers (.rcv/.exe) are not analyzed directly: step 2 extracts
        them first and the extracted .bin triggers this again.
        """
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        if not dump or not official or self.diagnosis is None:
            return
        if Path(official).suffix.lower() not in (".bin", ".rom"):
            return
        if not Path(dump).is_file() or not Path(official).is_file():
            return
        key = self._source_key(dump, official)
        if any(part is None for part in key):
            return
        if self.analysis is not None and self._analysis_key == key:
            return
        if key == self._auto_analysis_key:
            return
        if self.worker and self.worker.isRunning():
            self._auto_analyze_timer.start()
            return
        self._auto_analysis_key = key
        self.say("公式ファイルが選ばれたので自動で比較・解析する")
        self.on_analyze()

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
        self._analysis_key = None
        self._auto_analysis_key = None
        self.output_path = None
        self.file_info.setText("ダンプ未選択")
        self.conclusion.setText("結論: 診断中…" if self.dump_edit.text().strip()
                                else "結論: ダンプ未選択")
        self.region_map.set_items([])
        self.diag_table.setRowCount(0)
        self.seg_table.setRowCount(0)
        self.prot_table.setRowCount(0)
        self.hidden_result = None
        self.hidden_prepared = None
        if hasattr(self, "hidden_table"):
            self.hidden_table.setRowCount(0)
            self.hidden_status.setText("未検出")
        self.center_tabs.setTabEnabled(1, False)
        self.center_tabs.setTabEnabled(2, False)
        self.center_tabs.setCurrentIndex(0)
        self._update_tab_titles()
        self.apply_rec_btn.setEnabled(False)
        self.clear_rec_btn.setEnabled(False)
        self.full_base_btn.setEnabled(False)
        self.detail.setPlainText("診断が終わると、ここに根拠を表示する")
        self.inspector_address = None
        self._invalidate_preview()
        self._dump_cache = None
        self.inspector_info.setPlainText(
            "区画・所見・比較表の行を押すと、その番地の前後の内容と、"
            "置き換えでどう変わるかをここに表示する")
        self.inspector_hex.clear()
        self._refresh_tree()
        self._schedule_preview()

    def _update_next_step(self) -> None:
        """One line naming the next action, plus step states in the bar.

        Each button carries a symbol: ▶ for the next action, ✓ for a step
        that is already satisfied. The line below the bar spells out the
        next action in words for anyone who does not notice the outline.
        """
        if not hasattr(self, "next_step"):
            return
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        running = bool(self.worker and self.worker.isRunning())
        nxt = None
        if running:
            text = "次: 実行中です。終わるまで待つか、「中止」で止めます"
        elif not dump:
            text = "次: 左で「ダンプを開く」を押す（選ぶと自動で診断が始まります）"
        elif self.diagnosis is None:
            text = "次: 1. 診断（選んだダンプを自動で診断します。始まらないときは押す）"
            nxt = self.diagnose_btn
        elif not official:
            text = ("次: 左で公式ファイルを開く（合成する場合。"
                    ".rcv/.exeなら開いたあと 2. 公式を展開）")
        elif self.analysis is None:
            if Path(official).suffix.lower() in (".rcv", ".exe", ".cap") \
                    and official not in [str(c) for c in
                                         self.extracted_candidates]:
                text = "次: 2. 公式を展開（公式ファイルからBIOSを取り出す）"
                nxt = self.extract_btn
            else:
                text = "次: 3. 比較・解析（ダンプと公式ファイルを比べる）"
                nxt = self.analyze_btn
        elif not self.analysis.synthesizable:
            text = ("次: この公式ファイルは配置を証明できないため合成できません。"
                    "展開済みのBIOSファイルや公式フルイメージを選び直してください")
        elif not self.build_btn.isEnabled():
            text = ("次: 置き換える区画が選ばれていません。"
                    "「置き換えを選ぶ」タブの「推奨を選び直す」か、"
                    "表のチェックを付けてください")
        else:
            text = ("次: 右の「置き換え前後」タブと起動チェックを確認して、"
                    "4. 合成を保存")
            nxt = self.build_btn
        self.next_step.setText(text)
        done = {
            self.diagnose_btn: self.diagnosis is not None,
            self.extract_btn: bool(self.extracted_candidates) or (
                bool(official)
                and Path(official).suffix.lower() in (".bin", ".rom")),
            self.analyze_btn: self.analysis is not None,
            self.build_btn: bool(self.output_path),
        }
        for btn in self.workflow_buttons:
            symbol = "▶ " if btn is nxt else ("✓ " if done.get(btn) else "")
            btn.setText(
                f"{symbol}{self._step_numbers[btn]}. {self._step_labels[btn]}")
            if btn is nxt:
                btn.setStyleSheet(
                    "QPushButton { border: 2px solid palette(highlight);"
                    " font-weight: bold; }")
            elif done.get(btn):
                btn.setStyleSheet(
                    "QPushButton { border: 1px solid #2e7d32;"
                    " color: #2e7d32; }")
            else:
                btn.setStyleSheet("")
        # Enable only what can actually run now.
        if not running:
            self.diagnose_btn.setEnabled(bool(dump))
            self.extract_btn.setEnabled(bool(official))
            self.analyze_btn.setEnabled(bool(dump and official))
            can_edit = bool(self.analysis and self.analysis.synthesizable)
            self.apply_rec_btn.setEnabled(can_edit)
            self.clear_rec_btn.setEnabled(can_edit)
            self.full_base_btn.setEnabled(
                can_edit
                and self.analysis.classification == "フルSPIイメージ")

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
            f"分類: {d.classification}　結論: {d.verdict}　"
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
        self._fill_protected(d.protected, editable=False)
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
        self.center_tabs.setTabEnabled(0, True)
        if self.analysis is None:
            self.center_tabs.setCurrentIndex(0)
        self._update_tab_titles()
        self._update_next_step()
        if self.diag_table.rowCount():
            self.diag_table.selectRow(0)
        else:
            self.detail.setPlainText(
                "表示する所見はない（情報(i)を表示すると通った検査も出る）")
        self._schedule_auto_analyze()

    def _fill_protected(self, protected, editable: bool) -> None:
        self.prot_table.setSortingEnabled(False)
        self.prot_table.setRowCount(len(protected))
        for row, p in enumerate(protected):
            check = QTableWidgetItem()
            check.setData(Qt.ItemDataRole.UserRole, p)
            check.setCheckState(Qt.CheckState.Checked if p.enabled
                                else Qt.CheckState.Unchecked)
            if not editable:
                check.setFlags(check.flags()
                               & ~Qt.ItemFlag.ItemIsEnabled)
                check.setToolTip("診断で検出した個体情報。"
                                 "合成時は自動で保護される")
            elif p.note:
                check.setToolTip(p.note)
            self.prot_table.setItem(row, 0, check)
            for col, v in enumerate(
                    [p.kind, f"0x{p.offset:08x}", f"{p.size} B",
                     p.confidence, self._prot_preview(p)], start=1):
                item = QTableWidgetItem(v)
                item.setData(Qt.ItemDataRole.UserRole, p)
                if col == 2:
                    item.setFont(QFont("monospace"))
                if p.note and col == 5:
                    item.setToolTip(p.note)
                self.prot_table.setItem(row, col, item)
        self.prot_table.setSortingEnabled(True)

    def _prot_preview(self, p) -> str:
        if not getattr(self, "prot_show_values", None) \
                or not self.prot_show_values.isChecked():
            return p.preview
        if getattr(p, "display_value", ""):
            return p.display_value
        if p.size > 128:
            return p.preview
        dump = self.dump_edit.text().strip()
        if not dump or not Path(dump).is_file():
            return p.preview
        try:
            with open(dump, "rb") as fh:
                fh.seek(p.offset)
                raw = fh.read(p.size)
        except OSError:
            return p.preview
        for enc in ("ascii", "utf-16le"):
            try:
                text = raw.decode(enc).strip("\x00 \xff")
            except (UnicodeDecodeError, ValueError):
                continue
            if text and all(0x20 <= ord(c) < 0x7F for c in text):
                return text
        return p.preview

    def _refresh_prot_values(self) -> None:
        for row in range(self.prot_table.rowCount()):
            item = self.prot_table.item(row, 5)
            if item is None:
                continue
            p = item.data(Qt.ItemDataRole.UserRole)
            if p is not None:
                item.setText(self._prot_preview(p))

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
        self._update_tab_titles()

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
        self.output_path = None
        self._analysis_key = self._source_key(a.dump_path, a.official_path)
        self._auto_analysis_key = self._analysis_key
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
        self._invalidate_preview()
        self.detail.setPlainText(
            "推奨区間を自動で選択しました。「比較・置き換え」タブで行を選ぶと"
            "詳細とその番地の差分を表示します。置き換え前／後は右側、"
            "16進の差分は右端で確認できます")
        self._fill_segments()
        self.center_tabs.setTabEnabled(1, True)
        self.center_tabs.setTabEnabled(2, True)
        self.center_tabs.setCurrentIndex(1)
        self.apply_rec_btn.setEnabled(a.synthesizable)
        self.clear_rec_btn.setEnabled(a.synthesizable)
        if a.synthesizable:
            chosen = [s for s in a.segments if s.replace]
            self.say(f"推奨区間を自動選択した: {len(chosen)}件を置き換え、"
                     f"{len(a.segments) - len(chosen)}件を保持"
                     "（表のチェックで変更できます）")
        self._refresh_tree()
        self._update_build_state()
        self._update_next_step()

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
            # Auto-select the recommended replacement ranges as soon as
            # analysis finishes (identity/NVRAM kept, code replaced).
            s.replace = bool(s.recommend_replace
                             and s.official_offset is not None)
            check = QTableWidgetItem()
            check.setData(Qt.ItemDataRole.UserRole, s)
            check.setCheckState(Qt.CheckState.Checked if s.replace
                                else Qt.CheckState.Unchecked)
            has_children = s.kind == "region" and any(
                c.kind in ("fv", "gap") and s.dump_offset <= c.dump_offset
                < s.dump_offset + s.size for c in a.segments)
            if has_children:
                check.setFlags(check.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                check.setToolTip("子行のチェックから自動で決まる。"
                                 "置き換えは子行で選ぶ")
            elif s.official_offset is None:
                check.setFlags(check.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                check.setToolTip("公式側に対応する区画が無いので置き換えられない")
            elif s.note:
                check.setToolTip(s.note)
            self.seg_table.setItem(row, 0, check)
            values = [s.name, f"0x{s.dump_offset:08x}", bb.fmt_size(s.size),
                      bb.fmt_diff(s.diff_ratio, s.diff_bytes),
                      s.recommendation, "保護" if s.protected else ""]
            for col, v in enumerate(values, start=1):
                item = QTableWidgetItem(v)
                item.setData(Qt.ItemDataRole.UserRole, s)
                if col == 2:
                    item.setFont(QFont("monospace"))
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight
                                          | Qt.AlignmentFlag.AlignVCenter)
                if s.note and col in (5, 6):
                    item.setToolTip(s.note)
                self.seg_table.setItem(row, col, item)
        self.seg_table.setSortingEnabled(True)
        self._fill_protected(a.protected, editable=True)
        # Filling rebuilt the rows: re-read check states into the
        # analysis objects and refresh the tab counts.
        self._selected_replacements()
        self._update_tab_titles()

    def on_apply_recommendations(self) -> None:
        a = self.analysis
        if not a:
            return
        was_filling = self._filling
        self._filling = True
        try:
            for _row, s, item in self._segment_rows():
                if not (item.flags() & Qt.ItemFlag.ItemIsEnabled):
                    continue
                want = (s.official_offset is not None
                        and s.recommend_replace)
                item.setCheckState(Qt.CheckState.Checked if want
                                   else Qt.CheckState.Unchecked)
        finally:
            self._filling = was_filling
        self._update_build_state()
        self.say("推奨区間を選び直した。チェックを確認して「4. 合成を保存」へ")

    def on_clear_recommendations(self) -> None:
        if not self.analysis:
            return
        was_filling = self._filling
        self._filling = True
        try:
            for _row, _s, item in self._segment_rows():
                if item.flags() & Qt.ItemFlag.ItemIsEnabled:
                    item.setCheckState(Qt.CheckState.Unchecked)
        finally:
            self._filling = was_filling
        self._update_build_state()
        self.say("すべての区画を「残す」にした（ダンプのまま）")

    def on_use_full_base(self) -> None:
        """Official full image as base, dump license/identity keys transplanted."""
        a = self.analysis
        if not a:
            return
        try:
            bb.select_official_full_base(a)
        except ValueError as e:
            QMessageBox.warning(self, "対象外", str(e))
            return
        self._fill_segments()
        self._update_build_state()
        self._update_next_step()
        kept_fv = sum(1 for s in a.segments
                      if s.kind == "fv" and s.protected)
        self.say("公式フルbinを土台にした: 公式側の区画・FV・ギャップを"
                 "置き換え、個体情報FV "
                 f"{kept_fv}件と保護範囲 {len(a.protected)}件"
                 "（ライセンス/個体キー）をダンプから移植する")

    def _selected_replacements(self) -> list[bb.Segment]:
        a = self.analysis
        if not a:
            return []
        rows = self._segment_rows()
        checked = {id(seg): item.checkState() == Qt.CheckState.Checked
                   for _row, seg, item in rows}
        fv_children = [c for c in a.segments if c.kind in ("fv", "gap")]
        was_filling = self._filling
        self._filling = True
        try:
            for _row, seg, item in rows:
                has_children = seg.kind == "region" and any(
                    seg.dump_offset <= c.dump_offset
                    < seg.dump_offset + seg.size for c in fv_children)
                if has_children:
                    children = [c for c in fv_children
                                if seg.dump_offset <= c.dump_offset
                                < seg.dump_offset + seg.size]
                    states = [checked.get(id(c), False) for c in children]
                    seg.replace = False
                    want = (
                        Qt.CheckState.Checked if states and all(states) else
                        Qt.CheckState.PartiallyChecked if any(states) else
                        Qt.CheckState.Unchecked)
                    if item.checkState() != want:
                        item.setCheckState(want)
                else:
                    seg.replace = checked.get(id(seg), False)
            for _row, prot, item in self._protected_rows():
                prot.enabled = item.checkState() == Qt.CheckState.Checked
        finally:
            self._filling = was_filling
        chosen = [seg for _row, seg, _item in rows if seg.replace]
        chosen.sort(key=lambda s: s.dump_offset)
        return chosen

    def _update_build_state(self) -> None:
        self._schedule_preview()
        a = self.analysis
        if not a:
            self.build_btn.setEnabled(False)
            self.build_reason.setVisible(False)
            self._update_next_step()
            return
        self.build_reason.setVisible(True)
        if not a.synthesizable:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: 公式ファイルの配置を"
                "証明できていない（推測では合成しない）")
            self._update_next_step()
            return
        chosen = self._selected_replacements()
        if not chosen:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: 置き換える区画が"
                "選ばれていない（解析直後は推奨区間が自動選択されます）")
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
        try:
            preview_out, _checks = bb.build_output_bytes(a)
            boot_checks = dg.verify_bootability(preview_out)
        except ValueError as e:
            QMessageBox.critical(self, "合成できない", str(e))
            return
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
        lines.append("")
        lines.extend(self._boot_check_lines(boot_checks))
        if any(c.level == "bad" for c in boot_checks):
            lines.append("")
            lines.append("✕ 起動チェックに失敗があります。このまま保存しますか？")
        dialog = QDialog(self)
        dialog.setWindowTitle("保存前の確認")
        dlg_layout = QVBoxLayout(dialog)
        dialog_label = QLabel("\n".join(lines))
        dialog_label.setFont(QFont("monospace", 9))
        dialog_label.setWordWrap(True)
        dlg_layout.addWidget(dialog_label)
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
        boot_checks = dg.verify_bootability(data)
        self.say(f"出力: {built.output_path} ({bb.fmt_size(len(data))})")
        self.say(f"SHA-256: {digest}")
        for c in built.checks:
            self.say(f"- {c}")
        for line in self._boot_check_lines(boot_checks):
            self.say(line)
        # Persist the boot checks in the report so the saved evidence
        # covers the actual written bytes, not only the preview.
        try:
            report_path = Path(built.report_path)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            report["boot_checks"] = {
                "checks": [{"level": c.level, "title": c.title,
                            "detail": c.detail} for c in boot_checks],
                "note": "構造チェックのみ。実際の起動はヒューズ・ME・"
                        "ハード側でも決まる",
            }
            report_path.write_text(json.dumps(report, ensure_ascii=False,
                                              indent=2), encoding="utf-8")
        except (OSError, ValueError):
            pass
        dialog = QDialog(self)
        dialog.setWindowTitle("保存完了")
        dlg_layout = QVBoxLayout(dialog)
        summary = "\n".join(self._boot_check_lines(boot_checks))
        dlg_layout.addWidget(QLabel(
            f"{built.output_path}\n{bb.fmt_size(len(data))}\n"
            f"SHA-256: {digest}\nレポート: {built.report_path}\n\n"
            f"{summary}"))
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

    # ------------------------------------------------------ hidden settings
    def on_detect_hidden(self) -> None:
        dump = self.dump_edit.text().strip()
        if not dump or not Path(dump).is_file():
            QMessageBox.warning(self, "未選択",
                                "ダンプファイルを先に開いてください")
            return
        self.say(f"隠し設定を検出中: {Path(dump).name}")
        self._run(
            lambda _cancel, progress: (
                progress("HII/IFRを走査中…"),
                hset.detect_hidden_settings(dump))[1],
            self._hidden_detected, label="隠し設定を検出中")

    def _hidden_detected(self, result: hset.HiddenSettingsResult) -> None:
        self.hidden_result = result
        self.hidden_prepared = None
        table = self.hidden_table
        table.setSortingEnabled(False)
        state_order = {
            hset.DISPLAY_ALWAYS_HIDDEN: 0,
            hset.DISPLAY_CONDITIONAL_HIDDEN: 1,
            hset.DISPLAY_UNREACHABLE: 2,
            hset.DISPLAY_VISIBLE: 3,
            hset.DISPLAY_DISABLED: 4,
            hset.DISPLAY_CONDITIONAL_DISABLED: 5,
            hset.DISPLAY_UNKNOWN: 6,
        }
        risk_order = {hset.RISK_LOW: 0, hset.RISK_MEDIUM: 1,
                      hset.RISK_HIGH: 2, hset.RISK_UNKNOWN: 3,
                      hset.RISK_PROHIBITED: 4}
        items = sorted(result.items, key=lambda it: (
            state_order.get(it.display_state, 9),
            not it.prompt.strip(),
            risk_order.get(it.risk, 9),
            it.prompt.casefold()))
        table.setRowCount(len(items))
        for row, item in enumerate(items):
            type_label = {
                "text": "テキスト（表示のみ）",
                "one_of": "選択（コンボボックス）",
                "checkbox": "チェックボックス",
                "numeric": "数値入力",
                "string": "文字列入力",
                "password": "パスワード",
                "date": "日付",
                "time": "時刻",
                "action": "ボタン",
                "ref": "メニュー参照",
                "ordered_list": "並び替えリスト",
            }.get(item.type, item.type or "不明")
            vals = [item.display_state, item.risk, type_label,
                    item.prompt or "（項目名なし）"]
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(str(val))
                cell.setData(Qt.ItemDataRole.UserRole, item)
                if col == 0:
                    color = {"bad": "#B3261E", "warn": "#8A5A00",
                             "ok": "#1E6B3A", "unknown": "#5F6368",
                             "info": "#1F5AA6"}
                    st = ("bad" if item.risk == hset.RISK_PROHIBITED else
                          "warn" if item.risk == hset.RISK_HIGH else
                          "ok" if item.display_state == hset.DISPLAY_VISIBLE
                          else "unknown")
                    cell.setForeground(QColor(color[st]))
                if col == 3:
                    cell.setToolTip(
                        f"{item.form_title} / 現在値 {item.current_value}\n"
                        + (item.hidden_reason or "表示中")
                        + "\n" + item.risk_reason)
                table.setItem(row, col, cell)
        # Keep the priority order above until the user clicks a header
        # (enabling sorting here would re-sort alphabetically by state).
        table.setSortingEnabled(False)
        table.horizontalHeader().setSortIndicator(
            -1, Qt.SortOrder.AscendingOrder)
        self._filter_hidden()
        self.hidden_status.setText(
            f"検出 {len(result.items)}件 / モジュール {len(result.modules)}件"
            + (f" / 警告 {len(result.warnings)}件" if result.warnings else ""))
        for w in result.warnings:
            self.say(f"隠し設定 警告: {w}")
        states = {}
        for it in result.items:
            states[it.display_state] = states.get(it.display_state, 0) + 1
        self.say("隠し設定の内訳: " + ", ".join(
            f"{k}={v}" for k, v in sorted(states.items())))
        self.center_tabs.setTabEnabled(3, True)
        self.center_tabs.setCurrentIndex(3)
        self._update_tab_titles()
        if result.items:
            for row in range(self.hidden_table.rowCount()):
                if not self.hidden_table.isRowHidden(row):
                    self.hidden_table.selectRow(row)
                    break
        else:
            self.detail.setPlainText(
                "HII/IFRの設定項目を検出できなかった。\n"
                + ("\n".join(result.warnings) if result.warnings else
                   "Tiano圧縮やベンダ独自形式の可能性がある"))
        self.hidden_prepare_btn.setEnabled(bool(result.items))

    def _on_center_tab_changed(self, index: int) -> None:
        # The synthesis workflow header is irrelevant on the
        # hidden-settings tab; hiding it gives the table room.
        show = index != 3
        for widget in self._synth_header:
            if widget is self.build_reason and self.analysis is None:
                widget.setVisible(False)
            else:
                widget.setVisible(show)

    def _hidden_header_clicked(self, col: int) -> None:
        if not self.hidden_table.isSortingEnabled():
            self.hidden_table.setSortingEnabled(True)
            self.hidden_table.sortByColumn(
                col, Qt.SortOrder.AscendingOrder)

    def _filter_hidden(self, *_args) -> None:
        if not hasattr(self, "hidden_table"):
            return
        query = self.hidden_search.text().strip().casefold()
        state_sel = self.hidden_state_filter.currentText()
        risk_sel = self.hidden_risk_filter.currentText()
        shown = 0
        for row in range(self.hidden_table.rowCount()):
            cell = self.hidden_table.item(row, 0)
            item = cell.data(Qt.ItemDataRole.UserRole) if cell else None
            if item is None:
                self.hidden_table.setRowHidden(row, True)
                continue
            ok = True
            if not item.prompt.strip() and \
                    not self.hidden_unnamed_chk.isChecked():
                ok = False
            if ok and query and query not in (
                    item.prompt + " " + item.form_title).casefold():
                ok = False
            if ok and state_sel != "状態:すべて":
                states = {
                    "非表示": (hset.DISPLAY_ALWAYS_HIDDEN,
                               hset.DISPLAY_CONDITIONAL_HIDDEN),
                    "表示中": (hset.DISPLAY_VISIBLE,),
                    "操作不可": (hset.DISPLAY_DISABLED,
                                 hset.DISPLAY_CONDITIONAL_DISABLED),
                    "到達不能": (hset.DISPLAY_UNREACHABLE,),
                    "不明": (hset.DISPLAY_UNKNOWN,),
                }[state_sel]
                ok = item.display_state in states
            if ok and risk_sel != "危険度:すべて":
                if risk_sel == "変更可":
                    ok = item.risk not in (hset.RISK_PROHIBITED,
                                           hset.RISK_UNKNOWN)
                else:
                    ok = item.risk == risk_sel
            self.hidden_table.setRowHidden(row, not ok)
            shown += ok
        self.hidden_count.setText(
            f"{shown} / {self.hidden_table.rowCount()}件")

    def _selected_hidden_item(self) -> hset.SettingItem | None:
        rows = self.hidden_table.selectionModel().selectedRows() \
            if self.hidden_table.selectionModel() else []
        if rows:
            cell = self.hidden_table.item(rows[0].row(), 0)
            if cell is not None:
                return cell.data(Qt.ItemDataRole.UserRole)
        cur = self.hidden_table.currentRow()
        if cur >= 0:
            cell = self.hidden_table.item(cur, 0)
            if cell is not None:
                return cell.data(Qt.ItemDataRole.UserRole)
        return None

    def on_hidden_selected(self) -> None:
        item = self._selected_hidden_item()
        if item is None:
            return
        self.set_inspector(item.module_offset,
                           f"隠し設定: {item.prompt or item.module_name}")
        self.detail.setPlainText(hset.format_item_report(item))
        self.side_tabs.setCurrentIndex(0)
        self.hidden_selected_label.setText(
            f"選択中: {item.prompt or '（項目名なし）'}"
            f"　[{item.display_state} / 変更時の危険度 {item.risk}]")
        self.hidden_prepare_btn.setEnabled(True)
        want = (hset.MODE_HIDE if item.display_state in (
                    hset.DISPLAY_VISIBLE, hset.DISPLAY_DISABLED,
                    hset.DISPLAY_CONDITIONAL_DISABLED)
                else hset.MODE_SHOW)
        idx = self.hidden_mode.findData(want)
        if idx >= 0 and self.hidden_mode.currentData() in (
                hset.MODE_SHOW, hset.MODE_HIDE):
            self.hidden_mode.setCurrentIndex(idx)
        self.hidden_value_edit.setEnabled(
            self.hidden_mode.currentData() == hset.MODE_VALUE)

    def on_prepare_hidden(self) -> None:
        item = self._selected_hidden_item()
        dump = self.dump_edit.text().strip()
        if item is None or not dump or not Path(dump).is_file():
            QMessageBox.warning(self, "未選択",
                                "ダンプと対象項目を選択してください")
            return
        mode = self.hidden_mode.currentData()
        value = self.hidden_value_edit.text().strip()
        self.say(f"隠し設定の変更を準備中: {item.prompt or item.form_guid} "
                 f"({self.hidden_mode.currentText()})")

        def work(_cancel, progress):
            data = Path(dump).read_bytes()
            if mode == hset.MODE_SHOW:
                return hset.prepare_show(data, item)
            if mode == hset.MODE_HIDE:
                return hset.prepare_show(data, item, hide=True)
            progress(f"新しい値: {value!r}（数値・選択肢名・有効/無効）")
            return hset.prepare_value(data, item, value)

        self._run(work, self._hidden_prepared, label="変更の差分を準備中")

    def _hidden_prepared(self, prep: hset.PreparedChange) -> None:
        self.hidden_prepared = prep
        self.detail.setPlainText(prep.report())
        if not prep.allowed:
            QMessageBox.warning(
                self, "適用できない",
                "この変更は適用できない:\n\n"
                + "\n".join(f"- {r}" for r in prep.refusal_reasons)
                + "\n\n" + prep.report())
            return
        # Show the full before/after diff and require confirmation.
        dialog = QDialog(self)
        dialog.setWindowTitle("変更内容の確認")
        dlg_layout = QVBoxLayout(dialog)
        label = QLabel(
            "変更後のイメージを作りました。内容を確認して、保存するかどうか決めてください。1回に変更するのは1項目です。"
            "表示する操作と値の変更は同時に行いません。")
        label.setWordWrap(True)
        dlg_layout.addWidget(label)
        text = QTextEdit(readOnly=True)
        text.setFont(QFont("monospace", 9))
        text.setPlainText(prep.report())
        dlg_layout.addWidget(text)
        diff_chk = QCheckBox("変更内容を確認した")
        dlg_layout.addWidget(diff_chk)
        row = QHBoxLayout()
        ok_btn = QPushButton("この内容で保存する")
        ok_btn.setEnabled(False)
        diff_chk.toggled.connect(ok_btn.setEnabled)
        cancel_btn = QPushButton("やめる")
        ok_btn.clicked.connect(dialog.accept)
        cancel_btn.clicked.connect(dialog.reject)
        row.addWidget(ok_btn)
        row.addWidget(cancel_btn)
        dlg_layout.addLayout(row)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            self.say("隠し設定の適用をキャンセルした")
            return
        dump = self.dump_edit.text().strip()
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        default = str(Path(dump).parent /
                      f"{Path(dump).stem}_setting_{stamp}.bin")
        output, _ = QFileDialog.getSaveFileName(
            self, "変更後のファイルを保存", default, "BIOSイメージ (*.bin)")
        if not output:
            return
        backups = [b for b in (self.hidden_backup1_edit.text().strip(),
                               self.hidden_backup2_edit.text().strip()) if b]
        self._run(
            lambda _cancel, progress: (
                progress("適用条件を確認して保存中…"),
                hset.apply_change(
                    prep, dump, output, backup_paths=backups,
                    dump_from_working_state=self.hidden_working_chk.isChecked(),
                    spi_recovery_confirmed=self.hidden_spi_chk.isChecked(),
                    diff_confirmed=True))[1],
            self._hidden_applied, label="隠し設定を適用中")

    def _hidden_applied(self, rec: hset.ApplyRecord) -> None:
        self.say(f"隠し設定を適用した: {rec.output_path}")
        self.say(f"SHA-256: {rec.output_sha256}")
        self.say(f"記録: {rec.record_path}")
        dialog = QDialog(self)
        dialog.setWindowTitle("適用完了・起動確認の記録")
        dlg_layout = QVBoxLayout(dialog)
        info = QLabel(
            f"保存先: {rec.output_path}\nSHA-256: {rec.output_sha256}\n"
            f"記録: {rec.record_path}\n\n"
            "実際に起動を確認した結果を記録してください"
            "（起動確認の結果は1回の適用ごとに記録します）。")
        info.setWordWrap(True)
        dlg_layout.addWidget(info)
        res_row = QHBoxLayout()
        res_row.addWidget(QLabel("起動確認:"))
        boot_combo = QComboBox()
        boot_combo.addItems([hset.BOOT_UNKNOWN, hset.BOOT_OK,
                             hset.BOOT_FAILED])
        res_row.addWidget(boot_combo)
        note_edit = QLineEdit()
        note_edit.setPlaceholderText("メモ（任意）")
        res_row.addWidget(note_edit, stretch=1)
        dlg_layout.addLayout(res_row)
        btn_row = QHBoxLayout()
        record_btn = QPushButton("結果を記録")
        revert_btn = QPushButton("元に戻す（戻しファイルを保存）")
        close_btn = QPushButton("閉じる")

        def save_result() -> None:
            updated = hset.record_boot_result(
                rec.record_path, boot_combo.currentText(),
                note_edit.text().strip())
            self.say(f"起動確認の結果を記録: {updated.boot_check_result}"
                     + (f"（{updated.boot_check_note}）"
                        if updated.boot_check_note else ""))
            QMessageBox.information(self, "記録した",
                                    f"起動確認: {updated.boot_check_result}")

        def do_revert() -> None:
            default = str(Path(rec.output_path).with_name(
                Path(rec.output_path).stem + "_reverted.bin"))
            path, _ = QFileDialog.getSaveFileName(
                self, "元に戻したファイルを保存", default,
                "BIOSイメージ (*.bin)")
            if not path:
                return
            try:
                rev = hset.revert_change(rec.record_path, path)
            except hset.ApplicationRefused as e:
                QMessageBox.warning(self, "戻せない", str(e))
                return
            self.say(f"元に戻した: {rev.output_path} "
                     f"SHA-256 {rev.sha256} "
                     f"（元ファイルと一致={rev.matches_original}）")
            QMessageBox.information(
                self, "元に戻した",
                f"{rev.output_path}\nSHA-256: {rev.sha256}\n"
                f"元のファイルと一致: {'はい' if rev.matches_original else 'いいえ'}")

        record_btn.clicked.connect(save_result)
        revert_btn.clicked.connect(do_revert)
        close_btn.clicked.connect(dialog.accept)
        btn_row.addWidget(record_btn)
        btn_row.addWidget(revert_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(close_btn)
        dlg_layout.addLayout(btn_row)
        dialog.exec()

    def closeEvent(self, event) -> None:
        # Let background jobs finish (or stop them) so Qt does not
        # destroy a running QThread when the window closes.
        for worker in (self.worker, self.tools_worker):
            if worker is not None and worker.isRunning():
                worker.cancel_event.set()
                worker.wait(3000)
        if self._preview_job is not None and self._preview_job.isRunning():
            self._preview_job.wait(3000)
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
