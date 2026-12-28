#!/usr/bin/env python3
"""BiosStitch GUI (PySide6).

Design: bios-tool-gui-design skill. The region map is the main actor;
conclusion counts, per-item evidence, and next action are always
visible. The GUI never invents verdicts -- it displays what
diagnostics.py / bios_builder.py computed. Originals are read-only;
synthesis defaults to keeping every segment.
"""
from __future__ import annotations

import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QFileDialog, QGroupBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QProgressBar,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QTextEdit,
    QVBoxLayout, QWidget,
)

import bios_builder as bb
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
        min_w = 56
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
        self.resize(1180, 820)
        self.setMinimumWidth(1000)
        self.analysis: bb.Analysis | None = None
        self.diagnosis: dg.Diagnosis | None = None
        self.worker: Worker | None = None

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

        self.dump_edit = self._file_row(
            layout, "ダンプ", "BIOSダンプ (*.bin *.rom);;すべて (*)",
            "チップから読み出した元ファイル。読み取り専用で扱う")
        self.second_edit = self._file_row(
            layout, "2回目ダンプ（任意）", "BIOSダンプ (*.bin *.rom);;すべて (*)",
            "同じチップを2回読んだファイル。SHA-256が一致すれば読み出しは安定")
        self.official_edit = self._file_row(
            layout, "公式ファイル（任意）",
            "公式ファイル (*.rcv *.exe *.bin *.rom *.cap);;すべて (*)",
            "メーカー配布のBIOS。診断の比較と合成の置き換え元になる")
        self.detail_box = QGroupBox("詳細設定（外部ツールのパス上書き）")
        self.detail_box.setCheckable(True)
        self.detail_box.setChecked(False)
        detail_layout = QVBoxLayout(self.detail_box)
        self.biosutil_edit = self._file_row(
            detail_layout, "BIOSUtilities main.py", "Python (*.py);;すべて (*)",
            "通常は tools/ に自動取得した固定版を使う")
        self.uefiextract_edit = self._file_row(
            detail_layout, "UEFIExtract", "すべて (*)",
            "通常は tools/ に自動取得した固定版を使う")
        def _toggle_detail(on):
            for edit in (self.biosutil_edit, self.uefiextract_edit):
                for widget in edit.row_widgets:
                    widget.setVisible(on)
            self.detail_box.setMaximumHeight(16777215 if on else 30)
        self.detail_box.toggled.connect(_toggle_detail)
        _toggle_detail(False)
        layout.addWidget(self.detail_box)

        buttons = QHBoxLayout()
        self.diagnose_btn = QPushButton("診断する")
        self.extract_btn = QPushButton("公式ファイルを展開する")
        self.analyze_btn = QPushButton("比較・解析する")
        self.apply_rec_btn = QPushButton("推奨を適用")
        self.apply_rec_btn.setEnabled(False)
        self.build_btn = QPushButton("合成ファイルを保存")
        self.build_btn.setEnabled(False)
        self.cancel_btn = QPushButton("中止")
        self.cancel_btn.setEnabled(False)
        for btn, slot in (
                (self.diagnose_btn, self.on_diagnose),
                (self.extract_btn, self.on_extract),
                (self.analyze_btn, self.on_analyze),
                (self.apply_rec_btn, self.on_apply_recommendations),
                (self.build_btn, self.on_build),
                (self.cancel_btn, self.on_cancel)):
            btn.clicked.connect(slot)
            buttons.addWidget(btn)
        layout.addLayout(buttons)

        self.build_reason = QLabel("合成ファイルを保存できない理由: まだ比較・解析していない")
        layout.addWidget(self.build_reason)

        self.job_status = QLabel("")
        self.job_status.setVisible(False)
        layout.addWidget(self.job_status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)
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
        layout.addWidget(self.conclusion)

        self.region_map = RegionMap()
        self.region_map.selected.connect(self.on_map_selected)
        layout.addWidget(self.region_map)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        self.show_info = QCheckBox("情報(i)も表示する")
        self.show_info.toggled.connect(lambda _v: self._fill_findings())
        left_layout.addWidget(self.show_info)
        self.diag_table = self._table(
            ["状態", "検査名", "番地", "詳細", "次の一手"])
        self.diag_table.itemSelectionChanged.connect(self.on_finding_selected)
        left_layout.addWidget(self.diag_table, stretch=1)
        self.seg_table = self._table(
            ["置き換える", "区画", "番地", "サイズ", "差分", "推奨", "保護"])
        self.seg_table.itemChanged.connect(lambda _i: self._update_build_state())
        left_layout.addWidget(self.seg_table, stretch=1)
        self.prot_table = self._table(
            ["保護する", "種類", "番地", "サイズ", "確度", "プレビュー"])
        left_layout.addWidget(self.prot_table, stretch=1)
        splitter.addWidget(left)

        self.detail = QTextEdit(readOnly=True)
        self.detail.setPlainText("項目を選ぶと、判定・番地・根拠・次の一手を表示する")
        splitter.addWidget(self.detail)
        splitter.setSizes([760, 380])
        layout.addWidget(splitter, stretch=1)

        self.log_box = QGroupBox("ログ")
        self.log_box.setCheckable(True)
        self.log_box.setChecked(False)
        log_layout = QVBoxLayout(self.log_box)
        self.log = QTextEdit(readOnly=True)
        self.log.setMaximumHeight(160)
        log_layout.addWidget(self.log)
        self.log_box.toggled.connect(self.log.setVisible)
        self.log.setVisible(False)
        layout.addWidget(self.log_box)

        self.setCentralWidget(root)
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
    def _file_row(self, layout, label, filt, tooltip) -> QLineEdit:
        row = QHBoxLayout()
        name = QLabel(label)
        name.setMinimumWidth(190)
        name.setToolTip(tooltip)
        edit = QLineEdit()
        edit.setToolTip(tooltip)
        btn = QPushButton("開く")
        btn.clicked.connect(lambda: self._pick(edit, filt))
        row.addWidget(name)
        row.addWidget(edit, stretch=1)
        row.addWidget(btn)
        layout.addLayout(row)
        edit.row_widgets = [name, edit, btn]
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
        for btn in (self.diagnose_btn, self.extract_btn, self.analyze_btn,
                    self.build_btn):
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
        for btn in (self.diagnose_btn, self.extract_btn, self.analyze_btn):
            btn.setEnabled(True)
        self._update_build_state()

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

    # ------------------------------------------------------------- diagnose
    def on_diagnose(self) -> None:
        dump = self.dump_edit.text().strip()
        if not dump:
            QMessageBox.warning(self, "未選択",
                                "ダンプが選ばれていない。先にダンプを開いてください")
            return
        second = self.second_edit.text().strip() or None
        official = self.official_edit.text().strip() or None
        self._run(lambda _cancel, _progress: dg.diagnose(
                      dump, second_path=second, official_path=official),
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
        for p in ranked:
            self.say(f"展開候補: {p} ({bb.fmt_size(p.stat().st_size)})")
        self.official_edit.setText(str(ranked[0]))
        self.say(f"→ 公式ファイル欄を最有力候補に差し替えた: {ranked[0].name}"
                 "（違う場合は手で選び直す）")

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
        self._fill_segments()
        self.apply_rec_btn.setEnabled(a.synthesizable)
        self._update_build_state()

    def _fill_segments(self) -> None:
        a = self.analysis
        assert a is not None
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
        for row, s in enumerate(a.segments):
            want = s.official_offset is not None and (
                "置き換え" in s.recommendation and "残す" not in s.recommendation)
            item = self.seg_table.item(row, 0)
            if item and item.flags() & Qt.ItemFlag.ItemIsEnabled:
                item.setCheckState(Qt.CheckState.Checked if want
                                   else Qt.CheckState.Unchecked)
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
        a = self.analysis
        if not a:
            self.build_btn.setEnabled(False)
            self.build_reason.setText(
                "合成ファイルを保存できない理由: まだ比較・解析していない")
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
            return
        self.build_btn.setEnabled(True)
        total = sum(s.size for s in chosen)
        self.build_reason.setText(
            f"置き換える区画 {len(chosen)}件 / {bb.fmt_size(total)}。"
            "保存前に確認画面を出す")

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
