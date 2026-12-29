"""Shared GUI widgets and state labels."""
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


