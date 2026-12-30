"""NVRAM (AMI NVAR) analysis tab methods of MainWindow.

Read-only: shows store usage, variable list, per-variable history
and diffs, and IFR cross-check findings.  Secret-named variables
never show values.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QHeaderView, QLabel, QMessageBox, QPushButton, QSpinBox,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QHBoxLayout, QWidget,
)

import bios_builder as bb
import nvram_analysis as nv


class NvramMixin:
    def _build_nvram_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.addWidget(self._hint_label(
            "設定領域（AMI NVAR）の読み取り専用解析。"
            "値は自動修正しません。パスワード等の値は表示しません。"))
        row = QHBoxLayout()
        row.setSpacing(10)
        self.nvram_btn = QPushButton("ダンプのNVRAMを解析")
        self.nvram_btn.clicked.connect(self.on_analyze_nvram)
        row.addWidget(self.nvram_btn)
        row.addWidget(QLabel("空き警告しきい値:"))
        self.nvram_free_spin = QSpinBox()
        self.nvram_free_spin.setRange(0, 1024)
        self.nvram_free_spin.setValue(8)
        self.nvram_free_spin.setSuffix(" KiB")
        self.nvram_free_spin.setToolTip(
            "ストアの空きがこれより少ないと「注意」にする")
        row.addWidget(self.nvram_free_spin)
        self.nvram_status = QLabel("未解析")
        self.nvram_status.setWordWrap(True)
        row.addWidget(self.nvram_status, stretch=1)
        layout.addLayout(row)
        self.nvram_table = self._table(
            ["変数名", "GUID", "データサイズ", "番地", "版数", "状態"])
        header = self.nvram_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 6):
            header.setSectionResizeMode(
                col, QHeaderView.ResizeMode.ResizeToContents)
        header.setStretchLastSection(False)
        self.nvram_table.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nvram_table.itemSelectionChanged.connect(
            self.on_nvram_selected)
        layout.addWidget(self.nvram_table, stretch=1)
        self.nvram_detail = QTextEdit()
        self.nvram_detail.setReadOnly(True)
        layout.addWidget(self.nvram_detail, stretch=1)
        return tab

    def on_analyze_nvram(self) -> None:
        dump = self.dump_edit.text().strip()
        if not dump or not Path(dump).is_file():
            QMessageBox.warning(self, "未選択",
                                "ダンプファイルを先に開いてください")
            return
        free_warn = self.nvram_free_spin.value() * 1024
        self.say(f"NVRAMを解析中: {Path(dump).name}")
        self._run(
            lambda _cancel, _progress: nv.analyze_nvram(
                Path(dump).read_bytes(), free_warn_bytes=free_warn),
            self._nvram_done, label="NVRAM解析中")

    def _nvram_done(self, result: nv.NvramResult) -> None:
        self.nvram_result = result
        live = [s for s in result.stores if not s.template]
        ifr_text = (f"IFR照合{result.ifr_checked}件　"
                    f"範囲外{len(result.ifr_out_of_range)}件"
                    if result.ifr_checked else "IFR照合 未確認")
        self.nvram_status.setText(
            f"判定: {result.verdict}　ストア{len(live)}件　"
            f"変数{len(result.variables)}件　{ifr_text}")
        self.say(f"NVRAM解析: {result.verdict} "
                 f"変数{len(result.variables)}件 {ifr_text}")
        table = self.nvram_table
        table.setSortingEnabled(False)
        table.setRowCount(len(result.variables))
        for row, var in enumerate(result.variables):
            latest = var.latest
            state = ("初期値のみ" if latest.nested else
                     "有効" if latest.valid else "旧版のみ")
            values = [var.name, var.guid or "不明",
                      f"{len(latest.data)} B",
                      f"0x{latest.offset:08x}",
                      str(len(var.versions)), state]
            for col, v in enumerate(values):
                item = QTableWidgetItem(v)
                item.setData(Qt.ItemDataRole.UserRole, var)
                if col in (1, 3):
                    item.setFont(QFont("monospace"))
                table.setItem(row, col, item)
        table.setSortingEnabled(True)
        lines = ["実施した検査: " + " / ".join(result.checks), ""]
        for store in result.stores:
            kind = "初期値テンプレート" if store.template else "ストア"
            lines.append(
                f"{kind}{store.index + 1}: 0x{store.offset:08x} "
                f"使用 {bb.fmt_size(store.used)} "
                f"空き {bb.fmt_size(store.free)} "
                f"エントリ{len(store.entries)}件")
        lines.append("")
        for f in result.findings:
            lines.append(f"[{f.severity}] {f.title}: {f.detail}")
        if not result.findings:
            lines.append("所見なし（実施した検査は通った）")
        self.nvram_detail.setPlainText("\n".join(lines))
        self._update_tab_titles()

    def on_nvram_selected(self) -> None:
        items = self.nvram_table.selectedItems()
        result = getattr(self, "nvram_result", None)
        if not items or result is None:
            return
        var = items[0].data(Qt.ItemDataRole.UserRole)
        if var is None:
            return
        lines = [f"変数: {var.name}",
                 f"GUID: {var.guid or '不明'}",
                 f"版数: {len(var.versions)}", "", "履歴（古い順）:"]
        versions = sorted(var.versions, key=lambda e: e.offset)
        for i, e in enumerate(versions):
            lines.append(
                f"  版{i + 1}: 0x{e.offset:08x} サイズ{e.size} B "
                f"データ{len(e.data)} B "
                f"{'有効' if e.valid else '旧版'}"
                f"{'（初期値）' if e.nested else ''}")
        if var.latest.secret:
            lines.append("")
            lines.append("パスワード等を含みうる変数のため値は表示しない")
        else:
            for i in range(1, len(versions)):
                diffs, count = nv._diff_bytes(versions[i - 1].data,
                                              versions[i].data)
                lines.append("")
                lines.append(f"版{i}→版{i + 1} の差分: {count} バイト")
                for d in diffs[:50]:
                    lines.append(
                        f"  +0x{d.offset:x}: "
                        f"{'-' if d.old is None else d.old} → "
                        f"{'-' if d.new is None else d.new}")
            if var.name == "Setup" and result.defaults_diff_count:
                lines.append("")
                lines.append(
                    f"StdDefaultsとの差分: "
                    f"{result.defaults_diff_count} バイト")
                for d in result.defaults_diff[:50]:
                    lines.append(
                        f"  +0x{d.offset:x}: "
                        f"{'-' if d.old is None else d.old} → "
                        f"{'-' if d.new is None else d.new}")
        oor = [o for o in result.ifr_out_of_range
               if o["variable"] == var.name]
        if oor:
            lines.append("")
            lines.append("IFR照合で範囲外:")
            for o in oor:
                lines.append(
                    f"  {o['prompt']} (+0x{o['offset']:x}): "
                    f"値 {o['value']}、許される値 {o['allowed']}")
        self.nvram_detail.setPlainText("\n".join(lines))
