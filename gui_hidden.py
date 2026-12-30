"""Hidden hidden-settings methods of MainWindow."""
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


class HiddenMixin:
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
        show = index not in (3, 4)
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

