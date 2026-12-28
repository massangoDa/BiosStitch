#!/usr/bin/env python3
"""BiosStitch GUI (PySide6).

Flow: ダンプ + 公式ファイルを選ぶ → 解析 → 区画表で残す/置き換える →
保護範囲を確認 → 合成ファイル + SHA-256 + レポートを出力。
"""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMainWindow, QMessageBox, QPushButton, QSplitter, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

import bios_builder as bb
import diagnostics as dg


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("BiosStitch")
        self.resize(1180, 760)
        self.analysis: bb.Analysis | None = None

        root = QWidget()
        layout = QVBoxLayout(root)

        self.dump_edit = self._file_row(layout, "ダンプ (.bin)",
                                        "BIOSダンプ (*.bin *.rom);;すべて (*)")
        self.second_edit = self._file_row(
            layout, "2回目ダンプ（任意・読み出し確認）",
            "BIOSダンプ (*.bin *.rom);;すべて (*)")
        self.official_edit = self._file_row(
            layout, "公式ファイル (.rcv/.exe/展開済み.bin)",
            "公式ファイル (*.rcv *.exe *.bin *.rom *.cap);;すべて (*)")
        self.biosutil_edit = self._file_row(
            layout, "BIOSUtilities main.py（任意）", "Python (*.py);;すべて (*)")
        self.uefiextract_edit = self._file_row(
            layout, "UEFIExtract（任意）", "すべて (*)")

        buttons = QHBoxLayout()
        self.diagnose_btn = QPushButton("ダンプのみ診断")
        self.extract_btn = QPushButton("1. BIOSUtilitiesで展開")
        self.analyze_btn = QPushButton("2. 解析・比較")
        self.build_btn = QPushButton("3. 合成して出力")
        self.build_btn.setEnabled(False)
        self.diagnose_btn.clicked.connect(self.on_diagnose)
        self.extract_btn.clicked.connect(self.on_extract)
        self.analyze_btn.clicked.connect(self.on_analyze)
        self.build_btn.clicked.connect(self.on_build)
        for b in (self.diagnose_btn, self.extract_btn, self.analyze_btn, self.build_btn):
            buttons.addWidget(b)
        layout.addLayout(buttons)

        self.summary = QLabel("ダンプと公式ファイルを選んで「解析・比較」")
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.seg_table = self._table(
            ["置換", "区画", "ダンプ位置", "サイズ", "公式位置", "差分",
             "FF率", "推奨", "保護"])
        self.prot_table = self._table(
            ["保護", "種類", "位置", "サイズ", "確度", "プレビュー", "備考"])
        self.diag_table = self._table(
            ["重大度", "領域", "位置", "所見", "詳細", "推奨"])
        splitter.addWidget(self.diag_table)
        splitter.addWidget(self.seg_table)
        splitter.addWidget(self.prot_table)
        layout.addWidget(splitter, stretch=3)

        self.log = QTextEdit(readOnly=True)
        layout.addWidget(self.log, stretch=1)
        self.setCentralWidget(root)

        if tool := bb.find_biosutilities():
            self.biosutil_edit.setText(tool)
        if exe := bb.find_uefiextract():
            self.uefiextract_edit.setText(exe)

    # ------------------------------------------------------------- helpers
    def _file_row(self, layout, label, filt) -> QLineEdit:
        row = QHBoxLayout()
        row.addWidget(QLabel(label))
        edit = QLineEdit()
        btn = QPushButton("選択…")
        btn.clicked.connect(lambda: self._pick(edit, filt))
        row.addWidget(edit, stretch=1)
        row.addWidget(btn)
        layout.addLayout(row)
        return edit

    def _pick(self, edit: QLineEdit, filt: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "ファイルを選択", "", filt)
        if path:
            edit.setText(path)

    @staticmethod
    def _table(headers: list[str]) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        t.horizontalHeader().setStretchLastSection(True)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        return t

    def say(self, text: str) -> None:
        self.log.append(text)

    # ------------------------------------------------------------- actions
    def on_diagnose(self) -> None:
        dump = self.dump_edit.text().strip()
        if not dump:
            QMessageBox.warning(self, "未選択", "ダンプを選んでほしい")
            return
        try:
            d = dg.diagnose(
                dump,
                second_path=self.second_edit.text().strip() or None,
                official_path=self.official_edit.text().strip() or None)
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, "診断失敗", str(e))
            return
        self.summary.setText(
            f"ダンプ診断: {d.verdict}（スコア{d.score}/100） / "
            f"{bb.fmt_size(d.size)} / SHA-256 {d.sha256[:16]}…")
        self.diag_table.setRowCount(len(d.findings))
        for row, f in enumerate(d.findings):
            values = [f.severity, f.area,
                      "-" if f.offset is None else hex(f.offset),
                      f.title, f.detail, f.recommendation]
            for col, v in enumerate(values):
                self.diag_table.setItem(row, col, QTableWidgetItem(v))
        for r in d.regions:
            self.say(f"{r.name}: {hex(r.offset)} {bb.fmt_size(r.size)} "
                     f"FF{r.ff_ratio:.1%} エントロピー{r.entropy} {r.status}")
        if d.passed_checks:
            self.say("通った検査: " + " / ".join(d.passed_checks))
        self.say("次の一手:")
        for rec in d.recommendations:
            self.say(f"- {rec}")
        for lim in d.limitations:
            self.say(f"ダンプ外の条件: {lim}")
        report = Path(dump + ".diagnosis.json")
        report.write_text(dg.diagnosis_to_json(d), encoding="utf-8")
        self.say(f"診断レポート: {report}")

    def on_extract(self) -> None:
        official = self.official_edit.text().strip()
        if not official:
            QMessageBox.warning(self, "未選択", "公式ファイルを選んでほしい")
            return
        work = Path(official).parent / (Path(official).stem + "_extracted")
        files, log = bb.run_biosutilities(
            official, work, self.biosutil_edit.text().strip() or None)
        self.say(log)
        if not files:
            QMessageBox.warning(self, "展開できなかった",
                                "ログを確認してほしい。展開済み.binを直接選んでもいい")
            return
        dump_size = 0
        region_sizes: list[int] = []
        if self.dump_edit.text().strip():
            data = Path(self.dump_edit.text().strip()).read_bytes()
            dump_size = len(data)
            region_sizes = [r.size for r in bb.parse_ifd(data)]
        ranked = sorted(files, key=lambda p: bb.score_extracted_candidate(
            p, dump_size, region_sizes), reverse=True)
        for p in ranked:
            self.say(f"展開候補: {p} ({bb.fmt_size(p.stat().st_size)}) "
                     f"score={bb.score_extracted_candidate(p, dump_size, region_sizes)}")
        self.official_edit.setText(str(ranked[0]))
        self.say(f"→ 公式ファイル欄を最有力候補に差し替えた: {ranked[0].name}"
                 "（違う場合は手で選び直す）")

    def on_analyze(self) -> None:
        dump = self.dump_edit.text().strip()
        official = self.official_edit.text().strip()
        if not dump or not official:
            QMessageBox.warning(self, "未選択", "ダンプと公式ファイルの両方が必要")
            return
        try:
            self.analysis = bb.analyze(dump, official)
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, "解析失敗", str(e))
            return
        a = self.analysis
        self.summary.setText(
            f"判定: {a.classification}（確度{a.confidence}） / "
            f"ダンプ {bb.fmt_size(a.dump_size)} / 公式 {bb.fmt_size(a.official_size)} / "
            + ("合成可能" if a.synthesizable else "合成不可（配置を証明できていない）"))
        for r in a.reasons:
            self.say(f"- {r}")
        self._fill_tables()
        self.build_btn.setEnabled(a.synthesizable)

    def _fill_tables(self) -> None:
        a = self.analysis
        assert a is not None
        self.seg_table.setRowCount(len(a.segments))
        for row, s in enumerate(a.segments):
            check = QTableWidgetItem()
            check.setCheckState(Qt.CheckState.Checked if s.replace
                                else Qt.CheckState.Unchecked)
            if s.official_offset is None:
                check.setFlags(check.flags() & ~Qt.ItemFlag.ItemIsEnabled)
            self.seg_table.setItem(row, 0, check)
            values = [
                s.name, hex(s.dump_offset), bb.fmt_size(s.size),
                "-" if s.official_offset is None else hex(s.official_offset),
                "-" if s.diff_ratio is None else f"{s.diff_ratio:.2%}",
                f"{s.ff_ratio:.1%}", s.recommendation,
                "保護" if s.protected else "",
            ]
            for col, v in enumerate(values, start=1):
                self.seg_table.setItem(row, col, QTableWidgetItem(v))
        self.prot_table.setRowCount(len(a.protected))
        for row, p in enumerate(a.protected):
            check = QTableWidgetItem()
            check.setCheckState(Qt.CheckState.Checked if p.enabled
                                else Qt.CheckState.Unchecked)
            self.prot_table.setItem(row, 0, check)
            for col, v in enumerate(
                    [p.kind, hex(p.offset), f"{p.size} B", p.confidence,
                     p.preview, p.note], start=1):
                self.prot_table.setItem(row, col, QTableWidgetItem(v))

    def _sync_checks(self) -> None:
        a = self.analysis
        assert a is not None
        for row, s in enumerate(a.segments):
            item = self.seg_table.item(row, 0)
            s.replace = item.checkState() == Qt.CheckState.Checked
        for row, p in enumerate(a.protected):
            item = self.prot_table.item(row, 0)
            p.enabled = item.checkState() == Qt.CheckState.Checked

    def on_build(self) -> None:
        if not self.analysis:
            return
        self._sync_checks()
        a = self.analysis
        risky = [s.name for s in a.segments
                 if s.protected and s.kind == "region" and s.replace]
        off_prot = [p.kind for p in a.protected if not p.enabled]
        if risky or off_prot:
            msg = ""
            if risky:
                msg += f"保護区画を置き換える: {', '.join(risky)}\n"
            if off_prot:
                msg += f"保護を外した範囲: {', '.join(off_prot)}\n"
            msg += "個体情報（シリアル/キー/MAC/ME設定）が消える可能性がある。続ける？"
            if QMessageBox.question(self, "確認", msg) != QMessageBox.StandardButton.Yes:
                return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        default = str(Path(a.dump_path).parent /
                      f"{Path(a.dump_path).stem}_repaired_{stamp}.bin")
        output, _ = QFileDialog.getSaveFileName(
            self, "合成ファイルの保存先", default, "BIOSイメージ (*.bin)")
        if not output:
            return
        try:
            built = bb.synthesize(
                a, output, self.uefiextract_edit.text().strip() or None)
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, "合成失敗", str(e))
            return
        self.say(f"出力: {built.output_path}")
        self.say(f"SHA-256: {built.sha256}")
        for c in built.checks:
            self.say(f"- {c}")
        QMessageBox.information(
            self, "完了",
            f"{built.output_path}\nSHA-256: {built.sha256}\n"
            f"レポート: {built.report_path}")


def main() -> int:
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
