"""Preview preview/selection methods of MainWindow."""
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

from gui_widgets import PreviewJob, STATES, state_text


class PreviewMixin:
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
