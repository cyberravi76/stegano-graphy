"""
StegAll – Main Window (PyQt5)
Sidebar-based navigation with 6 panels: Hide, Extract, Detect, Reports, Logs, Settings.
"""

import os
import sys
import logging
from datetime import datetime
from pathlib import Path

from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QStackedWidget,
    QPushButton, QLabel, QFileDialog, QLineEdit, QComboBox, QCheckBox,
    QGroupBox, QProgressBar, QTextEdit, QPlainTextEdit, QSplitter,
    QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox, QApplication,
    QSizePolicy, QSpacerItem, QScrollArea, QFormLayout, QFrame,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QSize
from PyQt5.QtGui import QFont, QColor, QIcon

from ui.widgets import DropZone, MetricCard, ProgressCard, LogConsole, WorkerThread
from ui.dark_theme import DARK_STYLE

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Worker threads
# ─────────────────────────────────────────────────────────────────────────────

class HideWorker(WorkerThread):
    def run(self):
        try:
            a = self._args
            payload = a["payload"]
            password = a.get("password", "")
            encrypt = a.get("encrypt", False)
            method = a.get("method", "LSB")
            cover = a["cover_path"]
            output = a["output_path"]

            if encrypt and password:
                self.progress.emit(10, "Encrypting payload...")
                from modules.crypto.aes import AESCipher
                payload = AESCipher(password).encrypt(payload)

            self.progress.emit(30, f"Hiding using {method}...")

            ext = Path(cover).suffix.lower()

            if method == "LSB" and ext in (".png", ".bmp", ".tiff"):
                from modules.hide.image_hide import LSBImageHide
                LSBImageHide().hide(cover, payload, output)
            elif method == "PVD":
                from modules.hide.image_hide import PVDImageHide
                PVDImageHide().hide(cover, payload, output)
            elif method == "DCT" and ext in (".jpg", ".jpeg"):
                from modules.hide.image_hide import DCTImageHide
                DCTImageHide().hide(cover, payload, output)
            elif method == "Metadata (PNG)":
                from modules.hide.image_hide import MetadataImageHide
                MetadataImageHide().hide(cover, payload, output)
            elif method == "Audio LSB" and ext == ".wav":
                from modules.hide.audio_hide import AudioLSBHide
                AudioLSBHide().hide(cover, payload, output)
            elif method == "Zero-Width (Text)":
                cover_text = open(cover, "r", encoding="utf-8").read()
                from modules.hide.text_hide import ZeroWidthHide
                ZeroWidthHide().hide(cover_text, payload, output)
            elif method == "Whitespace (Text)":
                cover_text = open(cover, "r", encoding="utf-8").read()
                from modules.hide.text_hide import WhitespaceHide
                WhitespaceHide().hide(cover_text, payload, output)
            elif method == "EOF Append":
                from modules.hide.eof_hide import EOFHide
                EOFHide().hide(cover, payload, output)
            else:
                # Default: try LSB on images, EOF on anything else
                if ext in (".png", ".bmp", ".tiff"):
                    from modules.hide.image_hide import LSBImageHide
                    LSBImageHide().hide(cover, payload, output)
                else:
                    from modules.hide.eof_hide import EOFHide
                    EOFHide().hide(cover, payload, output)

            self.progress.emit(100, "Done!")
            self.finished.emit({"success": True, "output": output})
        except Exception as e:
            self.error.emit(str(e))


class ExtractWorker(WorkerThread):
    def run(self):
        try:
            a = self._args
            from modules.extract.extractor import UniversalExtractor
            ext = UniversalExtractor(password=a.get("password", ""))
            result = ext.extract(a["path"], method=a.get("method", "auto"))
            self.progress.emit(100, "Extraction complete")
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


class DetectWorker(WorkerThread):
    def run(self):
        try:
            a = self._args
            self.progress.emit(20, "Analysing file...")
            from modules.detect.file_detect import auto_detect
            result = auto_detect(a["path"])
            self.progress.emit(80, "Computing hashes...")
            from modules.crypto.aes import compute_hashes
            hashes = compute_hashes(a["path"])
            result["hashes"] = hashes
            self.progress.emit(100, "Analysis complete")
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


# ─────────────────────────────────────────────────────────────────────────────
# PAGE HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _section_header(title: str, subtitle: str = "") -> QWidget:
    w = QWidget()
    vl = QVBoxLayout(w)
    vl.setContentsMargins(0, 0, 0, 8)
    vl.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("heading")
    vl.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setObjectName("subheading")
        vl.addWidget(s)
    return w


def _sep() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.HLine)
    f.setStyleSheet("color:#1E1E40;")
    return f


# ─────────────────────────────────────────────────────────────────────────────
# HIDE PAGE
# ─────────────────────────────────────────────────────────────────────────────

class HidePage(QWidget):
    log_signal = pyqtSignal(str, str)

    def __init__(self):
        super().__init__()
        self._worker = None
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("🔒 Hide Data",
            "Embed secret messages or files inside cover media"))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("border:none;background:transparent;")
        inner = QWidget()
        vl = QVBoxLayout(inner)
        vl.setSpacing(14)

        # Cover file
        gb1 = QGroupBox("1.  Cover File")
        l1 = QVBoxLayout(gb1)
        self.cover_drop = DropZone("Drop cover file here  (image / audio / text / any)")
        self.cover_drop.file_dropped.connect(self._on_cover_loaded)
        l1.addWidget(self.cover_drop)

        hl = QHBoxLayout()
        hl.addWidget(QLabel("Method:"))
        self.method_combo = QComboBox()
        self.method_combo.addItems([
            "LSB", "PVD", "DCT", "Metadata (PNG)",
            "Audio LSB", "Zero-Width (Text)", "Whitespace (Text)", "EOF Append",
        ])
        hl.addWidget(self.method_combo)
        hl.addStretch()
        l1.addLayout(hl)
        vl.addWidget(gb1)

        # Secret
        gb2 = QGroupBox("2.  Secret Payload")
        l2 = QVBoxLayout(gb2)
        self.secret_text = QTextEdit()
        self.secret_text.setPlaceholderText("Type secret message here…")
        self.secret_text.setFixedHeight(80)
        l2.addWidget(self.secret_text)

        hl2 = QHBoxLayout()
        hl2.addWidget(QLabel("  OR upload secret file:"))
        self.secret_file_drop = DropZone("Drop secret file")
        self.secret_file_drop.setFixedHeight(60)
        hl2.addWidget(self.secret_file_drop)
        l2.addLayout(hl2)
        vl.addWidget(gb2)

        # Security
        gb3 = QGroupBox("3.  Security")
        l3 = QHBoxLayout(gb3)
        self.encrypt_chk = QCheckBox("AES-256 Encrypt")
        self.pw_edit = QLineEdit()
        self.pw_edit.setPlaceholderText("Password…")
        self.pw_edit.setEchoMode(QLineEdit.Password)
        self.pw_edit.setEnabled(False)
        self.encrypt_chk.toggled.connect(self.pw_edit.setEnabled)
        l3.addWidget(self.encrypt_chk)
        l3.addWidget(self.pw_edit)
        vl.addWidget(gb3)

        # Output
        gb4 = QGroupBox("4.  Output")
        l4 = QHBoxLayout(gb4)
        self.output_edit = QLineEdit()
        self.output_edit.setPlaceholderText("Output file path…")
        browse_btn = QPushButton("Browse…")
        browse_btn.setObjectName("secondaryBtn")
        browse_btn.clicked.connect(self._browse_output)
        l4.addWidget(self.output_edit, 3)
        l4.addWidget(browse_btn)
        vl.addWidget(gb4)

        # Run
        self.run_btn = QPushButton("🚀  Hide Data")
        self.run_btn.setFixedHeight(42)
        self.run_btn.clicked.connect(self._run)
        vl.addWidget(self.run_btn)

        self.prog = ProgressCard("Progress")
        vl.addWidget(self.prog)

        self.console = LogConsole()
        self.console.setFixedHeight(140)
        vl.addWidget(self.console)

        vl.addStretch()
        scroll.setWidget(inner)
        root.addWidget(scroll)

    def _on_cover_loaded(self, path: str):
        # Auto-suggest output path
        p = Path(path)
        out = str(p.parent / (p.stem + "_stego" + p.suffix))
        self.output_edit.setText(out)
        # Auto-suggest method
        ext = p.suffix.lower()
        m = {"png": "LSB", "bmp": "LSB", "jpg": "DCT", "jpeg": "DCT",
             "wav": "Audio LSB", "txt": "Zero-Width (Text)"}.get(ext.lstrip("."), "EOF Append")
        idx = self.method_combo.findText(m)
        if idx >= 0:
            self.method_combo.setCurrentIndex(idx)

    def _browse_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save Stego File")
        if path:
            self.output_edit.setText(path)

    def _run(self):
        cover = self.cover_drop.file_path()
        if not cover:
            QMessageBox.warning(self, "Missing", "Please select a cover file.")
            return

        # Determine payload
        secret_file = self.secret_file_drop.file_path()
        if secret_file:
            with open(secret_file, "rb") as f:
                payload = f.read()
        else:
            txt = self.secret_text.toPlainText().strip()
            if not txt:
                QMessageBox.warning(self, "Missing", "Enter a secret message or file.")
                return
            payload = txt.encode("utf-8")

        output = self.output_edit.text().strip()
        if not output:
            QMessageBox.warning(self, "Missing", "Set output file path.")
            return

        self.run_btn.setEnabled(False)
        self._worker = HideWorker()
        self._worker.set_args(
            cover_path=cover,
            payload=payload,
            output_path=output,
            method=self.method_combo.currentText(),
            encrypt=self.encrypt_chk.isChecked(),
            password=self.pw_edit.text(),
        )
        self._worker.progress.connect(
            lambda v, m: (self.prog.set_progress(v, m),
                          self.console.log(m)))
        self._worker.finished.connect(self._on_done)
        self._worker.error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result: dict):
        self.run_btn.setEnabled(True)
        self.console.log(f"✔ Stego file saved: {result.get('output','')}", "SUCCESS")
        QMessageBox.information(self, "Success",
            f"Data hidden successfully!\n\n{result.get('output','')}")

    def _on_error(self, msg: str):
        self.run_btn.setEnabled(True)
        self.prog.set_progress(0, "Error")
        self.console.log(f"✖ {msg}", "ERROR")
        QMessageBox.critical(self, "Error", msg)


# ─────────────────────────────────────────────────────────────────────────────
# EXTRACT PAGE
# ─────────────────────────────────────────────────────────────────────────────

class ExtractPage(QWidget):
    def __init__(self):
        super().__init__()
        self._worker = None
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("🔓 Extract Data",
            "Recover hidden payload from suspicious files"))

        # File input
        gb1 = QGroupBox("Suspicious File")
        l1 = QVBoxLayout(gb1)
        self.file_drop = DropZone("Drop suspicious file here")
        l1.addWidget(self.file_drop)
        root.addWidget(gb1)

        # Method + password
        gb2 = QGroupBox("Options")
        l2 = QHBoxLayout(gb2)
        l2.addWidget(QLabel("Method:"))
        self.method_combo = QComboBox()
        self.method_combo.addItems([
            "auto", "image_lsb", "image_pvd", "image_dct",
            "image_metadata", "audio_lsb", "audio_metadata",
            "text_zwc", "text_whitespace", "eof",
        ])
        l2.addWidget(self.method_combo)
        l2.addSpacing(16)
        l2.addWidget(QLabel("Password:"))
        self.pw_edit = QLineEdit()
        self.pw_edit.setEchoMode(QLineEdit.Password)
        self.pw_edit.setPlaceholderText("(if encrypted)")
        l2.addWidget(self.pw_edit)
        root.addWidget(gb2)

        self.run_btn = QPushButton("🔍  Extract Hidden Data")
        self.run_btn.setFixedHeight(42)
        self.run_btn.clicked.connect(self._run)
        root.addWidget(self.run_btn)

        self.prog = ProgressCard("Progress")
        root.addWidget(self.prog)

        # Result
        gb3 = QGroupBox("Extracted Result")
        l3 = QVBoxLayout(gb3)
        self.result_box = QPlainTextEdit()
        self.result_box.setReadOnly(True)
        self.result_box.setPlaceholderText("Extracted content will appear here…")
        self.result_box.setFixedHeight(140)
        self.result_box.setStyleSheet(
            "font-family:Consolas,monospace;font-size:12px;"
            "background:#060610;color:#0A84FF;"
        )
        hl = QHBoxLayout()
        self.save_btn = QPushButton("💾  Save Extracted Data")
        self.save_btn.setObjectName("secondaryBtn")
        self.save_btn.setEnabled(False)
        self.save_btn.clicked.connect(self._save)
        hl.addStretch()
        hl.addWidget(self.save_btn)
        l3.addWidget(self.result_box)
        l3.addLayout(hl)
        root.addWidget(gb3)

        self.console = LogConsole()
        self.console.setFixedHeight(120)
        root.addWidget(self.console)
        root.addStretch()

        self._payload = b""

    def _run(self):
        path = self.file_drop.file_path()
        if not path:
            QMessageBox.warning(self, "Missing", "Please drop a file first.")
            return

        self.run_btn.setEnabled(False)
        self.save_btn.setEnabled(False)
        self.result_box.clear()
        self._payload = b""

        self._worker = ExtractWorker()
        self._worker.set_args(
            path=path,
            method=self.method_combo.currentText(),
            password=self.pw_edit.text(),
        )
        self._worker.progress.connect(
            lambda v, m: (self.prog.set_progress(v, m), self.console.log(m)))
        self._worker.finished.connect(self._on_done)
        self._worker.error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result: dict):
        self.run_btn.setEnabled(True)
        if result.get("success"):
            self._payload = result["payload"]
            try:
                text = self._payload.decode("utf-8", errors="replace")
            except Exception:
                text = repr(self._payload[:200])
            self.result_box.setPlainText(text)
            self.save_btn.setEnabled(True)
            self.console.log(
                f"✔ Extracted {len(self._payload)} bytes via {result['method']}", "SUCCESS")
        else:
            self.console.log(f"✖ {result.get('error','No payload found')}", "ERROR")
            self.result_box.setPlainText("No hidden data detected.")

    def _on_error(self, msg: str):
        self.run_btn.setEnabled(True)
        self.console.log(f"✖ {msg}", "ERROR")

    def _save(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save Extracted Data",
                                              "extracted_data.bin")
        if path:
            with open(path, "wb") as f:
                f.write(self._payload)
            self.console.log(f"Saved to {path}", "SUCCESS")


# ─────────────────────────────────────────────────────────────────────────────
# DETECT PAGE
# ─────────────────────────────────────────────────────────────────────────────

class DetectPage(QWidget):
    def __init__(self):
        super().__init__()
        self._last_result = {}
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("🔬 Detect Steganography",
            "Multi-technique forensic analysis"))

        gb1 = QGroupBox("File to Analyse")
        l1 = QVBoxLayout(gb1)
        self.file_drop = DropZone("Drop any file to analyse")
        l1.addWidget(self.file_drop)
        root.addWidget(gb1)

        self.scan_btn = QPushButton("🔍  Run Analysis")
        self.scan_btn.setFixedHeight(42)
        self.scan_btn.clicked.connect(self._run)
        root.addWidget(self.scan_btn)

        self.prog = ProgressCard("Scanning…")
        root.addWidget(self.prog)

        # Metric row
        metric_row = QHBoxLayout()
        self.card_verdict = MetricCard("Verdict", "--", "#0A84FF")
        self.card_score   = MetricCard("Suspicion Score", "--", "#FF9F0A")
        self.card_method  = MetricCard("Suspected Method", "--", "#30D158")
        metric_row.addWidget(self.card_verdict)
        metric_row.addWidget(self.card_score)
        metric_row.addWidget(self.card_method)
        root.addLayout(metric_row)

        # Technique table
        self.tech_table = QTableWidget(0, 3)
        self.tech_table.setHorizontalHeaderLabels(["Technique", "Score", "Detail"])
        self.tech_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.tech_table.setAlternatingRowColors(True)
        self.tech_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tech_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.tech_table.setFixedHeight(200)
        root.addWidget(self.tech_table)

        # Hash display
        gb2 = QGroupBox("File Hashes")
        l2 = QFormLayout(gb2)
        self.md5_lbl  = QLabel("—")
        self.sha_lbl  = QLabel("—")
        self.md5_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.sha_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.md5_lbl.setStyleSheet("font-family:Consolas;font-size:11px;color:#0A84FF;")
        self.sha_lbl.setStyleSheet("font-family:Consolas;font-size:11px;color:#0A84FF;")
        l2.addRow("MD5:", self.md5_lbl)
        l2.addRow("SHA-256:", self.sha_lbl)
        root.addWidget(gb2)

        btn_row = QHBoxLayout()
        self.report_btn = QPushButton("📄  Generate Report")
        self.report_btn.setObjectName("secondaryBtn")
        self.report_btn.setEnabled(False)
        self.report_btn.clicked.connect(self._to_report)
        btn_row.addStretch()
        btn_row.addWidget(self.report_btn)
        root.addLayout(btn_row)
        root.addStretch()

    def _run(self):
        path = self.file_drop.file_path()
        if not path:
            QMessageBox.warning(self, "Missing", "Drop a file first.")
            return

        self.scan_btn.setEnabled(False)
        self.report_btn.setEnabled(False)
        self.tech_table.setRowCount(0)

        self._worker = DetectWorker()
        self._worker.set_args(path=path)
        self._worker.progress.connect(
            lambda v, m: self.prog.set_progress(v, m))
        self._worker.finished.connect(self._on_done)
        self._worker.error.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result: dict):
        self.scan_btn.setEnabled(True)
        self._last_result = result

        verdict = result.get("verdict", "Unknown")
        score   = result.get("suspicion_score", 0)
        method  = result.get("suspected_method", "None")
        hashes  = result.get("hashes", {})

        v_color = ("#FF453A" if verdict == "Highly Suspicious"
                   else "#FF9F0A" if verdict == "Suspicious" else "#30D158")
        self.card_verdict.set_value(verdict, v_color)
        self.card_score.set_value(f"{score}%",
                                   "#FF453A" if score >= 70 else
                                   "#FF9F0A" if score >= 40 else "#30D158")
        self.card_method.set_value(method, "#0A84FF")

        self.md5_lbl.setText(hashes.get("md5", "—"))
        self.sha_lbl.setText(hashes.get("sha256", "—"))

        techniques = result.get("techniques", {})
        self.tech_table.setRowCount(len(techniques))
        for row, (name, data) in enumerate(techniques.items()):
            sc = data.get("score", 0)
            self.tech_table.setItem(row, 0, QTableWidgetItem(name))
            sc_item = QTableWidgetItem(f"{sc:.1f}%")
            sc_color = (QColor("#FF453A") if sc >= 70
                        else QColor("#FF9F0A") if sc >= 40
                        else QColor("#30D158"))
            sc_item.setForeground(sc_color)
            sc_item.setFont(QFont("Segoe UI", 10, QFont.Bold))
            self.tech_table.setItem(row, 1, sc_item)
            self.tech_table.setItem(row, 2,
                QTableWidgetItem(data.get("detail", "")))

        self.report_btn.setEnabled(True)

    def _on_error(self, msg: str):
        self.scan_btn.setEnabled(True)
        QMessageBox.critical(self, "Error", msg)

    def _to_report(self):
        # Emit signal to switch to Reports tab
        mw = self.window()
        if hasattr(mw, "go_to_reports"):
            mw.go_to_reports(self._last_result)


# ─────────────────────────────────────────────────────────────────────────────
# REPORTS PAGE
# ─────────────────────────────────────────────────────────────────────────────

class ReportsPage(QWidget):
    def __init__(self):
        super().__init__()
        self._scan_result = {}
        self._file_path   = ""
        self._hashes      = {}
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("📋 Report Generator",
            "Generate professional forensic reports"))

        gb1 = QGroupBox("Analyst Info")
        l1 = QFormLayout(gb1)
        self.analyst_edit = QLineEdit()
        self.analyst_edit.setPlaceholderText("Your name / badge number")
        l1.addRow("Analyst Name:", self.analyst_edit)
        root.addWidget(gb1)

        gb2 = QGroupBox("Evidence File  (or auto-filled from Detect tab)")
        l2 = QVBoxLayout(gb2)
        self.file_drop = DropZone("Drop file or use result from Detect tab")
        self.file_drop.file_dropped.connect(self._on_file)
        l2.addWidget(self.file_drop)
        root.addWidget(gb2)

        gb3 = QGroupBox("Report Format")
        l3 = QHBoxLayout(gb3)
        self.fmt_combo = QComboBox()
        self.fmt_combo.addItems(["HTML", "PDF", "DOCX", "TXT"])
        l3.addWidget(QLabel("Format:"))
        l3.addWidget(self.fmt_combo)
        l3.addStretch()
        root.addWidget(gb3)

        self.gen_btn = QPushButton("📄  Generate Report")
        self.gen_btn.setFixedHeight(42)
        self.gen_btn.clicked.connect(self._generate)
        root.addWidget(self.gen_btn)

        self.status_lbl = QLabel("")
        self.status_lbl.setStyleSheet("color:#30D158;font-size:12px;")
        root.addWidget(self.status_lbl)
        root.addStretch()

    def _on_file(self, path: str):
        self._file_path = path
        from modules.crypto.aes import compute_hashes
        self._hashes = compute_hashes(path)

    def load_from_detect(self, result: dict):
        self._scan_result = result
        self._file_path   = result.get("file", "")
        self._hashes      = result.get("hashes", {})
        self.status_lbl.setText(f"Loaded result for: {Path(self._file_path).name}")

    def _generate(self):
        analyst = self.analyst_edit.text().strip() or "Unknown Analyst"
        fmt = self.fmt_combo.currentText()
        file_path = self._file_path or self.file_drop.file_path()

        if not file_path:
            QMessageBox.warning(self, "Missing", "Select a file first.")
            return

        if not self._hashes:
            from modules.crypto.aes import compute_hashes
            self._hashes = compute_hashes(file_path)

        if not self._scan_result:
            from modules.detect.file_detect import auto_detect
            self._scan_result = auto_detect(file_path)

        ext_map = {"HTML": ".html", "PDF": ".pdf", "DOCX": ".docx", "TXT": ".txt"}
        default = f"StegAll_Report_{Path(file_path).stem}{ext_map[fmt]}"
        out_path, _ = QFileDialog.getSaveFileName(self, "Save Report", default)
        if not out_path:
            return

        try:
            from modules.reports.report_gen import (
                generate_html, generate_pdf, generate_docx, generate_txt
            )
            fn = {"HTML": generate_html, "PDF": generate_pdf,
                  "DOCX": generate_docx, "TXT": generate_txt}[fmt]
            fn(self._scan_result, analyst, file_path, self._hashes, out_path)
            self.status_lbl.setText(f"✔ Report saved: {out_path}")
            QMessageBox.information(self, "Report Generated",
                f"Report saved to:\n{out_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))


# ─────────────────────────────────────────────────────────────────────────────
# LOGS PAGE
# ─────────────────────────────────────────────────────────────────────────────

class LogsPage(QWidget):
    def __init__(self):
        super().__init__()
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("📜 Activity Logs",
            "Real-time application logs and audit trail"))

        self.console = LogConsole()
        root.addWidget(self.console)

        btn_row = QHBoxLayout()
        save_btn = QPushButton("💾  Export Log")
        save_btn.setObjectName("secondaryBtn")
        save_btn.clicked.connect(self._save)
        btn_row.addStretch()
        btn_row.addWidget(save_btn)
        root.addLayout(btn_row)

    def log(self, msg: str, level: str = "INFO"):
        self.console.log(msg, level)

    def _save(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Log",
            f"stegall_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "Text Files (*.txt)")
        if path:
            from PyQt5.QtWidgets import QPlainTextEdit
            text = self.console._console.toPlainText()
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)


# ─────────────────────────────────────────────────────────────────────────────
# SETTINGS PAGE
# ─────────────────────────────────────────────────────────────────────────────

class SettingsPage(QWidget):
    def __init__(self):
        super().__init__()
        self._build()

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        root.addWidget(_section_header("⚙  Settings", "Application preferences"))

        gb1 = QGroupBox("General")
        l1 = QFormLayout(gb1)
        self.default_analyst = QLineEdit()
        self.default_analyst.setPlaceholderText("Default analyst name")
        self.temp_dir = QLineEdit("temp/")
        self.log_dir  = QLineEdit("logs/")
        l1.addRow("Default Analyst:", self.default_analyst)
        l1.addRow("Temp Directory:", self.temp_dir)
        l1.addRow("Log Directory:", self.log_dir)
        root.addWidget(gb1)

        gb2 = QGroupBox("Security")
        l2 = QVBoxLayout(gb2)
        self.secure_del_chk = QCheckBox(
            "Secure delete temp files (overwrite before delete)")
        self.secure_del_chk.setChecked(True)
        self.auto_hash_chk = QCheckBox("Auto-compute hashes on file load")
        self.auto_hash_chk.setChecked(True)
        l2.addWidget(self.secure_del_chk)
        l2.addWidget(self.auto_hash_chk)
        root.addWidget(gb2)

        gb3 = QGroupBox("About")
        l3 = QVBoxLayout(gb3)
        info = QLabel(
            "<b style='color:#0A84FF'>StegAll Pro v1.0</b><br>"
            "Advanced Steganography Detection &amp; Data Hiding Suite<br>"
            "<span style='color:#8888AA;font-size:11px;'>"
            "Built with Python · PyQt5 · OpenCV · NumPy · ReportLab</span>"
        )
        info.setTextFormat(Qt.RichText)
        l3.addWidget(info)
        root.addWidget(gb3)

        save_btn = QPushButton("💾  Save Settings")
        save_btn.clicked.connect(lambda: QMessageBox.information(
            self, "Saved", "Settings saved."))
        root.addWidget(save_btn)
        root.addStretch()


# ─────────────────────────────────────────────────────────────────────────────
# MAIN WINDOW
# ─────────────────────────────────────────────────────────────────────────────

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("StegAll Pro – Steganography Suite")
        self.setMinimumSize(1050, 720)
        self.resize(1180, 780)
        self._setup_logging()
        self._build()

    # ── Logging setup ─────────────────────────────────────────────────────

    def _setup_logging(self):
        os.makedirs("logs", exist_ok=True)
        os.makedirs("temp", exist_ok=True)
        handler = logging.FileHandler(
            f"logs/stegall_{datetime.now().strftime('%Y%m%d')}.log",
            encoding="utf-8"
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        logging.getLogger().addHandler(handler)
        logging.getLogger().setLevel(logging.DEBUG)

    # ── Build UI ──────────────────────────────────────────────────────────

    def _build(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_h = QHBoxLayout(central)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)

        # Sidebar
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(0, 0, 0, 0)
        sb_layout.setSpacing(0)

        # Logo area
        logo_widget = QWidget()
        logo_widget.setFixedHeight(72)
        logo_widget.setStyleSheet("background:#060610;border-bottom:1px solid #1A1A30;")
        logo_layout = QVBoxLayout(logo_widget)
        logo_layout.setContentsMargins(14, 10, 14, 10)
        logo_lbl = QLabel("🛡 StegAll")
        logo_lbl.setStyleSheet(
            "color:#0A84FF;font-size:18px;font-weight:800;"
            "letter-spacing:1px;"
        )
        ver_lbl = QLabel("Pro v1.0")
        ver_lbl.setStyleSheet("color:#444460;font-size:11px;")
        logo_layout.addWidget(logo_lbl)
        logo_layout.addWidget(ver_lbl)
        sb_layout.addWidget(logo_widget)

        # Nav buttons
        nav_items = [
            ("🔒  Hide Data",           0),
            ("🔓  Extract Data",        1),
            ("🔬  Detect",              2),
            ("📋  Reports",             3),
            ("📜  Logs",                4),
            ("⚙   Settings",           5),
        ]
        self._nav_btns = []
        for label, idx in nav_items:
            btn = QPushButton(label)
            btn.setProperty("active", "false")
            btn.clicked.connect(lambda checked, i=idx: self._switch_page(i))
            sb_layout.addWidget(btn)
            self._nav_btns.append(btn)

        sb_layout.addStretch()

        # Version footer
        vf = QLabel("cybersecurity forensics tool")
        vf.setStyleSheet(
            "color:#333350;font-size:10px;padding:8px 14px;")
        sb_layout.addWidget(vf)

        main_h.addWidget(sidebar)

        # Page stack
        self.stack = QStackedWidget()
        self.page_hide    = HidePage()
        self.page_extract = ExtractPage()
        self.page_detect  = DetectPage()
        self.page_reports = ReportsPage()
        self.page_logs    = LogsPage()
        self.page_settings = SettingsPage()

        for p in [self.page_hide, self.page_extract, self.page_detect,
                  self.page_reports, self.page_logs, self.page_settings]:
            self.stack.addWidget(p)

        main_h.addWidget(self.stack, 1)

        # Status bar
        self.statusBar().showMessage(
            "StegAll Pro ready  |  "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M')}")

        # Start on Hide page
        self._switch_page(0)

        # Wire detect → reports
        self.page_detect.report_btn.clicked.connect(
            lambda: self.go_to_reports(self.page_detect._last_result))

    def _switch_page(self, idx: int):
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self._nav_btns):
            btn.setProperty("active", "true" if i == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def go_to_reports(self, result: dict):
        self._switch_page(3)
        self.page_reports.load_from_detect(result)
