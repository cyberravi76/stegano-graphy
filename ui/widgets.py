"""
StegAll – Custom Reusable Widgets
"""

import os
from PyQt5.QtWidgets import (
    QWidget, QLabel, QVBoxLayout, QHBoxLayout, QPushButton,
    QProgressBar, QFrame, QSizePolicy, QGraphicsDropShadowEffect,
)
from PyQt5.QtCore import Qt, pyqtSignal, QThread, QMimeData, QSize
from PyQt5.QtGui import QColor, QDragEnterEvent, QDropEvent, QFont, QPixmap


# ──────────────────────────────────────────────────────────────────────────────
# Drop Zone Widget
# ──────────────────────────────────────────────────────────────────────────────

class DropZone(QLabel):
    """Drag-and-drop file input zone."""

    file_dropped = pyqtSignal(str)

    def __init__(self, label="Drop file here\nor click to browse",
                 accept_filter=None, parent=None):
        super().__init__(parent)
        self.accept_filter = accept_filter  # e.g. ['.png', '.jpg']
        self._file_path = ""
        self.setAcceptDrops(True)
        self.setAlignment(Qt.AlignCenter)
        self.setMinimumHeight(100)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self._default_label = label
        self._render_idle()

    def _render_idle(self):
        self.setText(
            f'<span style="color:#0A84FF;font-size:28px;">⬆</span><br>'
            f'<span style="color:#8888AA;font-size:12px;">{self._default_label}</span>'
        )
        self.setStyleSheet(
            "border: 2px dashed #1E1E50; border-radius: 10px;"
            "background: #111120; padding: 16px;"
        )

    def _render_loaded(self, filename: str):
        short = filename if len(filename) <= 38 else "…" + filename[-35:]
        self.setText(
            f'<span style="color:#30D158;font-size:22px;">✔</span><br>'
            f'<span style="color:#D0D0E0;font-size:12px;">{short}</span>'
        )
        self.setStyleSheet(
            "border: 2px solid #30D158; border-radius: 10px;"
            "background: #0D1A10; padding: 16px;"
        )

    def mousePressEvent(self, event):
        from PyQt5.QtWidgets import QFileDialog
        path, _ = QFileDialog.getOpenFileName(self, "Select File")
        if path:
            self._set_file(path)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setStyleSheet(
                "border: 2px dashed #0A84FF; border-radius: 10px;"
                "background: #0D1530; padding: 16px;"
            )

    def dragLeaveEvent(self, event):
        self._render_idle() if not self._file_path else \
            self._render_loaded(os.path.basename(self._file_path))

    def dropEvent(self, event: QDropEvent):
        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if self.accept_filter:
                ext = os.path.splitext(path)[1].lower()
                if ext not in self.accept_filter:
                    self._render_idle()
                    return
            self._set_file(path)

    def _set_file(self, path: str):
        self._file_path = path
        self._render_loaded(os.path.basename(path))
        self.file_dropped.emit(path)

    def file_path(self) -> str:
        return self._file_path

    def reset(self):
        self._file_path = ""
        self._render_idle()


# ──────────────────────────────────────────────────────────────────────────────
# Metric Card (score display)
# ──────────────────────────────────────────────────────────────────────────────

class MetricCard(QFrame):
    """Small stat card showing label + value."""

    def __init__(self, label: str, value: str = "--", color: str = "#0A84FF",
                 parent=None):
        super().__init__(parent)
        self.setFixedHeight(80)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setStyleSheet(
            f"background:#13131F;border:1px solid #1E1E35;"
            f"border-top: 3px solid {color};border-radius:8px;"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        self._val_label = QLabel(value)
        self._val_label.setStyleSheet(
            f"color:{color};font-size:22px;font-weight:700;"
        )
        self._lbl_label = QLabel(label)
        self._lbl_label.setStyleSheet("color:#8888AA;font-size:11px;")
        layout.addWidget(self._val_label)
        layout.addWidget(self._lbl_label)

    def set_value(self, value: str, color: str = None):
        self._val_label.setText(value)
        if color:
            self._val_label.setStyleSheet(
                f"color:{color};font-size:22px;font-weight:700;"
            )


# ──────────────────────────────────────────────────────────────────────────────
# Progress Card
# ──────────────────────────────────────────────────────────────────────────────

class ProgressCard(QFrame):
    def __init__(self, label: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(
            "background:#13131F;border:1px solid #1E1E35;border-radius:8px;"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)

        self._lbl = QLabel(label)
        self._lbl.setStyleSheet("color:#0A84FF;font-weight:600;font-size:13px;")
        self._bar = QProgressBar()
        self._bar.setRange(0, 100)
        self._bar.setValue(0)
        self._bar.setTextVisible(True)
        self._bar.setFixedHeight(18)

        layout.addWidget(self._lbl)
        layout.addWidget(self._bar)

    def set_progress(self, val: int, label: str = None):
        self._bar.setValue(val)
        if label:
            self._lbl.setText(label)


# ──────────────────────────────────────────────────────────────────────────────
# Log Console
# ──────────────────────────────────────────────────────────────────────────────

class LogConsole(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        from PyQt5.QtWidgets import QPlainTextEdit
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        header = QHBoxLayout()
        lbl = QLabel("🖥  Console Output")
        lbl.setStyleSheet("color:#0A84FF;font-weight:600;font-size:12px;")
        clear_btn = QPushButton("Clear")
        clear_btn.setObjectName("secondaryBtn")
        clear_btn.setFixedWidth(60)
        header.addWidget(lbl)
        header.addStretch()
        header.addWidget(clear_btn)
        layout.addLayout(header)

        self._console = QPlainTextEdit()
        self._console.setReadOnly(True)
        self._console.setStyleSheet(
            "background:#060610;color:#00CC66;font-family:Consolas,monospace;"
            "font-size:12px;border:1px solid #1E1E40;border-radius:6px;"
        )
        layout.addWidget(self._console)
        clear_btn.clicked.connect(self._console.clear)

    def log(self, msg: str, level: str = "INFO"):
        colors = {"INFO": "#00CC66", "WARN": "#FF9F0A",
                  "ERROR": "#FF453A", "SUCCESS": "#30D158"}
        color = colors.get(level, "#00CC66")
        from datetime import datetime
        ts = datetime.now().strftime("%H:%M:%S")
        self._console.appendHtml(
            f'<span style="color:#555">[{ts}]</span> '
            f'<span style="color:{color}">[{level}]</span> '
            f'<span style="color:#D0D0E0">{msg}</span>'
        )
        sb = self._console.verticalScrollBar()
        sb.setValue(sb.maximum())


# ──────────────────────────────────────────────────────────────────────────────
# Worker Thread Base
# ──────────────────────────────────────────────────────────────────────────────

class WorkerThread(QThread):
    """Generic threaded worker. Subclass and override run()."""
    progress   = pyqtSignal(int, str)
    finished   = pyqtSignal(dict)
    error      = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._args = {}

    def set_args(self, **kwargs):
        self._args = kwargs

    def run(self):
        raise NotImplementedError
