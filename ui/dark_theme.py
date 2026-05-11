"""
StegAll – Dark Cybersecurity Theme (PyQt5 QSS)
"""

DARK_STYLE = """
/* ── Base ── */
QWidget {
    background-color: #0D0D1A;
    color: #D0D0E0;
    font-family: "Segoe UI", "SF Pro Text", sans-serif;
    font-size: 13px;
}

/* ── Main Window ── */
QMainWindow {
    background-color: #0D0D1A;
}

/* ── Sidebar ── */
#sidebar {
    background-color: #090915;
    border-right: 1px solid #1A1A30;
    min-width: 200px;
    max-width: 200px;
}

/* ── Sidebar buttons ── */
#sidebar QPushButton {
    background-color: transparent;
    color: #8888AA;
    border: none;
    border-left: 3px solid transparent;
    text-align: left;
    padding: 12px 18px;
    font-size: 13px;
    font-weight: 500;
    border-radius: 0px;
}
#sidebar QPushButton:hover {
    background-color: #13132A;
    color: #FFFFFF;
}
#sidebar QPushButton[active="true"] {
    background-color: #0D1530;
    color: #0A84FF;
    border-left: 3px solid #0A84FF;
}

/* ── Stacked pages ── */
QStackedWidget {
    background-color: #0D0D1A;
}

/* ── Group Box ── */
QGroupBox {
    background-color: #13131F;
    border: 1px solid #1E1E35;
    border-radius: 8px;
    margin-top: 16px;
    padding: 10px;
    font-weight: 600;
    color: #0A84FF;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    top: -8px;
    padding: 0 6px;
    background-color: #13131F;
    color: #0A84FF;
}

/* ── Buttons ── */
QPushButton {
    background-color: #0A84FF;
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 8px 18px;
    font-weight: 600;
    font-size: 13px;
}
QPushButton:hover {
    background-color: #228AFF;
}
QPushButton:pressed {
    background-color: #0066CC;
}
QPushButton:disabled {
    background-color: #222238;
    color: #555570;
}
QPushButton#dangerBtn {
    background-color: #FF3B30;
}
QPushButton#dangerBtn:hover {
    background-color: #FF6055;
}
QPushButton#secondaryBtn {
    background-color: #1E1E35;
    color: #0A84FF;
    border: 1px solid #0A84FF;
}
QPushButton#secondaryBtn:hover {
    background-color: #0A84FF22;
}

/* ── Line Edits ── */
QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #111120;
    color: #D0D0E0;
    border: 1px solid #1E1E40;
    border-radius: 6px;
    padding: 6px 10px;
    selection-background-color: #0A84FF44;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #0A84FF;
}

/* ── ComboBox ── */
QComboBox {
    background-color: #111120;
    color: #D0D0E0;
    border: 1px solid #1E1E40;
    border-radius: 6px;
    padding: 6px 10px;
    min-width: 140px;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #13131F;
    border: 1px solid #0A84FF44;
    color: #D0D0E0;
    selection-background-color: #0A84FF33;
}

/* ── Progress Bar ── */
QProgressBar {
    background-color: #1A1A30;
    border: 1px solid #1E1E40;
    border-radius: 8px;
    height: 14px;
    text-align: center;
    color: #FFFFFF;
    font-size: 11px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #0A84FF, stop:1 #00C7FF);
    border-radius: 8px;
}

/* ── Labels ── */
QLabel {
    color: #D0D0E0;
}
QLabel#heading {
    color: #0A84FF;
    font-size: 18px;
    font-weight: 700;
}
QLabel#subheading {
    color: #8888AA;
    font-size: 12px;
}
QLabel#verdict_clean {
    color: #30D158;
    font-weight: 700;
    font-size: 16px;
}
QLabel#verdict_suspicious {
    color: #FF9F0A;
    font-weight: 700;
    font-size: 16px;
}
QLabel#verdict_high {
    color: #FF453A;
    font-weight: 700;
    font-size: 16px;
}

/* ── Scroll Bars ── */
QScrollBar:vertical {
    background: #0D0D1A;
    width: 8px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #2A2A45;
    border-radius: 4px;
    min-height: 30px;
}
QScrollBar::handle:vertical:hover {
    background: #0A84FF;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
QScrollBar:horizontal {
    background: #0D0D1A;
    height: 8px;
}
QScrollBar::handle:horizontal {
    background: #2A2A45;
    border-radius: 4px;
    min-width: 30px;
}
QScrollBar::handle:horizontal:hover {
    background: #0A84FF;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width:0; }

/* ── Table ── */
QTableWidget {
    background-color: #111120;
    alternate-background-color: #13131F;
    border: 1px solid #1E1E40;
    border-radius: 6px;
    gridline-color: #1E1E40;
}
QTableWidget::item:selected {
    background-color: #0A84FF33;
    color: #FFFFFF;
}
QHeaderView::section {
    background-color: #0A84FF;
    color: #FFFFFF;
    font-weight: 600;
    padding: 6px;
    border: none;
}

/* ── List Widget ── */
QListWidget {
    background-color: #111120;
    border: 1px solid #1E1E40;
    border-radius: 6px;
}
QListWidget::item:selected {
    background-color: #0A84FF33;
    color: #FFFFFF;
}
QListWidget::item:hover {
    background-color: #13132A;
}

/* ── Splitter ── */
QSplitter::handle {
    background: #1E1E40;
}

/* ── Check Box ── */
QCheckBox {
    color: #D0D0E0;
    spacing: 6px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #1E1E40;
    border-radius: 4px;
    background: #111120;
}
QCheckBox::indicator:checked {
    background: #0A84FF;
    border: 1px solid #0A84FF;
}

/* ── Spin Box ── */
QSpinBox {
    background-color: #111120;
    color: #D0D0E0;
    border: 1px solid #1E1E40;
    border-radius: 6px;
    padding: 5px;
}

/* ── Status bar ── */
QStatusBar {
    background-color: #090915;
    color: #8888AA;
    border-top: 1px solid #1A1A30;
    font-size: 12px;
}

/* ── Tool tip ── */
QToolTip {
    background-color: #13131F;
    color: #D0D0E0;
    border: 1px solid #0A84FF;
    padding: 4px 8px;
    border-radius: 4px;
    font-size: 12px;
}

/* ── Tab Widget (fallback) ── */
QTabWidget::pane {
    border: 1px solid #1E1E40;
    border-radius: 6px;
}
QTabBar::tab {
    background: #13131F;
    color: #8888AA;
    padding: 8px 20px;
    border: 1px solid #1E1E40;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
}
QTabBar::tab:selected {
    background: #0D1530;
    color: #0A84FF;
    border-top: 2px solid #0A84FF;
}
"""
