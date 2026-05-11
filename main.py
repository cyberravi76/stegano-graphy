"""
StegAll Pro – Entry Point
Run: python main.py
"""

import sys
import os
import logging

# Ensure local modules resolve
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    try:
        from PyQt5.QtWidgets import QApplication
        from PyQt5.QtCore import Qt

        app = QApplication(sys.argv)
        app.setApplicationName("StegAll Pro")
        app.setApplicationVersion("1.0")

        # Apply dark theme
        from ui.dark_theme import DARK_STYLE
        app.setStyleSheet(DARK_STYLE)

        # High-DPI support
        app.setAttribute(Qt.AA_EnableHighDpiScaling, True)
        app.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

        from ui.main_window import MainWindow
        window = MainWindow()
        window.show()

        logging.getLogger("StegAll").info("Application started")
        sys.exit(app.exec_())

    except ImportError as e:
        print(f"\n[ERROR] Missing dependency: {e}")
        print("Run:  pip install -r requirements.txt\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
