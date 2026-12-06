# Source Generated with Decompyle++
# File: main.pyc (Python 3.10)

'''main.py — 程序入口。

运行方式（在工程根目录）：
    python -m app.main
'''
import os
import sys
if __package__ in (None, ''):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from app.ui.main_window import MainWindow
else:
    from .ui.main_window import MainWindow
from PySide6.QtWidgets import QApplication

def main():
    app = QApplication(sys.argv)
    app.setApplicationName('后台进程清理器')
    win = MainWindow()
    win.show()
    sys.exit(app.exec())

if __name__ == '__main__':
    main()
