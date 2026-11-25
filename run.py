# -*- coding: utf-8 -*-
"""run.py — 打包/运行入口。

源码运行：  python run.py
打包后：    双击生成的 exe
"""

import os
import sys

# 兼容源码运行与 PyInstaller 打包后运行，确保能找到 app 包。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtWidgets import QApplication

from app.ui.main_window import MainWindow, _app_icon


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("后台进程清理器")
    app.setWindowIcon(_app_icon())
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
