# -*- coding: utf-8 -*-
'''run.py — 打包/运行入口。

源码运行：  python run.py
打包后：    双击生成的 exe
'''
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtWidgets import QApplication
from app.ui.main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName('后台进程清理器')
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
