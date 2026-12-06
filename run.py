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
    # 让任务栏/开始菜单把本程序识别为独立应用（用 exe 内嵌图标，而不是 python 默认图标）
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('CHStudio.ProcessCleaner.1.3')
    except Exception:
        pass

    # 管理员身份启动时，把两个关键特权显式打开（只影响本进程，退出即还原）：
    #   SeDebugPrivilege     —— 读写/结束别的进程的内存与句柄，不打开它连任务管理器都拿不到某些进程
    #   SeLoadDriverPrivilege —— 装载/卸载内核驱动，PCKiller.sys 靠它
    try:
        from app import elevate
        if elevate.is_admin():
            elevate.enable_privilege('SeDebugPrivilege')
            elevate.enable_privilege('SeLoadDriverPrivilege')
    except Exception:
        pass

    app = QApplication(sys.argv)
    app.setApplicationName('后台进程清理器')
    app.setApplicationDisplayName('后台进程清理器')
    win = MainWindow()
    win.show()

    # 提权重启后的自动续跑：--pck-install / --pck-uninstall（大小写不敏感）
    argv_l = [a.lower() for a in sys.argv]
    if '--pck-install' in argv_l or '--pck-uninstall' in argv_l:
        from PySide6.QtCore import QTimer
        if '--pck-install' in argv_l:
            QTimer.singleShot(900, win.on_pck_install)
        else:
            QTimer.singleShot(900, win.on_pck_uninstall)

    sys.exit(app.exec())


if __name__ == '__main__':
    main()
