# -*- coding: utf-8 -*-
'''run.py — 打包/运行入口。

源码运行：  python run.py
打包后：    双击生成的 exe
'''
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtCore import QEasingCurve, QParallelAnimationGroup, QPropertyAnimation, QRect, QSize
from PySide6.QtWidgets import QApplication

from app.ui.main_window import MainWindow

APP_NAME = '后台进程处理器'


def _grow_from_point(win):
    """主窗口从屏幕中心的一个小点长到正常大小。"""
    scr = QApplication.primaryScreen()
    area = scr.availableGeometry() if scr else QRect(0, 0, 1280, 800)
    w = max(win.width(), 900)
    h = max(win.height(), 620)
    tgt = QRect(0, 0, w, h)
    tgt.moveCenter(area.center())
    start = QRect(0, 0, 26, 26)
    start.moveCenter(area.center())

    try:
        win.setMinimumSize(QSize(0, 0))
        win.setGeometry(start)
        win.setWindowOpacity(0.0)
        win.show()
    except Exception:
        win.show()
        return

    anim = QPropertyAnimation(win, b'geometry', win)
    anim.setDuration(400)
    anim.setStartValue(QRect(start))
    anim.setEndValue(QRect(tgt))
    anim.setEasingCurve(QEasingCurve.OutCubic)
    fade = QPropertyAnimation(win, b'windowOpacity', win)
    fade.setDuration(320)
    fade.setStartValue(0.0)
    fade.setEndValue(1.0)
    grp = QParallelAnimationGroup(win)
    grp.addAnimation(anim)
    grp.addAnimation(fade)

    def _finish():
        try:
            win.setWindowOpacity(1.0)
        except Exception:
            pass

    grp.finished.connect(_finish)
    grp.start()
    # 防 GC
    win._grow_grp = grp
    win._grow_anim = anim
    win._grow_fade = fade


def _run_intro(win):
    """播开场动画；任何异常都退回直接显示。"""
    try:
        from app.ui.launch import LaunchSplash, load_char
        sp = LaunchSplash(load_char('char_doubao.png'))
    except Exception:
        win.show()
        return None

    state = {'grown': False}

    def _grow():
        if state['grown']:
            return
        state['grown'] = True
        _grow_from_point(win)

    def _end():
        if not state['grown']:
            _grow()
        try:
            win.raise_()
            win.activateWindow()
            win.setWindowOpacity(1.0)
        except Exception:
            pass

    sp.burst.connect(_grow)
    sp.done.connect(_end)
    sp.start()
    return sp


def main():
    # 让任务栏/开始菜单把本程序识别为独立应用（用 exe 内嵌图标，而不是 python 默认图标）
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('CHStudio.ProcessCleaner.1.4')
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
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    win = MainWindow()
    _run_intro(win)

    # 提权重启后的自动续跑：--pck-install / --pck-uninstall（大小写不敏感）
    argv_l = [a.lower() for a in sys.argv]
    if '--pck-install' in argv_l or '--pck-uninstall' in argv_l:
        from PySide6.QtCore import QTimer
        if '--pck-install' in argv_l:
            QTimer.singleShot(2600, win.on_pck_install)
        else:
            QTimer.singleShot(2600, win.on_pck_uninstall)

    sys.exit(app.exec())


if __name__ == '__main__':
    main()
