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
    """主窗口淡入出场。

    以前这里做过「从 26px 小点拉伸到 1320 宽」的 geometry 动画，
    实测会把 11 列的表格反复重排几十次，直接卡死；改成一次性就位 + 淡入，
    「点向四周扩散」由开场动画那层光晕负责。
    """
    scr = QApplication.primaryScreen()
    area = scr.availableGeometry() if scr else QRect(0, 0, 1280, 800)
    w = max(win.width(), 900)
    h = max(win.height(), 620)
    tgt = QRect(0, 0, w, h)
    tgt.moveCenter(area.center())

    try:
        win.setMinimumSize(QSize(900, 620))
        win.resize(w, h)
        win.move(tgt.topLeft())
        win.setWindowOpacity(0.0)
        win.show()
    except Exception:
        win.show()
        return

    fade = QPropertyAnimation(win, b'windowOpacity', win)
    fade.setDuration(320)
    fade.setStartValue(0.0)
    fade.setEndValue(1.0)
    fade.setEasingCurve(QEasingCurve.OutCubic)
    fade.start()
    # 防 GC
    win._grow_fade = fade


def _single_instance():
    """同一个程序只留一个实例。

    双击后要是一时没反应，人会连着点好几下，起一堆进程互相遮挡、抢屏，最后就是"进不去"。
    这里用命名互斥量挡住第二个，并把已有窗口叫到前面。
    """
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        u32 = ctypes.windll.user32
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        h = k32.CreateMutexW(None, False, 'Local\\CHStudio_BackendProcessor_1_4')
        if k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            hwnd = u32.FindWindowW(None, APP_NAME)
            if hwnd:
                u32.ShowWindow(hwnd, 9)      # SW_RESTORE
                u32.SetForegroundWindow(hwnd)
            return False
        return True
    except Exception:
        return True


def main():
    if not _single_instance():
        sys.exit(0)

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

    argv_l = [a.lower() for a in sys.argv]
    no_intro = ('--no-intro' in argv_l
                or '--pck-install' in argv_l
                or '--pck-uninstall' in argv_l)

    holder = {'win': None, 'sp': None, 'shown': False}

    def build():
        w = holder['win']
        if w is None:
            w = MainWindow()
            holder['win'] = w
        return w

    def show_now():
        w = build()
        if not holder['shown']:
            holder['shown'] = True
            _grow_from_point(w)
        try:
            w.raise_()
            w.activateWindow()
        except Exception:
            pass
        return w

    def close_splash():
        sp = holder.get('sp')
        if sp is not None:
            try:
                sp.close()
            except Exception:
                pass

    def on_intro_done():
        if holder.get('intro_done'):
            return
        holder['intro_done'] = True
        show_now()
        # 让窗口在遮罩底下淡入，再撤遮罩，避免闪一下桌面
        try:
            from PySide6.QtCore import QTimer
            QTimer.singleShot(240, close_splash)
        except Exception:
            close_splash()

    def run_intro():
        try:
            from app.ui.launch import LaunchSplash, load_char
            from PySide6.QtCore import QTimer
            sp = LaunchSplash(load_char('char_doubao.png'))
            holder['sp'] = sp
            sp.done.connect(on_intro_done)
            sp.start()
            # 兜底：动画卡住就强制往下走
            QTimer.singleShot(int(sp.TOTAL) + 1500, on_intro_done)
        except Exception:
            show_now()

    if no_intro:
        show_now()
    else:
        # 关键顺序：动画先播完，再构造主窗口。以前是先构造再拿动画盖住，等于假启动。
        run_intro()

    if '--pck-install' in argv_l or '--pck-uninstall' in argv_l:
        from PySide6.QtCore import QTimer
        if '--pck-install' in argv_l:
            QTimer.singleShot(2600, lambda: build().on_pck_install())
        else:
            QTimer.singleShot(2600, lambda: build().on_pck_uninstall())

    sys.exit(app.exec())


if __name__ == '__main__':
    main()
