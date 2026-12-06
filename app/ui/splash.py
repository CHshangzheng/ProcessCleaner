# -*- coding: utf-8 -*-
"""splash.py — 启动信息屏。

每次启动铺在主界面上，只回答两件事：
    · 这个工具能做什么
    · 它不会做什么（边界写清楚，用的人心里有数）
按 ESC 或点任意处关闭，10 秒后也会自动关闭。
"""

from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtWidgets import (QDialog, QFrame, QGridLayout, QHBoxLayout,
                               QLabel, QVBoxLayout)


# 能做什么：八个页签，每个一句
FEATURES = [
    ('后台进程', '按占用排序，标出「可考虑关」的后台程序'),
    ('垃圾清理', '临时文件、缓存、日志，一键扫出来'),
    ('软件卸载', '强卸装不动的软件，并清掉残留'),
    ('文件删除', '被占用的文件也能删，删不掉的排队重启删'),
    ('防护巡检', '定时检查可疑的常驻项'),
    ('下载防护', '盯住静默下载的安装包，先拦一下'),
    ('内核/驱动', '自研 PCKiller.sys，内核级强杀与强删'),
    ('提权审计', '查服务提权风险，只看不改'),
]

# 不能做什么：把边界写死，避免误会
LIMITS = [
    ('不联网', '不上传文件、不连服务器、不用登录'),
    ('不偷偷装东西', '不下载安装包，不改浏览器主页'),
    ('不翻私人数据', '不读聊天记录、文档、密码'),
    ('不自动常驻', '不写开机自启，不加系统服务'),
    ('不背着你动手', '删除、强杀之前都会先给提示'),
    ('不动系统关键进程', '系统进程默认跳过'),
    ('不替代杀毒软件', '没有病毒库，不做云查杀'),
    ('不留后门', '不开端口，不建隐藏账号'),
]


class SplashBoard(QDialog):
    """启动时铺一屏信息，ESC / 点击 / 超时关闭。"""

    closed = Signal()

    def __init__(self, parent=None, seconds=10):
        super(SplashBoard, self).__init__(parent)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Dialog)
        self.setAttribute(Qt.WA_DeleteOnClose, False)
        self.setStyleSheet(
            'QDialog{background:#0f172a;}'
            'QLabel{background:transparent; border:none;}')
        self._left = int(seconds)
        self._closed = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(46, 34, 46, 30)
        outer.setSpacing(0)

        # 标题
        outer.addStretch(1)
        head = QLabel('后台进程清理器')
        head.setStyleSheet('color:#f8fafc; font-size:30px; font-weight:800;')
        outer.addWidget(head)

        sub = QLabel('免费工具 · 不联网上传任何东西 · 所有操作都在本机完成')
        sub.setStyleSheet('color:#94a3b8; font-size:13px; margin-top:6px;')
        outer.addWidget(sub)
        outer.addSpacing(22)

        # 两栏：能做 / 不能做
        cols = QHBoxLayout()
        cols.setSpacing(20)
        cols.addWidget(self._build_list_card(
            '能做什么', FEATURES, '#93c5fd', '#e2e8f0'), 1)
        cols.addWidget(self._build_list_card(
            '不能做什么', LIMITS, '#fca5a5', '#e2e8f0'), 1)
        outer.addLayout(cols, 0)
        outer.addStretch(1)

        outer.addSpacing(16)
        self.hint = QLabel('')
        self.hint.setAlignment(Qt.AlignCenter)
        self.hint.setStyleSheet('color:#64748b; font-size:13px;')
        outer.addWidget(self.hint)
        self._refresh_hint()

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)

    # ------------------------------------------------------------ 卡片

    def _build_list_card(self, title, rows, title_color, name_color):
        box = QFrame()
        box.setStyleSheet(
            'QFrame{background:#16213a; border:1px solid #24365c; border-radius:12px;}'
            'QLabel{border:none; background:transparent;}')
        lay = QVBoxLayout(box)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        t = QLabel(title)
        t.setStyleSheet('color:%s; font-size:14px; font-weight:700;' % title_color)
        lay.addWidget(t)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(9)
        for i, (name, desc) in enumerate(rows):
            n = QLabel(name)
            n.setStyleSheet('color:%s; font-size:13px; font-weight:600;' % name_color)
            d = QLabel(desc)
            d.setWordWrap(True)
            d.setStyleSheet('color:#8ea2bd; font-size:12px;')
            grid.addWidget(n, i, 0, Qt.AlignTop)
            grid.addWidget(d, i, 1, Qt.AlignTop)
        grid.setColumnStretch(1, 1)
        lay.addLayout(grid)
        lay.addStretch(1)
        return box

    # ------------------------------------------------------------ 关闭

    def _refresh_hint(self):
        self.hint.setText('按 ESC 关闭            %d 秒后自动关闭' % self._left)

    def _tick(self):
        self._left -= 1
        if self._left <= 0:
            self._timer.stop()
            self.close()
            return
        self._refresh_hint()

    def keyPressEvent(self, e):
        if e.key() == Qt.Key_Escape:
            self._timer.stop()
            self.close()
            return
        super(SplashBoard, self).keyPressEvent(e)

    def mousePressEvent(self, e):
        self._timer.stop()
        self.close()

    def closeEvent(self, e):
        if not self._closed:
            self._closed = True
            self.closed.emit()
        super(SplashBoard, self).closeEvent(e)

    def showEvent(self, e):
        super(SplashBoard, self).showEvent(e)
        p = self.parentWidget()
        if p is not None:
            # 主窗口的 rect() 是本地坐标(0,0)，直接 setGeometry 会飞到屏幕左上角；
            # 必须换算成全局坐标，才能真正铺在软件正上方。
            top_left = p.mapToGlobal(p.rect().topLeft())
            self.setGeometry(top_left.x(), top_left.y(), p.width(), p.height())


def show_splash(parent, seconds=10):
    dlg = SplashBoard(parent, seconds)
    dlg.show()
    dlg.raise_()
    return dlg
