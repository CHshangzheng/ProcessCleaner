# -*- coding: utf-8 -*-
"""launch.py — 开场动画。

序列（约 2.1 秒）：
  1) 一团模糊的形象从中心旋转着放大出现，越转越清楚
  2) 转满两圈后反向回旋一点，稳住
  3) 整个形象缩成中心的一个小点
  4) 点向四周炸开一圈光，主窗口从那个点里长出来

只负责画，不接收鼠标；结束通过 done 信号通知。
"""

import math
import os

from PySide6.QtCore import (QEasingCurve, QRect, QRectF, Qt, QTimer,
                            QVariantAnimation, Signal)
from PySide6.QtGui import (QBrush, QColor, QImage, QPainter, QPixmap,
                           QRadialGradient)
from PySide6.QtWidgets import QApplication, QWidget


def _clamp01(v):
    return 0.0 if v < 0 else (1.0 if v > 1 else v)


def _seg(t, a, b):
    if b <= a:
        return 1.0 if t >= b else 0.0
    return _clamp01((t - a) / (b - a))


def _ease_out(p):
    return 1.0 - (1.0 - p) ** 3


def _ease_in_out(p):
    return p * p * (3.0 - 2.0 * p)


def asset_path(name):
    """打包后从 _MEIPASS 找，源码运行从 app/assets 找。"""
    import sys
    base = getattr(sys, '_MEIPASS', None)
    if base:
        return os.path.join(base, 'app', 'assets', name)
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'assets', name)


def load_char(name):
    p = asset_path(name)
    if os.path.isfile(p):
        pm = QPixmap(p)
        if not pm.isNull():
            return pm
    return None


def grab_desktop():
    """把当前桌面整屏抓成一张图，当作动画层的底板。

    有的机器（尤其是开着杀软/远程桌面/关闭 DWM 的）会把 WA_TranslucentBackground
    的顶层窗口直接画成一块黑，动画等于被黑布盖住。用桌面截图当底，就不用赌透明合成。
    """
    try:
        scr = QApplication.primaryScreen()
        if scr is None:
            return None
        pm = scr.grabWindow(0)
        if pm is None or pm.isNull():
            return None
        return pm
    except Exception:
        return None


class LaunchSplash(QWidget):
    """全屏透明动画层。"""

    burst = Signal()      # 点炸开那一刻，主窗口该长出来了
    done = Signal()

    TOTAL = 1900

    def __init__(self, pixmap=None, parent=None):
        super(LaunchSplash, self).__init__(parent)
        self.pm = pixmap
        self._bg = None
        self._t = 0.0
        self._fired = False
        self._ended = False
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool)
        self.setAttribute(Qt.WA_OpaquePaintEvent, True)
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        scr = QApplication.primaryScreen()
        geo = scr.geometry() if scr else QRect(0, 0, 1280, 800)
        self.setGeometry(geo)
        self._center = geo.center() - geo.topLeft()

        self.anim = QVariantAnimation(self)
        self.anim.setStartValue(0.0)
        self.anim.setEndValue(1.0)
        self.anim.setDuration(self.TOTAL)
        self.anim.setEasingCurve(QEasingCurve.Linear)
        self.anim.valueChanged.connect(self._on_tick)
        self.anim.finished.connect(self._on_done)

        self._guard = QTimer(self)
        self._guard.setSingleShot(True)
        self._guard.timeout.connect(self._on_done)

    # ---------------------------------------------------------------- 控制

    def start(self):
        self._bg = grab_desktop()
        # 用 showFullScreen 而不是 show()：某些 DPI 缩放下 setGeometry 给的逻辑尺寸
        # 铺不满整块屏，会在两侧留出没压暗的条，看着像遮罩破了个洞
        try:
            scr = QApplication.primaryScreen()
            if scr is not None:
                self.setGeometry(scr.geometry())
        except Exception:
            pass
        self.showFullScreen()
        self.raise_()
        self.anim.start()
        self._guard.start(self.TOTAL + 800)

    def _on_tick(self, v):
        try:
            self._t = float(v)
        except Exception:
            return
        if (not self._fired) and self._t >= 0.86:
            self._fired = True
            try:
                self.burst.emit()
            except Exception:
                pass
        self.update()

    def _on_done(self):
        if self._ended:
            return
        self._ended = True
        try:
            self.anim.stop()
            self._guard.stop()
        except Exception:
            pass
        # 主窗口装配要一两秒，这期间事件循环被占住不会重绘，
        # 所以先把最后那帧（暗底 + 正在启动）强行刷出去，别让人对着空桌面等
        try:
            self._t = 1.0
            self.repaint()
        except Exception:
            pass
        try:
            self.done.emit()
        except Exception:
            pass
        self.close()

    # ---------------------------------------------------------------- 绘制

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        p.setRenderHint(QPainter.SmoothPixmapTransform, True)
        # 底板：桌面截图 + 一层压暗，看起来像启动遮罩，而不是一块黑
        if self._bg is not None and not self._bg.isNull():
            p.drawPixmap(self.rect(), self._bg)
            p.fillRect(self.rect(), QColor(6, 10, 18, 120))
        else:
            p.fillRect(self.rect(), QColor(10, 14, 22, 246))
        cx, cy = self.width() / 2.0, self.height() / 2.0
        t = self._t

        if t < 0.72:
            if t < 0.36:
                k = _seg(t, 0.0, 0.36)
                e2 = _ease_out(k)
                angle = 720.0 * e2
                scale = 0.16 + 0.84 * e2
                op = _clamp01(k * 2.4)
                blur = (1.0 - e2) * 26.0
            elif t < 0.55:
                k = _seg(t, 0.36, 0.55)
                e2 = _ease_in_out(k)
                angle = 720.0 - 210.0 * e2
                scale = 1.0 - 0.03 * e2
                op = 1.0
                blur = 0.0
            else:
                k = _seg(t, 0.55, 0.72)
                e2 = k * k
                angle = 510.0 - 130.0 * e2
                scale = 0.97 * (1.0 - e2)
                op = 1.0 - e2
                blur = 0.0
            self._draw_char(p, cx, cy, angle, scale, op, blur)

        if t >= 0.62:
            if t < 0.78:
                k = _seg(t, 0.62, 0.78)
                r = 2.0 + 7.0 * _ease_out(k)
                op = _clamp01(k * 1.9)
            elif t < 0.86:
                k = _seg(t, 0.78, 0.86)
                r = 9.0 + 1.8 * math.sin(k * math.pi)
                op = 1.0
            else:
                r = 9.0
                op = 1.0
            if t >= 0.86:
                k = _seg(t, 0.86, 1.0)
                self._draw_shock(p, cx, cy, 9.0, k)
                op = 1.0 - _clamp01(k * 1.5)
            self._draw_dot(p, cx, cy, r, op)
        if t >= 0.995:
            # 光散完之后主窗口还在后面装配，这一帧会一直挂着，得给点反馈
            self._draw_loading(p, cx, cy)
        p.end()

    def _draw_loading(self, p, cx, cy):
        p.setPen(QColor(200, 214, 245, 210))
        f = p.font()
        f.setPointSize(13)
        p.setFont(f)
        txt = '正在启动…'
        fm = p.fontMetrics()
        tw = fm.horizontalAdvance(txt)
        p.drawText(int(cx - tw / 2), int(cy + 34), txt)
        for i in range(3):
            p.setBrush(QColor(150, 185, 255, 90 + i * 50))
            p.setPen(Qt.NoPen)
            r = 3.0
            p.drawEllipse(QRectF(cx - 18 + i * 18 - r, cy + 52 - r, r * 2, r * 2))

    def _draw_char(self, p, cx, cy, angle, scale, op, blur):
        if self.pm is None or op <= 0.01 or scale <= 0.01:
            return
        size = min(self.width(), self.height()) * 0.44 * scale
        if size < 1.0:
            return
        src = QRectF(self.pm.rect())
        tgt = QRectF(-size / 2.0, -size / 2.0, size, size)

        # 旋转残影 —— 模拟运动模糊
        if blur > 0.6:
            for i in range(7):
                off = (i - 3) / 3.0 * blur * 1.5
                p.save()
                p.translate(cx, cy)
                p.rotate(angle + off)
                p.setOpacity(_clamp01(op) * 0.10)
                p.drawPixmap(tgt, self.pm, src)
                p.restore()

        p.save()
        p.translate(cx, cy)
        p.rotate(angle)
        p.setOpacity(_clamp01(op))
        p.drawPixmap(tgt, self.pm, src)
        p.restore()

    def _draw_dot(self, p, cx, cy, r, op):
        if op <= 0.01:
            return
        halo_r = max(r * 3.4, 1.0)
        g = QRadialGradient(cx, cy, halo_r)
        g.setColorAt(0.0, QColor(140, 180, 255, int(110 * op)))
        g.setColorAt(0.55, QColor(96, 140, 255, int(46 * op)))
        g.setColorAt(1.0, QColor(96, 140, 255, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QRectF(cx - halo_r, cy - halo_r, halo_r * 2, halo_r * 2))

        p.setBrush(QColor(64, 118, 245, int(255 * op)))
        p.drawEllipse(QRectF(cx - r, cy - r, r * 2, r * 2))
        p.setBrush(QColor(255, 255, 255, int(230 * op)))
        hr = max(r * 0.42, 0.8)
        p.drawEllipse(QRectF(cx - hr * 1.2, cy - hr * 1.6, hr * 2, hr * 2))

    def _draw_shock(self, p, cx, cy, r0, k):
        maxr = math.hypot(self.width(), self.height()) * 0.62
        r = r0 + (maxr - r0) * _ease_out(k)
        alpha = int(170 * (1.0 - k) ** 1.5)
        if alpha <= 1:
            return
        g = QRadialGradient(cx, cy, max(r, 1.0))
        g.setColorAt(0.0, QColor(120, 165, 255, 0))
        g.setColorAt(0.72, QColor(120, 165, 255, int(alpha * 0.18)))
        g.setColorAt(0.92, QColor(150, 190, 255, int(alpha * 0.55)))
        g.setColorAt(0.985, QColor(190, 215, 255, alpha))
        g.setColorAt(1.0, QColor(190, 215, 255, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QRectF(cx - r, cy - r, r * 2, r * 2))
