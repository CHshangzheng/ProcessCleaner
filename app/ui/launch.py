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


class LaunchSplash(QWidget):
    """全屏透明动画层。"""

    burst = Signal()      # 点炸开那一刻，主窗口该长出来了
    done = Signal()

    TOTAL = 2100

    def __init__(self, pixmap=None, parent=None):
        super(LaunchSplash, self).__init__(parent)
        self.pm = pixmap
        self._t = 0.0
        self._fired = False
        self._ended = False
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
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
        self.show()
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
        p.end()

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
