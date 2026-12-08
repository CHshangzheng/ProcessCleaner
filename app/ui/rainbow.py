# -*- coding: utf-8 -*-
"""rainbow.py — 彩虹掠影。

整片彩虹色阶固定在窗口对角上（左上红、右下紫，全谱不断），
再叠一层沿对角方向移动的柔边遮罩，看起来就是一道彩虹
从左上角流下来、掠过界面、滑到底部后消失。
整层鼠标穿透，不挡任何操作。
"""

import math

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QImage, QLinearGradient, QPainter
from PySide6.QtWidgets import QWidget


_TICK = 30  # ms，约 33 帧，够顺滑也不吃 CPU

# 色相沿窗口对角铺满一圈：粉红 → 红 → 橙 → 黄 → 绿 → 青 → 蓝 → 紫
_HUES = [
    (0.00, 344, 0),
    (0.06, 350, 150),
    (0.16, 6, 196),
    (0.28, 30, 206),
    (0.40, 60, 210),
    (0.52, 100, 210),
    (0.64, 150, 208),
    (0.76, 192, 204),
    (0.86, 224, 196),
    (0.94, 262, 168),
    (1.00, 300, 0),
]


class RainbowCurtain(QWidget):
    """彩虹掠影。loop=True 时一直循环：扫一轮 → 停一会儿 → 再扫。"""

    def __init__(self, parent, duration_ms=3600, loop=False, gap_ms=0):
        super(RainbowCurtain, self).__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WA_NoSystemBackground)
        self.setGeometry(parent.rect())
        self._dur = max(int(duration_ms), 800)
        self._gap = max(int(gap_ms), 0)
        self._loop = bool(loop)
        self._elapsed = 0
        self._buf = None
        self._buf_size = None

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(_TICK)

    def _tick(self):
        self._elapsed += _TICK
        parent = self.parentWidget()
        if parent is not None and self.size() != parent.size():
            self.setGeometry(parent.rect())
            self._buf = None

        if not self._loop:
            if self._elapsed >= self._dur:
                self._timer.stop()
                self.deleteLater()
                return
            self.update()
            return

        cycle = self._dur + self._gap
        phase = self._elapsed % cycle
        if phase >= self._dur:
            if self.isVisible():
                self.hide()
            return
        if not self.isVisible():
            self.show()
            self.raise_()
        self.update()

    def _ensure_buf(self, w, h):
        if self._buf is None or self._buf_size != (w, h):
            self._buf = QImage(w, h, QImage.Format_ARGB32_Premultiplied)
            self._buf_size = (w, h)

    def paintEvent(self, e):
        w = max(self.width(), 1)
        h = max(self.height(), 1)
        if self._loop:
            phase = self._elapsed % (self._dur + self._gap)
            t = min(1.0, phase / float(self._dur))
        else:
            t = min(1.0, self._elapsed / float(self._dur))

        # 缓入缓出，末段收慢，像自然滑落
        u = t * t * (3.0 - 2.0 * t)

        diag = math.hypot(w, h)
        ux, uy = w / diag, h / diag

        self._ensure_buf(w, h)
        img = self._buf
        img.fill(Qt.transparent)

        ip = QPainter(img)
        ip.setRenderHint(QPainter.Antialiasing)

        # 1) 固定彩虹：色相沿窗口对角铺满，全程不断色
        g1 = QLinearGradient(0, 0, w, h)
        for pos, hue, alpha in _HUES:
            c = QColor()
            c.setHsv(hue, 170, 255)
            c.setAlpha(alpha)
            g1.setColorAt(pos, c)
        ip.fillRect(0, 0, w, h, g1)

        # 2) 移动遮罩：一条窄斜带从左上外走到右下外，边缘柔化
        #    用 DestinationIn 只保留遮罩范围内的彩虹；带宽约对角线的 1/3，
        #    其余区域全透明，绝不整片盖住界面。
        ip.setCompositionMode(QPainter.CompositionMode_DestinationIn)
        center = (-0.22 + u * 1.44) * diag
        half = diag * 0.17
        g2 = QLinearGradient(ux * (center - half), uy * (center - half),
                             ux * (center + half), uy * (center + half))
        g2.setColorAt(0.00, QColor(0, 0, 0, 0))
        g2.setColorAt(0.38, QColor(0, 0, 0, 255))
        g2.setColorAt(0.62, QColor(0, 0, 0, 255))
        g2.setColorAt(1.00, QColor(0, 0, 0, 0))
        ip.fillRect(0, 0, w, h, g2)
        ip.end()

        p = QPainter(self)
        p.drawImage(0, 0, img)


def play_rainbow(parent, duration_ms=3600, loop=True, gap_ms=2200):
    """默认常驻循环：扫一轮 3.6 秒，停 2.2 秒，再来一轮。

    之前是一次性扫完就 deleteLater，所以只在启动那一瞬间看得到。
    """
    old = getattr(parent, '_rainbow_layer', None)
    if old is not None:
        try:
            old.deleteLater()
        except Exception:
            pass
    layer = RainbowCurtain(parent, duration_ms, loop=loop, gap_ms=gap_ms)
    layer.show()
    layer.raise_()
    try:
        parent._rainbow_layer = layer
    except Exception:
        pass
    return layer
