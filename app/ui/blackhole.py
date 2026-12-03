# -*- coding: utf-8 -*-
'''blackhole.py — 文件删除页的「黑洞吞噬」动效。

设计口径（按用户要求）：
    1. 平时就是普通界面：深色面板 + 一个淡淡的虚线落点，看不到黑洞；
    2. 拖入文件、点删除之后，黑洞才从面板中央「诞生」并撑开吸积盘；
    3. 每个待删文件从画面最底部升起，绕着黑洞旋转、越转越小，被吸进视界；
    4. 最后在核心炸一圈碎屑火星，表示「粉碎」；
    5. 全程低饱和冷蓝，压最高亮度，久看不刺眼。

对外接口：
    BlackHoleDrop.pathsDropped  拖入文件时发出路径列表
    BlackHoleDrop.set_state('idle'|'drag'|'processing'|'done')
    BlackHoleDrop.set_progress(float)
    BlackHoleDrop.start_feeding(names)   开始播放「吸入」动画
'''
import math
import random

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QConicalGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QLabel, QWidget

# ---------------------------------------------------------------- 配色（低饱和冷蓝）
_SPACE_IN = QColor(13, 20, 32)
_SPACE_MID = QColor(7, 11, 18)
_CORE_DARK = QColor(3, 5, 9)
_ACCENT_SOFT = QColor(150, 190, 240)
_STAR = QColor(190, 214, 245)
_PANEL = QColor(9, 13, 20)

_IDLE_HINT = '拖入文件后点「结束进程并粉碎」，黑洞会把它吸进去'


class BlackHoleView(QWidget):
    '''黑洞画布：自己算相位、自己画，不依赖任何贴图。'''

    FRAME_MS = 40          # 25fps，够顺滑又不烧 CPU
    STAR_COUNT = 90

    BORN_MS = 900          # 黑洞从无到有的时长
    FLY_MS = 1900          # 单个文件从底边飞进视界的时长
    FLY_STAGGER = 150      # 相邻文件的出发间隔
    MAX_FLY = 8            # 最多同时展示几个「文件」，多了反而看不清

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_OpaquePaintEvent, True)
        self._phase = 0.0
        self._state = 'idle'
        self._progress = 0.0
        self._born = 0.0           # 0=普通面板，1=完整黑洞
        self._born_from = 0.0
        self._born_t = 0.0
        self._pulse = 0.0
        self._feed = []            # 飞行中的文件
        self._feed_start = 0.0
        self._sparks = []          # 粉碎火星
        self._pending_done = False
        self._elapsed = 0.0
        self._stars = self._build_stars()
        self._timer = QTimer(self)
        self._timer.setInterval(self.FRAME_MS)
        self._timer.timeout.connect(self._on_tick)

    # ---------------------------------------------------------------- 生命周期
    def showEvent(self, event):
        super().showEvent(event)
        if not self._timer.isActive():
            self._timer.start()

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    def _on_tick(self):
        step = self.FRAME_MS / 1000.0
        self._elapsed += step
        self._phase += step
        if self._phase > 1e6:
            self._phase = 0.0
        # 诞生进度
        if self._born < self._born_t:
            self._born = min(self._born_t, self._born + step / (self.BORN_MS / 1000.0))
        elif self._born > self._born_t:
            self._born = max(self._born_t, self._born - step / (self.BORN_MS / 1000.0))
        self._pulse *= 0.90
        if self._pulse < 0.01:
            self._pulse = 0.0
        # 火星衰减
        if self._sparks:
            alive = []
            for sp in self._sparks:
                sp['t'] += step
                if sp['t'] < sp['life']:
                    alive.append(sp)
            self._sparks = alive
        # 全部飞完之后收束
        if self._feed and self._feed_all_gone() and self._pending_done:
            self._finish()
        self.update()

    # ---------------------------------------------------------------- 素材
    @staticmethod
    def _build_stars():
        rnd = random.Random(20261203)
        stars = []
        for _ in range(BlackHoleView.STAR_COUNT):
            stars.append({
                'rx': rnd.random(), 'ry': rnd.random(),
                'r': rnd.choice((0.6, 0.7, 0.9, 1.1, 1.4)),
                'a': rnd.randint(34, 118),
                'ph': rnd.random() * math.tau,
                'sp': 0.5 + rnd.random() * 1.4,
            })
        return stars

    # ---------------------------------------------------------------- 对外状态
    def set_state(self, state: str):
        if state == 'processing':
            self._state = 'processing'
            self._progress = 0.0
            self._born_t = 1.0
            self._pending_done = False
        elif state == 'done':
            self._state = 'done'
            self._pending_done = True
            if not self._feed_alive():
                self._finish()
        elif state == 'drag':
            self._state = 'drag'
            self._born_t = 0.16
        else:
            self._state = 'idle'
            self._born_t = 0.0
            self._feed = []
            self._sparks = []
            self._pending_done = False
        self.update()

    def set_progress(self, ratio: float):
        self._progress = max(0.0, min(1.0, float(ratio)))
        self.update()

    def start_feeding(self, names):
        '''开始播放「文件从底部升起 → 绕转 → 缩小 → 被吸入」。'''
        names = list(names or [])
        if not names:
            return None
        self._state = 'processing'
        self._born_t = 1.0
        self._pending_done = False
        self._sparks = []
        rnd = random.Random(int(self._elapsed * 1000) & 0xFFFF)
        shown = names[:self.MAX_FLY]
        total = len(shown)
        self._feed = []
        for i, name in enumerate(shown):
            # 起飞点在画面底边，横向均匀散开（带一点随机抖动，避免排队感）
            if total > 1:
                sx = -0.80 + 1.60 * (i / float(total - 1)) + rnd.uniform(-0.06, 0.06)
            else:
                sx = rnd.uniform(-0.25, 0.25)
            # 入盘角度落在下半圈，接着往内旋
            ang0 = math.radians(90 + rnd.uniform(-52, 52))
            self._feed.append({
                'name': name,
                'sx': sx,
                'a0': ang0,
                'r0': 1.02 + rnd.uniform(0.0, 0.30),
                'turns': rnd.choice((1.15, 1.35, 1.6)) * rnd.choice((1, -1)),
                'bend': rnd.uniform(-0.05, 0.05),
                'delay': i * self.FLY_STAGGER / 1000.0,
                'dur': self.FLY_MS / 1000.0,
                'size': 24.0 + rnd.uniform(0, 12),
                'tilt': rnd.uniform(-14, 14),
            })
        self._feed_start = self._elapsed
        self.update()

    def _feed_alive(self):
        return any(self._feed_t(i) < 1.0 for i in range(len(self._feed)))

    def _feed_all_gone(self):
        return all(self._feed_t(i) >= 1.0 for i in range(len(self._feed)))

    def _feed_t(self, i):
        f = self._feed[i]
        return (self._elapsed - self._feed_start - f['delay']) / f['dur']

    def _finish(self):
        self._state = 'done'
        self._pulse = 1.0
        self._born_t = 1.0
        self._pending_done = False
        self._feed = []
        self._spawn_sparks(26)

    def _spawn_sparks(self, count):
        rnd = random.Random(int(self._elapsed * 977) & 0xFFFF)
        self._sparks = []
        for _ in range(count):
            ang = rnd.uniform(0, math.tau)
            self._sparks.append({
                'ang': ang,
                'v': rnd.uniform(0.35, 1.15),
                't': 0.0,
                'life': rnd.uniform(0.35, 0.7),
                'size': rnd.uniform(1.2, 2.6),
            })

    # ---------------------------------------------------------------- 绘制
    def paintEvent(self, event):
        w = max(1, self.width())
        h = max(1, self.height())
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        p.setRenderHint(QPainter.SmoothPixmapTransform, True)

        cx = w * 0.5
        cy = h * 0.44
        base_r = min(w * 0.26, h * 0.40)

        self._paint_panel(p, w, h)
        born = self._born
        if born > 0.02:
            self._paint_stars(p, w, h, born)
            self._paint_halo(p, cx, cy, base_r, born)
            self._paint_disk(p, cx, cy, base_r, born)
            self._paint_core(p, cx, cy, base_r, born)
            self._paint_lens_arcs(p, cx, cy, base_r, born)
        else:
            self._paint_drop_target(p, cx, cy, w, h)
        self._paint_flying(p, cx, cy, base_r, w, h)
        if born > 0.4:
            self._paint_sparks(p, cx, cy, base_r)
        p.end()

    def _paint_panel(self, p: QPainter, w: int, h: int):
        g = QRadialGradient(w * 0.5, h * 0.48, max(w, h) * 0.75)
        g.setColorAt(0.0, _SPACE_IN)
        g.setColorAt(0.55, _SPACE_MID)
        g.setColorAt(1.0, _CORE_DARK)
        p.fillRect(self.rect(), g)

    def _paint_drop_target(self, p: QPainter, cx: float, cy: float, w: int, h: int):
        '''黑洞没出现时：一组很淡的同心虚线落点，像普通的拖放面板。'''
        r = min(w * 0.135, h * 0.23)
        p.setBrush(Qt.NoBrush)
        pen = QPen(QColor(96, 126, 164, 78), 1.3, Qt.DashLine)
        pen.setDashPattern([5, 6])
        p.setPen(pen)
        p.drawEllipse(QPointF(cx, cy), r, r)
        p.setPen(QPen(QColor(96, 126, 164, 30), 1.0, Qt.DashLine))
        p.drawEllipse(QPointF(cx, cy), r * 0.62, r * 0.62)
        # 中心：一个几乎看不见的核，暗示"这里会碎掉"
        g = QRadialGradient(cx, cy, r * 0.30)
        g.setColorAt(0.0, QColor(120, 158, 210, 46))
        g.setColorAt(1.0, QColor(120, 158, 210, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(g)
        p.drawEllipse(QPointF(cx, cy), r * 0.30, r * 0.30)

    def _paint_stars(self, p: QPainter, w: int, h: int, born: float):
        p.setRenderHint(QPainter.Antialiasing, False)
        for s in self._stars:
            tw = 0.55 + 0.45 * math.sin(self._phase * s['sp'] + s['ph'])
            a = int(s['a'] * tw * born)
            if a <= 4:
                continue
            p.setPen(QPen(QColor(_STAR.red(), _STAR.green(), _STAR.blue(), a), s['r']))
            p.drawPoint(QPointF(s['rx'] * w, s['ry'] * h))
        p.setRenderHint(QPainter.Antialiasing, True)

    def _paint_halo(self, p: QPainter, cx: float, cy: float, base_r: float, born: float):
        halo_r = base_r * 2.0
        g = QRadialGradient(cx, cy, halo_r)
        inner_a = int((14 + 30 * self._pulse) * born)
        g.setColorAt(0.0, QColor(120, 175, 255, 0))
        g.setColorAt(0.40, QColor(96, 150, 240, int(inner_a * 0.45)))
        g.setColorAt(0.62, QColor(78, 128, 220, inner_a))
        g.setColorAt(1.0, QColor(30, 52, 96, 0))
        p.setBrush(g)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), halo_r, halo_r)

    def _paint_disk(self, p: QPainter, cx: float, cy: float, base_r: float, born: float):
        '''倾斜吸积盘：整体在转，锥形渐变让亮部沿环流动。'''
        p.save()
        p.translate(cx, cy)
        p.rotate(-11.0)          # 稍微倾斜，让环看起来是斜着绕，不是平铺一张饼
        p.scale(1.0, 0.30)

        # 外圈柔光
        outer = base_r * 1.55
        g_soft = QRadialGradient(0, 0, outer)
        g_soft.setColorAt(0.0, QColor(120, 172, 255, 0))
        g_soft.setColorAt(0.50, QColor(104, 156, 244, int(10 * born)))
        g_soft.setColorAt(0.72, QColor(128, 178, 255, int(22 * born)))
        g_soft.setColorAt(0.90, QColor(70, 118, 200, int(8 * born)))
        g_soft.setColorAt(1.0, QColor(20, 36, 70, 0))
        p.setBrush(g_soft)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(0, 0), outer, outer)

        # 主吸积环：整圈旋转，环上有一处更亮的「热斑」
        r_out = base_r * 1.34
        r_in = base_r * 0.56
        path = QPainterPath()
        path.addEllipse(QRectF(-r_out, -r_out, r_out * 2, r_out * 2))
        hole = QPainterPath()
        hole.addEllipse(QRectF(-r_in, -r_in, r_in * 2, r_in * 2))
        ring = path.subtracted(hole)

        angle = math.degrees(self._phase * 110.0) % 360.0
        cg = QConicalGradient(0, 0, angle)
        cg.setColorAt(0.00, QColor(70, 112, 190, int(10 * born)))
        cg.setColorAt(0.08, QColor(96, 148, 232, int(40 * born)))
        cg.setColorAt(0.17, QColor(148, 196, 255, int(92 * born)))
        cg.setColorAt(0.24, QColor(192, 224, 255, int(126 * born)))
        cg.setColorAt(0.32, QColor(104, 158, 240, int(52 * born)))
        cg.setColorAt(0.55, QColor(64, 104, 180, int(18 * born)))
        cg.setColorAt(0.74, QColor(112, 164, 246, int(58 * born)))
        cg.setColorAt(0.87, QColor(74, 118, 198, int(22 * born)))
        cg.setColorAt(1.00, QColor(70, 112, 190, int(10 * born)))
        p.setBrush(cg)
        p.setPen(Qt.NoPen)
        p.drawPath(ring)

        # 薄亮内环
        thin_r = base_r * 1.02
        thin_path = QPainterPath()
        thin_path.addEllipse(QRectF(-thin_r, -thin_r, thin_r * 2, thin_r * 2))
        thin_hole = QPainterPath()
        thin_hole.addEllipse(QRectF(-thin_r * 0.965, -thin_r * 0.965,
                                    thin_r * 1.93, thin_r * 1.93))
        p.setBrush(QColor(186, 219, 255, int(26 * born)))
        p.drawPath(thin_path.subtracted(thin_hole))

        # 光子环
        pr = base_r * 0.60
        p.setPen(QPen(QColor(178, 214, 255, int((58 + 80 * self._pulse) * born)), 1.4))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QPointF(0, 0), pr, pr)

        # 两道外圈细环（跟着转的轨道感）
        for rr, aa in ((base_r * 1.00, 40), (base_r * 1.21, 26)):
            p.setPen(QPen(QColor(150, 190, 250, int(aa * born)), 1.0))
            p.drawEllipse(QPointF(0, 0), rr, rr)

        # 内缘暗影
        inner_shadow = QRadialGradient(0, 0, base_r * 0.62)
        inner_shadow.setColorAt(0.0, QColor(0, 0, 0, int(235 * born)))
        inner_shadow.setColorAt(0.78, QColor(0, 0, 0, int(200 * born)))
        inner_shadow.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setBrush(inner_shadow)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(0, 0), base_r * 0.62, base_r * 0.62)
        p.restore()

    def _paint_core(self, p: QPainter, cx: float, cy: float, base_r: float, born: float):
        r = base_r * 0.44 * (0.35 + 0.65 * born)
        p.setBrush(QColor(0, 0, 0, int(255 * min(1.0, born * 1.2))))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), r, r)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(132, 178, 240, int(54 * born)), 1.0))
        p.drawEllipse(QPointF(cx, cy), r, r)

        edge = QRadialGradient(cx, cy, r * 1.55)
        edge.setColorAt(0.0, QColor(0, 0, 0, 0))
        edge.setColorAt(0.62, QColor(0, 0, 0, 0))
        edge.setColorAt(0.74, QColor(150, 198, 255, int((30 + 130 * self._pulse) * born)))
        edge.setColorAt(0.86, QColor(88, 136, 216, int((14 + 60 * self._pulse) * born)))
        edge.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setBrush(edge)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), r * 1.55, r * 1.55)

    def _paint_lens_arcs(self, p: QPainter, cx: float, cy: float, base_r: float, born: float):
        a = int(48 * born)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(150, 196, 255, a), 1.2))
        r1 = base_r * 0.76
        p.drawArc(QRectF(cx - r1, cy - r1, r1 * 2, r1 * 2), 62 * 16, 56 * 16)
        p.drawArc(QRectF(cx - r1, cy - r1, r1 * 2, r1 * 2), 242 * 16, 56 * 16)
        p.setPen(QPen(QColor(120, 168, 240, int(a * 0.6)), 1.0))
        r2 = base_r * 1.00
        p.drawArc(QRectF(cx - r2, cy - r2, r2 * 2, r2 * 2), 70 * 16, 40 * 16)
        p.drawArc(QRectF(cx - r2, cy - r2, r2 * 2, r2 * 2), 250 * 16, 40 * 16)

    def _paint_flying(self, p: QPainter, cx: float, cy: float, base_r: float,
                      w: float = 0.0, h: float = 0.0):
        '''待删文件：先从画面底边升起，再绕着黑洞转、越转越小，最后被吸进视界。'''
        if not self._feed:
            return None
        core_r = base_r * 0.44
        lift_end = 0.26          # 前 26% 是「从底部升起」
        for i in range(len(self._feed)):
            f = self._feed[i]
            t = self._feed_t(i)
            if t < 0 or t >= 1:
                continue
            if t < lift_end:
                # ---- 起飞段：底边 → 吸积盘外缘，走一条轻微弧线
                k = t / lift_end
                k = k * k * (3.0 - 2.0 * k)
                sx = cx + f['sx'] * w * 0.5
                sy = h * 1.02
                ex = cx + math.cos(f['a0']) * f['r0'] * base_r
                ey = cy + math.sin(f['a0']) * f['r0'] * base_r * 0.34
                mx = (sx + ex) * 0.5 + f['bend'] * w
                my = (sy + ey) * 0.5 + base_r * 0.25
                x = (1 - k) ** 2 * sx + 2 * (1 - k) * k * mx + k * k * ex
                y = (1 - k) ** 2 * sy + 2 * (1 - k) * k * my + k * k * ey
                alpha = int(255 * min(1.0, k / 0.45))
                self._paint_file_icon(p, x, y, f['size'], f['tilt'], alpha)
                continue
            # ---- 绕转段：螺旋收缩
            u = (t - lift_end) / (1.0 - lift_end)
            ease = u * u * (3.0 - 2.0 * u)
            r = f['r0'] * base_r * (1.0 - ease) + core_r * 0.90 * ease
            ang = f['a0'] + f['turns'] * math.tau * ease
            x = cx + math.cos(ang) * r
            y = cy + math.sin(ang) * r * 0.34
            # 越靠近视界越小，最后 20% 淡出
            shrink = max(0.0, 1.0 - ease * 0.94)
            alpha = 255.0
            if u > 0.78:
                alpha = max(0.0, 1.0 - (u - 0.78) / 0.22) * 255.0
            size = f['size'] * shrink
            if size < 1.2 or alpha <= 3:
                continue
            self._paint_file_icon(p, x, y, size, f['tilt'] + math.degrees(ang) * 0.14,
                                  int(alpha))

    @staticmethod
    def _paint_file_icon(p: QPainter, x: float, y: float, size: float, tilt: float, alpha: int):
        '''一个很小的「文件」图标：圆角纸片 + 折角，颜色偏冷白。'''
        p.save()
        p.translate(x, y)
        p.rotate(tilt)
        w = size
        h = size * 1.26
        rect = QRectF(-w / 2, -h / 2, w, h)
        p.setPen(QPen(QColor(168, 200, 240, min(210, alpha)), max(0.6, size * 0.055)))
        p.setBrush(QColor(18, 26, 38, min(215, alpha)))
        p.drawRoundedRect(rect, size * 0.14, size * 0.14)
        # 折角
        fold = size * 0.34
        path = QPainterPath()
        path.moveTo(rect.right() - fold, rect.top())
        path.lineTo(rect.right(), rect.top() + fold)
        path.lineTo(rect.right() - fold, rect.top() + fold)
        path.closeSubpath()
        p.setBrush(QColor(150, 190, 240, min(170, alpha)))
        p.setPen(Qt.NoPen)
        p.drawPath(path)
        # 两条内容线
        p.setPen(QPen(QColor(140, 176, 216, min(120, alpha)), max(0.5, size * 0.05)))
        p.drawLine(QPointF(rect.left() + w * 0.2, rect.center().y()),
                   QPointF(rect.right() - w * 0.2, rect.center().y()))
        p.drawLine(QPointF(rect.left() + w * 0.2, rect.center().y() + h * 0.22),
                   QPointF(rect.right() - w * 0.35, rect.center().y() + h * 0.22))
        p.restore()

    def _paint_sparks(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''粉碎：核心炸出一圈短命火星。'''
        p.setPen(Qt.NoPen)
        for sp in self._sparks:
            k = sp['t'] / sp['life']
            # 从视界边缘往外抛，越飞越远、越淡
            r = base_r * (0.44 + sp['v'] * k * 1.55)
            x = cx + math.cos(sp['ang']) * r
            y = cy + math.sin(sp['ang']) * r * 0.36
            a = int(225 * (1.0 - k))
            if a <= 5:
                continue
            p.setBrush(QColor(196, 224, 255, a))
            z = sp['size'] * (1.0 - 0.45 * k)
            p.drawEllipse(QPointF(x, y), z, z)


class BlackHoleDrop(QWidget):
    '''黑洞拖放区：画布 + 居中提示文字，接收文件/文件夹/快捷方式拖入。'''

    pathsDropped = Signal(list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('BlackHoleDrop')
        self.setAcceptDrops(True)
        self.setMinimumHeight(300)
        self._canvas = BlackHoleView(self)
        self._title = QLabel('拖到这里，准备粉碎', self)
        self._title.setAlignment(Qt.AlignCenter)
        self._title.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self._title.setStyleSheet(
            'color:#dfe9f6; font-size:17px; font-weight:600; background:transparent;')
        self._sub = QLabel('文件、整个文件夹、快捷方式都行；可一次拖多个', self)
        self._sub.setAlignment(Qt.AlignCenter)
        self._sub.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self._sub.setStyleSheet('color:#7d8ea6; font-size:12px; background:transparent;')

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._canvas.setGeometry(0, 0, self.width(), self.height())
        self._layout_text()

    def _layout_text(self):
        cx = self.width() // 2
        ty = int(self.height() * 0.845)
        tw = max(240, int(self.width() * 0.82))
        self._title.setGeometry(cx - tw // 2, ty, tw, 26)
        self._sub.setGeometry(cx - tw // 2, ty + 27, tw, 20)

    # ---------------------------------------------------------------- 拖放
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            self._canvas.set_state('drag')
            self._title.setText('松手，交给黑洞处理')
            event.acceptProposedAction()
            return None
        event.ignore()

    def dragLeaveEvent(self, event):
        self._canvas.set_state('idle')
        self._title.setText('拖到这里，准备粉碎')

    def dropEvent(self, event):
        self._canvas.set_state('idle')
        self._title.setText('拖到这里，准备粉碎')
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.pathsDropped.emit(paths)
            event.acceptProposedAction()
            return None
        event.ignore()

    # ---------------------------------------------------------------- 对外
    def set_state(self, state: str):
        self._canvas.set_state(state)
        # 播放吞食动画时把提示文字收起来，别挡住从底部升起的文件
        busy = state in ('processing', 'done')
        self._title.setVisible(not busy)
        self._sub.setVisible(not busy)
        if state == 'processing':
            self._title.setText('黑洞正在吞食…')
        elif state == 'done':
            self._title.setText('已粉碎')
        elif state == 'drag':
            self._title.setText('松手，交给黑洞处理')
        else:
            self._title.setText('拖到这里，准备粉碎')

    def set_progress(self, ratio: float):
        self._canvas.set_progress(ratio)

    def start_feeding(self, names):
        '''开始「文件被吸入」的动画。'''
        self._title.setVisible(False)
        self._sub.setVisible(False)
        self._canvas.start_feeding(names)
