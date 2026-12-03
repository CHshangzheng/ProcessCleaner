# -*- coding: utf-8 -*-
'''blackhole.py — 文件删除页的深空黑洞视觉组件（Pavise 风：纯黑底、中心发光体、环绕轨道）。

设计口径：
- 冷色低亮度，不做纯白爆闪，长时间看屏幕不刺眼；
- 20fps 左右自转，星点 + 吸积盘 + 光子环 + 引力透镜弧四层，
  视觉主体是“黑洞把文件吸走”，与文件删除语义一致；
- 纯 QPainter 自绘，不引入 OpenGL / 第三方依赖，Win7 可用；
- 只在控件可见时跑定时器，隐藏即停，避免后台白烧 CPU。
'''
import math
import random

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QConicalGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

# 柔和冷色主调（刻意压低饱和度与最高亮度，避免刺眼）
_CORE_DARK = QColor(3, 5, 9)
_SPACE_IN = QColor(15, 21, 33)
_SPACE_MID = QColor(7, 11, 18)
_ACCENT = QColor(110, 168, 255)
_ACCENT_SOFT = QColor(150, 198, 255)


class BlackHoleView(QWidget):
    '''黑洞画布：自转 + 状态增强 + 吸入粒子。'''

    FRAME_MS = 45          # ≈22fps，纯 CPU 绘制下足够顺滑且不抢资源
    STAR_COUNT = 90
    ACC_COUNT = 24

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_OpaquePaintEvent, True)
        self.setMinimumHeight(230)
        self._phase = 0.0
        self._speed = 0.011
        self._boost = 0.0          # 0..1，拖入/处理时整体提亮
        self._boost_target = 0.0
        self._pulse = 0.0          # 完成时的一次白光衰减
        self._state = 'idle'
        self._progress = 0.0
        self._stars = self._build_stars()
        self._particles = self._build_particles()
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
        self._phase += self._speed * (1.0 + 1.8 * self._boost)
        if self._phase > 1e6:
            self._phase = 0.0
        self._boost += (self._boost_target - self._boost) * 0.16
        self._pulse *= 0.93
        if self._pulse < 0.01:
            self._pulse = 0.0
        self.update()

    # ---------------------------------------------------------------- 状态接口
    def set_state(self, state: str):
        self._state = state
        if state == 'drag':
            self._boost_target = 1.0
        elif state == 'processing':
            self._boost_target = 0.75
        elif state == 'done':
            self._boost_target = 0.25
            self._pulse = 1.0
        else:
            self._boost_target = 0.0
        self.update()

    def set_progress(self, ratio: float):
        self._progress = max(0.0, min(1.0, float(ratio)))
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
                'a': rnd.randint(38, 130),
                'ph': rnd.random() * math.tau,
                'sp': 0.5 + rnd.random() * 1.4,
            })
        return stars

    @staticmethod
    def _build_particles():
        rnd = random.Random(77)
        ps = []
        for _ in range(BlackHoleView.ACC_COUNT):
            ps.append({
                'ang': rnd.random() * math.tau,
                'rad': 0.55 + rnd.random() * 0.55,
                'sp': 0.45 + rnd.random() * 1.5,
                'size': 0.9 + rnd.random() * 1.8,
            })
        return ps

    # ---------------------------------------------------------------- 绘制
    def paintEvent(self, event):
        w = max(1, self.width())
        h = max(1, self.height())
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        p.setRenderHint(QPainter.SmoothPixmapTransform, True)

        cx = w * 0.5
        cy = h * 0.46
        base_r = min(w * 0.30, h * 0.50)

        self._paint_space(p, w, h)
        self._paint_stars(p, w, h)
        self._paint_halo(p, cx, cy, base_r)
        self._paint_disk(p, cx, cy, base_r)
        self._paint_core(p, cx, cy, base_r)
        self._paint_lens_arcs(p, cx, cy, base_r)
        self._paint_particles(p, cx, cy, base_r)
        self._paint_progress(p, cx, cy, base_r)
        p.end()

    def _paint_space(self, p: QPainter, w: int, h: int):
        g = QRadialGradient(w * 0.5, h * 0.52, max(w, h) * 0.78)
        g.setColorAt(0.0, _SPACE_IN)
        g.setColorAt(0.52, _SPACE_MID)
        g.setColorAt(1.0, _CORE_DARK)
        p.fillRect(self.rect(), g)

    def _paint_stars(self, p: QPainter, w: int, h: int):
        p.setRenderHint(QPainter.Antialiasing, False)
        for s in self._stars:
            tw = 0.55 + 0.45 * math.sin(self._phase * s['sp'] + s['ph'])
            a = int(s['a'] * tw)
            if a <= 4:
                continue
            p.setPen(QPen(QColor(190, 214, 245, a), s['r']))
            p.drawPoint(QPointF(s['rx'] * w, s['ry'] * h))
        p.setRenderHint(QPainter.Antialiasing, True)

    def _paint_halo(self, p: QPainter, cx: float, cy: float, base_r: float):
        halo_r = base_r * 2.05
        g = QRadialGradient(cx, cy, halo_r)
        inner_a = int(16 + 26 * self._boost + 40 * self._pulse)
        g.setColorAt(0.0, QColor(120, 175, 255, 0))
        g.setColorAt(0.42, QColor(96, 150, 240, int(inner_a * 0.45)))
        g.setColorAt(0.62, QColor(78, 128, 220, inner_a))
        g.setColorAt(1.0, QColor(30, 52, 96, 0))
        p.setBrush(g)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), halo_r, halo_r)

    def _paint_disk(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''倾斜吸积盘：压扁坐标系里画椭圆环 + 锥形渐变，旋转形成流动。'''
        p.save()
        p.translate(cx, cy)
        p.scale(1.0, 0.255)

        # 外圈柔光
        outer = base_r * 1.42
        g_soft = QRadialGradient(0, 0, outer)
        g_soft.setColorAt(0.0, QColor(120, 172, 255, 0))
        g_soft.setColorAt(0.52, QColor(104, 156, 244, int(12 + 18 * self._boost)))
        g_soft.setColorAt(0.70, QColor(128, 178, 255, int(26 + 34 * self._boost)))
        g_soft.setColorAt(0.88, QColor(70, 118, 200, int(10 + 16 * self._boost)))
        g_soft.setColorAt(1.0, QColor(20, 36, 70, 0))
        p.setBrush(g_soft)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(0, 0), outer, outer)

        # 主吸积环（锥形渐变 → 一侧更亮的旋涡）
        r_out = base_r * 1.26
        r_in = base_r * 0.58
        path = QPainterPath()
        path.addEllipse(QRectF(-r_out, -r_out, r_out * 2, r_out * 2))
        hole = QPainterPath()
        hole.addEllipse(QRectF(-r_in, -r_in, r_in * 2, r_in * 2))
        ring = path.subtracted(hole)

        angle = math.degrees(self._phase * 26.0) % 360.0
        cg = QConicalGradient(0, 0, angle)
        lift = self._boost
        cg.setColorAt(0.00, QColor(70, 112, 190, 9))
        cg.setColorAt(0.10, QColor(96, 148, 232, int(32 + 32 * lift)))
        cg.setColorAt(0.20, QColor(148, 196, 255, int(76 + 58 * lift)))
        cg.setColorAt(0.27, _ACCENT_SOFT.lighter(108) if self._pulse > 0.3 else QColor(176, 214, 255, int(92 + 62 * lift)))
        cg.setColorAt(0.38, QColor(104, 158, 240, int(44 + 36 * lift)))
        cg.setColorAt(0.55, QColor(64, 104, 180, int(16 + 20 * lift)))
        cg.setColorAt(0.72, QColor(112, 164, 246, int(48 + 38 * lift)))
        cg.setColorAt(0.86, QColor(74, 118, 198, int(20 + 22 * lift)))
        cg.setColorAt(1.00, QColor(70, 112, 190, 9))
        p.setBrush(cg)
        p.setPen(Qt.NoPen)
        p.drawPath(ring)

        # 薄亮内环：给盘面一点“厚度”，细而克制
        thin_r = base_r * 1.04
        thin_path = QPainterPath()
        thin_path.addEllipse(QRectF(-thin_r, -thin_r, thin_r * 2, thin_r * 2))
        thin_hole = QPainterPath()
        thin_hole.addEllipse(QRectF(-thin_r * 0.965, -thin_r * 0.965,
                                    thin_r * 1.93, thin_r * 1.93))
        p.setBrush(QColor(186, 219, 255, int(30 + 46 * lift)))
        p.drawPath(thin_path.subtracted(thin_hole))

        # 光子环：细亮椭圆，靠内侧
        pr = base_r * 0.63
        photon_a = int(64 + 70 * lift + 90 * self._pulse)
        p.setPen(QPen(QColor(178, 214, 255, min(200, photon_a)), 1.5))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QPointF(0, 0), pr, pr)

        # 两道更外圈的细锐环线：给盘面加“轨道”层次，压低亮度只做轮廓
        for rr, aa in ((base_r * 0.99, 46), (base_r * 1.19, 30)):
            p.setPen(QPen(QColor(150, 190, 250, int(aa + 22 * lift)), 1.0))
            p.drawEllipse(QPointF(0, 0), rr, rr)

        # 内缘暗影，托出黑洞轮廓
        inner_shadow = QRadialGradient(0, 0, base_r * 0.62)
        inner_shadow.setColorAt(0.0, QColor(0, 0, 0, 235))
        inner_shadow.setColorAt(0.78, QColor(0, 0, 0, 200))
        inner_shadow.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setBrush(inner_shadow)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(0, 0), base_r * 0.62, base_r * 0.62)
        p.restore()

    def _paint_core(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''黑洞本体：纯黑圆盘 + 极窄边缘冷光，不做白色高亮。'''
        r = base_r * 0.46
        p.setBrush(QColor(0, 0, 0, 255))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), r, r)

        # 视界边缘一圈极细冷光：让黑球边界收得干净，而不是糊进盘里
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(132, 178, 240, int(58 + 40 * self._boost)), 1.0))
        p.drawEllipse(QPointF(cx, cy), r, r)

        edge = QRadialGradient(cx, cy, r * 1.55)
        edge.setColorAt(0.0, QColor(0, 0, 0, 0))
        edge.setColorAt(0.62, QColor(0, 0, 0, 0))
        edge.setColorAt(0.74, QColor(126, 176, 252, int(30 + 46 * self._boost)))
        edge.setColorAt(0.86, QColor(88, 136, 216, int(14 + 20 * self._boost)))
        edge.setColorAt(1.0, QColor(0, 0, 0, 0))
        p.setBrush(edge)
        p.drawEllipse(QPointF(cx, cy), r * 1.55, r * 1.55)

    def _paint_lens_arcs(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''引力透镜：黑洞上下各一道细弧，制造“光被弯折”的立体感。'''
        a = int(52 + 40 * self._boost)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(150, 196, 255, a), 1.2))
        r1 = base_r * 0.78
        p.drawArc(QRectF(cx - r1, cy - r1, r1 * 2, r1 * 2), 62 * 16, 56 * 16)
        p.drawArc(QRectF(cx - r1, cy - r1, r1 * 2, r1 * 2), 242 * 16, 56 * 16)
        p.setPen(QPen(QColor(120, 168, 240, int(a * 0.6)), 1.0))
        r2 = base_r * 1.02
        p.drawArc(QRectF(cx - r2, cy - r2, r2 * 2, r2 * 2), 70 * 16, 40 * 16)
        p.drawArc(QRectF(cx - r2, cy - r2, r2 * 2, r2 * 2), 250 * 16, 40 * 16)

    def _paint_particles(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''吸入粒子：处理时沿螺旋向内，越靠近中心越淡，直观表达“被吞掉”。'''
        if self._boost < 0.05 and self._state == 'idle':
            return
        p.setPen(Qt.NoPen)
        strength = max(self._boost, 0.25)
        for pt in self._particles:
            ang = pt['ang'] + self._phase * pt['sp'] * 0.8
            # 半径随相位向内收，循环
            t = ((self._phase * pt['sp'] * 0.20 + pt['rad']) % 1.0)
            rad = base_r * (1.55 - 1.05 * t)
            if rad <= base_r * 0.52:
                continue
            x = cx + math.cos(ang) * rad
            y = cy + math.sin(ang) * rad * 0.30
            alpha = int((1.0 - t) * 110 * strength)
            if alpha <= 4:
                continue
            p.setBrush(QColor(168, 206, 255, alpha))
            size = pt['size']
            p.drawEllipse(QPointF(x, y), size, size)

    def _paint_progress(self, p: QPainter, cx: float, cy: float, base_r: float):
        '''处理中在黑洞核心上叠一圈细进度弧 + 百分比，只在真的在跑时出现。'''
        if self._state != 'processing':
            return None
        ring_r = base_r * 0.33
        box = QRectF(cx - ring_r, cy - ring_r, ring_r * 2, ring_r * 2)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(104, 142, 196, 40), 2.0))
        p.drawArc(box, 90 * 16, -360 * 16)
        if self._progress > 0.001:
            p.setPen(QPen(QColor(146, 192, 248, 132), 2.0))
            p.drawArc(box, 90 * 16, int(-360 * 16 * self._progress))
        font = p.font()
        font.setBold(True)
        font.setPointSizeF(max(9.0, min(19.0, base_r * 0.072)))
        p.setFont(font)
        p.setPen(QColor(188, 208, 234, 176))
        p.drawText(box, Qt.AlignCenter, '{:.0f}%'.format(self._progress * 100.0))


class BlackHoleDrop(QWidget):
    '''黑洞拖放区：画布 + 居中提示文字，接收文件/文件夹/快捷方式拖入。'''

    pathsDropped = Signal(list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('BlackHoleDrop')
        self.setAcceptDrops(True)
        self.setMinimumHeight(260)
        self._canvas = BlackHoleView(self)
        # 中央提示叠在画布之上，保证中文清晰可读
        self._title = QLabel('拖到这里，让黑洞吞掉它们', self)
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
        # 提示文字固定在画布下方，避免压住吸积盘
        ty = int(self.height() * 0.855)
        tw = max(220, int(self.width() * 0.8))
        self._title.setGeometry(cx - tw // 2, ty, tw, 26)
        self._sub.setGeometry(cx - tw // 2, ty + 28, tw, 20)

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
        self._title.setText('拖到这里，让黑洞吞掉它们')

    def dropEvent(self, event):
        self._canvas.set_state('idle')
        self._title.setText('拖到这里，让黑洞吞掉它们')
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.pathsDropped.emit(paths)
            event.acceptProposedAction()
            return None
        event.ignore()

    # ---------------------------------------------------------------- 对外
    def set_state(self, state: str):
        self._canvas.set_state(state)
        if state == 'processing':
            self._title.setText('黑洞正在吞食…')
        elif state == 'done':
            self._title.setText('已清理完成')
        else:
            self._title.setText('拖到这里，让黑洞吞掉它们')

    def set_progress(self, ratio: float):
        self._canvas.set_progress(ratio)
