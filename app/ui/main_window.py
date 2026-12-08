# Source Generated with Decompyle++
# File: main_window.pyc (Python 3.10)

'''main_window.py — 后台进程处理器主界面（PySide6，面向新手）。

界面口径：
    - 可考虑关闭的排在前面，系统程序 / 正在使用的软件灰色沉底、不可勾选；
    - 每行给一句白话结论、说明和中文类型，不让用户自己猜；
    - 只结束用户勾选、且非受保护/非在用的进程，结束前二次确认；
    - “极限清理”放在后台线程执行，不卡住界面，结果内联显示；
    - 底部拖拽卡片：拖入程序/快捷方式，先停服务、结束进程、清自启项，再删除文件；
    - 不提供“一键全部结束”。
'''
import os
import time
import ctypes
import queue
import threading
import urllib.request
import psutil
from PySide6.QtCore import Qt, QObject, QThread, QTimer, Signal, QEvent, QPoint, QPointF, QSize, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QColor, QIcon, QPalette, QPixmap
from PySide6.QtWidgets import QCheckBox, QComboBox, QFileDialog, QFrame, QGraphicsDropShadowEffect, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QScrollArea, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
from .. import collector, droptarget, drivers, elevate, junk_cleaner, kernel, memory_cleaner, netguard, patrol, probalance, priorities, risk, service_audit, services, terminator, uninstaller
from .drop_cards import DropCard, dir_size, human_size
from .blackhole import BlackHoleDrop
(COL_CHECK, COL_PID, COL_NAME, COL_CATEGORY) = (0, 1, 2, 3)
(COL_CPU, COL_MEM, COL_VERDICT, COL_ADVICE, COL_PATH, COL_TAGS) = (4, 5, 6, 7, 8, 9)
COL_PRIORITY = 10
HEADERS = [
    '',
    '进程编号',
    '名称',
    '类型',
    '处理器占用',
    '内存占用',
    '结论',
    '说明',
    '路径',
    '标签',
    '优先级']
VIEW_HANDLABLE = '只看可以处理的'
VIEW_ALL = '全部进程（含系统/在用）'
FILTER_ALL = '全部'
(JC_CHECK, JC_NAME, JC_DESC, JC_SIZE, JC_LEVEL) = (0, 1, 2, 3, 4)
JC_HEADERS = [
    '',
    '项目',
    '说明',
    '可清理',
    '等级']
(UA_NAME, UA_VER, UA_PUB, UA_LOC, UA_SIZE) = (0, 1, 2, 3, 4)
UA_HEADERS = [
    '软件名称',
    '版本',
    '发布者',
    '安装目录',
    '占用']
_STATE_TEXT = {
    'succeeded': '成功',
    'unsupported': '系统不支持',
    'denied': '权限不足',
    'failed': '失败' }
APP_STYLE = '\nQMainWindow, QWidget{background:#f3f5f9;}\nQTableWidget{background:#ffffff; border:1px solid #e3e8ef; border-radius:10px;\n    gridline-color:#eef1f6; alternate-background-color:#fafbfd;}\nQTableWidget::item{padding:4px 6px;}\nQHeaderView::section{background:#eef2f7; color:#3d4a5c; padding:6px;\n    border:none; border-bottom:1px solid #e3e8ef; font-weight:600;}\nQLineEdit, QComboBox{background:#ffffff; border:1px solid #d6dde6; border-radius:8px;\n    padding:6px 10px; color:#1f2a37;}\nQLineEdit:focus, QComboBox:focus{border:1px solid #4f7cff;}\nQPushButton{background:#ffffff; color:#1f2a37; border:1px solid #d6dde6;\n    border-radius:8px; padding:7px 14px;}\nQPushButton:hover{background:#eef2f7;}\nQPushButton:disabled{color:#a0a8b5; background:#eceff3;}\nQPushButton#primary{background:#2f6bff; color:#ffffff; border:none; font-weight:600;}\nQPushButton#primary:hover{background:#2a5fe0;}\nQPushButton#danger{background:#e5484d; color:#ffffff; border:none; font-weight:600;}\nQPushButton#danger:hover{background:#d13438;}\nQScrollArea{border:none;}\n'

# 文件删除页：深空黑洞主题。整体压暗、低饱和，久看不刺眼。
FILE_PAGE_QSS = (
    'QWidget#FilePage{background:#05070b;}'
    'QWidget#FilePage QLabel{background:transparent; color:#8b9cb1;}'
    'QLabel#FileTitle{color:#e7eef9; font-size:19px; font-weight:700;}'
    'QLabel#FileSub{color:#63748a; font-size:11px;}'
    'QLabel#FileStats{color:#7f93ab; font-size:12px;}'
    'QLabel#FileSummary{color:#7d8fa5; font-size:12px;}'
    'QWidget#FilePage QPushButton#GhostBtn{'
    ' background:#0e1520; color:#b9c9dc; border:1px solid #1d2a3a;'
    ' border-radius:8px; padding:6px 14px; font-size:12px;}'
    'QWidget#FilePage QPushButton#GhostBtn:hover{'
    ' background:#16202e; border-color:#2b4056; color:#e2ecf9;}'
    'QWidget#FilePage QPushButton#GhostBtn:pressed{background:#0b1119;}'
    'QWidget#FilePage QPushButton#DangerBtn{'
    ' background:#7d2231; color:#ffd9e0; border:1px solid #a63346;'
    ' border-radius:8px; padding:7px 18px; font-weight:600; font-size:12px;}'
    'QWidget#FilePage QPushButton#DangerBtn:hover{'
    ' background:#942a3b; border-color:#c04256; color:#fff0f3;}'
    'QWidget#FilePage QPushButton#DangerBtn:disabled{'
    ' background:#1a1216; color:#6b4a52; border-color:#2c1c22;}'
    'QWidget#FilePage QScrollArea{background:transparent; border:none;}'
)

class _CleanWorker(QObject):
    '''在后台线程执行内存清理，避免阻塞界面主线程。'''
    progress = Signal(int, str, dict)
    done = Signal(dict)
    
    def __init__(self, skip_slow = False):
        super().__init__()
        self.skip_slow = skip_slow

    
    def run(self):
        report = memory_cleaner.cleanup(progress = (lambda i, label, step: self.progress.emit(i, label, step)), skip_slow = self.skip_slow)
        self.done.emit(report)



class _JunkScanWorker(QObject):
    '''后台扫描垃圾占用，逐个规则回报进度。'''
    progress = Signal(int, str)
    done = Signal(list)
    
    def run(self):
        results = []
        total = len(junk_cleaner.RULES)
        try:
            for i, rule in enumerate(junk_cleaner.RULES):
                self.progress.emit(i + 1, rule['name'])

                try:
                    results.append(junk_cleaner.scan_rule(rule))
                except Exception:
                    results.append({
                        'id': rule['id'],
                        'name': rule['name'],
                        'desc': rule['desc'],
                        'level': rule['level'],
                        'admin': rule['admin'],
                        'size': 0,
                        'items': 0,
                        'targets': [],
                        'need_admin': False })
        finally:
            # 不管中途出什么事都要回报一次，否则界面会永远停在「正在扫描」
            self.done.emit(results)
        return None



class _JunkCleanWorker(QObject):
    '''后台清理选中的垃圾项目。'''
    progress = Signal(int, str)
    item_done = Signal(dict)
    done = Signal(list)
    
    def __init__(self, rules):
        super().__init__()
        self.rules = rules

    
    def run(self):
        results = []
        for i, rule in enumerate(self.rules):
            self.progress.emit(i + 1, rule['name'])
            
            try:
                r = junk_cleaner.clean_rule(rule)
            except Exception as exc:
                r = {
                    'id': rule['id'],
                    'name': rule['name'],
                    'freed': 0,
                    'removed': 0,
                    'failed': 1,
                    'elapsed_ms': 0,
                    'ok': False,
                    'error': str(exc) }

            results.append(r)
            self.item_done.emit(r)
        self.done.emit(results)



class _DropExecWorker(QObject):
    '''后台逐项执行「结束进程并删除」，避免界面未响应。

    分两段跑：先只做删除（正常文件几毫秒到一秒），立刻把结果发出去让界面更新；
    再慢慢补残留清理（服务、自启、防火墙、计划任务等要跑 PowerShell，单项十几秒），
    每清完一项就回传一次，界面不用干等。
    '''
    progress = Signal(int, int, str, str)
    deleted = Signal(list)
    residual = Signal(dict)
    done = Signal(list)
    
    def __init__(self, paths, self_pid):
        super().__init__()
        self.paths = paths
        self.self_pid = self_pid

    
    def run(self):
        results = []
        total = len(self.paths)
        for i, p in enumerate(self.paths, 1):
            name = os.path.basename(str(p).rstrip('\\/')) or str(p)
            self.progress.emit(i, total, name, p)
            
            try:
                results.extend(droptarget.close_and_drop([
                    p], self.self_pid, do_residual=False))
                continue
            except Exception as exc:
                results.append({
                    'path': p,
                    'name': name,
                    'target': '',
                    'family': None,
                    'status': 'delete_failed',
                    'reason': f'''出错：{exc}''',
                    'procs': [],
                    'services': [],
                    'startups': [],
                    'startup_files': [],
                    'tasks': [],
                    'firewall': [],
                    'regs': [] })
                continue

        # 删除阶段先交卷：卡片状态、统计、黑洞完成动效都在这时更新
        self.deleted.emit(results)
        # 残留清理慢慢来，逐项回传
        for rec in results:
            if not rec.get('residual_pending'):
                continue
            try:
                droptarget.cleanup_residual(rec)
            except Exception as exc:
                rec['residual_error'] = str(exc)
            rec['residual_pending'] = False
            self.residual.emit(rec)
        self.done.emit(results)



class _PatrolScanWorker(QObject):
    '''后台跑一遍防护巡检（只读扫描，不改系统）。'''
    done = Signal(list)
    
    def run(self):
        findings = patrol.scan_all(os.getpid())
        self.done.emit(findings)



class _PatrolKillWorker(QObject):
    '''后台结束巡检里选中的进程，避免界面卡住。'''
    done = Signal(list)

    def __init__(self, findings, self_pid):
        super().__init__()
        self.findings = findings
        self.self_pid = self_pid


    def run(self):
        from types import SimpleNamespace
        results = []
        for f in self.findings:
            if f['kind'] != '进程' or f.get('pid') is None:
                continue
            info = SimpleNamespace(protected = False, pid = f['pid'], name = f['name'], exe = f.get('path', ''), cmdline = '', username = '')
            results.append(terminator.terminate_one(info, self.self_pid))
        self.done.emit(results)



class _AuditScanWorker(QObject):
    '''后台跑一遍服务提权审计（只读，读服务与 ACL）。'''
    done = Signal(list)

    def run(self):
        try:
            findings = service_audit.audit_services()
        except Exception:
            findings = []
        self.done.emit(findings)


class _NetGuardScanWorker(QObject):
    '''后台跑一遍静默下载/静默安装防护扫描（只读，不改系统）。'''
    done = Signal(list)

    def run(self):
        findings = netguard.scan_all(os.getpid())
        self.done.emit(findings)



class _NetGuardKillWorker(QObject):
    '''后台结束静默下载防护里选中的进程（带 pid 的项）。'''
    done = Signal(list)

    def __init__(self, findings, self_pid):
        super().__init__()
        self.findings = findings
        self.self_pid = self_pid

    def run(self):
        from types import SimpleNamespace
        results = []
        for f in self.findings:
            if f.get('pid') is None:
                continue
            info = SimpleNamespace(protected = False, pid = f['pid'], name = f['name'], exe = f.get('path', ''), cmdline = '', username = '')
            results.append(terminator.terminate_one(info, self.self_pid))
        self.done.emit(results)



class _DriverScanWorker(QObject):
    '''后台枚举当前已加载进内核的设备驱动（只读，不改系统）。'''
    done = Signal(list)
    
    def run(self):
        
        try:
            items = drivers.list_loaded_drivers()
        except Exception:
            items = []

        self.done.emit(items)



class _DriverRemoveWorker(QObject):
    '''后台处置选中驱动：停并删它的服务 + 关占用进程 + 删 .sys 文件（删不掉登记重启删）。'''
    progress = Signal(int, int, str)
    done = Signal(list)
    
    def __init__(self, rows, self_pid):
        super().__init__()
        self.rows = rows
        self.self_pid = self_pid

    
    def run(self):
        results = []
        total = len(self.rows)
        for i, d in enumerate(self.rows, 1):
            name = d.get('name') or ''
            self.progress.emit(i, total, name)
            entry = {
                'name': name,
                'service': '',
                'svc_msg': '',
                'file': '',
                'file_msg': '' }
            svc_name = d.get('service_name') or ''
            if svc_name and not services.is_protected_service(svc_name):
                (ok, msg) = services.delete_service(svc_name)
                entry['service'] = svc_name
                entry['svc_msg'] = msg
            path = d.get('path') or ''
            if path:
                
                try:
                    res = droptarget.close_and_drop([
                        path], self.self_pid)
                    r = res[0] if res else { }
                    st = r.get('status', '')
                    entry['file'] = st
                    entry['file_msg'] = r.get('reason', '')
                except Exception as exc:
                    entry['file'] = 'delete_failed'
                    entry['file_msg'] = f'''出错：{exc}'''

            else:
                entry['file'] = 'missing'
                entry['file_msg'] = '没有解析到驱动文件路径'
            results.append(entry)
        self.done.emit(results)


WM_DROPFILES = 563
WM_COPYDATA = 72
WM_COPYGLOBALDATA = 73
MSGFLT_ALLOW = 1

class _WinMSG(ctypes.Structure):
    _fields_ = [
        ('hwnd', ctypes.c_void_p),
        ('message', ctypes.c_uint),
        ('_pad', ctypes.c_uint),
        ('wParam', ctypes.c_void_p),
        ('lParam', ctypes.c_void_p),
        ('time', ctypes.c_uint),
        ('pt_x', ctypes.c_long),
        ('pt_y', ctypes.c_long)]

_apis = None

def _native_apis():
    global _apis
    if _apis is None:
        user32 = ctypes.WinDLL('user32.dll')
        shell32 = ctypes.WinDLL('shell32.dll')
        ole32 = ctypes.WinDLL('ole32.dll')
        user32.ChangeWindowMessageFilterEx.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.c_void_p]
        user32.ChangeWindowMessageFilterEx.restype = ctypes.c_bool
        shell32.DragAcceptFiles.argtypes = [
            ctypes.c_void_p,
            ctypes.c_bool]
        ole32.RevokeDragDrop.argtypes = [
            ctypes.c_void_p]
        ole32.RevokeDragDrop.restype = ctypes.c_long
        shell32.DragQueryFileW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_wchar_p,
            ctypes.c_uint]
        shell32.DragQueryFileW.restype = ctypes.c_uint
        shell32.DragFinish.argtypes = [
            ctypes.c_void_p]
        _apis = (user32, shell32, ole32)
    return _apis


def _read_hdrop(hdrop):
    '''从 WM_DROPFILES 的 HDROP 里把路径全读出来。'''
    (_, shell32, _) = _native_apis()
    count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
    paths = []
    for i in range(count):
        buf = ctypes.create_unicode_buffer(1024)
        if shell32.DragQueryFileW(hdrop, i, buf, 1024) and buf.value:
            paths.append(buf.value)
    shell32.DragFinish(hdrop)
    return paths


class _SizeWorker(object):
    '''后台体积估算：一个常驻守护线程 + 两个队列，全程不碰 Qt 对象。

    体积遍历在大目录上要数秒（实测 System32 约 4.4 秒），必须离开主线程；
    用纯 Python 线程而不是 QRunnable，可避开 Qt 对象在退出阶段的析构顺序问题。
    '''

    def __init__(self):
        self._jobs = queue.Queue()
        self._done = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name='size-worker', daemon=True)
        self._thread.start()

    def submit(self, path):
        self._jobs.put(path)

    def poll(self):
        '''主线程定时取回已完成的结果，返回 [(path, size), ...]。'''
        out = []
        while True:
            try:
                out.append(self._done.get_nowait())
            except queue.Empty:
                return out

    def _loop(self):
        while True:
            path = self._jobs.get()
            if path is None:
                return None
            try:
                size = dir_size(path)
            except Exception:
                size = 0
            self._done.put((path, size))


RAINBOW_CODE = 'NAICHA'

# 在线更新：从作者的 GitHub 仓库 release 目录拉最新 exe
UPDATE_URL = 'https://github.com/CHshangzheng/ProcessCleaner/releases/latest/download/ProcessCleaner.exe'
UPDATE_REPO_TEXT = 'https://github.com/CHshangzheng/ProcessCleaner'


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_update_url():
    """优先走 api.github.com 解析出存储域直链。

    部分网络（如本机）github.com 主域被拦截，但 api 域与
    release-assets.githubusercontent.com 存储域可达；
    解析失败时回退到 latest/download 常规链接。
    """
    import json
    import urllib.error
    ua = {'User-Agent': 'ProcessCleaner-Updater'}
    try:
        req = urllib.request.Request(
            'https://api.github.com/repos/CHshangzheng/ProcessCleaner/releases/latest',
            headers=dict(ua, Accept='application/vnd.github+json'))
        with urllib.request.urlopen(req, timeout=30) as r:
            rel = json.load(r)
        asset = None
        for a in rel.get('assets') or []:
            if a.get('name') == 'ProcessCleaner.exe':
                asset = a
                break
        if asset and asset.get('url'):
            req2 = urllib.request.Request(asset['url'], headers=dict(ua, Accept='application/octet-stream'))
            opener = urllib.request.build_opener(_NoRedirect())
            try:
                with opener.open(req2, timeout=30) as r2:
                    return r2.geturl()
            except urllib.error.HTTPError as e:
                loc = e.headers.get('Location') if e.code in (301, 302, 303, 307, 308) else None
                if loc:
                    return loc
    except Exception:
        pass
    return UPDATE_URL


class _Bouncer(QObject):
    """按钮悬浮回弹：鼠标滑上去时阴影轻轻浮起、带一点过冲，不改布局。

    用的是 OutBack 缓动，所以会有轻微“弹一下”的回弹感，
    但幅度只有 3px 左右，不会晃眼。
    """

    def __init__(self, btn, lift=3.0, blur=16.0, dur=180):
        super().__init__(btn)
        self.btn = btn
        self.lift = lift
        self.blur = blur
        eff = QGraphicsDropShadowEffect(btn)
        eff.setColor(QColor(24, 36, 56, 80))
        eff.setBlurRadius(0.0)
        eff.setOffset(0.0, 0.0)
        btn.setGraphicsEffect(eff)
        self.eff = eff
        self.a_blur = QPropertyAnimation(eff, b'blurRadius', self)
        self.a_blur.setDuration(dur)
        self.a_blur.setEasingCurve(QEasingCurve.OutBack)
        self.a_off = QPropertyAnimation(eff, b'offset', self)
        self.a_off.setDuration(dur)
        self.a_off.setEasingCurve(QEasingCurve.OutBack)
        btn.installEventFilter(self)

    def eventFilter(self, obj, ev):
        try:
            if ev.type() == QEvent.Enter:
                self._go(self.blur, self.lift)
            elif ev.type() == QEvent.Leave:
                self._go(0.0, 0.0)
        except Exception:
            pass
        return False

    def _go(self, blur, lift):
        try:
            self.a_blur.stop()
            self.a_off.stop()
            self.a_blur.setStartValue(float(self.eff.blurRadius()))
            self.a_blur.setEndValue(float(blur))
            self.a_off.setStartValue(self.eff.offset())
            self.a_off.setEndValue(QPointF(0.0, -float(lift)))
            self.a_blur.start()
            self.a_off.start()
        except Exception:
            pass


_DECO_CACHE = {}


def _char_pixmap(name, size=220):
    """读 app/assets 下的小角色图，带缓存。打包后从 _MEIPASS 找。"""
    pm = _DECO_CACHE.get(name)
    if pm is not None:
        return pm
    try:
        import sys as _sys
        if getattr(_sys, 'frozen', False):
            p = os.path.join(_sys._MEIPASS, 'app', 'assets', name)
        else:
            p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             'assets', name)
        if not os.path.isfile(p):
            return None
        raw = QPixmap(p)
        if raw.isNull():
            return None
        pm = raw.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        _DECO_CACHE[name] = pm
        return pm
    except Exception:
        return None


class _DecoLayer(QWidget):
    """铺在页面上的透明装饰层：右下角（或左下角）摆一个小角色，跟着页面尺寸走。"""

    def __init__(self, parent, items, box=104, margin=16, alpha=1.0):
        super(_DecoLayer, self).__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setStyleSheet('background:transparent;')
        self._box = int(box)
        self._margin = int(margin)
        self.labels = []
        for pm, side in items:
            lab = QLabel(self)
            lab.setPixmap(pm)
            lab.setScaledContents(True)
            lab.setAttribute(Qt.WA_TransparentForMouseEvents, True)
            lab.setStyleSheet('background:transparent;')
            lab.setProperty('deco_side', side)
            lab.setToolTip('')
            try:
                lab.setWindowOpacity(alpha)
            except Exception:
                pass
            lab.show()
            self.labels.append(lab)
        self.resize(parent.size())
        self._layout_labels()

    def _layout_labels(self):
        s = self._box
        for lab in self.labels:
            try:
                lab.setFixedSize(s, s)
                if lab.property('deco_side') == 'left':
                    lab.move(self._margin, self.height() - s - self._margin)
                else:
                    lab.move(self.width() - s - self._margin,
                             self.height() - s - self._margin)
                lab.raise_()
            except Exception:
                pass

    def resizeEvent(self, e):
        super(_DecoLayer, self).resizeEvent(e)
        self._layout_labels()


class _PageShell(QWidget):
    """页签外壳：切页时内层页面从下往上「顶」出来，带回弹。

    动的是内层位置，不碰 QTabWidget 自己的布局，所以不会互相打架。
    """

    def __init__(self, inner, parent=None):
        super(_PageShell, self).__init__(parent)
        self.inner = inner
        inner.setParent(self)
        self._anim_pos = None

    def resizeEvent(self, e):
        super(_PageShell, self).resizeEvent(e)
        try:
            self.inner.setGeometry(0, 0, self.width(), self.height())
        except Exception:
            pass

    def play_enter(self):
        """从底部上滑 + 轻微过冲。"""
        try:
            h = max(self.height(), 120)
            start_y = int(h * 0.05) + 16
            a = QPropertyAnimation(self.inner, b'pos', self)
            a.setDuration(300)
            a.setStartValue(QPoint(0, start_y))
            a.setEndValue(QPoint(0, 0))
            a.setEasingCurve(QEasingCurve.OutBack)
            self.inner.move(0, start_y)
            a.start()
            self._anim_pos = a
        except Exception:
            try:
                self.inner.setGeometry(0, 0, self.width(), self.height())
            except Exception:
                pass


class _UpdateWorker(QThread):
    """后台下载最新 exe，校验后回传结果，不卡界面。"""
    done = Signal(dict)

    def run(self):
        import hashlib
        import json
        import sys as _sys
        import tempfile
        import urllib.request
        try:
            # 先只取版本元信息，几十字节；大小一致就不下载 46MB
            try:
                api = 'https://api.github.com/repos/CHshangzheng/ProcessCleaner/releases/latest'
                req0 = urllib.request.Request(api, headers={
                    'User-Agent': 'ProcessCleaner-Updater',
                    'Accept': 'application/vnd.github+json'})
                with urllib.request.urlopen(req0, timeout=25) as r0:
                    rel = json.load(r0)
                asset = None
                for a in rel.get('assets') or []:
                    if a.get('name') == 'ProcessCleaner.exe':
                        asset = a
                        break
                if asset is not None:
                    try:
                        local_size = os.path.getsize(_sys.executable)
                    except Exception:
                        local_size = 0
                    if local_size and int(asset.get('size') or 0) == local_size:
                        self.done.emit({'ok': True, 'same': True,
                                        'msg': '已经是最新版（文件大小一致），不用下载 46MB。'})
                        return
            except Exception:
                pass

            url = _resolve_update_url()
            req = urllib.request.Request(url, headers={'User-Agent': 'ProcessCleaner-Updater'})
            tmp = os.path.join(tempfile.gettempdir(), 'ProcessCleaner.update.exe')
            with urllib.request.urlopen(req, timeout=180) as r:
                with open(tmp, 'wb') as f:
                    while True:
                        chunk = r.read(262144)
                        if not chunk:
                            break
                        f.write(chunk)
            size = os.path.getsize(tmp)
            if size < 20 * 1024 * 1024:
                self.done.emit({'ok': False, 'msg': '下载到的文件只有 %d 字节，不是完整程序，已放弃。' % size})
                return
            with open(tmp, 'rb') as f:
                if f.read(2) != b'MZ':
                    self.done.emit({'ok': False, 'msg': '下载内容不是有效的 Windows 程序（可能网络被劫持），已放弃。'})
                    return
            h = hashlib.sha256()
            with open(tmp, 'rb') as f:
                while True:
                    chunk = f.read(1048576)
                    if not chunk:
                        break
                    h.update(chunk)
            cur_hash = ''
            try:
                hc = hashlib.sha256()
                with open(_sys.executable, 'rb') as f:
                    while True:
                        chunk = f.read(1048576)
                        if not chunk:
                            break
                        hc.update(chunk)
                cur_hash = hc.hexdigest()
            except Exception:
                pass
            if h.hexdigest() == cur_hash:
                try:
                    os.remove(tmp)
                except Exception:
                    pass
                self.done.emit({'ok': True, 'same': True, 'msg': '已经是最新版，无需更新。'})
                return
            self.done.emit({'ok': True, 'same': False, 'tmp': tmp, 'size': size})
        except Exception as exc:
            self.done.emit({'ok': False, 'msg': '下载失败：%s\n\n仓库地址（可复制到浏览器手动下载）：\n%s' % (exc, UPDATE_REPO_TEXT)})


def _prefs_path():
    base = os.environ.get('APPDATA') or os.path.expanduser('~')
    d = os.path.join(base, 'ProcessCleaner')
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return os.path.join(d, 'prefs.json')


def _load_prefs():
    try:
        import json
        with open(_prefs_path(), 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def _save_prefs(data):
    try:
        import json
        with open(_prefs_path(), 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


class MainWindow(QMainWindow):
    
    def __init__(self):
        super().__init__()
        self.infos = []
        self._visible = []
        self._guard_timer = None
        self._cards = { }
        self._clean_thread = None
        self._clean_worker = None
        self._continuous_timer = None
        self._native_drop_on = False
        self._drop_thread = None
        self._drop_worker = None
        self._patrol_thread = None
        self._patrol_worker = None
        self._patrol_timer = None
        self._patrol_findings = []
        self._netguard_thread = None
        self._netguard_worker = None
        self._netguard_findings = []
        self._netguard_timer = None
        self._audit_thread = None
        self._audit_worker = None
        self._audit_findings = []
        self._pb_engine = probalance.ProBalanceEngine(os.getpid())
        self._pb_timer = None
        self._size_worker = _SizeWorker()
        self._size_timer = QTimer(self)
        self._size_timer.setInterval(150)
        self._size_timer.timeout.connect(self._pump_sizes)
        self._size_timer.start()
        terminator.set_pre_terminate_hook(self._pb_engine.forget)
        try:
            from .. import guard
            guard.ensure_default_whitelist()
        except Exception:
            pass
        self._setup_ui()
        # 先不扫盘：窗口和开机动画先出来，等窗口真正显示后再加载进程信息
        self._loaded = False
        try:
            self.status.setText('正在准备…')
        except Exception:
            pass
        QTimer.singleShot(350, self._show_splash)
        QTimer.singleShot(1500, self._ensure_guard_timer)

    def _show_splash(self):
        try:
            from .splash import show_splash
            dlg = show_splash(self, 10)
            dlg.closed.connect(self._play_rainbow_if_unlocked)
        except Exception:
            pass

    def _play_rainbow_if_unlocked(self):
        """解锁过彩虹特效的，每次启动都自动放一遍。"""
        try:
            if _load_prefs().get('rainbow_unlocked'):
                self._play_rainbow()
        except Exception:
            pass

    
    def _setup_ui(self):
        # 先认系统：标题上直接写清楚这台机器是什么版本、跑的是哪一档功能
        try:
            from .. import winver
            sys_tag = winver.title_suffix()
            self._sysinfo = winver.info()
        except Exception:
            sys_tag = ''
            self._sysinfo = {'legacy': False, 'kernel_ok': True, 'full': ''}
        self.setWindowTitle('后台进程处理器 — %s' % sys_tag if sys_tag else '后台进程处理器')
        # 窗口/任务栏图标：打包后从 _MEIPASS 读随包释放的 ico，源码运行读 app/icons
        try:
            import sys as _sys
            if getattr(_sys, 'frozen', False):
                ico = os.path.join(_sys._MEIPASS, 'app', 'icons', 'app.ico')
            else:
                ico = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'icons', 'app.ico')
            if os.path.isfile(ico):
                self.setWindowIcon(QIcon(ico))
        except Exception:
            pass
        self.resize(1320, 820)
        self.setStyleSheet(APP_STYLE)
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)
        title_row = QHBoxLayout()
        title = QLabel('后台进程处理器')
        title.setStyleSheet('font-size:20px; font-weight:700; color:#1f2a37;')
        subtitle = QLabel('结束顽固后台 · 清理垃圾 · 卸载残留，全部双击即用')
        subtitle.setStyleSheet('color:#6b7686; font-size:12px;')
        title_row.addWidget(title)
        title_row.addSpacing(10)
        title_row.addWidget(subtitle)
        title_row.addStretch(1)
        self.btn_donate = QPushButton('❤ 支持作者')
        self.btn_donate.setToolTip('这个工具是免费做的，如果帮到了你，可以请作者喝杯奶茶')
        self.btn_donate.setCursor(Qt.PointingHandCursor)
        self.btn_donate.setStyleSheet(
            'QPushButton{background:#fff1f2;color:#be123c;border:1px solid #fecdd3;'
            'border-radius:8px;padding:5px 14px;font-weight:600;}'
            'QPushButton:hover{background:#ffe4e6;}')
        self.btn_donate.clicked.connect(self.on_donate)
        self.btn_settings = QPushButton('⚙ 设置')
        self.btn_settings.setToolTip('黑名单 / 白名单：拖进程序或文件夹，决定谁必须关、谁永远不动')
        self.btn_settings.setCursor(Qt.PointingHandCursor)
        self.btn_settings.setStyleSheet(
            'QPushButton{background:#eef2f8;color:#33415c;border:1px solid #d5dbe5;'
            'border-radius:8px;padding:5px 14px;font-weight:600;}'
            'QPushButton:hover{background:#e3e9f3;}')
        self.btn_settings.clicked.connect(self.on_settings)
        title_row.addWidget(self.btn_settings)
        self.btn_update = QPushButton('⟳ 更新')
        self.btn_update.setToolTip('从 GitHub 仓库拉最新版，下载完自动替换并重启')
        self.btn_update.setCursor(Qt.PointingHandCursor)
        self.btn_update.setStyleSheet(
            'QPushButton{background:#ecfdf5;color:#047857;border:1px solid #a7f3d0;'
            'border-radius:8px;padding:5px 14px;font-weight:600;}'
            'QPushButton:hover{background:#d1fae5;}')
        self.btn_update.clicked.connect(self.on_update)
        title_row.addWidget(self.btn_update)
        title_row.addWidget(self.btn_donate)
        outer.addLayout(title_row)
        self.tabs = QTabWidget()
        outer.addWidget(self.tabs, 1)
        self.tab_process = QWidget()
        self._add_page(self.tab_process, '后台进程')
        root = QVBoxLayout(self.tab_process)
        root.setContentsMargins(2, 6, 2, 2)
        root.setSpacing(10)
        tip = QLabel('看法：排在前面、结论是「可考虑关」的，才是可以考虑关闭的后台程序；灰色行是系统程序或你正在用的软件，勾不掉，不用担心误关。拿不准的程序，先别关。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        root.addWidget(tip)
        bar = QHBoxLayout()
        self.btn_refresh = QPushButton('刷新')
        self.btn_refresh.clicked.connect(self.refresh)
        self.search = QLineEdit()
        self.search.setPlaceholderText('搜索名称 / 进程编号 / 路径…')
        self.search.textChanged.connect(self.render)
        self.view = QComboBox()
        self.view.addItems([
            VIEW_HANDLABLE,
            VIEW_ALL])
        self.view.currentTextChanged.connect(self.render)
        self.filter = QComboBox()
        self.filter.addItems([
            FILTER_ALL,
            risk.VERDICT_CLOSE,
            risk.VERDICT_CHECK,
            risk.VERDICT_NORMAL,
            risk.VERDICT_KEEP])
        self.filter.currentTextChanged.connect(self.render)
        self.btn_kill = QPushButton('结束选中进程')
        self.btn_kill.setObjectName('danger')
        self.btn_kill.clicked.connect(self.on_kill)
        self.btn_onekey = QPushButton('一键关停后台')
        self.btn_onekey.setObjectName('danger')
        self.btn_onekey.setToolTip('除系统、安全软件、输入法、正在用的窗口、白名单和游戏外，后台进程全部结束')
        self.btn_onekey.clicked.connect(self.on_onekey_kill)
        self.btn_clean = QPushButton('极限清理（整理内存）')
        self.btn_clean.setObjectName('primary')
        self.btn_clean.clicked.connect(self.on_clean_memory)
        self.btn_lower_pri = QPushButton('降低优先级')
        self.btn_lower_pri.clicked.connect(self.on_lower_pri)
        self.btn_raise_pri = QPushButton('提高优先级')
        self.btn_raise_pri.clicked.connect(self.on_raise_pri)
        bar.addWidget(self.btn_refresh)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.view)
        bar.addWidget(self.filter)
        bar.addWidget(self.btn_kill)
        bar.addWidget(self.btn_onekey)
        bar.addWidget(self.btn_lower_pri)
        bar.addWidget(self.btn_raise_pri)
        bar.addWidget(self.btn_clean)
        root.addLayout(bar)
        cont_row = QHBoxLayout()
        self.chk_continuous = QCheckBox('持续清理（后台每隔一会儿自动整理内存）')
        self.chk_continuous.setStyleSheet('color:#1f2a37;')
        self.chk_continuous.toggled.connect(self.on_toggle_continuous)
        self.chk_fast = QCheckBox('快速模式（跳过最慢的“清空全部待机缓存”，明显更快、释放少一点）')
        self.chk_fast.setStyleSheet('color:#1f2a37;')
        self.chk_fast.setChecked(True)
        cont_row.addWidget(self.chk_continuous)
        cont_row.addSpacing(14)
        cont_row.addWidget(self.chk_fast)
        cont_row.addStretch(1)
        root.addLayout(cont_row)
        pb_row = QHBoxLayout()
        pb_label = QLabel('后台进程处理器：')
        pb_label.setStyleSheet('color:#1f2a37; font-weight:600;')
        self.pb_mode = QComboBox()
        self.pb_mode.addItems([
            '关闭',
            '只降优先级（最保守）',
            '降优先级并自动结束（推荐）',
            '强力清理（内存大的直接结束）',
        ])
        self.pb_mode.setToolTip(
            '关闭：完全不处理。\n'
            '只降优先级：把持续高占用的后台程序压到底层，不动它们。\n'
            '降优先级并自动结束：压下去还继续抢资源的，45 秒后结束。\n'
            '强力清理：后台程序内存超 350MB 或 CPU 持续超 25%，直接结束。')
        self.pb_mode.currentIndexChanged.connect(self.on_pb_mode_changed)
        pb_tip = QLabel('系统程序、正在用的窗口和游戏一律不动；仅本次运行有效。')
        pb_tip.setStyleSheet('color:#6b7686; font-size:12px;')
        self.chk_ignore_wl = QCheckBox('连白名单一起清')
        self.chk_ignore_wl.setToolTip('勾上后，白名单里的程序（豆包、DeepSeek、node 等）也会被自动处理；系统关键进程仍然永远不动。')
        self.chk_ignore_wl.setStyleSheet('color:#be123c;')
        self.chk_ignore_wl.toggled.connect(self.on_toggle_ignore_wl)
        pb_row.addWidget(pb_label)
        pb_row.addWidget(self.pb_mode)
        pb_row.addSpacing(8)
        pb_row.addWidget(self.chk_ignore_wl)
        pb_row.addSpacing(10)
        pb_row.addWidget(pb_tip)
        pb_row.addStretch(1)
        root.addLayout(pb_row)
        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(COL_PATH, QHeaderView.Stretch)
        header.setSectionResizeMode(COL_ADVICE, QHeaderView.ResizeToContents)
        for col in (COL_PID, COL_CPU, COL_MEM, COL_VERDICT, COL_CATEGORY, COL_TAGS, COL_PRIORITY):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        root.addWidget(self.table, 1)
        self.mem_result = QLabel('')
        self.mem_result.setWordWrap(True)
        self.mem_result.setStyleSheet('background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;')
        self.mem_result.setVisible(False)
        root.addWidget(self.mem_result)
        self.status = QLabel('就绪 · %s' % (self._sysinfo.get('full') or ''))
        self.status.setStyleSheet('color:#5a6675; padding:2px 4px;')
        root.addWidget(self.status)
        self._add_page(self._build_junk_page(), '垃圾清理')
        self._add_page(self._build_uninstall_page(), '软件卸载')
        self._add_page(self._build_file_page(), '文件删除')
        self._add_page(self._build_patrol_page(), '防护巡检')
        self._add_page(self._build_netguard_page(), '下载防护')
        self._add_page(self._build_driver_page(), '内核/驱动')
        self._add_page(self._build_audit_page(), '提权审计')
        self.tabs.currentChanged.connect(self._on_tab_changed)
        # 五张表都支持双击打开所在目录
        self.table.itemDoubleClicked.connect(self._dbl_process)
        self.patrol_table.itemDoubleClicked.connect(self._dbl_patrol)
        self.netguard_table.itemDoubleClicked.connect(self._dbl_netguard)
        self.driver_table.itemDoubleClicked.connect(self._dbl_driver)
        self.audit_table.itemDoubleClicked.connect(self._dbl_audit)
        self.ua_table.itemDoubleClicked.connect(self._dbl_app)
        QTimer.singleShot(200, self._auto_load_apps)
        self._install_bounce()

    # ------------------------------------------------------------ 页签外壳

    def _add_page(self, page, title):
        """给页签套一层动画外壳，并在页面角落摆上角色。"""
        shell = _PageShell(page)
        self.tabs.addTab(shell, title)
        try:
            self._decorate_page(page, title)
        except Exception:
            pass
        return shell

    def _decorate_page(self, page, title):
        """右下角小角色：文件删除页左边豆包、右边 DeepSeek 小鲸鱼；其余页只放豆包。"""
        if title == '文件删除':
            items = []
            pm_d = _char_pixmap('char_doubao.png')
            pm_w = _char_pixmap('char_whale.png')
            if pm_d is not None:
                items.append((pm_d, 'left'))
            if pm_w is not None:
                items.append((pm_w, 'right'))
        else:
            pm = _char_pixmap('char_doubao.png')
            items = [(pm, 'right')] if pm is not None else []
        if not items:
            return
        layer = _DecoLayer(page, items)
        page._deco_layer = layer
        page.installEventFilter(self)
        layer.show()
        layer.raise_()
        layer.resize(page.size())

    def eventFilter(self, obj, ev):
        if ev.type() == QEvent.Resize:
            layer = getattr(obj, '_deco_layer', None)
            if layer is not None:
                try:
                    layer.resize(obj.size())
                    layer.raise_()
                except Exception:
                    pass
        return QMainWindow.eventFilter(self, obj, ev)

    def _install_bounce(self):
        """给所有按钮装上悬浮回弹效果。"""
        try:
            for b in self.findChildren(QPushButton):
                if getattr(b, '_bouncer', None) is None:
                    b._bouncer = _Bouncer(b)
        except Exception:
            pass

    
    def showEvent(self, event):
        super().showEvent(event)
        if not self._native_drop_on:
            QTimer.singleShot(0, self._enable_native_drop)
        if not getattr(self, '_auto_refreshed', False):
            self._auto_refreshed = True
            QTimer.singleShot(900, self._first_load)
            return None

    def _first_load(self):
        """窗口已经露出来了，再开始读进程信息。"""
        if getattr(self, '_loaded', False):
            return None
        self._loaded = True
        try:
            self.status.setText('正在读取进程…')
        except Exception:
            pass
        self.refresh()

    
    def _enable_native_drop(self):
        '''管理员权限下补一条原生 WM_DROPFILES 通路，让资源管理器能拖进来。'''
        if self._native_drop_on:
            return None
        if not junk_cleaner.is_admin():
            return None
        
        try:
            hwnd = int(self.winId())
        except Exception:
            return None

        if not hwnd:
            return None
        
        try:
            (user32, shell32, ole32) = _native_apis()
            ole32.RevokeDragDrop(ctypes.c_void_p(hwnd))
            shell32.DragAcceptFiles(ctypes.c_void_p(hwnd), True)
            for msg in (WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA):
                user32.ChangeWindowMessageFilterEx(ctypes.c_void_p(hwnd), msg, MSGFLT_ALLOW, None)
            self._native_drop_on = True
            return None
        except Exception:
            self._native_drop_on = False
            return None


    
    def nativeEvent(self, eventType, message):
        '''接住 WM_DROPFILES（0x0233），把拖入的路径交给文件删除页。'''
        
        try:
            et = eventType.data() if hasattr(eventType, 'data') else eventType
            if isinstance(et, (bytes, bytearray)) and et.startswith(b'windows_'):
                addr = int(message)
                if addr:
                    msg = ctypes.cast(addr, ctypes.POINTER(_WinMSG)).contents
                    if msg.message == WM_DROPFILES:
                        paths = _read_hdrop(msg.wParam)
                        if paths:
                            self._on_paths_dropped(paths)
                            return (True, 0)
        except Exception:
            pass

        
        try:
            return super().nativeEvent(eventType, message)
        except Exception:
            return (False, 0)


    
    def _build_file_page(self):
        '''文件删除页：深空黑洞主题，把文件拖进黑洞，先关后台再删。'''
        page = QWidget()
        page.setObjectName('FilePage')
        page.setStyleSheet(FILE_PAGE_QSS)
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(10)

        head = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel('文件删除 · 黑洞粉碎')
        title.setObjectName('FileTitle')
        sub = QLabel('拖入 → 停服务 → 结束占用进程 → 清自启/计划任务 → 粉碎')
        sub.setObjectName('FileSub')
        title_box.addWidget(title)
        title_box.addWidget(sub)
        head.addLayout(title_box)
        head.addStretch(1)
        self.file_stats = QLabel('待处理 0 项')
        self.file_stats.setObjectName('FileStats')
        head.addWidget(self.file_stats)
        head.addSpacing(12)
        self.btn_drop_pick_file = QPushButton('选择文件…')
        self.btn_drop_pick_file.setObjectName('GhostBtn')
        self.btn_drop_pick_file.setCursor(Qt.PointingHandCursor)
        self.btn_drop_pick_file.clicked.connect(self._pick_drop_files)
        self.btn_drop_pick_dir = QPushButton('选择文件夹…')
        self.btn_drop_pick_dir.setObjectName('GhostBtn')
        self.btn_drop_pick_dir.setCursor(Qt.PointingHandCursor)
        self.btn_drop_pick_dir.clicked.connect(self._pick_drop_dir)
        head.addWidget(self.btn_drop_pick_file)
        head.addWidget(self.btn_drop_pick_dir)
        lay.addLayout(head)

        # 黑洞拖放区
        self.blackhole = BlackHoleDrop()
        self.blackhole.pathsDropped.connect(self._on_paths_dropped)
        lay.addWidget(self.blackhole, 3)

        # 卡片区（透明滚动，浮在深空上）
        self.drop_scroll = QScrollArea()
        self.drop_scroll.setWidgetResizable(True)
        self.drop_scroll.setMinimumHeight(120)
        self.drop_scroll.setFrameShape(QFrame.NoFrame)
        self.drop_scroll.setStyleSheet(
            'QScrollArea{background:transparent; border:none;}'
            'QScrollBar:vertical{background:transparent; width:8px; margin:0;}'
            'QScrollBar::handle:vertical{background:#233245; border-radius:4px; min-height:24px;}'
            'QScrollBar::handle:vertical:hover{background:#31465f;}'
            'QScrollBar::add-line, QScrollBar::sub-line{height:0;}')
        self.drop_scroll.viewport().setStyleSheet('background:transparent;')
        self.drop_container = QWidget()
        self.drop_container.setObjectName('DropContainer')
        self.drop_container.setStyleSheet('QWidget#DropContainer{background:transparent;}')
        self.drop_grid = QGridLayout(self.drop_container)
        self.drop_grid.setContentsMargins(2, 2, 8, 2)
        self.drop_grid.setSpacing(8)
        self.drop_empty = QLabel('黑洞还是空的。拖入文件，或点右上角选择。')
        self.drop_empty.setStyleSheet('color:#5f7086; padding:10px; background:transparent;')
        self.drop_empty.setAlignment(Qt.AlignCenter)
        self.drop_grid.addWidget(self.drop_empty, 0, 0)
        self.drop_scroll.setWidget(self.drop_container)
        lay.addWidget(self.drop_scroll, 2)

        foot = QHBoxLayout()
        self.btn_drop_action = QPushButton('结束进程并粉碎')
        self.btn_drop_action.setObjectName('DangerBtn')
        self.btn_drop_action.setCursor(Qt.PointingHandCursor)
        self.btn_drop_action.clicked.connect(self.on_drop_action)
        self.btn_drop_clear = QPushButton('清空列表')
        self.btn_drop_clear.setObjectName('GhostBtn')
        self.btn_drop_clear.setCursor(Qt.PointingHandCursor)
        self.btn_drop_clear.clicked.connect(self._clear_cards)
        self.drop_summary = QLabel('')
        self.drop_summary.setObjectName('FileSummary')
        self.drop_summary.setWordWrap(True)
        foot.addWidget(self.btn_drop_action)
        foot.addWidget(self.btn_drop_clear)
        foot.addWidget(self.drop_summary, 1)
        lay.addLayout(foot)
        return page

    
    # ---- 双击打开所在目录（进程/巡检/下载防护/驱动/卸载 五张表通用） --------
    def _open_in_explorer(self, path):
        '''文件用 explorer /select 选中，目录直接打开；路径是命令行时尽力提取 exe。'''
        import re
        import subprocess
        p = (str(path or '')).strip().strip('"')
        if not p:
            self.status.setText('这一行没有可打开的路径。')
            return None
        if not os.path.exists(p):
            # 自启项/服务的路径常是整条命令行，先抠引号段，再抠 exe 路径
            m = re.search(r'"([A-Za-z]:\\[^"]+)"', p) or re.search(r'([A-Za-z]:\\[^\s"]+?\.(?:exe|dll|sys|msi|bat|cmd))', p, re.I)
            if m and os.path.exists(m.group(1)):
                p = m.group(1)
            else:
                parent = os.path.dirname(p)
                if parent and os.path.isdir(parent):
                    p = parent
                else:
                    self.status.setText('路径已不存在或无法定位：' + p)
                    return None
        try:
            if os.path.isfile(p):
                subprocess.Popen(['explorer', '/select,', p])
            else:
                subprocess.Popen(['explorer', p])
        except Exception as exc:
            self.status.setText('打开失败：' + str(exc))
        return None

    def _dbl_process(self, item):
        r = item.row()
        if 0 <= r < len(self._visible):
            self._open_in_explorer(self._visible[r].exe)

    def _dbl_patrol(self, item):
        r = item.row()
        if 0 <= r < len(self._patrol_findings):
            self._open_in_explorer(self._patrol_findings[r].get('path') or '')

    def _dbl_netguard(self, item):
        r = item.row()
        if 0 <= r < len(self._netguard_findings):
            self._open_in_explorer(self._netguard_findings[r].get('path') or '')

    def _dbl_driver(self, item):
        r = item.row()
        rows = getattr(self, '_driver_rows', [])
        if 0 <= r < len(rows):
            self._open_in_explorer(rows[r].get('path') or '')

    def _dbl_app(self, item):
        r = item.row()
        rows = getattr(self, '_app_rows', [])
        if 0 <= r < len(rows):
            self._open_in_explorer(rows[r].get('location') or '')

    def _dbl_audit(self, item):
        r = item.row()
        if 0 <= r < len(self._audit_findings):
            self._open_in_explorer(self._audit_findings[r].get('path') or '')

    def _on_tab_changed(self, index):
        '''切页签时按需自动刷新：软件卸载没数据就读一次，回到进程页就重扫。'''
        try:
            w = self.tabs.widget(index)
            if hasattr(w, 'play_enter'):
                w.play_enter()
        except Exception:
            pass
        label = self.tabs.tabText(index)
        if label == '软件卸载':
            if not getattr(self, '_apps', None):
                self.on_ua_refresh()
                return None
            return None
        if label == '防护巡检':
            if not self._patrol_findings:
                self.on_patrol_scan()
                return None
            return None
        if label == '下载防护':
            if not self._netguard_findings:
                self.on_netguard_scan()
                return None
            return None
        if label == '内核/驱动':
            if not getattr(self, '_drivers', None):
                self.on_driver_scan()
            try:
                self.on_pck_status()
            except Exception:
                pass
            return None
        if label == '提权审计':
            return None
        if index == 0:
            QTimer.singleShot(0, self.refresh)
            return None

    
    def _build_junk_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('先点「扫描」看能清多少，再勾选要清的项点「清理」。只清临时文件、缓存和日志，不会动你的文档、照片和书签。标着「需管理员」的项目要用管理员身份打开本工具才能清。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)
        bar = QHBoxLayout()
        self.junk_scan_btn = QPushButton('扫描')
        self.junk_scan_btn.setObjectName('primary')
        self.junk_scan_btn.clicked.connect(self.on_junk_scan)
        self.junk_clean_btn = QPushButton('清理选中')
        self.junk_clean_btn.setObjectName('danger')
        self.junk_clean_btn.setEnabled(False)
        self.junk_clean_btn.clicked.connect(self.on_junk_clean)
        self.junk_sel_all = QPushButton('全选可清理的')
        self.junk_sel_all.clicked.connect(self._junk_select_all)
        self.junk_status = QLabel('还没有扫描。点「扫描」看看能清多少。')
        self.junk_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.junk_scan_btn)
        bar.addWidget(self.junk_clean_btn)
        bar.addWidget(self.junk_sel_all)
        bar.addWidget(self.junk_status, 1)
        lay.addLayout(bar)
        self.junk_table = QTableWidget(0, len(JC_HEADERS))
        self.junk_table.setHorizontalHeaderLabels(JC_HEADERS)
        self.junk_table.verticalHeader().setVisible(False)
        self.junk_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.junk_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.junk_table.setAlternatingRowColors(True)
        self.junk_table.setShowGrid(False)
        h = self.junk_table.horizontalHeader()
        h.setSectionResizeMode(JC_DESC, QHeaderView.Stretch)
        for c in (JC_CHECK, JC_NAME, JC_SIZE, JC_LEVEL):
            h.setSectionResizeMode(c, QHeaderView.ResizeToContents)
        lay.addWidget(self.junk_table, 1)
        self.junk_result = QLabel('')
        self.junk_result.setWordWrap(True)
        self.junk_result.setStyleSheet('background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;')
        self.junk_result.setVisible(False)
        lay.addWidget(self.junk_result)
        return page

    
    def on_junk_scan(self):
        if getattr(self, '_junk_thread', None) and self._junk_thread.isRunning():
            return None
        self.junk_scan_btn.setEnabled(False)
        self.junk_clean_btn.setEnabled(False)
        self.junk_status.setText('正在扫描…')
        self.junk_result.setVisible(False)
        self._junk_thread = QThread()
        self._junk_worker = _JunkScanWorker()
        self._junk_worker.moveToThread(self._junk_thread)
        self._junk_thread.started.connect(self._junk_worker.run)
        self._junk_worker.progress.connect((lambda i, name: self.junk_status.setText(f'''正在扫描（{i}/{len(junk_cleaner.RULES)}）：{name}''')))
        self._junk_worker.done.connect(self._on_junk_scan_done)
        self._junk_worker.done.connect(self._junk_thread.quit)
        self._junk_thread.start()

    
    def _on_junk_scan_done(self, results):
        self.junk_scan_btn.setEnabled(True)
        self.junk_clean_btn.setEnabled(True)
        self._junk_rows = results
        self.junk_table.setRowCount(0)
        total = 0
        for r in results:
            row = self.junk_table.rowCount()
            self.junk_table.insertRow(row)
            if r.get('need_admin'):
                it = QTableWidgetItem()
                it.setFlags(Qt.NoItemFlags)
                self.junk_table.setItem(row, JC_CHECK, it)
            else:
                it = QTableWidgetItem()
                it.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                it.setCheckState(Qt.Checked if r['size'] > 0 else Qt.Unchecked)
                self.junk_table.setItem(row, JC_CHECK, it)
                total += r['size']
            self.junk_table.setItem(row, JC_NAME, QTableWidgetItem(r['name']))
            self.junk_table.setItem(row, JC_DESC, QTableWidgetItem(r['desc']))
            if r.get('need_admin'):
                size_text = '需管理员'
            elif r['size'] > 0:
                size_text = self._fmt_size(r['size'])
            else:
                size_text = '无'
            self.junk_table.setItem(row, JC_SIZE, QTableWidgetItem(size_text))
            self.junk_table.setItem(row, JC_LEVEL, QTableWidgetItem(r['level']))
        self.junk_status.setText(f'''可清理合计 {self._fmt_size(total)}，勾选后点「清理选中」。''')

    
    @staticmethod
    def _fmt_size(n):
        if n >= 1073741824:
            return f'''{n / 1073741824:.2f} GB'''
        if n >= 1048576:
            return f'''{n / 1048576:.1f} MB'''
        if n >= 1024:
            return f'''{n / 1024:.0f} KB'''
        return f'''{n} 字节'''

    
    def _junk_select_all(self):
        for row in range(self.junk_table.rowCount()):
            it = self.junk_table.item(row, JC_CHECK)
            if it is not None and it.flags() & Qt.ItemIsUserCheckable and self._junk_rows[row]['size'] > 0:
                it.setCheckState(Qt.Checked)

    
    def _junk_chosen(self):
        chosen = []
        for row in range(self.junk_table.rowCount()):
            if row >= len(getattr(self, '_junk_rows', [])):
                return chosen
            it = self.junk_table.item(row, JC_CHECK)
            if it is not None and it.checkState() == Qt.Checked:
                rule = junk_cleaner.get_rule(self._junk_rows[row]['id'])
                if rule:
                    chosen.append(rule)
        return chosen

    
    def on_junk_clean(self):
        if getattr(self, '_junk_thread', None) and self._junk_thread.isRunning():
            return None
        chosen = self._junk_chosen()
        if not chosen:
            self.junk_status.setText('还没有勾选要清理的项目。')
            return None
        self.junk_scan_btn.setEnabled(False)
        self.junk_clean_btn.setEnabled(False)
        self.junk_status.setText('正在清理…')
        self.junk_result.setVisible(False)
        self._junk_thread = QThread()
        self._junk_worker = _JunkCleanWorker(chosen)
        self._junk_worker.moveToThread(self._junk_thread)
        self._junk_thread.started.connect(self._junk_worker.run)
        self._junk_worker.progress.connect((lambda i, name: self.junk_status.setText(f'''正在清理（{i}/{len(chosen)}）：{name}''')))
        self._junk_worker.done.connect(self._on_junk_clean_done)
        self._junk_worker.done.connect(self._junk_thread.quit)
        self._junk_thread.start()

    
    def _on_junk_clean_done(self, results):
        self.junk_scan_btn.setEnabled(True)
        self.junk_clean_btn.setEnabled(True)
        freed = sum(( r['freed'] for r in results ))
        removed = sum(( r['removed'] for r in results ))
        failed = sum(( r['failed'] for r in results ))
        lines = [
            f'''清理完成：释放 {self._fmt_size(freed)}，删除 {removed} 项''']
        if failed:
            lines.append(f'''有 {failed} 项没删掉（多半是正被程序占用，重启后再清一次）''')
        for r in results:
            if r['freed']:
                lines.append(f'''  {r['name']}：{self._fmt_size(r['freed'])}''')
        self.junk_result.setText('\n'.join(lines))
        self.junk_result.setVisible(True)
        self.junk_status.setText(f'''本次释放 {self._fmt_size(freed)}。''')
        self.on_junk_scan()

    
    def _build_uninstall_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('这里列出电脑上装好的软件。先点「卸掉它」运行软件自己的卸载程序，卸完再点「清残留」把没删干净的目录和注册表记录清掉。系统组件和更新补丁默认不列出，避免误删。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)
        bar = QHBoxLayout()
        self.ua_refresh = QPushButton('刷新列表')
        self.ua_refresh.clicked.connect(self.on_ua_refresh)
        self.ua_search = QLineEdit()
        self.ua_search.setPlaceholderText('搜索软件名 / 发布者…')
        self.ua_search.textChanged.connect(self._render_apps)
        self.ua_uninstall = QPushButton('卸掉它')
        self.ua_uninstall.setObjectName('danger')
        self.ua_uninstall.clicked.connect(self.on_ua_uninstall)
        self.ua_leftover = QPushButton('清残留')
        self.ua_leftover.clicked.connect(self.on_ua_leftover)
        self.ua_status = QLabel('点「刷新列表」读取已安装软件。')
        self.ua_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.ua_refresh)
        bar.addWidget(self.ua_search, 1)
        bar.addWidget(self.ua_uninstall)
        bar.addWidget(self.ua_leftover)
        bar.addWidget(self.ua_status, 1)
        lay.addLayout(bar)
        self.ua_table = QTableWidget(0, len(UA_HEADERS))
        self.ua_table.setHorizontalHeaderLabels(UA_HEADERS)
        self.ua_table.verticalHeader().setVisible(False)
        self.ua_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.ua_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.ua_table.setAlternatingRowColors(True)
        self.ua_table.setShowGrid(False)
        hh = self.ua_table.horizontalHeader()
        hh.setSectionResizeMode(UA_LOC, QHeaderView.Stretch)
        for c in (UA_NAME, UA_VER, UA_PUB, UA_SIZE):
            hh.setSectionResizeMode(c, QHeaderView.ResizeToContents)
        lay.addWidget(self.ua_table, 1)
        self.ua_result = QLabel('')
        self.ua_result.setWordWrap(True)
        self.ua_result.setStyleSheet('background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;')
        self.ua_result.setVisible(False)
        lay.addWidget(self.ua_result)
        self._apps = []
        return page

    
    def _auto_load_apps(self):
        '''启动后自动读一次软件列表，用户打开「软件卸载」就能直接看到。'''
        if not getattr(self, '_apps', None):
            self.on_ua_refresh()
            return None

    
    def on_ua_refresh(self):
        
        try:
            self._apps = uninstaller.list_installed()
        except Exception as exc:
            self.ua_status.setText(f'''读取失败：{exc}''')
            return None

        self._render_apps()
        self.ua_status.setText(f'''共 {len(self._apps)} 个软件。''')

    
    def _render_apps(self):
        kw = self.ua_search.text().strip().lower()
        self.ua_table.setRowCount(0)
        self._app_rows = []
        for app in self._apps:
            hay = f'''{app['name']} {app.get('raw_name', '')} {app['publisher']} {app.get('raw_publisher', '')}'''.lower()
            if kw and kw not in hay:
                continue
            row = self.ua_table.rowCount()
            self.ua_table.insertRow(row)
            name_item = QTableWidgetItem(app['name'])
            tip = f'''原名：{app.get('raw_name') or app['name']}'''
            if app.get('raw_publisher'):
                tip += f'''\n原始发布者：{app['raw_publisher']}'''
            if app['location']:
                tip += f'''\n位置：{app['location']}'''
            name_item.setToolTip(tip)
            self.ua_table.setItem(row, UA_NAME, name_item)
            self.ua_table.setItem(row, UA_VER, QTableWidgetItem(app['version']))
            pub_item = QTableWidgetItem(app['publisher'])
            if app.get('raw_publisher') and app['publisher'] != app['raw_publisher']:
                pub_item.setToolTip(f'''原始发布者：{app['raw_publisher']}''')
            self.ua_table.setItem(row, UA_PUB, pub_item)
            self.ua_table.setItem(row, UA_LOC, QTableWidgetItem(app['location'] or '未记录'))
            size = app['size_kb'] * 1024 if app['size_kb'] else 0
            self.ua_table.setItem(row, UA_SIZE, QTableWidgetItem(self._fmt_size(size) if size else '未知'))
            self._app_rows.append(app)

    
    def _ua_selected(self):
        rows = self.ua_table.selectionModel().selectedRows() if self.ua_table.selectionModel() else []
        out = []
        for idx in rows:
            r = idx.row()
            if 0 <= r < len(getattr(self, '_app_rows', [])):
                out.append(self._app_rows[r])
        return out

    
    def on_ua_uninstall(self):
        chosen = self._ua_selected()
        if not chosen:
            self.ua_status.setText('先在列表里点一个软件，再点「卸掉它」。')
            return None
        app = chosen[0]
        confirm = QMessageBox.question(self, '确认卸载', f'''即将运行「{app['name']}」自己的卸载程序。\n\n卸载过程由软件自己负责，本工具不会强删它的文件。\n卸载完成后可以再点「清残留」清理没删干净的部分。\n\n继续吗？''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return None
        (ok, msg) = uninstaller.run_uninstall(app)
        self.ua_status.setText(msg)
        if ok:
            self.ua_result.setText(f'''已启动「{app['name']}」的卸载程序。\n请在它自己的窗口里完成卸载，完成后回来点「清残留」。''')
            self.ua_result.setVisible(True)
            return None

    
    def on_ua_leftover(self):
        chosen = self._ua_selected()
        if not chosen:
            self.ua_status.setText('先在列表里点一个软件，再点「清残留」。')
            return None
        app = chosen[0]
        if uninstaller.is_security_product(app):
            self.ua_result.setText(
                f'「{app["name"]}」是安全软件（360/火绒/杀毒类），自带内核级自我保护，'
                f'本工具不会去强行结束或删除它的文件——那样做要么卡死、要么被它拒绝。\n\n'
                f'正确顺序：先在软件卸载页点「卸掉它」运行它自己的卸载程序，'
                f'等它卸载完、进程退干净之后，再回来点「清残留」清理没删干净的目录和注册表。')
            self.ua_result.setVisible(True)
            self.ua_status.setText('安全软件请先走它自己的卸载程序，不要强行删除。')
            return None
        items = uninstaller.scan_leftovers(app)
        if not items:
            self.ua_result.setText(f'''「{app['name']}」没有找到残留，不用清。''')
            self.ua_result.setVisible(True)
            return None
        names = '\n'.join(( f'''· {i['label']}：{i['path']}''' for i in items[:10] ))
        confirm = QMessageBox.question(self, '确认清理残留', f'''「{app['name']}」找到 {len(items)} 处残留：\n{names}\n\n会先结束占用这些目录的后台进程，再删目录；注册表项删除前会先导出一份备份，再删记录。\n确定清理吗？''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return None
        self.ua_status.setText('正在清理残留…')
        lines = []
        for item in items:
            if item['kind'] == 'dir':
                res = droptarget.close_and_drop([
                    item['path']], os.getpid())
                r = res[0] if res else { }
                status = r.get('status', '')
                text = {
                    'deleted': '已删除',
                    'protected': f'''受保护跳过（{r.get('reason', '')}）''',
                    'delete_failed': f'''没删掉（{r.get('reason', '')}）''',
                    'partial': f'''部分删除，已登记重启后删除（{r.get('reason', '')}）''',
                    'missing': '已不存在' }.get(status, status)
                lines.append(f'''· {item['label']}：{text}''')
                continue
            if item['kind'] == 'reg':
                (ok, msg) = uninstaller.delete_reg_key_by_path(item.get('hive') or app.get('hive'), item['path'])
                lines.append(f'''· {item['label']}：{msg}''')
        self.ua_result.setText('残留清理结果：\n' + '\n'.join(lines))
        self.ua_result.setVisible(True)
        self.ua_status.setText('清理完成，列表已刷新。')
        self.on_ua_refresh()

    
    def refresh(self):
        self.infos = collector.collect(os.getpid())
        self.render()
        self._summarize()

    
    def _summarize(self):
        n = len(self.infos)
        close = sum(( i.verdict == risk.VERDICT_CLOSE for i in self.infos ))
        check = sum(( i.verdict == risk.VERDICT_CHECK for i in self.infos ))
        keep = sum(( i.verdict == risk.VERDICT_KEEP for i in self.infos ))
        tail = '（当前没有可关的，先列出全部给你看）' if getattr(self, '_fallback', False) else ''
        self.status.setText(f'''共 {n} 个进程：可考虑关 {close}，先核对 {check}，别关 {keep}。{tail}''')

    
    def _filtered(self):
        kw = self.search.text().strip().lower()
        view = self.view.currentText()
        mode = self.filter.currentText()
        out = []
        for info in self.infos:
            if kw:
                hay = f'''{info.name} {info.pid} {info.exe} {' '.join(info.cmdline)}'''.lower()
                if kw not in hay:
                    continue
            if view == VIEW_HANDLABLE and info.verdict in (risk.VERDICT_KEEP, risk.VERDICT_NORMAL):
                continue
            if mode != FILTER_ALL and info.verdict != mode:
                continue
            out.append(info)
        out.sort(key = (lambda i: (risk.VERDICT_ORDER[i.verdict], -(i.cpu_percent))))
        return out

    
    def render(self):
        rows = self._filtered()
        self._fallback = False
        if not rows and self.infos:
            # 过滤后一条都没有：别让表格空着，退回显示全部，状态栏说明
            rows = sorted(self.infos, key = (lambda i: (risk.VERDICT_ORDER[i.verdict], -(i.cpu_percent))))
            self._fallback = True
        self._visible = rows
        self.table.setRowCount(0)
        for info in rows:
            row = self.table.rowCount()
            self.table.insertRow(row)
            locked = info.protected or info.restricted or info.has_window
            check = QTableWidgetItem()
            if locked:
                check.setFlags(Qt.NoItemFlags)
            else:
                check.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                check.setCheckState(Qt.Unchecked)
            self.table.setItem(row, COL_CHECK, check)
            self._set_item(row, COL_PID, str(info.pid))
            self._set_item(row, COL_NAME, info.name)
            self._set_item(row, COL_CATEGORY, info.category)
            self._set_item(row, COL_CPU, f'''{info.cpu_percent:.1f}''')
            self._set_item(row, COL_MEM, f'''{info.memory_mb:.1f}''')
            self._set_item(row, COL_VERDICT, info.verdict)
            self._set_item(row, COL_ADVICE, info.advice)
            self._set_item(row, COL_PATH, info.exe)
            self._set_item(row, COL_TAGS, '、'.join(info.tags))
            self._set_item(row, COL_PRIORITY, info.priority_label)
            if locked:
                for col in range(len(HEADERS)):
                    it = self.table.item(row, col)
                    if it is not None:
                        it.setForeground(QColor('#9aa3b2'))

    
    def _set_item(self, row, col, text):
        item = QTableWidgetItem(text)
        self.table.setItem(row, col, item)

    
    def _selected(self):
        chosen = []
        for row in range(self.table.rowCount()):
            if row >= len(self._visible):
                continue
            info = self._visible[row]
            if not (not (info.protected) and not (info.restricted)) or info.has_window:
                continue
            check = self.table.item(row, COL_CHECK)
            if check is not None and check.checkState() == Qt.Checked:
                chosen.append(info)
        return chosen

    
    def on_kill(self):
        chosen = self._selected()
        if not chosen:
            self.status.setText('没有可结束的勾选进程。系统程序、正在使用的软件和信息受限的进程不可关闭。')
            return None
        names = '、'.join(( f'''{p.name}({p.pid})''' for p in chosen[:8] ))
        more = '' if len(chosen) <= 8 else f''' 等 {len(chosen)} 个'''
        confirm = QMessageBox.question(self, '确认结束', f'''即将结束 {len(chosen)} 个后台进程：\n{names}{more}\n\n请确认这些不是你正在使用的程序。\n系统进程、安全软件、反作弊、输入法和正在使用的软件不会被结束。''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return None
        results = terminator.terminate_many(chosen, os.getpid())
        self._report(results)
        self.refresh()

    def on_settings(self):
        try:
            from .settings_dialog import SettingsDialog
            dlg = SettingsDialog(self)
            if dlg.exec():
                self._ensure_guard_timer()
                self.status.setText('设置已保存。黑名单守护按新名单执行。')
        except Exception as exc:
            self.status.setText('打开设置失败：%s' % exc)

    def on_onekey_kill(self):
        from .. import guard
        cands = guard.onekey_candidates(self.infos, os.getpid())
        if not cands:
            self.status.setText('没有可关停的后台进程：系统、安全软件、输入法、正在用的窗口、白名单和游戏都已跳过。')
            return
        names = '、'.join(p.name for p in cands[:12])
        more = '' if len(cands) <= 12 else ' 等 %d 个' % len(cands)
        ans = QMessageBox.question(
            self, '确认一键关停',
            '即将结束 %d 个后台进程：\n%s%s\n\n'
            '系统进程、安全软件、输入法、正在用的窗口、白名单和游戏都会跳过。\n'
            '如果某个程序你还要用，先取消，把它拖进「设置 → 白名单」。'
            % (len(cands), names, more),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return
        results = terminator.terminate_many(cands, os.getpid())
        self._report(results)
        self.refresh()

    # ---------------------------------------------------------- 黑名单守护

    def _ensure_guard_timer(self):
        from .. import guard
        if guard.get_flag('auto_guard', True):
            if self._guard_timer is None:
                self._guard_timer = QTimer(self)
                self._guard_timer.setInterval(4000)
                self._guard_timer.timeout.connect(self._guard_tick)
                self._guard_timer.start()
        elif self._guard_timer is not None:
            self._guard_timer.stop()
            self._guard_timer = None

    def _guard_tick(self):
        from .. import guard
        try:
            targets = guard.blacklist_targets(os.getpid())
        except Exception:
            return
        if not targets:
            return
        done = 0
        for pid, name, _exe in targets[:12]:
            if guard.soft_kill(pid):
                done += 1
        if done:
            self.status.setText('黑名单守护：已关停 %d 个（%s）' % (
                done, '、'.join(n for _p, n, _e in targets[:4])))


    
    def _report(self, results):
        ended = sum(( r['status'] == 'ended' for r in results ))
        gone = sum(( r['status'] == 'already_gone' for r in results ))
        denied = sum(( r['status'] == 'denied' for r in results ))
        failed = sum(( r['status'] == 'failed' for r in results ))
        protected = sum(( r['status'] == 'protected' for r in results ))
        self.status.setText(f'''已结束 {ended}，已自行退出 {gone}，权限不足 {denied}，失败 {failed}，跳过受保护 {protected}''')

    
    def _can_change_priority(self, info):
        '''该进程是否允许手动调整优先级。'''
        if info.protected or info.pid == os.getpid() or info.restricted:
            return False
        if not info.exe:
            return False
        if info.priority_class == priorities.REALTIME_PRIORITY_CLASS:
            return False
        if info.priority_class is None:
            return False
        return True


    def _safe_set_priority(self, info, target_class):
        '''前置校验 -> PID 复用核对 -> 写入 -> 读回校验。返回结果 dict。'''
        if not self._can_change_priority(info):
            return {'pid': info.pid, 'name': info.name, 'status': 'protected', 'error': None}
        if target_class == info.priority_class:
            return {'pid': info.pid, 'name': info.name, 'status': 'unchanged', 'error': None}
        if info.create_time:
            try:
                if abs(psutil.Process(info.pid).create_time() - info.create_time) > 1.0:
                    return {'pid': info.pid, 'name': info.name, 'status': 'pid_reused', 'error': None}
            except Exception:
                return {'pid': info.pid, 'name': info.name, 'status': 'gone', 'error': None}
        ok, err = priorities.write_priority(info.pid, target_class)
        if not ok:
            return {'pid': info.pid, 'name': info.name, 'status': err or 'failed', 'error': err}
        actual, _ = priorities.read_priority(info.pid)
        if actual != target_class:
            return {'pid': info.pid, 'name': info.name, 'status': 'verify_failed', 'error': None}
        return {'pid': info.pid, 'name': info.name, 'status': 'ok', 'error': None}


    def _change_priority(self, direction):
        chosen = [i for i in self._selected() if self._can_change_priority(i)]
        if not chosen:
            self.status.setText('没有可调整优先级的勾选进程。系统程序、正在使用、信息受限和实时优先级进程不可调整。')
            return None
        verb = '降低' if direction < 0 else '提高'
        targets = [(info, priorities.adjust_one_step(info.priority_class, direction)) for info in chosen]
        names = '、'.join(( f'''{p.name}({p.pid})''' for p, _t in targets[:8] ))
        more = '' if len(targets) <= 8 else f''' 等 {len(targets)} 个'''
        confirm = QMessageBox.question(self, f'''确认{verb}优先级''', f'''即将{verb} {len(targets)} 个进程的优先级：\n{names}{more}\n\n此操作仅本次运行有效，不会自动恢复；系统进程、安全软件、正在使用和实时优先级进程不会被调整。''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return None
        results = [self._safe_set_priority(info, target) for info, target in targets]
        self._report_priority(results)
        self.refresh()


    def on_lower_pri(self):
        self._change_priority(-1)


    def on_raise_pri(self):
        self._change_priority(1)


    def _report_priority(self, results):
        ok = sum(( r['status'] == 'ok' for r in results ))
        unchanged = sum(( r['status'] == 'unchanged' for r in results ))
        denied = sum(( r['status'] == 'denied' for r in results ))
        gone = sum(( r['status'] in ('gone', 'pid_reused') for r in results ))
        protected = sum(( r['status'] == 'protected' for r in results ))
        failed = len(results) - ok - unchanged - denied - gone - protected
        self.status.setText(f'''优先级已调整 {ok}，未变动 {unchanged}，权限不足 {denied}，已退出/复用 {gone}，跳过受保护 {protected}，失败 {failed}''')


    def on_clean_memory(self):
        if self._clean_thread and self._clean_thread.isRunning():
            return None
        self._start_clean()

    
    def _start_clean(self):
        self.btn_clean.setEnabled(False)
        self.mem_result.setVisible(False)
        self.status.setText('正在整理内存…')
        self._clean_thread = QThread()
        self._clean_worker = _CleanWorker(skip_slow = self.chk_fast.isChecked())
        self._clean_worker.moveToThread(self._clean_thread)
        self._clean_thread.started.connect(self._clean_worker.run)
        self._clean_worker.progress.connect(self._on_clean_progress)
        self._clean_worker.done.connect(self._on_clean_done)
        self._clean_worker.done.connect(self._clean_thread.quit)
        self._clean_thread.start()

    
    def on_toggle_continuous(self, checked):
        if checked:
            self.status.setText('持续清理已开启：后台每隔一会儿自动整理内存。')
            self._continuous_timer = QTimer(self)
            self._continuous_timer.setInterval(45000)
            self._continuous_timer.timeout.connect(self._on_continuous_tick)
            self._continuous_timer.start()
            return None
        if self._continuous_timer:
            self._continuous_timer.stop()
            self._continuous_timer = None
        self._summarize()

    
    def _on_continuous_tick(self):
        if self._clean_thread and self._clean_thread.isRunning():
            return None
        self._start_clean()

    
    _PB_MODES = ('off', probalance.MODE_PRIORITY, probalance.MODE_STANDARD, probalance.MODE_BOOST)

    def on_pb_mode_changed(self, idx):
        try:
            mode = self._PB_MODES[idx]
        except Exception:
            mode = 'off'
        if mode == 'off':
            if self._pb_timer:
                self._pb_timer.stop()
                self._pb_timer = None
            self._pb_engine.set_enabled(False)   # shutdown 全量还原
            self.status.setText('后台进程处理器：已关闭')
            self._summarize()
            return None
        self._pb_engine.set_mode(mode)
        self._pb_engine.set_enabled(True)
        self._pb_last_collect = 0.0
        if self._pb_timer is None:
            self._pb_timer = QTimer(self)
            self._pb_timer.setInterval(1000)
            self._pb_timer.timeout.connect(self._on_pb_tick)
            self._pb_timer.start()
        self.status.setText('后台进程处理器已开启：' + self.pb_mode.currentText())
        return None

    
    def on_toggle_ignore_wl(self, checked):
        self._pb_engine.ignore_whitelist = bool(checked)
        if checked:
            self.status.setText('已允许处理白名单程序：系统关键进程仍然不动。')
        else:
            self.status.setText('白名单已恢复保护。')
        return None

    def _on_pb_tick(self):
        if not self._pb_engine.enabled:
            return None
        now = time.monotonic()
        if now - getattr(self, '_pb_last_collect', 0.0) >= 5.0:
            self.infos = collector.collect(os.getpid())
            self._pb_last_collect = now
        self._pb_engine.tick(self.infos)
        self.status.setText(self._pb_engine.status_text())

    
    def _on_clean_progress(self, i, label, _step):
        self.status.setText(f'''正在整理内存（{i}/{len(memory_cleaner.STEPS)}）：{label}''')

    
    def _on_clean_done(self, report):
        self.btn_clean.setEnabled(True)
        self._show_memory_report(report)

    
    @staticmethod
    def _fmt_bytes_gb(value):
        return f'''{value / 1073741824:.2f} GB'''

    
    def _show_memory_report(self, report):
        if not report['elevated']:
            self.mem_result.setText('极限清理需要管理员权限：请关闭本工具，从桌面图标重新打开，在弹出的 UAC 框点「是」后再执行。')
            self.mem_result.setVisible(True)
            self._summarize()
            return None
        steps = report['steps']
        ok = sum(( s['status'] == 'succeeded' for s in steps ))
        unsupported = sum(( s['status'] == 'unsupported' for s in steps ))
        denied = sum(( s['status'] == 'denied' for s in steps ))
        failed = sum(( s['status'] == 'failed' for s in steps ))
        lines = [
            f'''极限清理：成功 {ok} / {len(steps)} 步''']
        if unsupported:
            lines.append(f'''系统不支持 {unsupported} 步''')
        if denied:
            lines.append(f'''权限不足 {denied} 步''')
        if failed:
            lines.append(f'''失败 {failed} 步''')
        lines.append('')
        for s in steps:
            line = f'''[{_STATE_TEXT.get(s['status'], s['status'])}] {s['label']}（{s['elapsed_ms']} 毫秒）'''
            if s['status'] != 'succeeded' and s.get('native') is not None:
                line += f'''  错误码 0x{s['native'] & 0xFFFFFFFF:08x}'''
            lines.append(line)
        change = report['available_change']
        if change is not None:
            sign = '+' if change >= 0 else '-'
            lines.append('')
            lines.append(f'''可用内存变化：{sign}{self._fmt_bytes_gb(abs(change))}''')
        total_ms = report.get('elapsed_ms') or 0
        skipped = report.get('skipped') or []
        if skipped:
            lines.append(f'''快速模式：已跳过「{'、'.join(skipped)}」''')
        lines.append(f'''实际执行 {len(steps)} 步，合计用掉 {total_ms} 毫秒''')
        self.mem_result.setText('\n'.join(lines))
        self.mem_result.setVisible(True)
        self._summarize()

    
    def _pick_drop_files(self):
        (files, _) = QFileDialog.getOpenFileNames(self, '选择要删除的文件')
        if files:
            self._on_paths_dropped(files)
            return None

    
    def _pick_drop_dir(self):
        folder = QFileDialog.getExistingDirectory(self, '选择要删除的文件夹')
        if folder:
            self._on_paths_dropped([
                folder])
            return None

    
    def _on_paths_dropped(self, paths):
        added = []
        for p in paths:
            if p in self._cards:
                continue
            card = DropCard(p, dark=True)
            card.removeRequested.connect(self._remove_card)
            self._cards[p] = card
            added.append((card, p))
        self._relayout_cards()
        self.drop_summary.setText('')
        self._update_drop_stats()
        # 体积放到后台线程算：实测大目录同步遍历要 4 秒以上，绝不能压主线程
        for card, p in added:
            self._size_worker.submit(p)

    def _pump_sizes(self):
        '''主线程定时收割后台算好的体积，取到几条更几条。'''
        for path, size in self._size_worker.poll():
            self._on_size_ready(path, size)

    def _on_size_ready(self, path, size):
        card = self._cards.get(path)
        if card is None:
            return None
        card.set_size(size)
        self._update_drop_stats()

    def _update_drop_stats(self):
        '''顶栏统计：待处理项数 + 估算总体积。'''
        count = len(self._cards)
        total = sum((c.size_bytes or 0) for c in self._cards.values())
        if count:
            human = human_size(total)
            text = f'待处理 {count} 项'
            if human:
                text += f' · 约 {human}'
            self.file_stats.setText(text)
        else:
            self.file_stats.setText('待处理 0 项')

    def _relayout_cards(self):
        # 只摘掉布局项，不改父级：setParent(None) 会把卡片变成游离顶层窗口，
        # 解释器退出时容易在 Qt 析构阶段崩。
        while self.drop_grid.count():
            item = self.drop_grid.takeAt(0)
            old = item.widget()
            if old is not None:
                old.hide()
        if not self._cards:
            self.drop_empty = QLabel('黑洞还是空的。拖入文件，或点右上角选择。')
            self.drop_empty.setStyleSheet('color:#5f7086; padding:10px; background:transparent;')
            self.drop_empty.setAlignment(Qt.AlignCenter)
            self.drop_grid.addWidget(self.drop_empty, 0, 0)
            self.drop_empty.show()
            return None
        # 列数按可用宽度自适应，避免右侧大片空黑
        avail = self.drop_scroll.viewport().width() if self.drop_scroll else 1000
        cols = max(2, min(4, max(1, int(avail // 340))))
        for idx, card in enumerate(self._cards.values()):
            self.drop_grid.addWidget(card, idx // cols, idx % cols)
            card.show()

    
    def _remove_card(self, path):
        card = self._cards.pop(path, None)
        if card:
            card.hide()
            card.deleteLater()
        self._relayout_cards()
        self._update_drop_stats()

    
    def _clear_cards(self):
        for card in self._cards.values():
            card.hide()
            card.deleteLater()
        self._cards.clear()
        self._relayout_cards()
        self.drop_summary.setText('')
        self._update_drop_stats()
        self.blackhole.set_state('idle')

    
    def on_drop_action(self):
        if getattr(self, '_drop_thread', None) and self._drop_thread.isRunning():
            return None
        if not self._cards:
            self.drop_summary.setText('黑洞还是空的。把程序快捷方式或文件拖到上方黑洞区域。')
            return None
        self.btn_drop_action.setEnabled(False)
        self.drop_summary.setText('正在吞食…界面不会卡，可以切到别的页签等。')
        for card in self._cards.values():
            card.set_status('pending')
        paths = list(self._cards.keys())
        # 黑洞从普通面板里「诞生」，待删文件逐个从底边升起被吸进去
        self.blackhole.start_feeding([os.path.basename(str(p).rstrip('\\/')) or str(p) for p in paths])
        self._drop_thread = QThread(self)
        self._drop_worker = _DropExecWorker(paths, os.getpid())
        self._drop_worker.moveToThread(self._drop_thread)
        self._drop_thread.started.connect(self._drop_worker.run)
        self._drop_worker.progress.connect(self._on_drop_progress)
        self._drop_worker.deleted.connect(self._on_drop_done)
        self._drop_worker.residual.connect(self._on_drop_residual)
        self._drop_worker.done.connect(self._on_drop_finished)
        self._drop_worker.done.connect(self._drop_thread.quit)
        self._drop_thread.start()

    
    def _on_drop_progress(self, index, total, name, path=None):
        self.drop_summary.setText(f'''正在处理第 {index}/{total} 项：{name}''')
        # 只有当前这张卡亮“处理中”，其余保持待处理，一眼看出轮到谁
        for key, card in self._cards.items():
            if key == path:
                card.set_status('processing')
            elif card.status_label.text() == '处理中…':
                card.set_status('pending')
        if total:
            self.blackhole.set_progress(index / float(total))

    
    def _on_drop_done(self, results):
        gone = 0
        for r in results:
            card = self._cards.get(r['path'])
            if not card:
                continue
            detail_parts = []
            for p in r['procs']:
                detail_parts.append(f'''进程 {p['name']}({p['pid']})：{p['reason']}''')
            for s in r.get('services', []):
                detail_parts.append(f'''服务 {s['name']}：{s['reason']}''')
            for k in r.get('startups', []):
                detail_parts.append(f'''自启项 {k['name']}：{k['reason']}''')
            for f in r.get('startup_files', []):
                detail_parts.append(f'''启动快捷方式 {f['name']}：{f['reason']}''')
            for t in r.get('tasks', []):
                detail_parts.append(f'''计划任务 {t['name']}：{t['reason']}''')
            for w in r.get('firewall', []):
                detail_parts.append(f'''防火墙规则 {w['name']}：{w['reason']}''')
            for g in r.get('regs', []):
                detail_parts.append(f'''注册表 {g['name']}：{g['reason']}''')
            card.set_status(r['status'], '\n'.join(detail_parts))
            if r['status'] in ('deleted', 'missing'):
                self._cards.pop(r['path'], None)
                card.hide()
                card.deleteLater()
                gone += 1
        self._relayout_cards()
        deleted = sum(( r['status'] == 'deleted' for r in results ))
        protected = sum(( r['status'] == 'protected' for r in results ))
        partial = sum(( r['status'] == 'partial' for r in results ))
        failed = sum(( r['status'] in ('delete_failed', 'bad_type') for r in results ))
        extra = f'''，已删除的卡片自动移除 {gone} 张''' if gone else ''
        msg = f'''完成：已删除 {deleted} 项，受保护跳过 {protected} 项'''
        if partial:
            msg += f'''，待重启清除 {partial} 项'''
        msg += f'''，删除失败 {failed} 项{extra}。'''
        self.drop_summary.setText(msg)
        self.btn_drop_action.setEnabled(True)
        self.blackhole.set_progress(1.0)
        self.blackhole.set_state('done')
        QTimer.singleShot(3800, lambda: self.blackhole.set_state('idle'))
        self._update_drop_stats()
        self.refresh()

    
    def _on_drop_residual(self, rec):
        '''单项残留清理跑完了（服务/自启/任务/防火墙/注册表），只补文字不动卡片。'''
        removed = 0
        for key in ('services', 'startups', 'startup_files', 'tasks', 'firewall', 'regs'):
            for it in rec.get(key) or []:
                if it.get('status') == 'removed':
                    removed += 1
        card = self._cards.get(rec.get('path'))
        if card is not None and removed:
            extra = card.detail.text()
            card.detail.setText((extra + '\n' if extra else '') + f'''顺带清掉残留 {removed} 项''')
            card.detail.setVisible(True)
        if removed:
            self._residual_removed = getattr(self, '_residual_removed', 0) + removed
            base = self.drop_summary.text() or ''
            line = f'''已顺带清掉残留 {self._residual_removed} 项（服务/自启/计划任务/防火墙/注册表）。'''
            if '已顺带清掉残留' in base:
                base = base.split('\n已顺带清掉残留')[0]
            self.drop_summary.setText(base + '\n' + line)

    
    def _on_drop_finished(self, results):
        '''残留阶段全部结束：线程收尾，把“还在清残留”的提示收掉。'''
        self._residual_removed = 0
        self._drop_worker = None

    (PT_LEVEL, PT_KIND, PT_NAME, PT_PID, PT_REASON, PT_PATH) = range(6)
    PT_HEADERS = [
        '等级',
        '类别',
        '名称',
        '编号',
        '说明',
        '路径']
    _PT_LEVEL_TEXT = {
        patrol.RISK_GREEN: '绿色 · 当前正常',
        patrol.RISK_AMBER: '黄色 · 身份存疑',
        patrol.RISK_RED: '红色 · 建议优先核对' }
    _PT_LEVEL_COLOR = {
        patrol.RISK_GREEN: '#16a34a',
        patrol.RISK_AMBER: '#d97706',
        patrol.RISK_RED: '#e5484d' }
    
    def _build_patrol_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('巡检只看不动手：后台轮询新进程、下载/桌面/U盘里的可执行文件、开机自启项和服务，按启发式分成红/黄/绿三档。红色项请先核对来源，确认不要后再在本页结束进程或删文件；绿色只是背景参考。退出本工具前会再查一遍，有没处理掉的红色项会提醒你。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)
        bar = QHBoxLayout()
        self.patrol_scan_btn = QPushButton('立即巡检')
        self.patrol_scan_btn.setObjectName('primary')
        self.patrol_scan_btn.clicked.connect(self.on_patrol_scan)
        self.patrol_kill_btn = QPushButton('结束选中进程')
        self.patrol_kill_btn.setObjectName('danger')
        self.patrol_kill_btn.clicked.connect(self.on_patrol_kill)
        self.patrol_del_btn = QPushButton('删除选中文件')
        self.patrol_del_btn.clicked.connect(self.on_patrol_delete)
        self.chk_patrol_continuous = QCheckBox('持续巡检（后台每隔一会儿自动查一遍）')
        self.chk_patrol_continuous.setStyleSheet('color:#1f2a37;')
        self.chk_patrol_continuous.toggled.connect(self.on_toggle_patrol_continuous)
        self.patrol_status = QLabel('还没巡检。点「立即巡检」看看有没有存疑项。')
        self.patrol_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.patrol_scan_btn)
        bar.addWidget(self.patrol_kill_btn)
        bar.addWidget(self.patrol_del_btn)
        bar.addSpacing(10)
        bar.addWidget(self.chk_patrol_continuous)
        bar.addStretch(1)
        bar.addWidget(self.patrol_status)
        lay.addLayout(bar)
        self.patrol_table = QTableWidget(0, len(self.PT_HEADERS))
        self.patrol_table.setHorizontalHeaderLabels(self.PT_HEADERS)
        self.patrol_table.verticalHeader().setVisible(False)
        self.patrol_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.patrol_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.patrol_table.setAlternatingRowColors(True)
        self.patrol_table.setShowGrid(False)
        ph = self.patrol_table.horizontalHeader()
        ph.setSectionResizeMode(self.PT_PATH, QHeaderView.Stretch)
        ph.setSectionResizeMode(self.PT_REASON, QHeaderView.ResizeToContents)
        for col in (self.PT_LEVEL, self.PT_KIND, self.PT_NAME, self.PT_PID):
            ph.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        lay.addWidget(self.patrol_table, 1)
        return page

    
    def on_patrol_scan(self):
        if self._patrol_thread and self._patrol_thread.isRunning():
            return None
        self.patrol_status.setText('正在巡检…')
        self.patrol_scan_btn.setEnabled(False)
        self._patrol_thread = QThread(self)
        self._patrol_worker = _PatrolScanWorker()
        self._patrol_worker.moveToThread(self._patrol_thread)
        self._patrol_thread.started.connect(self._patrol_worker.run)
        self._patrol_worker.done.connect(self._on_patrol_done)
        self._patrol_worker.done.connect(self._patrol_thread.quit)
        self._patrol_thread.start()

    
    def _on_patrol_done(self, findings):
        self._patrol_findings = findings
        self.patrol_scan_btn.setEnabled(True)
        self._render_patrol()

    
    def _render_patrol(self):
        findings = self._patrol_findings
        (red, amber, green) = patrol.count_by_level(findings)
        self.patrol_table.setRowCount(0)
        for f in findings:
            row = self.patrol_table.rowCount()
            self.patrol_table.insertRow(row)
            level_item = QTableWidgetItem(self._PT_LEVEL_TEXT[f['level']])
            level_item.setForeground(QColor(self._PT_LEVEL_COLOR[f['level']]))
            self.patrol_table.setItem(row, self.PT_LEVEL, level_item)
            self.patrol_table.setItem(row, self.PT_KIND, QTableWidgetItem(f['kind']))
            self.patrol_table.setItem(row, self.PT_NAME, QTableWidgetItem(f['name']))
            pid_text = str(f['pid']) if f.get('pid') is not None else '—'
            self.patrol_table.setItem(row, self.PT_PID, QTableWidgetItem(pid_text))
            self.patrol_table.setItem(row, self.PT_REASON, QTableWidgetItem(f['reason']))
            self.patrol_table.setItem(row, self.PT_PATH, QTableWidgetItem(f.get('path') or ''))
        if findings:
            self.patrol_status.setText(f'''共 {len(findings)} 项：红色 {red}，黄色 {amber}，绿色 {green}。''')
            return None
        self.patrol_status.setText('当前没有巡检记录。')

    
    def on_toggle_patrol_continuous(self, checked):
        if checked:
            self.patrol_status.setText('持续巡检已开启：后台每隔一会儿自动查一遍。')
            self._patrol_timer = QTimer(self)
            self._patrol_timer.setInterval(90000)
            self._patrol_timer.timeout.connect(self._on_patrol_tick)
            self._patrol_timer.start()
            return None
        if self._patrol_timer:
            self._patrol_timer.stop()
            self._patrol_timer = None
            return None

    
    def _on_patrol_tick(self):
        if self._patrol_thread and self._patrol_thread.isRunning():
            return None
        self.on_patrol_scan()

    
    def _patrol_selected(self):
        rows = { idx.row() for idx in self.patrol_table.selectedIndexes() }
        chosen = []
        for r in rows:
            if r < len(self._patrol_findings):
                chosen.append(self._patrol_findings[r])
        return chosen

    
    def on_patrol_kill(self):
        chosen = [ f for f in self._patrol_selected() if f['kind'] == '进程' ]
        if not chosen:
            self.patrol_status.setText('没有选中可结束的进程项。')
            return None
        names = '、'.join(( f['name'] for f in chosen ))
        ans = QMessageBox.question(self, '确认结束进程', f'''确认结束下面 {len(chosen)} 个进程？\n{names}\n\n请先核对这些程序确实不需要；受系统保护的进程不会被强行结束。''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return None
        self.patrol_status.setText('正在结束选中进程…')
        self._patrol_thread = QThread(self)
        self._patrol_worker = _PatrolKillWorker(chosen, os.getpid())
        self._patrol_worker.moveToThread(self._patrol_thread)
        self._patrol_thread.started.connect(self._patrol_worker.run)
        self._patrol_worker.done.connect(self._on_patrol_kill_done)
        self._patrol_worker.done.connect(self._patrol_thread.quit)
        self._patrol_thread.start()

    
    def _on_patrol_kill_done(self, results):
        ended = sum(( r['status'] == 'ended' for r in results ))
        protected = sum(( r['status'] == 'protected' for r in results ))
        denied = sum(( r['status'] == 'denied' for r in results ))
        self.patrol_status.setText(f'''结束完成：已结束 {ended}，受保护跳过 {protected}，权限不足 {denied}。''')
        self.on_patrol_scan()

    
    def on_patrol_delete(self):
        chosen = [ f for f in self._patrol_selected() if f['kind'] == '文件' ]
        if not chosen:
            self.patrol_status.setText('没有选中可删除的文件项。')
            return None
        paths = [ f['path'] for f in chosen if f.get('path') ]
        if not paths:
            return None
        names = '、'.join(( os.path.basename(p) for p in paths ))
        ans = QMessageBox.question(self, '确认删除文件', f'''确认粉碎删除下面 {len(paths)} 个文件？\n{names}\n\n删除前会先结束相关进程；文件被覆写后无法恢复，请先确认来源和用途。''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return None
        self.patrol_status.setText('正在结束关联进程并删除文件…')
        self._drop_thread = QThread(self)
        self._drop_worker = _DropExecWorker(paths, os.getpid())
        self._drop_worker.moveToThread(self._drop_thread)
        self._drop_thread.started.connect(self._drop_worker.run)
        self._drop_worker.done.connect(self._on_patrol_drop_done)
        self._drop_worker.done.connect(self._drop_thread.quit)
        self._drop_thread.start()

    
    def _on_patrol_drop_done(self, results):
        deleted = sum(( r['status'] == 'deleted' for r in results ))
        failed = sum(( r['status'] in ('delete_failed', 'bad_type') for r in results ))
        self.patrol_status.setText(f'''删除完成：已删 {deleted} 项，失败 {failed} 项。''')
        self.on_patrol_scan()

    # ---- 下载防护（静默下载 / 静默安装 / 主页劫持） -------------------------
    (NG_LEVEL, NG_KIND, NG_NAME, NG_PID, NG_REASON, NG_PATH) = range(6)
    NG_HEADERS = ['等级', '类型', '名称', '进程编号', '说明', '路径']
    _NG_LEVEL_TEXT = {
        netguard.RISK_RED: '红色 · 高危',
        netguard.RISK_AMBER: '黄色 · 存疑',
        netguard.RISK_GREEN: '绿色 · 正常' }
    _NG_LEVEL_COLOR = {
        netguard.RISK_RED: '#e5484d',
        netguard.RISK_AMBER: '#d97706',
        netguard.RISK_GREEN: '#16a34a' }

    def _build_netguard_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('专治「装一个带一串」：这里盯四类东西——正在用静默参数（/S、/quiet）偷偷安装的程序、命中「高速下载器/装机助手」家族的后台、下载和临时目录里新落地的安装包、浏览器主页/搜索被导航站劫持。红色项先核对再处理；结束进程只对有进程编号的项生效，安装包和劫持项请按说明手动处置。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)
        bar = QHBoxLayout()
        self.netguard_scan_btn = QPushButton('立即扫描')
        self.netguard_scan_btn.setObjectName('primary')
        self.netguard_scan_btn.clicked.connect(self.on_netguard_scan)
        self.netguard_kill_btn = QPushButton('结束选中进程')
        self.netguard_kill_btn.setObjectName('danger')
        self.netguard_kill_btn.clicked.connect(self.on_netguard_kill)
        self.netguard_open_btn = QPushButton('打开所在位置')
        self.netguard_open_btn.clicked.connect(self.on_netguard_open)
        self.netguard_open_btn.setToolTip('对安装包/新装软件/劫持项：打开它所在的文件夹；也可以直接双击表格行')
        self.chk_netguard_watch = QCheckBox('持续看护（后台每隔一会儿自动查一遍）')
        self.chk_netguard_watch.setStyleSheet('color:#1f2a37;')
        self.chk_netguard_watch.toggled.connect(self.on_toggle_netguard_watch)
        self.netguard_status = QLabel('还没扫描。点「立即扫描」看看有没有静默下载/安装的痕迹。')
        self.netguard_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.netguard_scan_btn)
        bar.addWidget(self.netguard_kill_btn)
        bar.addWidget(self.netguard_open_btn)
        bar.addSpacing(10)
        bar.addWidget(self.chk_netguard_watch)
        bar.addStretch(1)
        bar.addWidget(self.netguard_status)
        lay.addLayout(bar)
        self.netguard_table = QTableWidget(0, len(self.NG_HEADERS))
        self.netguard_table.setHorizontalHeaderLabels(self.NG_HEADERS)
        self.netguard_table.verticalHeader().setVisible(False)
        self.netguard_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.netguard_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.netguard_table.setAlternatingRowColors(True)
        self.netguard_table.setShowGrid(False)
        nh = self.netguard_table.horizontalHeader()
        nh.setSectionResizeMode(self.NG_PATH, QHeaderView.Stretch)
        nh.setSectionResizeMode(self.NG_REASON, QHeaderView.ResizeToContents)
        for col in (self.NG_LEVEL, self.NG_KIND, self.NG_NAME, self.NG_PID):
            nh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        lay.addWidget(self.netguard_table, 1)
        return page

    def on_netguard_scan(self):
        if self._netguard_thread and self._netguard_thread.isRunning():
            return None
        self.netguard_status.setText('正在扫描静默下载/安装痕迹…')
        self.netguard_scan_btn.setEnabled(False)
        self._netguard_thread = QThread(self)
        self._netguard_worker = _NetGuardScanWorker()
        self._netguard_worker.moveToThread(self._netguard_thread)
        self._netguard_thread.started.connect(self._netguard_worker.run)
        self._netguard_worker.done.connect(self._on_netguard_done)
        self._netguard_worker.done.connect(self._netguard_thread.quit)
        self._netguard_thread.start()

    def _on_netguard_done(self, findings):
        self._netguard_findings = findings
        self.netguard_scan_btn.setEnabled(True)
        self._render_netguard()

    def _render_netguard(self):
        findings = self._netguard_findings
        (red, amber, green) = netguard.count_by_level(findings)
        self.netguard_table.setRowCount(0)
        for f in findings:
            row = self.netguard_table.rowCount()
            self.netguard_table.insertRow(row)
            level_item = QTableWidgetItem(self._NG_LEVEL_TEXT[f['level']])
            level_item.setForeground(QColor(self._NG_LEVEL_COLOR[f['level']]))
            self.netguard_table.setItem(row, self.NG_LEVEL, level_item)
            self.netguard_table.setItem(row, self.NG_KIND, QTableWidgetItem(f['kind']))
            self.netguard_table.setItem(row, self.NG_NAME, QTableWidgetItem(f['name']))
            pid_text = str(f['pid']) if f.get('pid') is not None else '—'
            self.netguard_table.setItem(row, self.NG_PID, QTableWidgetItem(pid_text))
            self.netguard_table.setItem(row, self.NG_REASON, QTableWidgetItem(f['reason']))
            self.netguard_table.setItem(row, self.NG_PATH, QTableWidgetItem(f.get('path') or ''))
        if findings:
            self.netguard_status.setText(f'共 {len(findings)} 项：红色 {red}，黄色 {amber}，绿色 {green}。')
            return None
        self.netguard_status.setText('没发现静默下载/安装的痕迹。')

    def on_toggle_netguard_watch(self, checked):
        if checked:
            self.netguard_status.setText('持续看护已开启：后台每隔一会儿自动查一遍。')
            self._netguard_timer = QTimer(self)
            self._netguard_timer.setInterval(60000)
            self._netguard_timer.timeout.connect(self._on_netguard_tick)
            self._netguard_timer.start()
            return None
        if self._netguard_timer:
            self._netguard_timer.stop()
            self._netguard_timer = None
            return None

    def _on_netguard_tick(self):
        if self._netguard_thread and self._netguard_thread.isRunning():
            return None
        self.on_netguard_scan()

    def _netguard_selected(self):
        rows = { idx.row() for idx in self.netguard_table.selectedIndexes() }
        chosen = []
        for r in rows:
            if r < len(self._netguard_findings):
                chosen.append(self._netguard_findings[r])
        return chosen

    def on_netguard_kill(self):
        selected = self._netguard_selected()
        chosen = [ f for f in selected if f.get('pid') is not None ]
        if not chosen:
            if selected:
                kinds = '、'.join(sorted({ f['kind'] for f in selected }))
                self.netguard_status.setText(f'选中的「{kinds}」不是正在运行的进程，没有进程可结束。点「打开所在位置」查看；不要的软件请到「软件卸载」页卸载（安全软件如 360 有自我保护，只能走它自己的卸载程序）。')
            else:
                self.netguard_status.setText('先在表格里点选一行再操作。双击任意行可以打开所在目录。')
            return None
        names = '、'.join(( f['name'] for f in chosen ))
        ans = QMessageBox.question(self, '确认结束进程', f'确认结束下面 {len(chosen)} 个进程？\n{names}\n\n这些程序疑似在静默下载/安装软件，结束后建议再到「软件卸载」里核对有没有被装上的全家桶。', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return None
        self.netguard_status.setText('正在结束选中进程…')
        self._netguard_thread = QThread(self)
        self._netguard_worker = _NetGuardKillWorker(chosen, os.getpid())
        self._netguard_worker.moveToThread(self._netguard_thread)
        self._netguard_thread.started.connect(self._netguard_worker.run)
        self._netguard_worker.done.connect(self._on_netguard_kill_done)
        self._netguard_worker.done.connect(self._netguard_thread.quit)
        self._netguard_thread.start()

    def on_netguard_open(self):
        chosen = self._netguard_selected()
        if not chosen:
            self.netguard_status.setText('先点选一行，再点「打开所在位置」（或直接双击该行）。')
            return None
        opened = 0
        for f in chosen[:3]:
            p = f.get('path') or ''
            if p:
                self._open_in_explorer(p)
                opened += 1
        if not opened:
            self.netguard_status.setText('选中项没有可打开的路径。')
        elif len(chosen) > 3:
            self.netguard_status.setText('已打开前 3 项的位置（一次最多开 3 个窗口，免得刷屏）。')

    def _on_netguard_kill_done(self, results):
        ended = sum(( r['status'] == 'ended' for r in results ))
        denied = sum(( r['status'] == 'denied' for r in results ))
        protected = sum(( r['status'] == 'protected' for r in results ))
        msg = f'结束完成：已结束 {ended}，权限不足 {denied}'
        if protected:
            msg += f'，受保护跳过 {protected}'
        msg += '。建议再到「软件卸载」核对新装软件。'
        self.netguard_status.setText(msg)
        self.on_netguard_scan()

    # ---- 提权审计（服务权限配置，只读） -------------------------------------
    (AU_LEVEL, AU_NAME, AU_DISPLAY, AU_REASON, AU_PATH) = range(5)
    AU_HEADERS = ['等级', '服务名', '服务显示名', '说明', '路径']
    _AU_LEVEL_TEXT = {
        service_audit.RISK_RED: '红色 · 可提权',
        service_audit.RISK_AMBER: '黄色 · 需核对',
        service_audit.RISK_GREEN: '绿色 · 正常' }
    _AU_LEVEL_COLOR = {
        service_audit.RISK_RED: '#e5484d',
        service_audit.RISK_AMBER: '#d97706',
        service_audit.RISK_GREEN: '#16a34a' }

    def _build_audit_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('这里查的是「普通账号秒变最高权限」的常见根源：以 SYSTEM 身份运行的服务，如果它的程序或所在目录普通用户能改，就等于留了个后门。红色项代表服务程序可被普通用户替换，建议把权限收紧到只允许 SYSTEM 和 Administrators 写入；黄色是服务路径带空格却没加引号，属可被劫持的薄弱配置。本页只读检查，不改你的服务配置。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)
        self.priv_label = QLabel('正在检测当前权限…')
        self.priv_label.setWordWrap(True)
        self.priv_label.setStyleSheet('background-color:#eef6ff; color:#1f4e79; padding:8px 12px; border-radius:8px;')
        lay.addWidget(self.priv_label)
        self._refresh_priv_label()
        bar = QHBoxLayout()
        self.audit_scan_btn = QPushButton('开始审计')
        self.audit_scan_btn.setObjectName('primary')
        self.audit_scan_btn.clicked.connect(self.on_audit_scan)
        self.audit_status = QLabel('还没审计。点「开始审计」检查所有高权限服务的权限配置（约 10 秒）。')
        self.audit_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.audit_scan_btn)
        bar.addStretch(1)
        bar.addWidget(self.audit_status)
        lay.addLayout(bar)
        self.audit_table = QTableWidget(0, len(self.AU_HEADERS))
        self.audit_table.setHorizontalHeaderLabels(self.AU_HEADERS)
        self.audit_table.verticalHeader().setVisible(False)
        self.audit_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.audit_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.audit_table.setAlternatingRowColors(True)
        self.audit_table.setShowGrid(False)
        ah = self.audit_table.horizontalHeader()
        ah.setSectionResizeMode(self.AU_PATH, QHeaderView.Stretch)
        ah.setSectionResizeMode(self.AU_REASON, QHeaderView.ResizeToContents)
        for col in (self.AU_LEVEL, self.AU_NAME, self.AU_DISPLAY):
            ah.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        lay.addWidget(self.audit_table, 1)
        return page

    def _refresh_priv_label(self):
        """显示当前进程的权限体检结果（完整性级别 / 管理员 / 关键特权）。"""
        try:
            r = elevate.capability_report()
            who = '管理员' if r['admin'] else '非管理员'
            dbg = '可用' if r['debug_priv'] else '不可用'
            drv = '可用' if r['load_driver_priv'] else '不可用'
            self.priv_label.setText(
                f"当前进程权限：{r['integrity']} 完整性（{who}）；调试任意进程（SeDebug）：{dbg}；加载内核驱动（SeLoadDriver）：{drv}。"
                "普通窗口一般是 Medium；右键「以管理员身份运行」后是 High；需 SYSTEM 时可走本工具的 SYSTEM 提权。")
        except Exception as e:
            self.priv_label.setText(f'权限检测失败：{e}')

    def on_audit_scan(self):
        if self._audit_thread and self._audit_thread.isRunning():
            return None
        self.audit_status.setText('正在读取服务与权限配置，请稍等…')
        self.audit_scan_btn.setEnabled(False)
        self._audit_thread = QThread(self)
        self._audit_worker = _AuditScanWorker()
        self._audit_worker.moveToThread(self._audit_thread)
        self._audit_thread.started.connect(self._audit_worker.run)
        self._audit_worker.done.connect(self._on_audit_done)
        self._audit_worker.done.connect(self._audit_thread.quit)
        self._audit_thread.start()

    def _on_audit_done(self, findings):
        self._audit_findings = findings
        self.audit_scan_btn.setEnabled(True)
        self._render_audit()

    def _render_audit(self):
        findings = self._audit_findings
        (red, amber, green) = service_audit.count_by_level(findings)
        self.audit_table.setRowCount(0)
        for f in findings:
            row = self.audit_table.rowCount()
            self.audit_table.insertRow(row)
            level_item = QTableWidgetItem(self._AU_LEVEL_TEXT[f['level']])
            level_item.setForeground(QColor(self._AU_LEVEL_COLOR[f['level']]))
            self.audit_table.setItem(row, self.AU_LEVEL, level_item)
            self.audit_table.setItem(row, self.AU_NAME, QTableWidgetItem(f.get('service') or ''))
            self.audit_table.setItem(row, self.AU_DISPLAY, QTableWidgetItem(f['name']))
            self.audit_table.setItem(row, self.AU_REASON, QTableWidgetItem(f['reason']))
            self.audit_table.setItem(row, self.AU_PATH, QTableWidgetItem(f.get('path') or ''))
        if findings:
            self.audit_status.setText(f'共 {len(findings)} 项：可提权 {red}，需核对 {amber}。双击可打开所在目录。')
        else:
            self.audit_status.setText('没发现服务配置提权风险：所有高权限服务的程序都是普通用户改不了的。')

    (DV_VERDICT, DV_NAME, DV_TYPE, DV_SERVICE, DV_START, DV_RISK, DV_ADVICE, DV_PATH) = range(8)
    DV_HEADERS = [
        '结论',
        '驱动文件',
        '类别',
        '服务名',
        '启动类型',
        '风险',
        '说明',
        '路径']
    _DV_VERDICT_COLOR = {
        drivers._VERDICT_KEEP: '#9aa3b2',
        drivers._VERDICT_NORMAL: '#16a34a',
        drivers._VERDICT_CHECK: '#d97706',
        drivers._VERDICT_CAN: '#e5484d' }
    
    def _build_driver_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)
        tip = QLabel('这里列出当前已经加载进内核的设备驱动（用系统公开接口读取，和任务管理器/Process Explorer 看驱动是同一套）。灰色「别删」的是 Windows 系统驱动、安全软件（火绒/360）和反作弊驱动，绝不动；只有标红「可处理」的第三方/捆绑驱动才能勾选。点「停服务并删除」会先拆掉它的开机加载链（服务），再删 .sys 文件本体；内核正在用的驱动当场删不掉，会自动登记为重启后删除，重启电脑后由系统清除。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;')
        lay.addWidget(tip)

        # ---------------- 自研内核驱动 PCKiller 控制区 ----------------
        pck_box = QGroupBox('内核态能力（自研 PCKiller.sys：绕过 ACL / 只读属性 / 260 字符路径限制）')
        pck_lay = QVBoxLayout(pck_box)
        pck_lay.setContentsMargins(10, 8, 10, 8)
        pck_lay.setSpacing(6)
        prow1 = QHBoxLayout()
        self.pck_status = QLabel('状态：未检测')
        self.pck_status.setStyleSheet('color:#5a6675;')
        if not self._sysinfo.get('kernel_ok', True):
            self.pck_status.setText('状态：当前系统 %s 不支持内核驱动（需要 Win10/11）' % self._sysinfo.get('name', ''))
            self.pck_status.setStyleSheet('color:#b25a00;')
        self.pck_refresh_btn = QPushButton('检测状态')
        self.pck_refresh_btn.clicked.connect(self.on_pck_status)
        self.pck_install_btn = QPushButton('安装 / 更新内核驱动')
        self.pck_install_btn.setObjectName('primary')
        self.pck_install_btn.clicked.connect(self.on_pck_install)
        self.pck_uninstall_btn = QPushButton('卸载驱动')
        self.pck_uninstall_btn.clicked.connect(self.on_pck_uninstall)
        prow1.addWidget(self.pck_status, 1)
        prow1.addWidget(self.pck_refresh_btn)
        prow1.addWidget(self.pck_install_btn)
        prow1.addWidget(self.pck_uninstall_btn)
        pck_lay.addLayout(prow1)
        prow2 = QHBoxLayout()
        prow2.addWidget(QLabel('进程编号'))
        self.pck_pid_edit = QLineEdit()
        self.pck_pid_edit.setPlaceholderText('如 1428')
        self.pck_pid_edit.setFixedWidth(90)
        self.pck_kill_btn = QPushButton('内核强杀')
        self.pck_kill_btn.setObjectName('danger')
        self.pck_kill_btn.clicked.connect(self.on_pck_kill)
        prow2.addWidget(self.pck_pid_edit)
        prow2.addWidget(self.pck_kill_btn)
        prow2.addSpacing(16)
        prow2.addWidget(QLabel('文件路径'))
        self.pck_path_edit = QLineEdit()
        self.pck_path_edit.setPlaceholderText(r'C:\Windows\Temp\xxx.tmp')
        self.pck_del_btn = QPushButton('内核强删')
        self.pck_del_btn.setObjectName('danger')
        self.pck_del_btn.clicked.connect(self.on_pck_delete)
        prow2.addWidget(self.pck_path_edit, 1)
        prow2.addWidget(self.pck_del_btn)
        pck_lay.addLayout(prow2)
        self.pck_msg = QLabel('装好驱动后可直接调内核：强杀进程不看 ACL，强删文件不看只读属性和长路径。')
        self.pck_msg.setWordWrap(True)
        self.pck_msg.setStyleSheet('color:#5a6675;')
        pck_lay.addWidget(self.pck_msg)
        lay.addWidget(pck_box)
        self._pck_ready = False

        bar = QHBoxLayout()
        self.driver_scan_btn = QPushButton('刷新驱动列表')
        self.driver_scan_btn.setObjectName('primary')
        self.driver_scan_btn.clicked.connect(self.on_driver_scan)
        self.driver_remove_btn = QPushButton('停服务并删除选中')
        self.driver_remove_btn.setObjectName('danger')
        self.driver_remove_btn.clicked.connect(self.on_driver_remove)
        self.chk_driver_only_hackable = QCheckBox('只看可以处理的')
        self.chk_driver_only_hackable.setChecked(True)
        self.chk_driver_only_hackable.setStyleSheet('color:#1f2a37;')
        self.chk_driver_only_hackable.toggled.connect(self._render_drivers)
        self.driver_status = QLabel('还没读取。点「刷新驱动列表」看看内核里加载了哪些驱动。')
        self.driver_status.setStyleSheet('color:#5a6675;')
        bar.addWidget(self.driver_scan_btn)
        bar.addWidget(self.driver_remove_btn)
        bar.addSpacing(10)
        bar.addWidget(self.chk_driver_only_hackable)
        bar.addStretch(1)
        bar.addWidget(self.driver_status)
        lay.addLayout(bar)
        self.driver_table = QTableWidget(0, len(self.DV_HEADERS))
        self.driver_table.setHorizontalHeaderLabels(self.DV_HEADERS)
        self.driver_table.verticalHeader().setVisible(False)
        self.driver_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.driver_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.driver_table.setAlternatingRowColors(True)
        self.driver_table.setShowGrid(False)
        dh = self.driver_table.horizontalHeader()
        dh.setSectionResizeMode(self.DV_PATH, QHeaderView.Stretch)
        dh.setSectionResizeMode(self.DV_ADVICE, QHeaderView.ResizeToContents)
        for col in (self.DV_VERDICT, self.DV_NAME, self.DV_TYPE, self.DV_SERVICE, self.DV_START, self.DV_RISK):
            dh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        lay.addWidget(self.driver_table, 1)
        self._drivers = []
        self._driver_rows = []
        return page

    
    # ---------------- PCKiller 内核态能力 ----------------
    def _pck_driver_dir(self):
        import sys as _sys
        base = getattr(_sys, '_MEIPASS', None)
        if not base:
            base = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return os.path.join(base, 'drivers')

    def on_pck_status(self):
        if not kernel.is_admin():
            self._pck_ready = False
            self.pck_status.setText('状态：未就绪 · 当前不是管理员（点右边「安装 / 更新内核驱动」会自动弹 UAC 提权重开）')
            self.pck_status.setStyleSheet('color:#b02a37;')
            return None
        r = kernel.self_check()
        if r.get('ok'):
            self._pck_ready = True
            self.pck_status.setText('状态：内核驱动已加载 · ' + str(r.get('detail', '')))
            self.pck_status.setStyleSheet('color:#16a34a;')
        else:
            self._pck_ready = False
            self.pck_status.setText('状态：未就绪 · 驱动没装或没加载（点「安装 / 更新内核驱动」）')
            self.pck_status.setStyleSheet('color:#b02a37;')
        return None

    def _donate_image_paths(self):
        """找收款码图片：优先 wx/zfb 两张，其次单张 donate。返回 [(标签, 路径), ...]。"""
        import sys as _sys
        if getattr(_sys, 'frozen', False):
            base = os.path.join(_sys._MEIPASS, 'app', 'assets')
        else:
            base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'assets')
        pair = []
        for tag, name in (('微信', 'donate_wx'), ('支付宝', 'donate_zfb')):
            for ext in ('.png', '.jpg', '.jpeg'):
                p = os.path.join(base, name + ext)
                if os.path.isfile(p):
                    pair.append((tag, p))
                    break
        if pair:
            return pair
        for ext in ('.png', '.jpg', '.jpeg'):
            p = os.path.join(base, 'donate' + ext)
            if os.path.isfile(p):
                return [('扫码支持', p)]
        return []

    def on_donate(self):
        from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QLabel as _QL,
                                       QVBoxLayout as _QV, QHBoxLayout as _QH,
                                       QLineEdit as _QLE, QPushButton as _QPB)
        from PySide6.QtGui import QPixmap
        dlg = QDialog(self)
        dlg.setWindowTitle('支持作者')
        dlg.setMinimumWidth(430)
        lay = _QV(dlg)
        lay.setSpacing(10)
        head = _QL('这个工具是免费做的，全部功能都不收费。\n'
                   '如果它帮到了你，可以请作者喝杯奶茶，全凭自愿。')
        head.setWordWrap(True)
        lay.addWidget(head)

        found = self._donate_image_paths()
        if not found:
            miss = _QL('收款码还没放进来。\n把图片放到 app/assets/ 下：donate_wx.png / donate_zfb.png\n（或单张 donate.png），重新打包即可生效。')
            miss.setWordWrap(True)
            miss.setStyleSheet('color:#b02a37;')
            lay.addWidget(miss)
        else:
            row = _QH()
            row.setSpacing(14)
            row.addStretch(1)
            for tag, path in found:
                box = _QV()
                cap = _QL(tag)
                cap.setAlignment(Qt.AlignCenter)
                cap.setStyleSheet('font-weight:600; color:#1f2a37;')
                pic = _QL()
                pm = QPixmap(path)
                if pm.isNull():
                    pic.setText('图片读取失败')
                else:
                    pic.setPixmap(pm.scaled(260, 260, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                pic.setAlignment(Qt.AlignCenter)
                box.addWidget(cap)
                box.addWidget(pic)
                row.addLayout(box)
            row.addStretch(1)
            lay.addLayout(row)

        foot = _QL('说明：扫码后是直接转账给我个人，不是购买任何东西。\n'
                   '打赏之后可以找我要一个彩蛋口令，能解锁「彩虹掠过」特效，\n'
                   '解锁以后每次开软件都会放一遍。')
        foot.setWordWrap(True)
        foot.setStyleSheet('color:#6b7686; font-size:12px;')
        lay.addWidget(foot)

        # 彩蛋口令解锁彩虹特效
        code_row = _QH()
        code_edit = _QLE()
        code_edit.setPlaceholderText('彩蛋口令（打赏后向作者要）')
        btn_code = _QPB('解锁')
        code_row.addWidget(code_edit, 1)
        code_row.addWidget(btn_code)
        lay.addLayout(code_row)

        msg = _QL('')
        msg.setWordWrap(True)
        lay.addWidget(msg)

        unlocked = {'now': False}

        def _sync_unlocked():
            code_edit.setEnabled(False)
            btn_code.setEnabled(False)
            msg.setStyleSheet('color:#16a34a;')
            msg.setText('已解锁：彩虹掠过特效（每次启动都会播放）')

        if _load_prefs().get('rainbow_unlocked'):
            _sync_unlocked()

        def _do_unlock():
            if (code_edit.text() or '').strip().upper() == RAINBOW_CODE:
                p = _load_prefs()
                p['rainbow_unlocked'] = True
                _save_prefs(p)
                unlocked['now'] = True
                _sync_unlocked()
            else:
                msg.setStyleSheet('color:#b02a37;')
                msg.setText('口令不对')

        btn_code.clicked.connect(_do_unlock)
        code_edit.returnPressed.connect(_do_unlock)

        bb = QDialogButtonBox(QDialogButtonBox.Ok)
        bb.button(QDialogButtonBox.Ok).setText('知道了')
        bb.accepted.connect(dlg.accept)
        lay.addWidget(bb)

        dlg.finished.connect(lambda _r: self._play_rainbow() if unlocked['now'] else None)
        dlg.exec()

    def _play_rainbow(self):
        try:
            from .rainbow import play_rainbow
            play_rainbow(self)
        except Exception:
            pass

    def _relaunch_as_admin(self, extra_args=''):
        """以管理员身份重启自己（带参数），成功后退出当前实例。返回是否已发起。"""
        import sys
        import ctypes
        from PySide6.QtWidgets import QApplication
        try:
            if getattr(sys, 'frozen', False):
                exe = sys.executable
                params = extra_args
            else:
                exe = sys.executable
                params = '"%s" %s' % (os.path.abspath(sys.argv[0]), extra_args)
            r = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1)
            if r <= 32:
                return False
        except Exception:
            return False
        QApplication.instance().quit()
        return True

    def on_update(self):
        """从 GitHub 拉最新版：后台下载 → 校验 → 自替换重启。"""
        import sys as _sys
        if not getattr(_sys, 'frozen', False):
            QMessageBox.information(self, '更新', '源码运行模式不支持自更新；打包后的 exe 才能用这个按钮。')
            return None
        w = getattr(self, '_update_worker', None)
        if w is not None and w.isRunning():
            return None
        ans = QMessageBox.question(
            self, '检查更新',
            '将从作者的 GitHub 仓库下载最新版（约 45MB）：\n' + UPDATE_REPO_TEXT +
            '\n\n版本相同则不动；有新版会自动关闭程序、替换文件并重启。\n继续？',
            QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
        if ans != QMessageBox.Yes:
            return None
        self.btn_update.setEnabled(False)
        self.btn_update.setText('⏳ 下载中…')
        self._update_worker = _UpdateWorker()
        self._update_worker.done.connect(self._on_update_done)
        self._update_worker.start()
        return None

    def _on_update_done(self, r):
        import subprocess
        import sys as _sys
        import tempfile
        self.btn_update.setEnabled(True)
        self.btn_update.setText('⟳ 更新')
        if not r.get('ok'):
            QMessageBox.warning(self, '更新失败', r.get('msg') or '未知错误')
            return
        if r.get('same'):
            QMessageBox.information(self, '检查更新', r.get('msg') or '已经是最新版。')
            return
        tmp = r.get('tmp')
        target = _sys.executable
        # 更新器批处理：等本进程（含 onefile 父进程）退出 → 替换 → 重启 → 自删
        bat = os.path.join(tempfile.gettempdir(), 'pc_update_%d.cmd' % os.getpid())
        lines = [
            '@echo off',
            'set /a tries=0',
            ':wait',
            'tasklist /FI "PID eq %d" 2>nul | find "%d" >nul' % (os.getpid(), os.getpid()),
            'if not errorlevel 1 (',
            '  set /a tries+=1',
            '  if %tries% geq 60 goto giveup',
            '  timeout /t 1 /nobreak >nul',
            '  goto wait',
            ')',
            'set /a tries=0',
            ':trymove',
            'move /y "%s" "%s" >nul 2>&1' % (tmp, target),
            'if errorlevel 1 (',
            '  set /a tries+=1',
            '  if %tries% geq 30 goto giveup',
            '  timeout /t 1 /nobreak >nul',
            '  goto trymove',
            ')',
            'start "" "%s"' % target,
            'goto done',
            ':giveup',
            'del "%s" >nul 2>&1' % tmp,
            ':done',
            'del "%%~f0"',
        ]
        try:
            with open(bat, 'w', encoding='gbk', errors='ignore') as f:
                f.write('\r\n'.join(lines))
            subprocess.Popen(['cmd.exe', '/c', bat],
                             creationflags=0x08000000 | 0x00000008)  # NO_WINDOW | DETACHED
        except Exception as exc:
            QMessageBox.warning(self, '更新失败', '启动更新器失败：%s' % exc)
            return
        QApplication.instance().quit()

    def on_pck_install(self):
        if not kernel.is_admin():
            if QMessageBox.question(
                    self, '需要管理员权限',
                    '安装内核驱动必须以管理员身份运行。\n\n'
                    '点「是」会重新以管理员身份启动本程序并自动继续安装；点「否」取消。',
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes) == QMessageBox.Yes:
                if not self._relaunch_as_admin('--pck-install'):
                    self.pck_msg.setText('提权被取消或失败（UAC 拒绝）。')
            return None
        d = self._pck_driver_dir()
        sys_path = os.path.join(d, 'PCKiller.sys')
        ca = os.path.join(d, 'ca.crt')
        pub = os.path.join(d, 'publisher.crt')
        if not os.path.isfile(sys_path):
            self.pck_msg.setText('找不到驱动文件：' + sys_path)
            return None
        if QMessageBox.question(self, '安装内核驱动',
                                '将把 PCKiller.sys 装进系统并注册为内核服务。\n'
                                '前提：本机已开启测试签名模式（testsigning on）或已导入自签证书。\n\n继续？',
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes) != QMessageBox.Yes:
            return None
        r = kernel.install_pckiller(sys_path, ca, pub)
        info = r.get('info') or {}
        if r.get('ok'):
            self._pck_ready = True
            self.pck_status.setText('状态：内核驱动已加载 · version=0x%08X' % int(info.get('version') or 0))
            self.pck_status.setStyleSheet('color:#16a34a;')
            self.pck_msg.setText('；'.join(r.get('steps') or [])[-900:])
        else:
            self._pck_ready = False
            self.pck_status.setText('状态：安装失败')
            self.pck_status.setStyleSheet('color:#b02a37;')
            steps_text = '；'.join(r.get('steps') or [])
            query_text = str(r.get('query') or '')
            if '577' in steps_text or '577' in query_text or '0x241' in query_text:
                # 错误 577：内核拒绝自签驱动。给人话，不给天书。
                self.pck_msg.setText(
                    '失败原因（系统错误 577）：Windows 内核拒绝加载自签名驱动。\n'
                    '这是微软的内核安全规则，不是安装包坏了：证书导入其实已成功，卡在最后一步「内核加载」。\n\n'
                    '本机要用它，必须同时满足：① BIOS 关闭 Secure Boot ② 开启测试签名模式并重启。\n'
                    '这两步会降低整机内核防护（bootkit/内核木马防线失效），不建议在日常使用的电脑上开。\n\n'
                    '推荐做法：内核强杀/强删只在测试虚拟机里用（虚拟机已开测试签名，实测可用）。\n'
                    '本机日常清理用「文件删除」页就够了：刨根删除 + SYSTEM 强删 + 重启删除，覆盖绝大多数场景。')
            else:
                self.pck_msg.setText(steps_text[-900:])
        return None

    def on_pck_uninstall(self):
        if not kernel.is_admin():
            if QMessageBox.question(
                    self, '需要管理员权限',
                    '卸载内核驱动必须以管理员身份运行。\n\n'
                    '点「是」会重新以管理员身份启动本程序并自动继续卸载；点「否」取消。',
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes) == QMessageBox.Yes:
                if not self._relaunch_as_admin('--pck-uninstall'):
                    self.pck_msg.setText('提权被取消或失败（UAC 拒绝）。')
            return None
        ok, msg = kernel.uninstall_pckiller()
        self.pck_msg.setText(msg)
        self.on_pck_status()
        return None

    def on_pck_kill(self):
        t = (self.pck_pid_edit.text() or '').strip()
        if not t.isdigit():
            self.pck_msg.setText('先填一个进程编号（纯数字），可在上面进程表里看。')
            return None
        pid = int(t)
        if pid in (0, 4):
            self.pck_msg.setText('0 和 4 是系统空闲/系统进程，内核里直接拒绝，别动。')
            return None
        if QMessageBox.question(self, '内核强杀',
                                '用内核驱动直接终止 PID %d？\n不经过用户态权限检查，进程会立刻消失，未保存的数据会丢。' % pid,
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return None
        r = kernel.pck_kill(pid)
        st = r.get('ntstatus')
        if r.get('ok'):
            self.pck_msg.setText('内核强杀成功：PID %d 已终止（ntstatus=0）。' % pid)
        else:
            self.pck_msg.setText('内核强杀失败：PID %d，ntstatus=%s %s' % (
                pid, ('0x%08X' % st) if isinstance(st, int) else str(st), r.get('error', '') or ''))
        return None

    def on_pck_delete(self):
        p = (self.pck_path_edit.text() or '').strip().strip('"')
        if not p:
            self.pck_msg.setText('先填要删的文件完整路径。')
            return None
        if not os.path.exists(p):
            self.pck_msg.setText('路径不存在：' + p)
            return None
        if QMessageBox.question(self, '内核强删',
                                '用内核驱动直接删除？\n%s\n\n不走回收站，删了找不回。' % p,
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return None
        r = kernel.pck_delete(p)
        st = r.get('ntstatus')
        if r.get('ok'):
            self.pck_msg.setText('内核强删成功：' + p)
        else:
            self.pck_msg.setText('内核强删失败：ntstatus=%s，文件仍存在=%s' % (
                ('0x%08X' % st) if isinstance(st, int) else str(st), not r.get('deleted', False)))
        return None

    def on_driver_scan(self):
        if getattr(self, '_driver_thread', None) and self._driver_thread.isRunning():
            return None
        self.driver_scan_btn.setEnabled(False)
        self.driver_status.setText('正在枚举内核已加载驱动…')
        self._driver_thread = QThread(self)
        self._driver_worker = _DriverScanWorker()
        self._driver_worker.moveToThread(self._driver_thread)
        self._driver_thread.started.connect(self._driver_worker.run)
        self._driver_worker.done.connect(self._on_driver_scan_done)
        self._driver_worker.done.connect(self._driver_thread.quit)
        self._driver_thread.start()

    
    def _on_driver_scan_done(self, items):
        self.driver_scan_btn.setEnabled(True)
        self._drivers = items
        (can, check, keep) = drivers.count_by_verdict(items)
        self.driver_status.setText(f'''共 {len(items)} 个已加载驱动：可处理 {can}，先核对 {check}，别删 {keep}。''' if items else '没有解析到已加载的驱动文件。')
        self._render_drivers()

    
    def _render_drivers(self):
        only = self.chk_driver_only_hackable.isChecked()
        self.driver_table.setRowCount(0)
        self._driver_rows = []
        for d in self._drivers:
            if only and d['verdict'] != drivers._VERDICT_CAN:
                continue
            row = self.driver_table.rowCount()
            self.driver_table.insertRow(row)
            v_item = QTableWidgetItem(d['verdict'])
            if d['verdict'] == drivers._VERDICT_CAN:
                v_item.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                v_item.setCheckState(Qt.Unchecked)
            else:
                v_item.setFlags(Qt.NoItemFlags)
            color = self._DV_VERDICT_COLOR.get(d['verdict'])
            if color:
                v_item.setForeground(QColor(color))
            self.driver_table.setItem(row, self.DV_VERDICT, v_item)
            self.driver_table.setItem(row, self.DV_NAME, QTableWidgetItem(d['name']))
            self.driver_table.setItem(row, self.DV_TYPE, QTableWidgetItem(d['driver_type']))
            self.driver_table.setItem(row, self.DV_SERVICE, QTableWidgetItem(d['service_name']))
            self.driver_table.setItem(row, self.DV_START, QTableWidgetItem(d['start_type']))
            self.driver_table.setItem(row, self.DV_RISK, QTableWidgetItem(d['risk']))
            self.driver_table.setItem(row, self.DV_ADVICE, QTableWidgetItem(d['advice']))
            self.driver_table.setItem(row, self.DV_PATH, QTableWidgetItem(d['path']))
            self._driver_rows.append(d)
            if d['verdict'] != drivers._VERDICT_CAN:
                for col in range(len(self.DV_HEADERS)):
                    it = self.driver_table.item(row, col)
                    if it is not None:
                        it.setForeground(QColor('#9aa3b2'))

    
    def _driver_selected(self):
        chosen = []
        for row in range(self.driver_table.rowCount()):
            if row >= len(self._driver_rows):
                continue
            d = self._driver_rows[row]
            if d['verdict'] != drivers._VERDICT_CAN:
                continue
            it = self.driver_table.item(row, self.DV_VERDICT)
            if it is not None and it.checkState() == Qt.Checked:
                chosen.append(d)
        return chosen

    
    def on_driver_remove(self):
        if getattr(self, '_driver_thread', None) and self._driver_thread.isRunning():
            return None
        chosen = self._driver_selected()
        if not chosen:
            self.driver_status.setText('没有勾选可处理的驱动。只有标红「可处理」的第三方/捆绑驱动才能删。')
            return None
        names = '、'.join(( d['name'] for d in chosen[:8] ))
        more = '' if len(chosen) <= 8 else f''' 等 {len(chosen)} 个'''
        ans = QMessageBox.question(self, '确认处理内核驱动', f'''即将停止并删除下面 {len(chosen)} 个第三方驱动：\n{names}{more}\n\n会先拆掉它们的开机加载服务，再删 .sys 文件本体；内核正在加载的驱动会登记为「重启后删除」。\n系统驱动、安全软件、反作弊驱动不在可处理范围内。确认继续？''', QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return None
        self.driver_remove_btn.setEnabled(False)
        self.driver_status.setText('正在停服务并删除驱动…')
        self._driver_thread = QThread(self)
        self._driver_worker = _DriverRemoveWorker(chosen, os.getpid())
        self._driver_worker.moveToThread(self._driver_thread)
        self._driver_thread.started.connect(self._driver_worker.run)
        self._driver_worker.progress.connect((lambda i, t, n: self.driver_status.setText(f'''正在处理第 {i}/{t} 项：{n}''')))
        self._driver_worker.done.connect(self._on_driver_remove_done)
        self._driver_worker.done.connect(self._driver_thread.quit)
        self._driver_thread.start()

    
    def _on_driver_remove_done(self, results):
        self.driver_remove_btn.setEnabled(True)
        need_reboot = 0
        for r in results:
            if r.get('file') in ('partial', 'delete_failed'):
                need_reboot += 1
        done = sum(( 1 for r in results if r.get('file') == 'deleted' ))
        msg = f'''处理完成：已删 {done} 项'''
        if need_reboot:
            msg += f'''，{need_reboot} 项登记为重启后删除'''
        msg += '。正在重新读取驱动列表。'
        self.driver_status.setText(msg)
        self.on_driver_scan()

    
    def closeEvent(self, event):
        # 1) 立即停掉所有后台定时器（含下载防护看护），退出不再等待
        for attr in ('_patrol_timer', '_netguard_timer', '_pb_timer', '_continuous_timer', '_size_timer'):
            t = getattr(self, attr, None)
            if t:
                try:
                    t.stop()
                except Exception:
                    pass
                setattr(self, attr, None)
        # 2) 退出前复检用「最近一次巡检的缓存结果」，不再现场重扫
        #    （旧版在这里同步跑 patrol.scan_all，要枚举进程+扫文件+跑 PowerShell，
        #      界面直接冻结被 Windows 判「未响应」）
        try:
            red = patrol.red_findings(self._patrol_findings or [])
        except Exception:
            red = []
        if red:
            lines = [f'最近一次巡检还有 {len(red)} 个红色风险项没处理：']
            for f in red[:8]:
                lines.append(f'· [{f["kind"]}] {f["name"]}')
            if len(red) > 8:
                lines.append(f'…其余 {len(red) - 8} 项见「防护巡检」页。')
            lines.append('\n确认要直接退出吗？选「否」回到巡检页继续处理。')
            ans = QMessageBox.question(self, '退出前复检', '\n'.join(lines), QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ans != QMessageBox.Yes:
                event.ignore()
                self.tabs.setCurrentIndex(4)  # 防护巡检页
                return None
        # 3) 线程收尾：短等待，绝不长时间阻塞关闭
        for attr, ms in (('_patrol_thread', 1200), ('_netguard_thread', 1200), ('_audit_thread', 1200),
                         ('_clean_thread', 1200), ('_drop_thread', 2000), ('_driver_thread', 2000)):
            th = getattr(self, attr, None)
            if th and th.isRunning():
                try:
                    th.quit()
                    th.wait(ms)
                except Exception:
                    pass
        try:
            self._pb_engine.shutdown()
        except Exception:
            pass
        super().closeEvent(event)


