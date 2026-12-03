# Source Generated with Decompyle++
# File: main_window.pyc (Python 3.10)

'''main_window.py — 后台进程清理器主界面（PySide6，面向新手）。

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
import psutil
from PySide6.QtCore import Qt, QObject, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QScrollArea, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
from .. import collector, droptarget, drivers, junk_cleaner, memory_cleaner, patrol, probalance, priorities, risk, services, terminator, uninstaller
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
        for i, rule in enumerate(junk_cleaner.RULES):
            self.progress.emit(i + 1, rule['name'])
            
            try:
                results.append(junk_cleaner.scan_rule(rule))
                continue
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
                continue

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


class MainWindow(QMainWindow):
    
    def __init__(self):
        super().__init__()
        self.infos = []
        self._visible = []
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
        self._pb_engine = probalance.ProBalanceEngine(os.getpid())
        self._pb_timer = None
        self._size_worker = _SizeWorker()
        self._size_timer = QTimer(self)
        self._size_timer.setInterval(150)
        self._size_timer.timeout.connect(self._pump_sizes)
        self._size_timer.start()
        terminator.set_pre_terminate_hook(self._pb_engine.forget)
        self._setup_ui()
        self.refresh()

    
    def _setup_ui(self):
        self.setWindowTitle('后台进程清理器')
        self.resize(1320, 820)
        self.setStyleSheet(APP_STYLE)
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)
        title_row = QHBoxLayout()
        title = QLabel('后台进程清理器')
        title.setStyleSheet('font-size:20px; font-weight:700; color:#1f2a37;')
        subtitle = QLabel('结束顽固后台 · 清理垃圾 · 卸载残留，全部双击即用')
        subtitle.setStyleSheet('color:#6b7686; font-size:12px;')
        title_row.addWidget(title)
        title_row.addSpacing(10)
        title_row.addWidget(subtitle)
        title_row.addStretch(1)
        outer.addLayout(title_row)
        self.tabs = QTabWidget()
        outer.addWidget(self.tabs, 1)
        self.tab_process = QWidget()
        self.tabs.addTab(self.tab_process, '后台进程')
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
        self.chk_probalance = QCheckBox('动态优化（实验性）：自动降低持续高占用后台进程的优先级；仅本次运行有效，关闭或退出会恢复，被强杀则不恢复。')
        self.chk_probalance.setStyleSheet('color:#1f2a37;')
        self.chk_probalance.toggled.connect(self.on_toggle_probalance)
        pb_row.addWidget(self.chk_probalance)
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
        self.status = QLabel('就绪')
        self.status.setStyleSheet('color:#5a6675; padding:2px 4px;')
        root.addWidget(self.status)
        self.tabs.addTab(self._build_junk_page(), '垃圾清理')
        self.tabs.addTab(self._build_uninstall_page(), '软件卸载')
        self.tabs.addTab(self._build_file_page(), '文件删除')
        self.tabs.addTab(self._build_patrol_page(), '防护巡检')
        self.tabs.addTab(self._build_driver_page(), '内核/驱动')
        self.tabs.currentChanged.connect(self._on_tab_changed)
        QTimer.singleShot(200, self._auto_load_apps)

    
    def showEvent(self, event):
        super().showEvent(event)
        if not self._native_drop_on:
            QTimer.singleShot(0, self._enable_native_drop)
        if not getattr(self, '_auto_refreshed', False):
            self._auto_refreshed = True
            QTimer.singleShot(1200, self.refresh)
            return None

    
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

    
    def _on_tab_changed(self, index):
        '''切页签时按需自动刷新：软件卸载没数据就读一次，回到进程页就重扫。'''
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
        if label == '内核/驱动':
            if not getattr(self, '_drivers', None):
                self.on_driver_scan()
                return None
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
        self.status.setText(f'''共 {n} 个进程：可考虑关 {close}，先核对 {check}，别关 {keep}。''')

    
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

    
    def on_toggle_probalance(self, checked):
        if checked:
            self._pb_engine.set_enabled(True)
            self._pb_last_collect = 0.0
            self._pb_timer = QTimer(self)
            self._pb_timer.setInterval(1000)
            self._pb_timer.timeout.connect(self._on_pb_tick)
            self._pb_timer.start()
            self.status.setText('动态优化已开启：自动降低持续高占用的后台进程优先级。')
            return None
        if self._pb_timer:
            self._pb_timer.stop()
            self._pb_timer = None
        self._pb_engine.set_enabled(False)  # shutdown 全量还原
        self._summarize()

    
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
        patrol_was_on = bool(self._patrol_timer)
        if self._patrol_timer:
            self._patrol_timer.stop()
            self._patrol_timer = None
        if self._patrol_thread and self._patrol_thread.isRunning():
            self._patrol_thread.quit()
            self._patrol_thread.wait(10000)
        
        try:
            final_findings = patrol.scan_all(os.getpid())
            red = patrol.red_findings(final_findings)
        except Exception:
            red = []

        if red:
            lines = [
                f'''退出前复检发现 {len(red)} 个红色风险项还没处理：''']
            for f in red[:8]:
                lines.append(f'''· [{f['kind']}] {f['name']}''')
            if len(red) > 8:
                lines.append(f'''…其余 {len(red) - 8} 项见「防护巡检」页。''')
            lines.append('\n确认要直接退出吗？选「否」回到巡检页继续处理。')
            ans = QMessageBox.question(self, '退出前复检', '\n'.join(lines), QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ans != QMessageBox.Yes:
                event.ignore()
                if patrol_was_on:
                    self.on_toggle_patrol_continuous(True)
                return None
        if self._pb_timer:
            self._pb_timer.stop()
            self._pb_timer = None
        try:
            self._pb_engine.shutdown()
        except Exception:
            pass
        if self._continuous_timer:
            self._continuous_timer.stop()
        if self._clean_thread and self._clean_thread.isRunning():
            self._clean_thread.quit()
            self._clean_thread.wait(3000)
        if self._drop_thread and self._drop_thread.isRunning():
            self._drop_thread.quit()
            self._drop_thread.wait(60000)
        if getattr(self, '_driver_thread', None) and self._driver_thread.isRunning():
            self._driver_thread.quit()
            self._driver_thread.wait(60000)
        # 体积估算收尾：停掉主线程收割定时器，后台线程是守护线程会随进程退出。
        try:
            if getattr(self, '_size_timer', None):
                self._size_timer.stop()
        except Exception:
            pass
        super().closeEvent(event)


