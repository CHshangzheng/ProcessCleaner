# -*- coding: utf-8 -*-
"""main_window.py — 后台进程清理器主界面（PySide6，面向新手）。

界面口径：
    - 可考虑关闭的排在前面，系统程序 / 正在使用的软件灰色沉底、不可勾选；
    - 每行给一句白话结论、说明和中文类型，不让用户自己猜；
    - 只结束用户勾选、且非受保护/非在用的进程，结束前二次确认；
    - “极限清理”放在后台线程执行，不卡住界面，结果内联显示；
    - 底部拖拽卡片：拖入程序/快捷方式，先停服务、结束进程、清自启项，再删除文件；
    - 不提供“一键全部结束”。
"""

import os
import ctypes
import sys

from PySide6.QtCore import Qt, QObject, QThread, Signal, QTimer
from PySide6.QtGui import QColor, QIcon, QPalette
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QScrollArea, QTabWidget, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from .. import (
    collector, droptarget, drivers, junk_cleaner, memory_cleaner, patrol,
    risk, services, silguard, terminator, uninstaller,
)
from .drop_cards import DropCard
from .watchlist_dialog import WatchlistDialog

COL_CHECK, COL_PID, COL_NAME, COL_CATEGORY = 0, 1, 2, 3
COL_CPU, COL_MEM, COL_VERDICT, COL_ADVICE, COL_PATH, COL_TAGS = 4, 5, 6, 7, 8, 9
HEADERS = ["", "进程编号", "名称", "类型", "处理器占用", "内存占用", "结论", "说明", "路径", "标签"]

VIEW_HANDLABLE = "只看可以处理的"
VIEW_ALL = "全部进程（含系统/在用）"


def _locate_icon():
    """在源码目录 / onefile 解压目录 / exe 旁定位 app.ico；找不到返回 None。"""
    here = os.path.dirname(os.path.abspath(__file__))
    roots = [
        getattr(sys, "_MEIPASS", None),
        os.path.dirname(os.path.abspath(sys.executable)),
        here,
        os.path.dirname(here),
    ]
    for base in roots:
        if not base:
            continue
        for rel in ("icons/app.ico", "app.ico"):
            p = os.path.join(base, rel)
            if os.path.exists(p):
                return p
    return None


def _app_icon():
    """返回程序图标 QIcon；资源缺失时返回空图标，不影响启动。"""
    path = _locate_icon()
    if path:
        return QIcon(path)
    return QIcon()

FILTER_ALL = "全部"

# 垃圾清理页列
JC_CHECK, JC_NAME, JC_DESC, JC_SIZE, JC_LEVEL = 0, 1, 2, 3, 4
JC_HEADERS = ["", "项目", "说明", "可清理", "等级"]

# 软件卸载页列
UA_NAME, UA_VER, UA_PUB, UA_LOC, UA_SIZE = 0, 1, 2, 3, 4
UA_HEADERS = ["软件名称", "版本", "发布者", "安装目录", "占用"]

_STATE_TEXT = {
    "succeeded": "成功",
    "unsupported": "系统不支持",
    "denied": "权限不足",
    "failed": "失败",
}

# 整窗配色（浅色现代风）。
APP_STYLE = """
QMainWindow, QWidget{background:#f3f5f9;}
QTableWidget{background:#ffffff; border:1px solid #e3e8ef; border-radius:10px;
    gridline-color:#eef1f6; alternate-background-color:#fafbfd;}
QTableWidget::item{padding:4px 6px;}
QHeaderView::section{background:#eef2f7; color:#3d4a5c; padding:6px;
    border:none; border-bottom:1px solid #e3e8ef; font-weight:600;}
QLineEdit, QComboBox{background:#ffffff; border:1px solid #d6dde6; border-radius:8px;
    padding:6px 10px; color:#1f2a37;}
QLineEdit:focus, QComboBox:focus{border:1px solid #4f7cff;}
QPushButton{background:#ffffff; color:#1f2a37; border:1px solid #d6dde6;
    border-radius:8px; padding:7px 14px;}
QPushButton:hover{background:#eef2f7;}
QPushButton:disabled{color:#a0a8b5; background:#eceff3;}
QPushButton#primary{background:#2f6bff; color:#ffffff; border:none; font-weight:600;}
QPushButton#primary:hover{background:#2a5fe0;}
QPushButton#danger{background:#e5484d; color:#ffffff; border:none; font-weight:600;}
QPushButton#danger:hover{background:#d13438;}
QScrollArea{border:none;}
"""


class _CleanWorker(QObject):
    """在后台线程执行内存清理，避免阻塞界面主线程。"""

    progress = Signal(int, str, dict)
    done = Signal(dict)

    def __init__(self, skip_slow=False):
        super().__init__()
        self.skip_slow = skip_slow

    def run(self):
        report = memory_cleaner.cleanup(
            progress=lambda i, label, step: self.progress.emit(i, label, step),
            skip_slow=self.skip_slow,
        )
        self.done.emit(report)


class _JunkScanWorker(QObject):
    """后台扫描垃圾占用，逐个规则回报进度。"""

    progress = Signal(int, str)
    done = Signal(list)

    def run(self):
        results = []
        total = len(junk_cleaner.RULES)
        for i, rule in enumerate(junk_cleaner.RULES):
            self.progress.emit(i + 1, rule["name"])
            try:
                results.append(junk_cleaner.scan_rule(rule))
            except Exception:  # noqa: BLE001
                results.append({
                    "id": rule["id"], "name": rule["name"], "desc": rule["desc"],
                    "level": rule["level"], "admin": rule["admin"],
                    "size": 0, "items": 0, "targets": [], "need_admin": False,
                })
        self.done.emit(results)


class _JunkCleanWorker(QObject):
    """后台清理选中的垃圾项目。"""

    progress = Signal(int, str)
    item_done = Signal(dict)
    done = Signal(list)

    def __init__(self, rules):
        super().__init__()
        self.rules = rules

    def run(self):
        results = []
        for i, rule in enumerate(self.rules):
            self.progress.emit(i + 1, rule["name"])
            try:
                r = junk_cleaner.clean_rule(rule)
            except Exception as exc:  # noqa: BLE001
                r = {"id": rule["id"], "name": rule["name"], "freed": 0,
                     "removed": 0, "failed": 1, "elapsed_ms": 0, "ok": False,
                     "error": str(exc)}
            results.append(r)
            self.item_done.emit(r)
        self.done.emit(results)


class _DropExecWorker(QObject):
    """后台逐项执行「结束进程并删除」，避免界面未响应。"""

    progress = Signal(int, int, str)
    done = Signal(list)

    def __init__(self, paths, self_pid):
        super().__init__()
        self.paths = paths
        self.self_pid = self_pid

    def run(self):
        results = []
        total = len(self.paths)
        for i, p in enumerate(self.paths, 1):
            name = os.path.basename(str(p).rstrip("\\/")) or str(p)
            self.progress.emit(i, total, name)
            try:
                results.extend(droptarget.close_and_drop([p], self.self_pid))
            except Exception as exc:  # noqa: BLE001
                results.append({
                    "path": p, "name": name, "target": "", "family": None,
                    "status": "delete_failed", "reason": f"出错：{exc}",
                    "procs": [], "services": [], "startups": [], "startup_files": [],
                    "tasks": [], "firewall": [], "regs": [],
                })
        self.done.emit(results)


class _PatrolScanWorker(QObject):
    """后台跑一遍防护巡检（只读扫描，不改系统）。"""

    done = Signal(list)

    def run(self):
        findings = patrol.scan_all(os.getpid())
        self.done.emit(findings)


class _KillAndPersistWorker(QObject):
    """结束选中进程，并按路径/名称清掉对应自启项、服务、计划任务，防止复活。

    全部复用 services 里既有的受保护判断与公开命令行接口；清理失败如实计数，
    不绕过权限、不加载驱动。
    """

    done = Signal(dict)

    def __init__(self, infos, self_pid):
        super().__init__()
        self.infos = infos
        self.self_pid = self_pid

    def _clean_persist(self, info, persist):
        target = info.exe or ""
        key = os.path.splitext(info.name or "")[0].lower()
        try:
            for item in services.match_startup(target, key):
                ok, _ = services.delete_startup_value(item)
                persist["startups" if ok else "denied"] += 1
            for f in services.match_startup_folder(target, key):
                ok, _ = services.delete_startup_file(f["path"])
                persist["startup_files" if ok else "denied"] += 1
            for svc in services.match_services(target, key):
                ok, _ = services.delete_service(svc["name"])
                persist["services" if ok else "denied"] += 1
            tasks, _errs = services.delete_matching_tasks(target, key)
            persist["tasks"] += len(tasks)
        except Exception:  # noqa: BLE001
            pass

    def run(self):
        results = []
        persist = {"startups": 0, "startup_files": 0, "services": 0,
                   "tasks": 0, "denied": 0}
        for info in self.infos:
            r = terminator.terminate_one(info, self.self_pid)
            results.append(r)
            if r["status"] == "ended":
                self._clean_persist(info, persist)
        self.done.emit({"results": results, "persist": persist})


class _DriverScanWorker(QObject):
    """后台枚举当前已加载进内核的设备驱动（只读，不改系统）。"""

    done = Signal(list)

    def run(self):
        try:
            items = drivers.list_loaded_drivers()
            # 并入未加载但登记残留的驱动服务（.sys 已失效）。
            orphan_names = {d["service_name"].lower() for d in items}
            for orphan in drivers.list_orphan_driver_services():
                if orphan["service_name"].lower() not in orphan_names:
                    items.append(orphan)
            items.sort(key=lambda d: (drivers.VERDICT_ORDER.get(d["verdict"], 9), d["name"]))
        except Exception:  # noqa: BLE001
            items = []
        self.done.emit(items)


class _DriverRemoveWorker(QObject):
    """后台处置选中驱动：停并删它的服务 + 关占用进程 + 删 .sys 文件（删不掉登记重启删）。"""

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
            name = d.get("name") or ""
            self.progress.emit(i, total, name)
            entry = {"name": name, "service": "", "svc_msg": "", "file": "", "file_msg": ""}
            # 执行前再按最新路径复核一次；系统/安全/信息受限项即使旧列表被勾选也不删。
            latest = drivers.evaluate_driver(name, d.get("path") or "", None)
            if latest["verdict"] == drivers._VERDICT_KEEP:
                entry["file"] = "protected"
                entry["file_msg"] = latest["advice"]
                results.append(entry)
                continue
            # 1) 停并删服务（内核驱动本体是服务，先拆服务链，防止开机又加载回来）。
            svc_name = d.get("service_name") or ""
            if svc_name and services.is_protected_service(svc_name):
                entry["service"] = svc_name
                entry["svc_msg"] = "受保护服务，未停止或删除"
            elif svc_name:
                ok, msg = services.delete_service(svc_name)
                entry["service"] = svc_name
                entry["svc_msg"] = msg
            # 2) 删驱动文件本体：交给拖拽流程（停占用进程 + 覆写删 + 删不掉登记重启删）。
            # 残留服务（orphan）对应的 .sys 已不存在，只清服务、不再走文件删除。
            path = d.get("path") or ""
            if d.get("orphan"):
                entry["file"] = "missing"
                entry["file_msg"] = "驱动文件已不存在，无需删除文件，仅清理残留服务。"
            elif path:
                try:
                    res = droptarget.close_and_drop([path], self.self_pid)
                    r = res[0] if res else {}
                    st = r.get("status", "")
                    entry["file"] = st
                    entry["file_msg"] = r.get("reason", "")
                except Exception as exc:  # noqa: BLE001
                    entry["file"] = "delete_failed"
                    entry["file_msg"] = f"出错：{exc}"
            else:
                entry["file"] = "missing"
                entry["file_msg"] = "没有解析到驱动文件路径"
            results.append(entry)
        self.done.emit(results)


# ---------------------------------------------------------------- 管理员拖放
# Windows 的 UIPI 会拦住「普通权限的资源管理器 → 管理员窗口」的拖拽消息，
# 导致 Qt 自带的 OLE 拖放在提权后完全收不到事件。这里退回系统原生的
# WM_DROPFILES 通路：撤掉 Qt 的 OLE 注册 → DragAcceptFiles 注册窗口 →
# 放行 WM_DROPFILES / WM_COPYDATA / WM_COPYGLOBALDATA 三类消息。
WM_DROPFILES = 0x0233
WM_COPYDATA = 0x0048
WM_COPYGLOBALDATA = 0x0049
MSGFLT_ALLOW = 1


class _WinMSG(ctypes.Structure):
    # 只用来读 hwnd / message / wParam，后面字段按 64 位对齐补齐。
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("message", ctypes.c_uint),
        ("_pad", ctypes.c_uint),
        ("wParam", ctypes.c_void_p),
        ("lParam", ctypes.c_void_p),
        ("time", ctypes.c_uint),
        ("pt_x", ctypes.c_long),
        ("pt_y", ctypes.c_long),
    ]


_apis = None


def _native_apis():
    global _apis
    if _apis is None:
        user32 = ctypes.WinDLL("user32.dll")
        shell32 = ctypes.WinDLL("shell32.dll")
        ole32 = ctypes.WinDLL("ole32.dll")
        user32.ChangeWindowMessageFilterEx.argtypes = [
            ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p
        ]
        user32.ChangeWindowMessageFilterEx.restype = ctypes.c_bool
        shell32.DragAcceptFiles.argtypes = [ctypes.c_void_p, ctypes.c_bool]
        ole32.RevokeDragDrop.argtypes = [ctypes.c_void_p]
        ole32.RevokeDragDrop.restype = ctypes.c_long
        shell32.DragQueryFileW.argtypes = [
            ctypes.c_void_p, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_uint
        ]
        shell32.DragQueryFileW.restype = ctypes.c_uint
        shell32.DragFinish.argtypes = [ctypes.c_void_p]
        _apis = (user32, shell32, ole32)
    return _apis


def _read_hdrop(hdrop):
    """从 WM_DROPFILES 的 HDROP 里把路径全读出来。"""
    _, shell32, _ = _native_apis()
    count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
    paths = []
    for i in range(count):
        buf = ctypes.create_unicode_buffer(1024)
        if shell32.DragQueryFileW(hdrop, i, buf, 1024) and buf.value:
            paths.append(buf.value)
    shell32.DragFinish(hdrop)
    return paths


class _DropFrame(QFrame):
    """接受文件/快捷方式拖入的虚线框。"""

    pathsDropped = Signal(list)

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        self.setStyleSheet(
            "QFrame{border:2px dashed #c4cdda; border-radius:12px; background:#f8fafc;}"
        )

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            self.setStyleSheet(
                "QFrame{border:2px dashed #2f6bff; border-radius:12px; background:#eef3ff;}"
            )
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self.setStyleSheet(
            "QFrame{border:2px dashed #c4cdda; border-radius:12px; background:#f8fafc;}"
        )

    def dropEvent(self, event):
        self.setStyleSheet(
            "QFrame{border:2px dashed #c4cdda; border-radius:12px; background:#f8fafc;}"
        )
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.pathsDropped.emit(paths)
            event.acceptProposedAction()
        else:
            event.ignore()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowIcon(_app_icon())
        self.infos = []
        self._visible = []
        self._cards = {}  # path -> DropCard
        self._clean_thread = None
        self._clean_worker = None
        self._continuous_timer = None
        self._native_drop_on = False
        self._drop_thread = None
        self._drop_worker = None
        self._kill_thread = None
        self._kill_worker = None
        self._patrol_thread = None
        self._patrol_worker = None
        self._patrol_timer = None
        self._patrol_findings = []
        self._sil_watcher = None
        self._sil_timer = None
        self._setup_ui()
        self.refresh()

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        self.setWindowTitle("后台进程清理器")
        self.resize(1320, 820)
        self.setStyleSheet(APP_STYLE)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)

        title_row = QHBoxLayout()
        title = QLabel("后台进程清理器")
        title.setStyleSheet("font-size:20px; font-weight:700; color:#1f2a37;")
        subtitle = QLabel("结束顽固后台 · 清理垃圾 · 卸载残留，全部双击即用")
        subtitle.setStyleSheet("color:#6b7686; font-size:12px;")
        title_row.addWidget(title)
        title_row.addSpacing(10)
        title_row.addWidget(subtitle)
        title_row.addStretch(1)
        outer.addLayout(title_row)

        self.tabs = QTabWidget()
        outer.addWidget(self.tabs, 1)

        self.tab_process = QWidget()
        self.tabs.addTab(self.tab_process, "后台进程")
        root = QVBoxLayout(self.tab_process)
        root.setContentsMargins(2, 6, 2, 2)
        root.setSpacing(10)

        # 新手提示条
        tip = QLabel(
            "看法：排在前面、结论是「可考虑关」的，才是可以考虑关闭的后台程序；"
            "灰色行是系统程序或你正在用的软件，勾不掉，不用担心误关。拿不准的程序，先别关。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        root.addWidget(tip)

        # 工具条
        bar = QHBoxLayout()
        self.btn_refresh = QPushButton("刷新")
        self.btn_refresh.clicked.connect(self.refresh)

        self.search = QLineEdit()
        self.search.setPlaceholderText("搜索名称 / 进程编号 / 路径…")
        self.search.textChanged.connect(self.render)

        self.view = QComboBox()
        self.view.addItems([VIEW_HANDLABLE, VIEW_ALL])
        self.view.currentTextChanged.connect(self.render)

        self.filter = QComboBox()
        self.filter.addItems([
            FILTER_ALL, risk.VERDICT_CLOSE, risk.VERDICT_CHECK,
            risk.VERDICT_NORMAL, risk.VERDICT_KEEP,
        ])
        self.filter.currentTextChanged.connect(self.render)

        self.btn_kill = QPushButton("结束选中进程")
        self.btn_kill.setObjectName("danger")
        self.btn_kill.clicked.connect(self.on_kill)

        self.btn_clean = QPushButton("整理内存（极限清理）")
        self.btn_clean.setObjectName("primary")
        self.btn_clean.clicked.connect(self.on_clean_memory)

        bar.addWidget(self.btn_refresh)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.view)
        bar.addWidget(self.filter)
        bar.addWidget(self.btn_kill)
        root.addLayout(bar)

        # 表格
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
        for col in (COL_PID, COL_CPU, COL_MEM, COL_VERDICT, COL_CATEGORY, COL_TAGS):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.table.cellDoubleClicked.connect(
            lambda r, c: self._reveal_cell(self.table, r, c, COL_PATH))
        root.addWidget(self.table, 1)

        # 内存清理区放在进程列表最底部：按钮 + 持续清理/快速模式开关。
        mem_row = QHBoxLayout()
        self.chk_continuous = QCheckBox("持续清理（后台每隔一会儿自动整理内存）")
        self.chk_continuous.setStyleSheet("color:#1f2a37;")
        self.chk_continuous.toggled.connect(self.on_toggle_continuous)
        self.chk_fast = QCheckBox("快速模式（跳过最慢的“清空全部待机缓存”，明显更快、释放少一点）")
        self.chk_fast.setStyleSheet("color:#1f2a37;")
        self.chk_fast.setChecked(True)
        mem_row.addWidget(self.btn_clean)
        mem_row.addSpacing(12)
        mem_row.addWidget(self.chk_continuous)
        mem_row.addSpacing(14)
        mem_row.addWidget(self.chk_fast)
        mem_row.addStretch(1)
        root.addLayout(mem_row)

        # 内存清理结果（内联卡片，不弹窗）
        self.mem_result = QLabel("")
        self.mem_result.setWordWrap(True)
        self.mem_result.setStyleSheet(
            "background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;"
        )
        self.mem_result.setVisible(False)
        root.addWidget(self.mem_result)

        # 状态栏
        self.status = QLabel("就绪")
        self.status.setStyleSheet("color:#5a6675; padding:2px 4px;")
        root.addWidget(self.status)

        # 其余页签：垃圾清理、软件卸载、文件删除（拖拽）
        self.tabs.addTab(self._build_junk_page(), "垃圾清理")
        self.tabs.addTab(self._build_uninstall_page(), "软件卸载")
        self.tabs.addTab(self._build_file_page(), "文件删除")
        self.tabs.addTab(self._build_patrol_page(), "防护巡检")
        self.tabs.addTab(self._build_driver_page(), "内核/驱动")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        # 启动后在后台把软件列表读好，切到那一页直接就有内容。
        QTimer.singleShot(200, self._auto_load_apps)

    # --------------------------------------------------------- 管理员下的拖放
    def showEvent(self, event):
        super().showEvent(event)
        if not self._native_drop_on:
            # 窗口真正显示后 HWND 才稳定，晚一拍再挂原生拖放。
            QTimer.singleShot(0, self._enable_native_drop)
        if not getattr(self, "_auto_refreshed", False):
            self._auto_refreshed = True
            # 第一次采集拿不到 CPU 占用，全部会判成“别关”，导致「只看可以处理的」空白。
            # 等一秒再自动刷一次，进程列表自己就有内容，不用用户点刷新。
            QTimer.singleShot(1200, self.refresh)

    def _enable_native_drop(self):
        """管理员权限下补一条原生 WM_DROPFILES 通路，让资源管理器能拖进来。"""
        if self._native_drop_on:
            return
        if not junk_cleaner.is_admin():
            # 普通权限下 Qt 自带的拖放本来就正常，不用动它。
            return
        try:
            hwnd = int(self.winId())
        except Exception:  # noqa: BLE001
            return
        if not hwnd:
            return
        try:
            user32, shell32, ole32 = _native_apis()
            # 撤掉 Qt 自己注册的 OLE 拖放目标，否则 UIPI 下它收不到、还会挡住原生通路。
            ole32.RevokeDragDrop(ctypes.c_void_p(hwnd))
            shell32.DragAcceptFiles(ctypes.c_void_p(hwnd), True)
            for msg in (WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA):
                user32.ChangeWindowMessageFilterEx(
                    ctypes.c_void_p(hwnd), msg, MSGFLT_ALLOW, None
                )
            self._native_drop_on = True
        except Exception:  # noqa: BLE001
            self._native_drop_on = False

    def nativeEvent(self, eventType, message):
        """接住 WM_DROPFILES（0x0233），把拖入的路径交给文件删除页。"""
        try:
            et = eventType.data() if hasattr(eventType, "data") else eventType
            if isinstance(et, (bytes, bytearray)) and et.startswith(b"windows_"):
                addr = int(message)
                if addr:
                    msg = ctypes.cast(addr, ctypes.POINTER(_WinMSG)).contents
                    if msg.message == WM_DROPFILES:
                        paths = _read_hdrop(msg.wParam)
                        if paths:
                            self._on_paths_dropped(paths)
                        return True, 0
        except Exception:  # noqa: BLE001
            pass
        try:
            return super().nativeEvent(eventType, message)
        except Exception:  # noqa: BLE001
            return False, 0

    # ------------------------------------------------------------ 文件删除页
    def _build_file_page(self):
        """拖拽清理页：把文件 / 文件夹 / 快捷方式拖进来，先关后台再删。"""
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)

        tip = QLabel(
            "把要删的东西直接用鼠标拖进下面的虚线框（文件、整个文件夹、快捷方式都行），"
            "不用打字。点「结束进程并删除」后，工具会先停掉它的后台服务、结束占用它的进程、"
            "清掉自启项和计划任务，最后才删。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        lay.addWidget(tip)

        drop_frame = _DropFrame()
        drop_layout = QVBoxLayout(drop_frame)
        drop_layout.setContentsMargins(12, 10, 12, 12)
        drop_layout.setSpacing(8)

        drop_head = QHBoxLayout()
        drop_title = QLabel("拖到这里")
        drop_title.setStyleSheet("font-weight:700; color:#1f2a37; font-size:14px;")
        drop_hint = QLabel("支持文件、文件夹、快捷方式；可一次拖多个")
        drop_hint.setStyleSheet("color:#6b7686; font-size:12px;")
        drop_head.addWidget(drop_title)
        drop_head.addSpacing(8)
        drop_head.addWidget(drop_hint, 1)
        # 拖不进去时的兜底入口，点两下就行，一样不用打字。
        self.btn_drop_pick_file = QPushButton("选择文件…")
        self.btn_drop_pick_file.clicked.connect(self._pick_drop_files)
        self.btn_drop_pick_dir = QPushButton("选择文件夹…")
        self.btn_drop_pick_dir.clicked.connect(self._pick_drop_dir)
        drop_head.addWidget(self.btn_drop_pick_file)
        drop_head.addWidget(self.btn_drop_pick_dir)
        drop_layout.addLayout(drop_head)

        self.drop_scroll = QScrollArea()
        self.drop_scroll.setWidgetResizable(True)
        self.drop_scroll.setMinimumHeight(140)
        self.drop_container = QWidget()
        self.drop_grid = QGridLayout(self.drop_container)
        self.drop_grid.setContentsMargins(2, 2, 2, 2)
        self.drop_grid.setSpacing(8)
        self.drop_empty = QLabel("还没有拖入文件")
        self.drop_empty.setStyleSheet("color:#98a2b3; padding:12px;")
        self.drop_empty.setAlignment(Qt.AlignCenter)
        self.drop_grid.addWidget(self.drop_empty, 0, 0)
        self.drop_scroll.setWidget(self.drop_container)
        drop_layout.addWidget(self.drop_scroll)

        drop_row = QHBoxLayout()
        self.btn_drop_action = QPushButton("结束进程并粉碎删除")
        self.btn_drop_action.setObjectName("primary")
        self.btn_drop_action.clicked.connect(self.on_drop_action)
        self.btn_drop_clear = QPushButton("清空列表")
        self.btn_drop_clear.clicked.connect(self._clear_cards)
        self.drop_summary = QLabel("")
        self.drop_summary.setWordWrap(True)
        self.drop_summary.setStyleSheet("color:#1f3a5f;")
        drop_row.addWidget(self.btn_drop_action)
        drop_row.addWidget(self.btn_drop_clear)
        drop_row.addWidget(self.drop_summary, 1)
        drop_layout.addLayout(drop_row)

        drop_frame.pathsDropped.connect(self._on_paths_dropped)
        lay.addWidget(drop_frame, 1)
        return page

    def _on_tab_changed(self, index):
        """切页签时按需自动刷新：软件卸载没数据就读一次，回到进程页就重扫。"""
        label = self.tabs.tabText(index)
        if label == "软件卸载":
            if not getattr(self, "_apps", None):
                self.on_ua_refresh()
        elif label == "防护巡检":
            if not self._patrol_findings:
                self.on_patrol_scan()
        elif label == "内核/驱动":
            if not getattr(self, "_drivers", None):
                self.on_driver_scan()
        elif index == 0:
            # 进程有来有走，回到这一页自动重扫，省得用户再点刷新。
            QTimer.singleShot(0, self.refresh)

    # ------------------------------------------------------------ 垃圾清理页
    def _build_junk_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)

        tip = QLabel(
            "先点「扫描」看能清多少，再勾选要清的项点「清理」。"
            "只清临时文件、缓存和日志，不会动你的文档、照片和书签。"
            "标着「需管理员」的项目要用管理员身份打开本工具才能清。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        lay.addWidget(tip)

        bar = QHBoxLayout()
        self.junk_scan_btn = QPushButton("扫描")
        self.junk_scan_btn.setObjectName("primary")
        self.junk_scan_btn.clicked.connect(self.on_junk_scan)
        self.junk_clean_btn = QPushButton("清理选中项")
        self.junk_clean_btn.setObjectName("danger")
        self.junk_clean_btn.setEnabled(False)
        self.junk_clean_btn.clicked.connect(self.on_junk_clean)
        self.junk_sel_all = QPushButton("全选可清理的")
        self.junk_sel_all.clicked.connect(self._junk_select_all)
        self.junk_status = QLabel("还没有扫描。点「扫描」看看能清多少。")
        self.junk_status.setStyleSheet("color:#5a6675;")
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

        self.junk_result = QLabel("")
        self.junk_result.setWordWrap(True)
        self.junk_result.setStyleSheet(
            "background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;"
        )
        self.junk_result.setVisible(False)
        lay.addWidget(self.junk_result)
        return page

    def on_junk_scan(self):
        if getattr(self, "_junk_thread", None) and self._junk_thread.isRunning():
            return
        self.junk_scan_btn.setEnabled(False)
        self.junk_clean_btn.setEnabled(False)
        self.junk_status.setText("正在扫描…")
        self.junk_result.setVisible(False)

        self._junk_thread = QThread()
        self._junk_worker = _JunkScanWorker()
        self._junk_worker.moveToThread(self._junk_thread)
        self._junk_thread.started.connect(self._junk_worker.run)
        self._junk_worker.progress.connect(
            lambda i, name: self.junk_status.setText(f"正在扫描（{i}/{len(junk_cleaner.RULES)}）：{name}")
        )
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

            if r.get("need_admin"):
                it = QTableWidgetItem()
                it.setFlags(Qt.NoItemFlags)
                self.junk_table.setItem(row, JC_CHECK, it)
            else:
                it = QTableWidgetItem()
                it.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                it.setCheckState(Qt.Checked if r["size"] > 0 else Qt.Unchecked)
                self.junk_table.setItem(row, JC_CHECK, it)
                total += r["size"]

            self.junk_table.setItem(row, JC_NAME, QTableWidgetItem(r["name"]))
            self.junk_table.setItem(row, JC_DESC, QTableWidgetItem(r["desc"]))
            if r.get("need_admin"):
                size_text = "需管理员"
            elif r["size"] > 0:
                size_text = self._fmt_size(r["size"])
            else:
                size_text = "无"
            self.junk_table.setItem(row, JC_SIZE, QTableWidgetItem(size_text))
            self.junk_table.setItem(row, JC_LEVEL, QTableWidgetItem(r["level"]))

        self.junk_status.setText(
            f"可清理合计 {self._fmt_size(total)}，勾选后点「清理选中」。"
        )

    @staticmethod
    def _fmt_size(n):
        if n >= 1024 ** 3:
            return f"{n / 1024 ** 3:.2f} GB"
        if n >= 1024 ** 2:
            return f"{n / 1024 ** 2:.1f} MB"
        if n >= 1024:
            return f"{n / 1024:.0f} KB"
        return f"{n} 字节"

    def _junk_select_all(self):
        for row in range(self.junk_table.rowCount()):
            it = self.junk_table.item(row, JC_CHECK)
            if it is not None and (it.flags() & Qt.ItemIsUserCheckable) and self._junk_rows[row]["size"] > 0:
                it.setCheckState(Qt.Checked)

    def _junk_chosen(self):
        chosen = []
        for row in range(self.junk_table.rowCount()):
            if row >= len(getattr(self, "_junk_rows", [])):
                break
            it = self.junk_table.item(row, JC_CHECK)
            if it is not None and it.checkState() == Qt.Checked:
                rule = junk_cleaner.get_rule(self._junk_rows[row]["id"])
                if rule:
                    chosen.append(rule)
        return chosen

    def on_junk_clean(self):
        if getattr(self, "_junk_thread", None) and self._junk_thread.isRunning():
            return
        chosen = self._junk_chosen()
        if not chosen:
            self.junk_status.setText("还没有勾选要清理的项目。")
            return

        # 直接开始清理，不再弹“确定清理”确认框。
        self.junk_scan_btn.setEnabled(False)
        self.junk_clean_btn.setEnabled(False)
        self.junk_status.setText("正在清理…")
        self.junk_result.setVisible(False)

        self._junk_thread = QThread()
        self._junk_worker = _JunkCleanWorker(chosen)
        self._junk_worker.moveToThread(self._junk_thread)
        self._junk_thread.started.connect(self._junk_worker.run)
        self._junk_worker.progress.connect(
            lambda i, name: self.junk_status.setText(f"正在清理（{i}/{len(chosen)}）：{name}")
        )
        self._junk_worker.done.connect(self._on_junk_clean_done)
        self._junk_worker.done.connect(self._junk_thread.quit)
        self._junk_thread.start()

    def _on_junk_clean_done(self, results):
        self.junk_scan_btn.setEnabled(True)
        self.junk_clean_btn.setEnabled(True)

        freed = sum(r["freed"] for r in results)
        removed = sum(r["removed"] for r in results)
        failed = sum(r["failed"] for r in results)

        lines = [f"清理完成：释放 {self._fmt_size(freed)}，删除 {removed} 项"]
        if failed:
            lines.append(f"有 {failed} 项没删掉（多半是正被程序占用，重启后再清一次）")
        for r in results:
            if r["freed"]:
                lines.append(f"  {r['name']}：{self._fmt_size(r['freed'])}")

        self.junk_result.setText("\n".join(lines))
        self.junk_result.setVisible(True)
        self.junk_status.setText(f"本次释放 {self._fmt_size(freed)}。")
        # 重新扫描一次，刷新剩余占用
        self.on_junk_scan()

    # ------------------------------------------------------------ 软件卸载页
    def _build_uninstall_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)

        tip = QLabel(
            "这里列出电脑上装好的软件。先点「卸掉它」运行软件自己的卸载程序，"
            "卸完再点「清残留」把没删干净的目录和注册表记录清掉。"
            "系统组件和更新补丁默认不列出，避免误删。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        lay.addWidget(tip)

        bar = QHBoxLayout()
        self.ua_refresh = QPushButton("刷新列表")
        self.ua_refresh.clicked.connect(self.on_ua_refresh)
        self.ua_search = QLineEdit()
        self.ua_search.setPlaceholderText("搜索软件名 / 发布者…")
        self.ua_search.textChanged.connect(self._render_apps)
        self.ua_uninstall = QPushButton("运行卸载程序")
        self.ua_uninstall.setObjectName("danger")
        self.ua_uninstall.clicked.connect(self.on_ua_uninstall)
        self.ua_leftover = QPushButton("清理残留")
        self.ua_leftover.clicked.connect(self.on_ua_leftover)
        self.ua_status = QLabel("点「刷新列表」读取已安装软件。")
        self.ua_status.setStyleSheet("color:#5a6675;")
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
        self.ua_table.cellDoubleClicked.connect(
            lambda r, c: self._reveal_cell(self.ua_table, r, c, UA_LOC))
        lay.addWidget(self.ua_table, 1)

        self.ua_result = QLabel("")
        self.ua_result.setWordWrap(True)
        self.ua_result.setStyleSheet(
            "background:#eef3fb; color:#1f3a5f; padding:10px 12px; border-radius:8px;"
        )
        self.ua_result.setVisible(False)
        lay.addWidget(self.ua_result)

        self._apps = []
        return page

    def _auto_load_apps(self):
        """启动后自动读一次软件列表，用户打开「软件卸载」就能直接看到。"""
        if not getattr(self, "_apps", None):
            self.on_ua_refresh()

    def on_ua_refresh(self):
        try:
            self._apps = uninstaller.list_installed()
        except Exception as exc:  # noqa: BLE001
            self.ua_status.setText(f"读取失败：{exc}")
            return
        self._render_apps()
        self.ua_status.setText(f"共 {len(self._apps)} 个软件。")

    def _render_apps(self):
        kw = self.ua_search.text().strip().lower()
        self.ua_table.setRowCount(0)
        self._app_rows = []
        for app in self._apps:
            hay = f"{app['name']} {app.get('raw_name','')} {app['publisher']} {app.get('raw_publisher','')}".lower()
            if kw and kw not in hay:
                continue
            row = self.ua_table.rowCount()
            self.ua_table.insertRow(row)

            name_item = QTableWidgetItem(app["name"])
            tip = f"原名：{app.get('raw_name') or app['name']}"
            if app.get("raw_publisher"):
                tip += f"\n原始发布者：{app['raw_publisher']}"
            if app["location"]:
                tip += f"\n位置：{app['location']}"
            name_item.setToolTip(tip)
            self.ua_table.setItem(row, UA_NAME, name_item)

            self.ua_table.setItem(row, UA_VER, QTableWidgetItem(app["version"]))
            pub_item = QTableWidgetItem(app["publisher"])
            if app.get("raw_publisher") and app["publisher"] != app["raw_publisher"]:
                pub_item.setToolTip(f"原始发布者：{app['raw_publisher']}")
            self.ua_table.setItem(row, UA_PUB, pub_item)
            self.ua_table.setItem(row, UA_LOC, QTableWidgetItem(app["location"] or "未记录"))
            size = app["size_kb"] * 1024 if app["size_kb"] else 0
            self.ua_table.setItem(row, UA_SIZE, QTableWidgetItem(
                self._fmt_size(size) if size else "未知"
            ))
            self._app_rows.append(app)

    def _ua_selected(self):
        rows = self.ua_table.selectionModel().selectedRows() if self.ua_table.selectionModel() else []
        out = []
        for idx in rows:
            r = idx.row()
            if 0 <= r < len(getattr(self, "_app_rows", [])):
                out.append(self._app_rows[r])
        return out

    def on_ua_uninstall(self):
        chosen = self._ua_selected()
        if not chosen:
            self.ua_status.setText("先在列表里点一个软件，再点「卸掉它」。")
            return
        app = chosen[0]
        confirm = QMessageBox.question(
            self, "确认卸载",
            f"即将运行「{app['name']}」自己的卸载程序。\n\n"
            "卸载过程由软件自己负责，本工具不会强删它的文件。\n"
            "卸载完成后可以再点「清残留」清理没删干净的部分。\n\n继续吗？",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return
        ok, msg = uninstaller.run_uninstall(app)
        self.ua_status.setText(msg)
        if ok:
            self.ua_result.setText(
                f"已启动「{app['name']}」的卸载程序。\n"
                "请在它自己的窗口里完成卸载，完成后回来点「清残留」。"
            )
            self.ua_result.setVisible(True)

    def on_ua_leftover(self):
        chosen = self._ua_selected()
        if not chosen:
            self.ua_status.setText("先在列表里点一个软件，再点「清残留」。")
            return
        app = chosen[0]
        items = uninstaller.scan_leftovers(app)
        if not items:
            self.ua_result.setText(f"「{app['name']}」没有找到残留，不用清。")
            self.ua_result.setVisible(True)
            return

        names = "\n".join(f"· {i['label']}：{i['path']}" for i in items[:10])
        confirm = QMessageBox.question(
            self, "确认清理残留",
            f"「{app['name']}」找到 {len(items)} 处残留：\n{names}\n\n"
            "会先结束占用这些目录的后台进程，再删目录；注册表项删除前会先导出一份备份，再删记录。\n"
            "确定清理吗？",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return

        self.ua_status.setText("正在清理残留…")
        lines = []
        for item in items:
            if item["kind"] == "dir":
                res = droptarget.close_and_drop([item["path"]], os.getpid())
                r = res[0] if res else {}
                status = r.get("status", "")
                text = {
                    "deleted": "已删除",
                    "protected": f"受保护跳过（{r.get('reason','')}）",
                    "delete_failed": f"没删掉（{r.get('reason','')}）",
                    "partial": f"部分删除，已登记重启后删除（{r.get('reason','')}）",
                    "missing": "已不存在",
                }.get(status, status)
                lines.append(f"· {item['label']}：{text}")
            elif item["kind"] == "reg":
                ok, msg = uninstaller.delete_reg_key_by_path(
                    item.get("hive") or app.get("hive"), item["path"])
                lines.append(f"· {item['label']}：{msg}")

        self.ua_result.setText("残留清理结果：\n" + "\n".join(lines))
        self.ua_result.setVisible(True)
        self.ua_status.setText("清理完成，列表已刷新。")
        self.on_ua_refresh()

    # -------------------------------------------------------------- 路径定位
    @staticmethod
    def _reveal_path(path):
        """在资源管理器里打开文件所在目录并选中文件；目录则直接打开。"""
        if not path:
            return
        path = os.path.normpath(path)
        shell32 = ctypes.windll.shell32
        try:
            if os.path.isdir(path):
                shell32.ShellExecuteW(None, "open", path, None, None, 1)
            elif os.path.isfile(path):
                shell32.ShellExecuteW(
                    None, "open", "explorer.exe", f'/select,"{path}"', None, 1)
            else:
                # 路径已不存在：退回打开上级目录，方便人工核对。
                parent = os.path.dirname(path)
                if parent and os.path.isdir(parent):
                    shell32.ShellExecuteW(None, "open", parent, None, None, 1)
        except Exception:  # noqa: BLE001
            pass

    def _reveal_cell(self, table, row, col, path_col):
        if col != path_col:
            return
        item = table.item(row, path_col)
        if item:
            self._reveal_path(item.text().strip())

    # -------------------------------------------------------------- 数据
    def refresh(self):
        self.infos = collector.collect(os.getpid())
        self.render()
        self._summarize()

    def _summarize(self):
        n = len(self.infos)
        close = sum(i.verdict == risk.VERDICT_CLOSE for i in self.infos)
        check = sum(i.verdict == risk.VERDICT_CHECK for i in self.infos)
        keep = sum(i.verdict == risk.VERDICT_KEEP for i in self.infos)
        self.status.setText(
            f"共 {n} 个进程：可考虑关 {close}，先核对 {check}，别关 {keep}。"
        )

    def _filtered(self):
        kw = self.search.text().strip().lower()
        view = self.view.currentText()
        mode = self.filter.currentText()
        out = []
        for info in self.infos:
            if kw:
                hay = f"{info.name} {info.pid} {info.exe} {' '.join(info.cmdline)}".lower()
                if kw not in hay:
                    continue
            if view == VIEW_HANDLABLE and info.verdict in (
                risk.VERDICT_KEEP, risk.VERDICT_NORMAL
            ):
                continue
            if mode != FILTER_ALL and info.verdict != mode:
                continue
            out.append(info)
        out.sort(key=lambda i: (risk.VERDICT_ORDER[i.verdict], -i.cpu_percent))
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
            self._set_item(row, COL_CPU, f"{info.cpu_percent:.1f}")
            self._set_item(row, COL_MEM, f"{info.memory_mb:.1f}")
            self._set_item(row, COL_VERDICT, info.verdict)
            self._set_item(row, COL_ADVICE, info.advice)
            self._set_item(row, COL_PATH, info.exe)
            self._set_item(row, COL_TAGS, "、".join(info.tags))

            if locked:
                for col in range(len(HEADERS)):
                    it = self.table.item(row, col)
                    if it is not None:
                        it.setForeground(QColor("#9aa3b2"))

    def _set_item(self, row, col, text):
        item = QTableWidgetItem(text)
        self.table.setItem(row, col, item)

    # -------------------------------------------------------------- 动作
    def _selected(self):
        chosen = []
        for row in range(self.table.rowCount()):
            if row >= len(self._visible):
                continue
            info = self._visible[row]
            if info.protected or info.restricted or info.has_window:
                continue
            check = self.table.item(row, COL_CHECK)
            if check is not None and check.checkState() == Qt.Checked:
                chosen.append(info)
        return chosen

    def on_kill(self):
        chosen = self._selected()
        if not chosen:
            self.status.setText("没有可结束的勾选进程。系统程序、正在使用的软件和信息受限的进程不可关闭。")
            return

        names = "、".join(f"{p.name}({p.pid})" for p in chosen[:8])
        more = "" if len(chosen) <= 8 else f" 等 {len(chosen)} 个"
        confirm = QMessageBox.question(
            self, "确认结束",
            f"即将结束 {len(chosen)} 个后台进程：\n{names}{more}\n\n"
            "请确认这些不是你正在使用的程序。\n"
            "系统进程、安全软件、反作弊、输入法和正在使用的软件不会被结束。",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return

        if self._kill_thread and self._kill_thread.isRunning():
            self.status.setText("正在结束进程并清理自启，请稍候…")
            return

        self.btn_kill.setEnabled(False)
        self.status.setText("正在结束进程并清理对应自启项/服务/计划任务…")
        self._kill_thread = QThread(self)
        self._kill_worker = _KillAndPersistWorker(chosen, os.getpid())
        self._kill_worker.moveToThread(self._kill_thread)
        self._kill_thread.started.connect(self._kill_worker.run)
        self._kill_worker.done.connect(self._on_kill_done)
        self._kill_worker.done.connect(self._kill_thread.quit)
        self._kill_thread.start()

    def _on_kill_done(self, payload):
        results = payload["results"]
        persist = payload["persist"]
        self._report(results)
        self.btn_kill.setEnabled(True)
        kept = (persist["startups"] + persist["startup_files"]
                + persist["services"] + persist["tasks"])
        if kept:
            extra = []
            if persist["startups"]:
                extra.append(f"自启项 {persist['startups']}")
            if persist["startup_files"]:
                extra.append(f"启动快捷方式 {persist['startup_files']}")
            if persist["services"]:
                extra.append(f"服务 {persist['services']}")
            if persist["tasks"]:
                extra.append(f"计划任务 {persist['tasks']}")
            tail = "；已清理" + "、".join(extra)
            if persist["denied"]:
                tail += f"，{persist['denied']} 项权限不足"
            self.status.setText(self.status.text() + tail)
        self.refresh()

    def _report(self, results):
        ended = sum(r["status"] == "ended" for r in results)
        gone = sum(r["status"] == "already_gone" for r in results)
        denied = sum(r["status"] == "denied" for r in results)
        failed = sum(r["status"] == "failed" for r in results)
        protected = sum(r["status"] == "protected" for r in results)
        self.status.setText(
            f"已结束 {ended}，已自行退出 {gone}，权限不足 {denied}，"
            f"失败 {failed}，跳过受保护 {protected}"
        )

    # ----------------------------------------------------- 极限清理（内存）
    def on_clean_memory(self):
        if self._clean_thread and self._clean_thread.isRunning():
            return
        self._start_clean()

    def _start_clean(self):
        self.btn_clean.setEnabled(False)
        self.mem_result.setVisible(False)
        self.status.setText("正在整理内存…")

        self._clean_thread = QThread()
        self._clean_worker = _CleanWorker(skip_slow=self.chk_fast.isChecked())
        self._clean_worker.moveToThread(self._clean_thread)
        self._clean_thread.started.connect(self._clean_worker.run)
        self._clean_worker.progress.connect(self._on_clean_progress)
        self._clean_worker.done.connect(self._on_clean_done)
        self._clean_worker.done.connect(self._clean_thread.quit)
        self._clean_thread.start()

    def on_toggle_continuous(self, checked):
        if checked:
            self.status.setText("持续清理已开启：后台每隔一会儿自动整理内存。")
            self._continuous_timer = QTimer(self)
            self._continuous_timer.setInterval(45000)  # 每 45 秒一次
            self._continuous_timer.timeout.connect(self._on_continuous_tick)
            self._continuous_timer.start()
        else:
            if self._continuous_timer:
                self._continuous_timer.stop()
                self._continuous_timer = None
            self._summarize()

    def _on_continuous_tick(self):
        if self._clean_thread and self._clean_thread.isRunning():
            return
        self._start_clean()

    def _on_clean_progress(self, i, label, _step):
        self.status.setText(
            f"正在整理内存（{i}/{len(memory_cleaner.STEPS)}）：{label}"
        )

    def _on_clean_done(self, report):
        self.btn_clean.setEnabled(True)
        self._show_memory_report(report)

    @staticmethod
    def _fmt_bytes_gb(value):
        return f"{value / 1024 ** 3:.2f} GB"

    def _show_memory_report(self, report):
        if not report["elevated"]:
            self.mem_result.setText(
                "极限清理需要管理员权限：请关闭本工具，从桌面图标重新打开，"
                "在弹出的 UAC 框点「是」后再执行。"
            )
            self.mem_result.setVisible(True)
            self._summarize()
            return

        steps = report["steps"]
        ok = sum(s["status"] == "succeeded" for s in steps)
        unsupported = sum(s["status"] == "unsupported" for s in steps)
        denied = sum(s["status"] == "denied" for s in steps)
        failed = sum(s["status"] == "failed" for s in steps)

        lines = [f"极限清理：成功 {ok} / {len(steps)} 步"]
        if unsupported:
            lines.append(f"系统不支持 {unsupported} 步")
        if denied:
            lines.append(f"权限不足 {denied} 步")
        if failed:
            lines.append(f"失败 {failed} 步")
        lines.append("")
        for s in steps:
            line = f"[{_STATE_TEXT.get(s['status'], s['status'])}] {s['label']}（{s['elapsed_ms']} 毫秒）"
            if s["status"] != "succeeded" and s.get("native") is not None:
                line += f"  错误码 0x{s['native'] & 0xffffffff:08x}"
            lines.append(line)

        change = report["available_change"]
        if change is not None:
            sign = "+" if change >= 0 else "-"
            lines.append("")
            lines.append(f"可用内存变化：{sign}{self._fmt_bytes_gb(abs(change))}")

        total_ms = report.get("elapsed_ms") or 0
        skipped = report.get("skipped") or []
        if skipped:
            lines.append(f"快速模式：已跳过「{'、'.join(skipped)}」")
        lines.append(f"实际执行 {len(steps)} 步，合计用掉 {total_ms} 毫秒")

        self.mem_result.setText("\n".join(lines))
        self.mem_result.setVisible(True)
        self._summarize()

    # ------------------------------------------------------------- 拖拽区
    def _pick_drop_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "选择要删除的文件")
        if files:
            self._on_paths_dropped(files)

    def _pick_drop_dir(self):
        folder = QFileDialog.getExistingDirectory(self, "选择要删除的文件夹")
        if folder:
            self._on_paths_dropped([folder])

    def _on_paths_dropped(self, paths):
        label = self.tabs.tabText(self.tabs.currentIndex())
        if label == "内核/驱动":
            self._on_driver_paths_dropped(paths)
            return
        for p in paths:
            if p in self._cards:
                continue
            card = DropCard(p)
            card.removeRequested.connect(self._remove_card)
            self._cards[p] = card
        self._relayout_cards()
        self.drop_summary.setText("")

    def _relayout_cards(self):
        while self.drop_grid.count():
            item = self.drop_grid.takeAt(0)
            if item.widget():
                item.widget().setParent(None)
        if not self._cards:
            self.drop_empty = QLabel("还没有拖入文件")
            self.drop_empty.setStyleSheet("color:#98a2b3; padding:12px;")
            self.drop_empty.setAlignment(Qt.AlignCenter)
            self.drop_grid.addWidget(self.drop_empty, 0, 0)
            return
        cols = 3
        for idx, card in enumerate(self._cards.values()):
            self.drop_grid.addWidget(card, idx // cols, idx % cols)

    def _remove_card(self, path):
        card = self._cards.pop(path, None)
        if card:
            card.setParent(None)
        self._relayout_cards()

    def _clear_cards(self):
        for card in self._cards.values():
            card.setParent(None)
        self._cards.clear()
        self._relayout_cards()
        self.drop_summary.setText("")

    def on_drop_action(self):
        if getattr(self, "_drop_thread", None) and self._drop_thread.isRunning():
            return
        if not self._cards:
            self.drop_summary.setText("还没有拖入文件。把程序快捷方式或文件拖到上方虚线框。")
            return

        self.btn_drop_action.setEnabled(False)
        self.drop_summary.setText("正在停服务、结束进程并删除…界面不会卡，可以切到别的页签等。")
        for card in self._cards.values():
            card.set_status("processing")
        paths = list(self._cards.keys())

        # 丢到后台线程跑：结束进程 + 停服务 + 递归删目录都很慢，不能占着界面线程。
        self._drop_thread = QThread(self)
        self._drop_worker = _DropExecWorker(paths, os.getpid())
        self._drop_worker.moveToThread(self._drop_thread)
        self._drop_thread.started.connect(self._drop_worker.run)
        self._drop_worker.progress.connect(self._on_drop_progress)
        self._drop_worker.done.connect(self._on_drop_done)
        self._drop_worker.done.connect(self._drop_thread.quit)
        self._drop_thread.start()

    def _on_drop_progress(self, index, total, name):
        self.drop_summary.setText(f"正在处理第 {index}/{total} 项：{name}")

    def _on_drop_done(self, results):
        gone = 0
        for r in results:
            card = self._cards.get(r["path"])
            if not card:
                continue
            detail_parts = []
            for p in r["procs"]:
                detail_parts.append(f"进程 {p['name']}({p['pid']})：{p['reason']}")
            for s in r.get("services", []):
                detail_parts.append(f"服务 {s['name']}：{s['reason']}")
            for k in r.get("startups", []):
                detail_parts.append(f"自启项 {k['name']}：{k['reason']}")
            for f in r.get("startup_files", []):
                detail_parts.append(f"启动快捷方式 {f['name']}：{f['reason']}")
            for t in r.get("tasks", []):
                detail_parts.append(f"计划任务 {t['name']}：{t['reason']}")
            for w in r.get("firewall", []):
                detail_parts.append(f"防火墙规则 {w['name']}：{w['reason']}")
            for g in r.get("regs", []):
                detail_parts.append(f"注册表 {g['name']}：{g['reason']}")
            if r.get("target"):
                detail_parts.append(f"快捷方式指向：{r['target']}")
            if r.get("target_status"):
                detail_parts.append(
                    f"指向程序结果：{r['target_status']} — {r.get('target_reason') or ''}")
            if r.get("remaining"):
                detail_parts.append("残留位置：" + "；".join(r["remaining"]))
            card.set_status(r["status"], "\n".join(detail_parts))
            # 已经删掉或本来就不存在了，卡片留着只会让人以为没删，直接移除。
            if r["status"] in ("deleted", "missing"):
                self._cards.pop(r["path"], None)
                card.setParent(None)
                gone += 1
        self._relayout_cards()

        deleted = sum(r["status"] == "deleted" for r in results)
        protected = sum(r["status"] == "protected" for r in results)
        partial = sum(r["status"] == "partial" for r in results)
        failed = sum(r["status"] in ("delete_failed", "bad_type") for r in results)
        extra = f"，已删除的卡片自动移除 {gone} 张" if gone else ""
        msg = f"完成：已删除 {deleted} 项，受保护跳过 {protected} 项"
        if partial:
            msg += f"，待重启清除 {partial} 项"
        msg += f"，删除失败 {failed} 项{extra}。"
        self.drop_summary.setText(msg)
        self.btn_drop_action.setEnabled(True)
        self.refresh()

    # ------------------------------------------------------------- 防护巡检页
    PT_LEVEL, PT_KIND, PT_NAME, PT_PID, PT_REASON, PT_PATH = range(6)
    PT_HEADERS = ["等级", "类别", "名称", "编号", "说明", "路径"]

    _PT_LEVEL_TEXT = {
        patrol.RISK_RED: "红色 · 建议优先核对",
        patrol.RISK_AMBER: "黄色 · 身份存疑",
        patrol.RISK_GREEN: "绿色 · 当前正常",
    }
    _PT_LEVEL_COLOR = {
        patrol.RISK_RED: "#e5484d",
        patrol.RISK_AMBER: "#d97706",
        patrol.RISK_GREEN: "#16a34a",
    }

    def _build_patrol_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)

        tip = QLabel(
            "巡检只看不动手：后台轮询新进程、下载/桌面/U盘里的可执行文件、开机自启项和服务，"
            "按启发式分成红/黄/绿三档。红色项请先核对来源，确认不要后再在本页结束进程或删文件；"
            "绿色只是背景参考。退出本工具前会再查一遍，有没处理掉的红色项会提醒你。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        lay.addWidget(tip)

        bar = QHBoxLayout()
        self.patrol_scan_btn = QPushButton("立即巡检")
        self.patrol_scan_btn.setObjectName("primary")
        self.patrol_scan_btn.clicked.connect(self.on_patrol_scan)
        self.patrol_kill_btn = QPushButton("结束选中进程")
        self.patrol_kill_btn.setObjectName("danger")
        self.patrol_kill_btn.clicked.connect(self.on_patrol_kill)
        self.patrol_del_btn = QPushButton("粉碎选中文件")
        self.patrol_del_btn.clicked.connect(self.on_patrol_delete)
        self.btn_watchlist = QPushButton("名单管理")
        self.btn_watchlist.clicked.connect(self._open_watchlist)
        self.chk_patrol_continuous = QCheckBox("持续巡检（本轮查完 5 秒后自动再查一遍）")
        self.chk_patrol_continuous.setStyleSheet("color:#1f2a37;")
        self.chk_patrol_continuous.toggled.connect(self.on_toggle_patrol_continuous)
        self.chk_sil_guard = QCheckBox("看护静默下载（捆绑家族后台装包先暂停再问你）")
        self.chk_sil_guard.setStyleSheet("color:#1f2a37;")
        self.chk_sil_guard.toggled.connect(self.on_toggle_sil_guard)
        self.chk_sil_guard.setChecked(True)
        self.patrol_status = QLabel("还没巡检。点「立即巡检」看看有没有存疑项。")
        self.patrol_status.setStyleSheet("color:#5a6675;")
        bar.addWidget(self.patrol_scan_btn)
        bar.addWidget(self.patrol_kill_btn)
        bar.addWidget(self.patrol_del_btn)
        bar.addWidget(self.btn_watchlist)
        bar.addSpacing(10)
        bar.addWidget(self.chk_patrol_continuous)
        bar.addWidget(self.chk_sil_guard)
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
        self.patrol_table.cellDoubleClicked.connect(
            lambda r, c: self._reveal_cell(self.patrol_table, r, c, self.PT_PATH))
        lay.addWidget(self.patrol_table, 1)
        return page

    def on_patrol_scan(self):
        if self._patrol_thread and self._patrol_thread.isRunning():
            return
        self.patrol_status.setText("正在巡检…")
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
        red, amber, green = patrol.count_by_level(findings)
        self.patrol_table.setRowCount(0)
        for f in findings:
            row = self.patrol_table.rowCount()
            self.patrol_table.insertRow(row)
            level_item = QTableWidgetItem(self._PT_LEVEL_TEXT[f["level"]])
            level_item.setForeground(QColor(self._PT_LEVEL_COLOR[f["level"]]))
            self.patrol_table.setItem(row, self.PT_LEVEL, level_item)
            self.patrol_table.setItem(row, self.PT_KIND, QTableWidgetItem(f["kind"]))
            self.patrol_table.setItem(row, self.PT_NAME, QTableWidgetItem(f["name"]))
            pid_text = str(f["pid"]) if f.get("pid") is not None else "—"
            self.patrol_table.setItem(row, self.PT_PID, QTableWidgetItem(pid_text))
            self.patrol_table.setItem(row, self.PT_REASON, QTableWidgetItem(f["reason"]))
            self.patrol_table.setItem(row, self.PT_PATH, QTableWidgetItem(f.get("path") or ""))
        self.patrol_status.setText(
            f"共 {len(findings)} 项：红色 {red}，黄色 {amber}，绿色 {green}。"
            if findings else "当前没有巡检记录。"
        )

    def on_toggle_patrol_continuous(self, checked):
        if checked:
            self.patrol_status.setText("持续巡检已开启：本轮查完 5 秒后自动再查一遍。")
            self._patrol_timer = QTimer(self)
            self._patrol_timer.setInterval(5000)  # 每 5 秒看一次；扫描进行中会自动跳过
            self._patrol_timer.timeout.connect(self._on_patrol_tick)
            self._patrol_timer.start()
        else:
            if self._patrol_timer:
                self._patrol_timer.stop()
                self._patrol_timer = None

    def _on_patrol_tick(self):
        if self._patrol_thread and self._patrol_thread.isRunning():
            return
        self.on_patrol_scan()

    def _patrol_selected(self):
        rows = {idx.row() for idx in self.patrol_table.selectedIndexes()}
        chosen = []
        for r in rows:
            if r < len(self._patrol_findings):
                chosen.append(self._patrol_findings[r])
        return chosen

    def on_patrol_kill(self):
        chosen = [f for f in self._patrol_selected() if f["kind"] == "进程"]
        if not chosen:
            self.patrol_status.setText("没有选中可结束的进程项。")
            return
        names = "、".join(f["name"] for f in chosen)
        ans = QMessageBox.question(
            self, "确认结束进程",
            f"确认结束下面 {len(chosen)} 个进程？\n{names}\n\n"
            "请先核对这些程序确实不需要；受系统保护的进程不会被强行结束。",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        self.patrol_status.setText("正在结束进程并清理对应自启/服务/计划任务…")
        from types import SimpleNamespace
        infos = [
            SimpleNamespace(
                protected=False, pid=f["pid"], name=f["name"],
                exe=f.get("path", ""), cmdline="", username="",
            )
            for f in chosen
        ]
        self._patrol_thread = QThread(self)
        self._patrol_worker = _KillAndPersistWorker(infos, os.getpid())
        self._patrol_worker.moveToThread(self._patrol_thread)
        self._patrol_thread.started.connect(self._patrol_worker.run)
        self._patrol_worker.done.connect(self._on_patrol_kill_done)
        self._patrol_worker.done.connect(self._patrol_thread.quit)
        self._patrol_thread.start()

    def _on_patrol_kill_done(self, payload):
        results = payload["results"]
        persist = payload["persist"]
        ended = sum(r["status"] == "ended" for r in results)
        protected = sum(r["status"] == "protected" for r in results)
        denied = sum(r["status"] == "denied" for r in results)
        msg = f"结束完成：已结束 {ended}，受保护跳过 {protected}，权限不足 {denied}。"
        kept = persist["startups"] + persist["startup_files"] + persist["services"] + persist["tasks"]
        if kept:
            msg += f" 已清理自启/服务/任务共 {kept} 项。"
        self.patrol_status.setText(msg)
        self.on_patrol_scan()

    def on_patrol_delete(self):
        chosen = [f for f in self._patrol_selected() if f["kind"] == "文件"]
        if not chosen:
            self.patrol_status.setText("没有选中可删除的文件项。")
            return
        paths = [f["path"] for f in chosen if f.get("path")]
        if not paths:
            return
        names = "、".join(os.path.basename(p) for p in paths)
        ans = QMessageBox.question(
            self, "确认删除文件",
            f"确认粉碎删除下面 {len(paths)} 个文件？\n{names}\n\n"
            "删除前会先结束相关进程；文件被覆写后无法恢复，请先确认来源和用途。",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        self.patrol_status.setText("正在结束关联进程并删除文件…")
        self._drop_thread = QThread(self)
        self._drop_worker = _DropExecWorker(paths, os.getpid())
        self._drop_worker.moveToThread(self._drop_thread)
        self._drop_thread.started.connect(self._drop_worker.run)
        self._drop_worker.done.connect(self._on_patrol_drop_done)
        self._drop_worker.done.connect(self._drop_thread.quit)
        self._drop_thread.start()

    def _on_patrol_drop_done(self, results):
        deleted = sum(r["status"] == "deleted" for r in results)
        failed = sum(r["status"] in ("delete_failed", "bad_type") for r in results)
        self.patrol_status.setText(f"删除完成：已删 {deleted} 项，失败 {failed} 项。")
        self.on_patrol_scan()

    def _open_watchlist(self):
        """打开白/黑名单管理；关闭后重新巡检，让名单改动立刻生效。"""
        dlg = WatchlistDialog(self._patrol_findings, self)
        dlg.exec()
        if self._sil_watcher is not None:
            self._sil_watcher.reload()
        self.on_patrol_scan()

    # ------------------------------------------------- 静默下载看护
    def on_toggle_sil_guard(self, checked):
        """启停静默下载看护轮询。"""
        if checked:
            if self._sil_watcher is None:
                self._sil_watcher = silguard.SilDownloadWatcher()
            else:
                self._sil_watcher.reload()
            if self._sil_timer is None:
                self._sil_timer = QTimer(self)
                self._sil_timer.setInterval(silguard.POLL_INTERVAL_SEC * 1000)
                self._sil_timer.timeout.connect(self._on_sil_tick)
            self._sil_timer.start()
            if hasattr(self, "patrol_status"):
                self.patrol_status.setText("静默下载看护已开启：发现捆绑家族后台装包会先暂停再问你。")
        else:
            if self._sil_timer:
                self._sil_timer.stop()
                self._sil_timer = None
            if hasattr(self, "patrol_status"):
                self.patrol_status.setText("静默下载看护已关闭。")

    def _on_sil_tick(self):
        if self._sil_watcher is None:
            return
        try:
            events = self._sil_watcher.poll()
        except Exception:  # noqa: BLE001
            return
        for ev in events:
            self._handle_sil_event(ev)

    def _handle_sil_event(self, ev):
        """看护命中：进程已先挂起，弹问询窗，按选择恢复或结束并删除。"""
        family = ev.get("family", "")
        name = ev.get("proc_name", "")
        path = ev.get("path", "")
        size = ev.get("size", 0)
        suspended = ev.get("suspended", False)
        susp_note = ev.get("suspend_note", "")
        susp_line = "进程已暂停（挂起），下载被按住。" if suspended \
            else f"暂停未成功（{susp_note}），仍按下面的问询处理。"

        box = QMessageBox(self)
        box.setWindowTitle("发现静默下载")
        box.setIcon(QMessageBox.Warning)
        box.setText(
            f"「{family}」程序 {name} 正在后台下载安装包：\n{path}\n\n"
            f"当前大小约 {size / 1024:.0f} KB。{susp_line}"
        )
        box.setInformativeText("允许它继续下载，还是结束进程并删掉这个文件？")
        btn_allow = box.addButton("允许继续下载", QMessageBox.AcceptRole)
        btn_deny = box.addButton("不允许，结束并删除", QMessageBox.DestructiveRole)
        box.setDefaultButton(btn_deny)
        box.exec()

        if box.clickedButton() is btn_allow:
            notes = silguard.allow_download(ev)
            self._sil_watcher.forget(path)
            self._sil_watcher.allow_once(path)
        else:
            notes = silguard.deny_download(ev, os.getpid())
            self._sil_watcher.forget(path)
        self.patrol_status.setText("；".join(notes))

    # --------------------------------------------------------- 内核/驱动页
    DV_VERDICT, DV_NAME, DV_TYPE, DV_SERVICE, DV_START, DV_RISK, DV_ADVICE, DV_PATH = range(8)
    DV_HEADERS = ["结论", "驱动文件", "类别", "服务名", "启动类型", "风险", "说明", "路径"]

    _DV_VERDICT_COLOR = {
        drivers._VERDICT_CAN: "#e5484d",
        drivers._VERDICT_CHECK: "#d97706",
        drivers._VERDICT_NORMAL: "#16a34a",
        drivers._VERDICT_KEEP: "#9aa3b2",
    }

    def _build_driver_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(2, 6, 2, 2)
        lay.setSpacing(10)

        tip = QLabel(
            "这里列出当前已经加载进内核的设备驱动（用系统公开接口读取，和任务管理器/Process "
            "Explorer 看驱动是同一套）。灰色「别删」的是 Windows 系统驱动、安全软件（火绒/360）"
            "和反作弊驱动，绝不动；标红「可处理」和黄色「先核对」的第三方驱动可以勾选，也可以双击单个驱动查看详情后自行确认。\n"
            "类别白话：内核驱动＝直接在内核层运行；文件系统驱动＝磁盘/文件过滤；设备驱动＝硬件外设；"
            "网络驱动＝网卡/网络协议；系统服务＝用户态后台服务；内核模块＝没读到对应服务记录；"
            "未分类＝注册表没记服务类型，需人工核对。\n"
            "结论口径：可处理＝命中捆绑家族/可疑目录；先核对＝第三方驱动、归属要人工确认（不是正在核对中）；"
            "别删＝系统/安全/反作弊。把某个软件的快捷方式或程序拖到本页，可只看属于它的驱动。\n"
            "点「停止服务并删除驱动」会先拆掉它的开机加载链（服务），再删 .sys 文件本体；"
            "内核正在用的驱动当场删不掉，会自动登记为重启后删除，重启电脑后由系统清除。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#fff7e6; color:#8a5a00; padding:9px 12px; border-radius:8px;"
        )
        lay.addWidget(tip)

        bar = QHBoxLayout()
        self.driver_scan_btn = QPushButton("刷新驱动列表")
        self.driver_scan_btn.setObjectName("primary")
        self.driver_scan_btn.clicked.connect(self.on_driver_scan)
        self.driver_remove_btn = QPushButton("停止服务并删除驱动")
        self.driver_remove_btn.setObjectName("danger")
        self.driver_remove_btn.clicked.connect(self.on_driver_remove)
        self.chk_driver_only_hackable = QCheckBox("只看可以处理的")
        self.chk_driver_only_hackable.setChecked(True)
        self.chk_driver_only_hackable.setStyleSheet("color:#1f2a37;")
        self.chk_driver_only_hackable.toggled.connect(self._render_drivers)
        self.driver_status = QLabel("还没读取。点「刷新驱动列表」看看内核里加载了哪些驱动。")
        self.driver_status.setStyleSheet("color:#5a6675;")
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
        for col in (self.DV_VERDICT, self.DV_NAME, self.DV_TYPE, self.DV_SERVICE,
                    self.DV_START, self.DV_RISK):
            dh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.driver_table.cellDoubleClicked.connect(self._on_driver_double_clicked)
        lay.addWidget(self.driver_table, 1)

        self._drivers = []
        self._driver_rows = []
        self._driver_hits = None
        self._pending_drop_paths = None
        return page

    def on_driver_scan(self):
        if getattr(self, "_driver_thread", None) and self._driver_thread.isRunning():
            return
        self._driver_hits = None
        self.driver_scan_btn.setEnabled(False)
        self.driver_status.setText("正在枚举内核已加载驱动…")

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
        can, check, keep = drivers.count_by_verdict(items)
        pending = getattr(self, "_pending_drop_paths", None)
        self._pending_drop_paths = None
        if pending:
            self._apply_driver_drop(pending)
        else:
            self._driver_hits = None
            self.driver_status.setText(
                f"共 {len(items)} 个已加载驱动：可处理 {can}，先核对 {check}，别删 {keep}。"
                if items else "没有解析到已加载的驱动文件。"
            )
        self._render_drivers()

    def _on_driver_paths_dropped(self, paths):
        """把软件快捷方式/程序拖进驱动页：只列出属于该软件的内核/驱动。"""
        if not self._drivers:
            self._pending_drop_paths = paths
            self.driver_status.setText("正在读取内核已加载驱动，稍后按归属筛选…")
            self.on_driver_scan()
            return
        self._apply_driver_drop(paths)

    def _apply_driver_drop(self, paths):
        target = paths[0] if paths else ""
        target_name = os.path.basename(target)
        resolved = droptarget.resolve_lnk(target) if target.lower().endswith(".lnk") else ""
        if resolved:
            target = resolved
        hits = drivers.match_drivers_for_target(self._drivers, target, target_name)
        self._driver_hits = hits
        if hits:
            self.driver_status.setText(
                f"找到 {len(hits)} 个属于「{target_name}」的内核/驱动，见下表；刷新列表可恢复全部。"
            )
        else:
            self.driver_status.setText(
                f"没有找到属于「{target_name}」的内核/驱动：它可能不带驱动，或驱动当前未加载进内核。"
            )

    def _render_drivers(self):
        only = self.chk_driver_only_hackable.isChecked()
        hits = getattr(self, "_driver_hits", None)
        self.driver_table.setRowCount(0)
        self._driver_rows = []
        for d in self._drivers:
            if hits is not None and d not in hits:
                continue
            if only and d["verdict"] != drivers._VERDICT_CAN:
                continue
            row = self.driver_table.rowCount()
            self.driver_table.insertRow(row)

            v_item = QTableWidgetItem(d["verdict"])
            if d["verdict"] in (drivers._VERDICT_CAN, drivers._VERDICT_CHECK):
                v_item.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                v_item.setCheckState(Qt.Unchecked)
            else:
                v_item.setFlags(Qt.NoItemFlags)
            color = self._DV_VERDICT_COLOR.get(d["verdict"])
            if color:
                v_item.setForeground(QColor(color))
            self.driver_table.setItem(row, self.DV_VERDICT, v_item)
            self.driver_table.setItem(row, self.DV_NAME, QTableWidgetItem(d["name"]))
            self.driver_table.setItem(row, self.DV_TYPE, QTableWidgetItem(d["driver_type"]))
            self.driver_table.setItem(row, self.DV_SERVICE, QTableWidgetItem(d["service_name"]))
            self.driver_table.setItem(row, self.DV_START, QTableWidgetItem(d["start_type"]))
            self.driver_table.setItem(row, self.DV_RISK, QTableWidgetItem(d["risk"]))
            self.driver_table.setItem(row, self.DV_ADVICE, QTableWidgetItem(d["advice"]))
            self.driver_table.setItem(row, self.DV_PATH, QTableWidgetItem(d["path"]))
            self._driver_rows.append(d)

            if d["verdict"] not in (drivers._VERDICT_CAN, drivers._VERDICT_CHECK):
                for col in range(len(self.DV_HEADERS)):
                    it = self.driver_table.item(row, col)
                    if it is not None:
                        it.setForeground(QColor("#9aa3b2"))

    def _driver_detail_text(self, d):
        svc = d.get("service_name") or "未找到对应服务"
        family = d.get("family") or "未识别到捆绑家族"
        start = d.get("start_type") or "未记录"
        return (
            f"驱动文件：{d.get('name') or '未知'}\n"
            f"完整路径：{d.get('path') or '未解析到'}\n"
            f"类别：{d.get('driver_type') or '未分类'}\n"
            f"服务名：{svc}\n"
            f"启动方式：{start}\n"
            f"家族归属：{family}\n"
            f"当前结论：{d.get('verdict') or ''}（{d.get('risk') or ''}）\n\n"
            f"说明：{d.get('advice') or ''}"
        )

    def _on_driver_double_clicked(self, row, _col):
        """双击单个驱动：先给完整信息，再由用户本人决定是否处置。"""
        if row < 0 or row >= len(self._driver_rows):
            return
        d = self._driver_rows[row]
        dlg = QDialog(self)
        dlg.setWindowTitle(f"驱动详情与处置 — {d.get('name') or ''}")
        dlg.setMinimumWidth(680)
        lay = QVBoxLayout(dlg)
        info = QLabel(self._driver_detail_text(d))
        info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        info.setWordWrap(True)
        lay.addWidget(info)

        can_remove = d.get("verdict") in (drivers._VERDICT_CAN, drivers._VERDICT_CHECK)
        chk = QCheckBox("我已核对路径和归属，确定停止它的服务并删除这个驱动")
        chk.setStyleSheet("color:#b42318; font-weight:600;")
        lay.addWidget(chk)
        if not can_remove:
            chk.setVisible(False)
            note = QLabel("这是系统、安全软件或信息受限项，本工具不开放强制删除。")
            note.setStyleSheet("color:#667085;")
            lay.addWidget(note)
        else:
            if d.get("verdict") == drivers._VERDICT_CHECK:
                warn = QLabel(
                    "这是「先核对」项：归属还没完全确认，建议先看清路径和来源，"
                    "确认不是硬件/系统所需后再删；不确定就先取消。")
                warn.setWordWrap(True)
                warn.setStyleSheet("color:#8a5a00; font-weight:600;")
                lay.addWidget(warn)
            tip = QLabel("删除后，相关硬件或软件可能无法工作；内核正在使用的驱动会登记为重启后删除。")
            tip.setWordWrap(True)
            tip.setStyleSheet("color:#8a5a00;")
            lay.addWidget(tip)

        buttons = QDialogButtonBox()
        locate_btn = buttons.addButton("打开所在目录", QDialogButtonBox.ActionRole)
        cancel_btn = buttons.addButton("取消", QDialogButtonBox.RejectRole)
        remove_btn = None
        if can_remove:
            remove_btn = buttons.addButton("停止服务并删除", QDialogButtonBox.AcceptRole)
            remove_btn.setObjectName("danger")
            remove_btn.setEnabled(False)
            chk.toggled.connect(remove_btn.setEnabled)
        lay.addWidget(buttons)
        locate_btn.clicked.connect(lambda: self._reveal_path(d.get("path") or ""))
        cancel_btn.clicked.connect(dlg.reject)
        if remove_btn is not None:
            remove_btn.clicked.connect(dlg.accept)
        if dlg.exec() == QDialog.Accepted and can_remove and chk.isChecked():
            self._start_driver_removal([d])

    def _start_driver_removal(self, chosen):
        if not chosen:
            return
        if getattr(self, "_driver_thread", None) and self._driver_thread.isRunning():
            self.driver_status.setText("上一轮驱动处置还没结束，请等它完成后再操作。")
            return
        self.driver_remove_btn.setEnabled(False)
        self.driver_status.setText("正在停服务并删除驱动…")
        self._driver_thread = QThread(self)
        self._driver_worker = _DriverRemoveWorker(chosen, os.getpid())
        self._driver_worker.moveToThread(self._driver_thread)
        self._driver_thread.started.connect(self._driver_worker.run)
        self._driver_worker.progress.connect(
            lambda i, t, n: self.driver_status.setText(f"正在处理第 {i}/{t} 项：{n}")
        )
        self._driver_worker.done.connect(self._on_driver_remove_done)
        self._driver_worker.done.connect(self._driver_thread.quit)
        self._driver_thread.start()

    def _driver_selected(self):
        chosen = []
        for row in range(self.driver_table.rowCount()):
            if row >= len(self._driver_rows):
                continue
            d = self._driver_rows[row]
            if d["verdict"] not in (drivers._VERDICT_CAN, drivers._VERDICT_CHECK):
                continue
            it = self.driver_table.item(row, self.DV_VERDICT)
            if it is not None and it.checkState() == Qt.Checked:
                chosen.append(d)
        return chosen

    def on_driver_remove(self):
        if getattr(self, "_driver_thread", None) and self._driver_thread.isRunning():
            return
        chosen = self._driver_selected()
        if not chosen:
            self.driver_status.setText(
                "没有勾选可处理的驱动。可勾选标红「可处理」或黄色「先核对」的项；也可双击单个驱动自行确认。")
            return
        rows_txt = "\n".join(
            f"· {x['name']}（{x['verdict']}）" for x in chosen[:8])
        more = "" if len(chosen) <= 8 else f"\n等 {len(chosen)} 个"
        box = QMessageBox(self)
        box.setWindowTitle("确认处理内核驱动")
        box.setIcon(QMessageBox.Warning)
        box.setText(
            f"即将停止并删除下面 {len(chosen)} 个第三方驱动：\n{rows_txt}{more}\n\n"
            "会先拆掉它们的开机加载服务，再删 .sys 文件本体；内核正在加载的驱动会登记为「重启后删除」。\n"
            "系统驱动、安全软件、反作弊驱动不在可处理范围内。")
        chk = QCheckBox("我已逐项核对路径和归属，确定删除")
        box.setCheckBox(chk)
        yes_btn = box.addButton("停止服务并删除", QMessageBox.YesRole)
        box.addButton("取消", QMessageBox.NoRole)
        yes_btn.setEnabled(False)
        chk.toggled.connect(yes_btn.setEnabled)
        box.exec()
        if box.clickedButton() is not yes_btn or not chk.isChecked():
            return
        self._start_driver_removal(chosen)

    def _on_driver_remove_done(self, results):
        self.driver_remove_btn.setEnabled(True)
        need_reboot = sum(1 for r in results if r.get("file") == "partial")
        done = sum(1 for r in results if r.get("file") == "deleted")
        failed = sum(1 for r in results if r.get("file") in ("delete_failed", "protected"))
        msg = f"处理完成：已删 {done} 项"
        if need_reboot:
            msg += f"，{need_reboot} 项登记为重启后删除"
        if failed:
            msg += f"，{failed} 项未删除"
        details = []
        for r in results:
            parts = []
            if r.get("service"):
                parts.append(f"服务 {r['service']}：{r.get('svc_msg') or '未记录结果'}")
            parts.append(f"文件：{r.get('file_msg') or r.get('file') or '未记录结果'}")
            details.append(f"{r.get('name')}\n" + "\n".join(parts))
        if details:
            box = QMessageBox(self)
            box.setWindowTitle("驱动处理结果")
            box.setText(msg + "。详细信息见下方。")
            box.setDetailedText("\n\n".join(details))
            box.exec()
        self.driver_status.setText(msg + "。正在重新读取驱动列表。")
        self.on_driver_scan()

    # ------------------------------------------------------------- 收尾
    def closeEvent(self, event):
        # 退出前先停巡检/看护定时器并等巡检线程收尾。
        patrol_was_on = bool(self._patrol_timer)
        if self._sil_timer:
            self._sil_timer.stop()
            self._sil_timer = None
        if self._patrol_timer:
            self._patrol_timer.stop()
            self._patrol_timer = None
        if self._patrol_thread and self._patrol_thread.isRunning():
            self._patrol_thread.quit()
            self._patrol_thread.wait(2500)

        # 终检：直接复用最近一次巡检缓存里的红色项，不在退出时主线程重跑全盘扫描
        # （计划任务/服务/文件遍历会卡住界面，造成“未响应”）。
        try:
            red = patrol.red_findings(self._patrol_findings or [])
        except Exception:  # noqa: BLE001
            red = []
        if red:
            lines = [f"退出前复检发现 {len(red)} 个红色风险项还没处理："]
            for f in red[:8]:
                lines.append(f"· [{f['kind']}] {f['name']}")
            if len(red) > 8:
                lines.append(f"…其余 {len(red) - 8} 项见「防护巡检」页。")
            lines.append("\n确认要直接退出吗？选「否」回到巡检页继续处理。")
            ans = QMessageBox.question(
                self, "退出前复检", "\n".join(lines),
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                event.ignore()
                if patrol_was_on:
                    self.on_toggle_patrol_continuous(True)
                return

        if self._continuous_timer:
            self._continuous_timer.stop()
        # 后台线程只做短超时收尾等待；超时不再卡住界面，随进程退出由系统回收。
        if self._clean_thread and self._clean_thread.isRunning():
            self._clean_thread.quit()
            self._clean_thread.wait(2000)
        if getattr(self, "_kill_thread", None) and self._kill_thread.isRunning():
            self._kill_thread.quit()
            self._kill_thread.wait(5000)
        if self._drop_thread and self._drop_thread.isRunning():
            # 删除正在做，尽量等它一小会儿；超时不无限阻塞退出。
            self._drop_thread.quit()
            self._drop_thread.wait(5000)
        if getattr(self, "_driver_thread", None) and self._driver_thread.isRunning():
            self._driver_thread.quit()
            self._driver_thread.wait(5000)
        super().closeEvent(event)
