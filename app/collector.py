# Source Generated with Decompyle++
# File: collector.pyc (Python 3.10)

'''collector.py — 用 psutil 枚举进程并做保护/风险判定。

只读采集，不结束、不改任何进程。取不到字段的进程降级为“信息受限”，
不抛错中断整表。另枚举当前有可见窗口的 PID，用来识别“正在使用的程序”。
'''
import ctypes
import time
from ctypes import wintypes
from dataclasses import dataclass, field
import psutil
from . import fastcore, priorities, risk

@dataclass
class ProcessInfo:
    pid: int = 0
    name: str = ''
    exe: str = ''
    cmdline: list = field(default_factory = list)
    username: str = ''
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    protected: bool = False
    protect_reason: str = ''
    family: str | None = None
    restricted: bool = False
    has_window: bool = False
    tags: list = field(default_factory = list)
    risk: str = '正常'
    verdict: str = '正常后台'
    advice: str = ''
    category: str = ''
    priority_class: int | None = None
    priority_label: str = '未知'
    create_time: float = 0.0


def _safe_call(fn, default = None):
    
    try:
        return fn()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return default



def _username(proc):
    raw = _safe_call(proc.username, '') or ''
    if '\\' in raw:
        raw = raw.split('\\')[-1]
    return raw


def _visible_window_pids():
    '''返回当前有可见顶层窗口的 PID 集合（正在交互的 GUI 程序）。'''
    user32 = ctypes.windll.user32
    EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    pids = set()
    
    def _cb(hwnd, _lparam):
        if user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                pid = wintypes.DWORD()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value:
                    pids.add(pid.value)
        return True

    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return pids


def _build(proc, self_pid, window_pids):
    name = _safe_call(proc.name, '') or f'''pid-{proc.pid}'''
    exe = _safe_call(proc.exe, '') or ''
    cmdline = _safe_call(proc.cmdline, []) or []
    username = _username(proc)
    cpu = _safe_call(proc.cpu_percent, 0.0) or 0.0
    mem = _safe_call((lambda : proc.memory_info().rss), 0) or 0
    memory_mb = mem / 1024.0 / 1024.0
    has_window = proc.pid in window_pids
    pc, _pc_err = priorities.read_priority(proc.pid)
    ct = _safe_call(proc.create_time, 0.0) or 0.0
    verdict = risk.evaluate(name, exe, proc.pid, self_pid, cpu, has_window)
    return ProcessInfo(pid = proc.pid, name = name, exe = exe, cmdline = cmdline, username = username, cpu_percent = round(float(cpu), 1), memory_mb = round(memory_mb, 1), protected = verdict['protected'], protect_reason = verdict['protect_reason'], family = verdict['family'], restricted = verdict['restricted'], has_window = verdict['has_window'], tags = verdict['tags'], risk = verdict['risk'], verdict = verdict['verdict'], advice = verdict['advice'], category = verdict['category'], priority_class = pc, priority_label = priorities.label_for(pc), create_time = ct)


def collect(self_pid):
    '''采集当前进程快照，返回 list[ProcessInfo]。

    优先使用 C++ 加速核心一次性拿全量快照（毫秒级）；DLL 不可用时回退 psutil。
    '''
    window_pids = _visible_window_pids()
    snap = fastcore.enum_processes()
    if snap is not None:
        return _collect_from_snapshot(snap, self_pid, window_pids)
    return _collect_with_psutil(self_pid, window_pids)

_last_sample = { }

def _collect_from_snapshot(snap, self_pid, window_pids):
    global _last_sample
    now = time.monotonic()
    if not _last_sample:
        time.sleep(0.2)
        snap = fastcore.enum_processes() or snap
        now = time.monotonic()
    result = []
    new_sample = { }
    for row in snap:
        pid = row['pid']
        cpu = _cpu_percent(pid, row['cpu_100ns'], now)
        new_sample[pid] = (row['cpu_100ns'], now)
        name = row['name'] or f'''pid-{pid}'''
        exe = row['exe'] or ''
        has_window = pid in window_pids
        pc, _pc_err = priorities.read_priority(pid)
        ct = 0.0
        try:
            ct = psutil.Process(pid).create_time()
        except Exception:
            ct = 0.0
        verdict = risk.evaluate(name, exe, pid, self_pid, cpu, has_window)
        result.append(ProcessInfo(pid = pid, name = name, exe = exe, cmdline = [], username = '', cpu_percent = round(float(cpu), 1), memory_mb = round(row['memory_bytes'] / 1024.0 / 1024.0, 1), protected = verdict['protected'], protect_reason = verdict['protect_reason'], family = verdict['family'], restricted = verdict['restricted'], has_window = verdict['has_window'], tags = verdict['tags'], risk = verdict['risk'], verdict = verdict['verdict'], advice = verdict['advice'], category = verdict['category'], priority_class = pc, priority_label = priorities.label_for(pc), create_time = ct))
    _last_sample = new_sample
    return result


def _cpu_percent(pid, cpu_100ns, now):
    prev = _last_sample.get(pid)
    if not prev:
        return 0.0
    (prev_cpu, prev_time) = prev
    dt = now - prev_time
    if dt <= 0.02:
        return 0.0
    delta = cpu_100ns - prev_cpu
    if delta <= 0:
        return 0.0
    return (delta / (dt * 10000000.0)) * 100.0


def _collect_with_psutil(self_pid, window_pids):
    result = []
    for proc in psutil.process_iter():
        try:
            result.append(_build(proc, self_pid, window_pids))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return result

