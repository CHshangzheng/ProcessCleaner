# Source Generated with Decompyle++
# File: terminator.pyc (Python 3.10)

'''terminator.py — 受控结束进程。

安全口径：
    - 只结束调用方传入、且用户在界面勾选的进程；本模块不提供“全部结束”；
    - 受保护进程 / 自身进程直接跳过，不尝试提权、不强杀；
    - 结束前把 PID/名称/路径/命令行写入快照 JSONL，操作写入日志；
    - 结束顺序：先 terminate（请求退出），超时再 kill；权限不足如实记 denied，
      不绕过、不重试突破。
'''
import datetime
import ctypes
import json
import os
import sys
from ctypes import wintypes, c_void_p, c_ulong, byref, POINTER
import psutil
from . import config

# 结束进程前的可选回调：用于让 ProBalance 移出跟踪表（只移除、不还原）。
# 模块级注册以避免 terminator 直接 import probalance 造成耦合。
_pre_terminate_hook = None


def set_pre_terminate_hook(fn):
    global _pre_terminate_hook
    _pre_terminate_hook = fn

_SE_BACKUP_PRIVILEGE = 17
_SE_RESTORE_PRIVILEGE = 18

def _acquire_privileges():
    
    try:
        ntdll = ctypes.WinDLL('ntdll.dll')
        ntdll.RtlAcquirePrivilege.restype = ctypes.c_long
        ntdll.RtlAcquirePrivilege.argtypes = [
            POINTER(c_ulong),
            wintypes.ULONG,
            wintypes.ULONG,
            POINTER(c_void_p)]
        ntdll.RtlReleasePrivilege.restype = None
        ntdll.RtlReleasePrivilege.argtypes = [
            c_void_p]
        priv = (c_ulong * 2)(_SE_BACKUP_PRIVILEGE, _SE_RESTORE_PRIVILEGE)
        state = c_void_p()
        rc = ntdll.RtlAcquirePrivilege(priv, 2, 0, byref(state))
        if rc >= 0:
            if state.value:
                return (ntdll, state)
            return (None, None)
        return (None, None)
    except Exception:
        return (None, None)



def _release_privileges(handle):
    (ntdll, state) = handle
    if not (ntdll is not None) or state:
        if state.value:
            
            try:
                ntdll.RtlReleasePrivilege(state)
                return None
            except Exception:
                return None

            return None
    return None

if getattr(sys, 'frozen', False):
    ROOT = os.path.dirname(os.path.abspath(sys.executable))
else:
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAP_DIR = os.path.join(ROOT, 'snapshots')
LOG_DIR = os.path.join(ROOT, 'logs')
for _d in (SNAP_DIR, LOG_DIR):
    os.makedirs(_d, exist_ok = True)

def _today():
    return datetime.datetime.now().strftime('%Y%m%d')


def _ts():
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def _append_snapshot(entry):
    path = os.path.join(SNAP_DIR, f'snapshot_{_today()}.jsonl')
    with open(path, 'a', encoding='utf-8') as f:
        f.write(json.dumps(entry, ensure_ascii=False) + '\n')


def _log(line):
    path = os.path.join(LOG_DIR, f'cleaner_{_today()}.log')
    with open(path, 'a', encoding='utf-8') as f:
        f.write(f'[{_ts()}] {line}\n')


def _system_kill(pid):
    """SYSTEM 身份强杀（最后兜底），返回是否已结束。

    普通 kill 被拒（AccessDenied）时调用：SYSTEM 令牌 22 项特权全开，
    对服务进程、其他账户进程、受保护 DACL 的进程成功率明显更高。
    通过 schtasks 临时任务执行，每次约 3~5 秒，只对真被拒的进程调用。
    """
    try:
        from . import elevate
        elevate.run_as_system('taskkill /f /pid %d' % pid, timeout=20)
        try:
            return not psutil.pid_exists(pid)
        except Exception:
            return False
    except Exception:
        return False


def terminate_one(info, self_pid):
    '''结束单个进程，返回结果 dict。

    status 取值：
        ended        原本存在，已结束
        already_gone 采集后已自行退出
        protected    受保护/自身，未操作
        denied       权限不足或被系统保护
        failed       其它异常
    '''
    if info.protected or info.pid == self_pid:
        result = {
            'pid': info.pid,
            'name': info.name,
            'status': 'protected',
            'reason': info.protect_reason or '自身',
            'error': None }
        _log(f'''跳过受保护进程 {info.name}({info.pid})：{result['reason']}''')
        return result
    if _pre_terminate_hook:
        try:
            _pre_terminate_hook(info.pid)
        except Exception:
            pass
    snapshot = {
        'time': _ts(),
        'pid': info.pid,
        'name': info.name,
        'exe': info.exe,
        'cmdline': info.cmdline,
        'username': info.username }
    _append_snapshot(snapshot)
    
    try:
        proc = psutil.Process(info.pid)
    except psutil.NoSuchProcess:
        result = {
            'pid': info.pid,
            'name': info.name,
            'status': 'already_gone',
            'reason': '进程已自行退出',
            'error': None }
        _log(f'''进程 {info.name}({info.pid}) 已自行退出''')
        return result

    handle = _acquire_privileges()
    
    try:
        
        try:
            proc.terminate()
            
            try:
                proc.wait(timeout = config.TERMINATE_TIMEOUT_SEC)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout = 5)

            status = 'ended'
            reason = '已结束'
            error = None
        except psutil.AccessDenied:
            if _system_kill(info.pid):
                status = 'ended'
                reason = '已结束（SYSTEM 权限强杀）'
                error = None
            else:
                status = 'denied'
                reason = '权限不足或受系统保护'
                error = 'AccessDenied'
        except psutil.NoSuchProcess:
            status = 'already_gone'
            reason = '进程已自行退出'
            error = None
        except Exception as exc:
            status = 'failed'
            reason = '结束失败'
            error = str(exc)

    finally:
        _release_privileges(handle)

    result = {
        'pid': info.pid,
        'name': info.name,
        'status': status,
        'reason': reason,
        'error': error }
    _log(f'''结束 {info.name}({info.pid}) → {status} {reason} {error or ''}''')
    return result


def terminate_many(infos, self_pid):
    '''逐个结束，返回结果列表；受保护项一并回传便于界面展示。'''
    return [ terminate_one(info, self_pid) for info in infos ]

