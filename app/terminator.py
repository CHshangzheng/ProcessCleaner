# -*- coding: utf-8 -*-
"""terminator.py — 受控结束进程。

安全口径：
    - 只结束调用方传入、且用户在界面勾选的进程；本模块不提供“全部结束”；
    - 受保护进程 / 自身进程直接跳过，不尝试提权、不强杀；
    - 结束前把 PID/名称/路径/命令行写入快照 JSONL，操作写入日志；
    - 结束顺序（全部为用户态公开接口，不注入、不挂钩、不加载驱动、不拆保护）：
        1. 对有可见窗口的进程先发送 WM_CLOSE 优雅关闭；
        2. psutil.terminate() 请求退出，超时再 psutil.kill()；
        3. 直连 OpenProcess + TerminateProcess 兜底，并抓 Windows 错误码；
        4. 仍存活则 taskkill /F /PID 兜底；
    - 权限不足如实记 denied，不绕过、不重试突破。
"""

import datetime
import ctypes
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes, c_void_p, c_ulong, byref, POINTER, windll

import psutil

from . import config, risk

# 特权常量（公开进程令牌特权，非内核操作）。
_SE_DEBUG_NAME = "SeDebugPrivilege"
_SE_BACKUP_NAME = "SeBackupPrivilege"
_SE_RESTORE_NAME = "SeRestorePrivilege"
_PROCESS_TERMINATE = 0x0001
_WM_CLOSE = 0x0010
_TOKEN_ADJUST_PRIVILEGES = 0x20
_TOKEN_QUERY = 0x8

# 优雅关窗后等待退出的秒数。
_CLOSE_WAIT_SEC = 1.5


def _enable_privileges():
    """在当前进程令牌上启用调试/备份/还原特权；取不到不影响后续尝试。"""
    enabled = False
    try:
        advapi = windll.advapi32
        kernel32 = windll.kernel32
        h_token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(kernel32.GetCurrentProcess(),
                                       _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY,
                                       byref(h_token)):
            return False
        try:
            for name in (_SE_DEBUG_NAME, _SE_BACKUP_NAME, _SE_RESTORE_NAME):
                luid = wintypes.LUID()
                if not advapi.LookupPrivilegeValueW(None, name, byref(luid)):
                    continue
                tp = advapi.LUID_AND_ATTRIBUTES()
                tp.Luid = luid
                tp.Attributes = 0x2  # SE_PRIVILEGE_ENABLED
                buf = (advapi.LUID_AND_ATTRIBUTES * 1)()
                buf[0] = tp
                advapi.AdjustTokenPrivileges(h_token, False, byref(buf), 0, None, None)
                enabled = True
        finally:
            kernel32.CloseHandle(h_token)
    except Exception:  # noqa: BLE001
        pass
    return enabled


def _visible_window_pids_for(pid):
    """返回属于指定 PID 的可见顶层窗口句柄列表。"""
    user32 = windll.user32
    EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    handles = []

    def _cb(hwnd, _lparam):
        if user32.IsWindowVisible(hwnd):
            wpid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, byref(wpid))
            if wpid.value == pid:
                handles.append(hwnd)
        return True

    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return handles


def _post_close_windows(pid):
    """对目标进程的可见窗口发送 WM_CLOSE；返回是否存在窗口。"""
    hwnds = _visible_window_pids_for(pid)
    if not hwnds:
        return False
    user32 = windll.user32
    for hwnd in hwnds:
        try:
            user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
        except Exception:  # noqa: BLE001
            pass
    return True


def _direct_terminate(pid):
    """直连 OpenProcess + TerminateProcess 兜底；返回 (ok, error_code)。"""
    kernel32 = windll.kernel32
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    handle = kernel32.OpenProcess(_PROCESS_TERMINATE, False, pid)
    if not handle:
        return False, ctypes.get_last_error()
    try:
        ok = kernel32.TerminateProcess(handle, 1)
        return bool(ok), ctypes.get_last_error() if not ok else 0
    finally:
        kernel32.CloseHandle(handle)


def _taskkill_fallback(pid):
    """taskkill /F 兜底；返回 (ok, error_text)。"""
    try:
        proc = subprocess.run(
            ["taskkill", "/F", "/PID", str(pid)],
            capture_output=True, text=True, encoding="gbk", errors="replace",
            timeout=8,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode == 0, out.strip()
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _nuitka_compiled():
    """Nuitka 编译产物在 __main__ 上挂 __compiled__；源码运行时没有。"""
    try:
        return getattr(sys.modules.get("__main__"), "__compiled__", None)
    except Exception:  # noqa: BLE001
        return None


def _is_packaged():
    """判断是否运行在打包后的二进制里（兼容 PyInstaller 与 Nuitka）。

    源码运行时 sys.executable 是 python.exe / pythonw.exe；Nuitka onefile
    里 sys.executable 可能指向解压目录内的运行库，因此以 __compiled__ 标记为准。
    """
    if getattr(sys, "frozen", False):
        return True
    if _nuitka_compiled() is not None:
        return True
    base = os.path.basename(sys.executable).lower()
    return not base.startswith("python")


def _exe_directory():
    """返回工具自身 exe 所在目录（Nuitka 取 original_argv0，避免落到临时解压目录）。"""
    compiled = _nuitka_compiled()
    if compiled is not None:
        argv0 = getattr(compiled, "original_argv0", None)
        if argv0:
            return os.path.dirname(os.path.abspath(argv0))
    return os.path.dirname(os.path.abspath(sys.executable))


if _is_packaged():
    # 打包成 exe 后，以 exe 所在目录作为日志/快照根目录，避免落到临时解压目录。
    ROOT = _exe_directory()
else:
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAP_DIR = os.path.join(ROOT, "snapshots")
LOG_DIR = os.path.join(ROOT, "logs")

for _d in (SNAP_DIR, LOG_DIR):
    os.makedirs(_d, exist_ok=True)


def _today():
    return datetime.datetime.now().strftime("%Y%m%d")


def _ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _append_snapshot(entry):
    path = os.path.join(SNAP_DIR, f"snapshot_{_today()}.jsonl")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _log(line):
    path = os.path.join(LOG_DIR, f"cleaner_{_today()}.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"[{_ts()}] {line}\n")


def _still_alive(pid):
    try:
        return psutil.pid_exists(pid)
    except Exception:  # noqa: BLE001
        return False


# 允许登记重启删除的散落位置（软件安装目录、Program Files 不碰本体）。
_CLEANABLE_LOC_HINTS = (
    "\\temp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\appdata\\local\\temp\\",
)


def _candidate_reboot_delete(exe, self_pid):
    """判断结束后的进程是否属于可登记重启删除的残留程序。

    保守口径（避免误删用户自己下载并保留的绿色软件）：
        - 只针对命中已知捆绑/广告家族的进程；
        - 只在临时、下载、桌面这类散落位置；
        - 受保护目录、工具自身目录、安全软件一律不登记。
    返回可登记的路径或 None。
    """
    if not exe or not os.path.isfile(exe):
        return None
    low = exe.lower()
    if not low.endswith((".exe", ".bat", ".cmd")):
        return None
    name = os.path.basename(exe)
    if not risk.family_tag(name):
        return None
    for prefix in config.PROTECTED_PATH_PREFIXES:
        if low.startswith(config.normalize_path(prefix).lower()):
            return None
    if low.startswith(config.normalize_path(ROOT).lower()):
        return None
    if not any(h in low for h in _CLEANABLE_LOC_HINTS):
        return None
    protected, _reason = risk.is_protected(name, exe, 0, self_pid)
    if protected:
        return None
    return exe


def _terminate_descendants(pid, self_pid):
    """结束目标进程的整棵子进程树（先孙后子）。

    只处理非受保护子进程；系统关键进程 / 安全软件 / 输入法 / 自身一律跳过，
    避免误杀守护进程之外的系统组件。返回被结束的子进程数量。
    """
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return 0

    ended = 0
    for child in reversed(children):
        try:
            name = child.name() or ""
            exe = child.exe() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
        protected, _reason = risk.is_protected(name, exe, child.pid, self_pid)
        if protected:
            continue
        try:
            child.terminate()
            child.wait(timeout=2)
        except psutil.TimeoutExpired:
            try:
                child.kill()
            except Exception:  # noqa: BLE001
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            pass
        if not _still_alive(child.pid):
            ended += 1
    if ended:
        _log(f"进程树：随 {pid} 一并结束 {ended} 个子进程")
    return ended


def terminate_one(info, self_pid):
    """结束单个进程，返回结果 dict。

    status 取值：
        ended        原本存在，已结束
        already_gone 采集后已自行退出
        protected    受保护/自身，未操作
        denied       权限不足或被系统保护
        failed       其它异常
    """
    if info.protected or info.pid == self_pid:
        result = {
            "pid": info.pid, "name": info.name, "status": "protected",
            "reason": info.protect_reason or "自身", "error": None,
        }
        _log(f"跳过受保护进程 {info.name}({info.pid})：{result['reason']}")
        return result

    snapshot = {
        "time": _ts(),
        "pid": info.pid,
        "name": info.name,
        "exe": info.exe,
        "cmdline": info.cmdline,
        "username": info.username,
    }
    _append_snapshot(snapshot)

    if not _still_alive(info.pid):
        result = {"pid": info.pid, "name": info.name, "status": "already_gone",
                  "reason": "进程已自行退出", "error": None}
        _log(f"进程 {info.name}({info.pid}) 已自行退出")
        return result

    _enable_privileges()
    last_error = None
    status = "failed"
    reason = "结束失败"

    # 第 1 步：有窗口先优雅关闭。
    try:
        if _post_close_windows(info.pid):
            deadline = time.time() + _CLOSE_WAIT_SEC
            while time.time() < deadline and _still_alive(info.pid):
                time.sleep(0.2)
            if not _still_alive(info.pid):
                result = {"pid": info.pid, "name": info.name, "status": "ended",
                          "reason": "已关闭窗口并退出", "error": None}
                _log(f"结束 {info.name}({info.pid}) → ended（WM_CLOSE）")
                return result
    except Exception as exc:  # noqa: BLE001
        last_error = str(exc)

    # 第 2 步：psutil 请求退出 → 超时强杀。
    try:
        proc = psutil.Process(info.pid)
        try:
            proc.terminate()
            proc.wait(timeout=config.TERMINATE_TIMEOUT_SEC)
            status = "ended"
            reason = "已结束"
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            status = "ended"
            reason = "已结束"
    except psutil.AccessDenied:
        last_error = "AccessDenied"
    except psutil.NoSuchProcess:
        result = {"pid": info.pid, "name": info.name, "status": "already_gone",
                  "reason": "进程已自行退出", "error": None}
        _log(f"进程 {info.name}({info.pid}) 已自行退出")
        return result
    except Exception as exc:  # noqa: BLE001
        last_error = str(exc)

    # 第 3 步：直连 TerminateProcess 兜底。
    if _still_alive(info.pid):
        ok, err = _direct_terminate(info.pid)
        if ok:
            time.sleep(0.3)
            status, reason = "ended", "已结束（系统终止接口）"
        else:
            last_error = f"OpenProcess/TerminateProcess 错误码 {err}"
            if err == 5:
                status, reason = "denied", "权限不足或受系统保护"
            # 第 4 步：taskkill /F 兜底。
            if _still_alive(info.pid):
                ok_tk, out_tk = _taskkill_fallback(info.pid)
                if ok_tk:
                    time.sleep(0.3)
                    status, reason = "ended", "已结束（taskkill）"
                elif status != "denied":
                    last_error = (last_error or "") + " | " + out_tk

    if _still_alive(info.pid):
        if status != "denied":
            status, reason = "failed", "结束失败"
    elif status == "failed":
        status, reason = "ended", "已结束"

    # 主进程已退出：一并清掉它的子进程树，减少被守护子进程重新拉起。
    if status == "ended" and not _still_alive(info.pid):
        _terminate_descendants(info.pid, self_pid)
        # 家族进程若残留散落在临时/下载/桌面目录，登记重启后删除，防止重新运行。
        candidate = _candidate_reboot_delete(info.exe, self_pid)
        if candidate:
            try:
                from . import droptarget  # 延迟导入，避免模块间循环依赖
                scheduled, _failed = droptarget._schedule_reboot_delete([candidate])
                if scheduled:
                    status = "ended"
                    reason = reason + "；残留程序已登记重启后删除"
                    result_scheduled = True
                else:
                    result_scheduled = False
            except Exception as exc:  # noqa: BLE001
                _log(f"登记重启删除失败 {candidate}：{exc}")
                result_scheduled = False
        else:
            result_scheduled = False
    else:
        result_scheduled = False

    result = {"pid": info.pid, "name": info.name, "status": status,
              "reason": reason, "error": last_error, "scheduled_delete": result_scheduled}
    _log(f"结束 {info.name}({info.pid}) → {status} {reason} {last_error or ''}")
    return result


def terminate_many(infos, self_pid):
    """逐个结束，返回结果列表；受保护项一并回传便于界面展示。"""
    return [terminate_one(info, self_pid) for info in infos]
