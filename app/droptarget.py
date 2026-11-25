# -*- coding: utf-8 -*-
"""droptarget.py — 拖拽目标：先结束对应后台进程，再删除拖入的文件/文件夹/快捷方式。

清理流程（先杀进程再删，杀不掉就如实报，不绕过系统权限）：
    识别目标 → 停止/删除匹配服务 → 结束路径下所有进程 → 清自启项/计划任务 → 删除。
    支持文件、文件夹、快捷方式；文件夹递归删除。
    保护：磁盘根目录、系统目录、用户主目录、本工具自身、正在运行的安全软件主程序
    一律跳过；Program Files 下未卸载的软件提示先正常卸载。
"""

import ctypes
import os
import random
import re
import stat
import subprocess
import time
from ctypes import wintypes, Structure, c_wchar, byref

import psutil

from . import config, risk, services, terminator
from .collector import ProcessInfo

# 允许拖入处理的文件扩展名（文件夹不受此限制）。
EXEC_EXTS = {".exe", ".lnk", ".bat", ".cmd", ".com", ".scr", ".msi"}

_PATH_RE = re.compile(
    r"[A-Za-z]:[^\x00-\x1f\"|<>*?]{2,200}?\.(?:exe|com|bat|cmd|msi)", re.I
)

# ---------------------------------------------------------------------------
# 重启管理器（Restart Manager）：按文件句柄反查占用进程
# 资源管理器“文件正在使用”弹窗用的就是这套公开接口；枚举普通权限即可，
# 结束受保护进程仍走既有保护口径，不强杀系统关键项。
# ---------------------------------------------------------------------------
_RM_ERROR_SUCCESS = 0
_RM_ERROR_MORE_DATA = 234
_RM_APP_CRITICAL = 1000
_RM_MAX_APP_NAME = 255
_RM_MAX_SVC_NAME = 63
_RM_MAX_RESOURCES = 1000


class _RM_UNIQUE_PROCESS(Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD),
                ("ProcessStartTime", wintypes.FILETIME)]


class _RM_PROCESS_INFO(Structure):
    _fields_ = [
        ("Process", _RM_UNIQUE_PROCESS),
        ("strAppName", c_wchar * (_RM_MAX_APP_NAME + 1)),
        ("strServiceShortName", c_wchar * (_RM_MAX_SVC_NAME + 1)),
        ("ApplicationType", wintypes.DWORD),
        ("AppStatus", wintypes.DWORD),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


def _enable_deletion_privileges():
    """在当前令牌上启用备份/还原/取得所有权特权（公开管理员特权，非内核操作）。

    仅提升本进程打开/删除受 ACL 限制目标时的权限边界；不批量改其他文件权限。
    普通权限运行时这些特权拿不到，静默跳过，照常尝试删除。
    """
    try:
        advapi = ctypes.windll.advapi32
        k32 = ctypes.windll.kernel32
        h_token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(k32.GetCurrentProcess(), 0x20 | 0x8, byref(h_token)):
            return
        try:
            for name in ("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"):
                luid = wintypes.LUID()
                if not advapi.LookupPrivilegeValueW(None, name, byref(luid)):
                    continue
                attr = advapi.LUID_AND_ATTRIBUTES()
                attr.Luid = luid
                attr.Attributes = 0x2  # SE_PRIVILEGE_ENABLED
                buf = (advapi.LUID_AND_ATTRIBUTES * 1)()
                buf[0] = attr
                advapi.AdjustTokenPrivileges(h_token, False, byref(buf), 0, None, None)
        finally:
            k32.CloseHandle(h_token)
    except Exception:  # noqa: BLE001
        pass


_enable_deletion_privileges()


def _rm_dll():
    try:
        return ctypes.WinDLL("rstrtmgr.dll")
    except Exception:  # noqa: BLE001
        return None


def _rm_find_lockers(resources):
    """返回占用 resources 中任一文件的进程：list[dict(pid,name,type,critical)]。

    会话起不来或枚举失败时返回空列表——按“没查到占用”处理，不影响后续删除尝试。
    """
    rm = _rm_dll()
    if rm is None or not resources:
        return []
    resources = resources[:_RM_MAX_RESOURCES]
    rm.RmStartSession.argtypes = [
        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPCWSTR]
    rm.RmRegisterResources.argtypes = [
        wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
        wintypes.UINT, ctypes.POINTER(_RM_UNIQUE_PROCESS),
        wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR)]
    rm.RmGetList.argtypes = [
        wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
        ctypes.POINTER(_RM_PROCESS_INFO), ctypes.POINTER(wintypes.DWORD)]
    rm.RmEndSession.argtypes = [wintypes.DWORD]

    session = wintypes.DWORD(0)
    key = ctypes.create_unicode_buffer(33)
    try:
        if rm.RmStartSession(byref(session), 0, key) != _RM_ERROR_SUCCESS:
            return []
        try:
            files = (wintypes.LPCWSTR * len(resources))(*resources)
            if rm.RmRegisterResources(session, len(resources), files,
                                       0, None, 0, None) != _RM_ERROR_SUCCESS:
                return []
            needed = wintypes.UINT(0)
            count = wintypes.UINT(0)
            info = None
            for _ in range(6):
                reboot = wintypes.DWORD(0)
                rv = rm.RmGetList(session, byref(needed), byref(count), info, byref(reboot))
                if rv == _RM_ERROR_SUCCESS:
                    break
                if rv != _RM_ERROR_MORE_DATA:
                    return []
                info = (_RM_PROCESS_INFO * needed.value)()
            else:
                return []
            lockers = []
            for i in range(count.value):
                item = info[i]
                lockers.append({
                    "pid": int(item.Process.dwProcessId),
                    "name": item.strAppName or "",
                    "app_type": int(item.ApplicationType),
                    "critical": int(item.ApplicationType) == _RM_APP_CRITICAL,
                })
            return lockers
        finally:
            rm.RmEndSession(session)
    except Exception:  # noqa: BLE001
        return []

# 永远拒绝删除的精确路径（归一化后比较）。
def _forbidden_exact():
    home = os.path.expanduser("~")
    return {
        config.normalize_path(os.environ.get("SystemRoot", r"C:\Windows")),
        config.normalize_path(home),
        config.normalize_path(os.path.join(home, "Desktop")),
        config.normalize_path(os.path.join(home, "Documents")),
        config.normalize_path(os.path.join(home, "Downloads")),
        config.normalize_path(os.environ.get("ProgramData", r"C:\ProgramData")),
        config.normalize_path(os.environ.get("ProgramFiles", r"C:\Program Files")),
        config.normalize_path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
        config.normalize_path(os.environ.get("TEMP", "")),
        config.normalize_path(os.environ.get("TMP", "")),
    }


def own_root():
    return terminator.ROOT


# 本工具自己的工具链：F 盘程序区、打包用的 Python、源码工程目录。
# 这些路径一旦被拖进来，必须直接拒绝——删了自己就坏了。
TOOL_GUARD_SUBSTR = (
    "processcleanerapp",
    "process_cleaner",
    "后台进程清理",
    "f:/python",
    "f:/python310",
)


def resolve_lnk(path):
    """尽力解析快捷方式指向的目标路径（文件或目录）；解析不出返回 None。"""
    try:
        with open(path, "rb") as f:
            data = f.read()
        text = data.decode("utf-16-le", errors="ignore")
        m = _PATH_RE.search(text)
        if m:
            return m.group(0)
    except Exception:  # noqa: BLE001
        return None
    return None


def detect_family(path):
    """按路径/名称识别捆绑家族，用于提示与连带清理。返回家族名或 None。"""
    low = config.normalize_path(path)
    name = os.path.basename(path).lower()
    fam = risk.family_tag(name)
    if fam:
        return fam
    for sub, label in (
        ("/360", "360 系列"), ("/2345", "2345 系列"),
        ("/dhpingbao", "360 画报"), ("/duohuipingbao", "多绘屏保"),
        ("/softmgr", "360 软件管家"), ("/huabao", "360 画报"),
        ("/ludashi", "鲁大师"), ("/wintoolbox", "winToolBox 工具箱"),
    ):
        if sub in low:
            return label
    return None


def safe_delete_check(path, self_pid, is_dir):
    """判断目标是否允许删除。返回 (ok, reason)。"""
    norm = config.normalize_path(path)
    if not norm:
        return False, "取不到路径"

    # 磁盘根目录。
    if re.fullmatch(r"[a-z]:/", norm):
        return False, "不能删除磁盘根目录"
    if norm in _forbidden_exact():
        return False, "这是系统/用户关键目录，受保护"

    own = config.normalize_path(own_root())
    if own and (norm == own or norm.startswith(own + "/")):
        return False, "这是清理器自己的目录"

    for guard in TOOL_GUARD_SUBSTR:
        if guard in norm:
            return False, "这是本工具自己的文件/目录（含 Python 工具链），不能删"

    for prefix in config.PROTECTED_PATH_PREFIXES:
        if norm.startswith(config.normalize_path(prefix)):
            return False, "系统目录，受保护"

    return True, ""


def _open_file_paths(proc):
    """进程当前打开的文件路径（归一化）；取不到返回空列表。"""
    try:
        return [config.normalize_path(of.path) for of in proc.open_files()]
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return []


def _match_processes_under(target_dir):
    """匹配占用目标目录的进程：exe 路径在目录下，或句柄打开了目录内文件。"""
    norm_target = config.normalize_path(target_dir)
    prefix = norm_target.rstrip("/") + "/"
    matched = []
    for proc in psutil.process_iter():
        try:
            exe = proc.exe() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        hit = False
        if exe:
            norm_exe = config.normalize_path(exe)
            hit = norm_exe == norm_target or norm_exe.startswith(prefix)
        if not hit:
            for p in _open_file_paths(proc):
                if p == norm_target or p.startswith(prefix):
                    hit = True
                    break
        if hit:
            matched.append(proc)
    return matched


def _match_process_by_file(target_file):
    """按精确路径、同名 stem 或打开句柄匹配进程（单文件目标用）。"""
    norm_target = config.normalize_path(target_file)
    stem = risk.stem_of(target_file)
    matched = []
    seen = set()
    for proc in psutil.process_iter():
        try:
            exe = proc.exe() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        hit = bool(exe) and config.normalize_path(exe) == norm_target
        if not hit and stem and exe and risk.stem_of(exe) == stem:
            hit = True
        if not hit:
            hit = norm_target in _open_file_paths(proc)
        if hit and proc.pid not in seen:
            matched.append(proc)
            seen.add(proc.pid)
    return matched


def _build_info(proc, self_pid, override_name=None):
    try:
        name = override_name or proc.name()
        exe = proc.exe()
        cmdline = proc.cmdline()
        username = proc.username()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        name, exe, cmdline, username = override_name or "", "", [], ""
    verdict = risk.evaluate(name, exe, proc.pid, self_pid)
    return ProcessInfo(
        pid=proc.pid, name=name, exe=exe, cmdline=cmdline, username=username,
        cpu_percent=0.0, memory_mb=0.0,
        protected=verdict["protected"], protect_reason=verdict["protect_reason"],
        family=verdict["family"], restricted=verdict["restricted"],
        has_window=verdict["has_window"], tags=verdict["tags"],
        risk=verdict["risk"], verdict=verdict["verdict"],
        advice=verdict["advice"], category=verdict["category"],
    )


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE_READONLY = 0x1
_FILE_ATTRIBUTE_HIDDEN = 0x2
_FILE_ATTRIBUTE_SYSTEM = 0x4
_DEL_SUFFIX = ".xldel.tmp"
_SHRED_BUFFER = 65536
# 随机覆写遍次：遍数越多越慢，这里取实用上限；最后再补一遍全 0 后截断。
# None 表示该遍写随机字节，0x00 表示写全 0。
_SHRED_RANDOM_PASSES = 3
_SHRED_PATTERN_PASSES = (None,) * _SHRED_RANDOM_PASSES + (0x00,)


def _long_path(path):
    """加 `\\?\` 长路径前缀，绕过 MAX_PATH 260 限制；UNC 路径单独处理。"""
    if not path:
        return path
    if path.startswith("\\\\?\\"):
        return path
    abs_p = os.path.abspath(path)
    if abs_p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_p[2:]
    return "\\\\?\\" + abs_p


def _reset_attrs(path):
    """清除只读 / 隐藏 / 系统属性，避免删除被属性拒绝；失败静默不中断。"""
    try:
        k32 = ctypes.windll.kernel32
        k32.GetFileAttributesW.restype = wintypes.DWORD
        attr = k32.GetFileAttributesW(path)
        if attr == 0xFFFFFFFF:
            return
        keep = attr & ~(_FILE_ATTRIBUTE_READONLY | _FILE_ATTRIBUTE_HIDDEN | _FILE_ATTRIBUTE_SYSTEM)
        k32.SetFileAttributesW(path, keep)
    except Exception:  # noqa: BLE001
        pass


def _grant_full_control(path):
    """权限被拒时的兜底：取得当前目标所有权并授予管理员完全控制（仅作用于拖入的这个目标，
    不批量改其他文件权限）。调用系统自带 takeown / icacls；失败静默，不强行突破。
    """
    try:
        subprocess.run(
            ["takeown", "/F", path, "/A", "/D", "Y"],
            capture_output=True, timeout=20,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["icacls", path, "/grant", "Administrators:F", "/T", "/C", "/Q"],
            capture_output=True, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:  # noqa: BLE001
        pass


class _WIN32_FIND_STREAM_DATA(Structure):
    _fields_ = [("StreamSize", wintypes.LARGE_INTEGER),
                ("cStreamName", c_wchar * 296)]


def _clear_ads(path):
    """枚举并删除主数据流之外的备用数据流（ADS，如 Zone.Identifier 网络标记）。

    只作用于当前这个文件；流枚举失败或不存在备用流时静默返回。
    """
    try:
        k32 = ctypes.windll.kernel32
        k32.FindFirstStreamW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.POINTER(_WIN32_FIND_STREAM_DATA), wintypes.DWORD]
        k32.FindFirstStreamW.restype = wintypes.HANDLE
        k32.FindNextStreamW.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_WIN32_FIND_STREAM_DATA)]
        k32.FindClose.argtypes = [wintypes.HANDLE]
        data = _WIN32_FIND_STREAM_DATA()
        handle = k32.FindFirstStreamW(path, 0, byref(data), 0)
        if not handle or handle == wintypes.HANDLE(-1):
            return
        try:
            while True:
                name = (data.cStreamName or "").strip()
                if name.lower() != "::$data" and ":" in name:
                    parts = name.split(":")
                    if len(parts) >= 2 and parts[1]:
                        ads_path = f"{path}:{parts[1]}"
                        try:
                            k32.DeleteFileW(_long_path(ads_path))
                        except Exception:  # noqa: BLE001
                            pass
                if not k32.FindNextStreamW(handle, byref(data)):
                    break
        finally:
            k32.FindClose(handle)
    except Exception:  # noqa: BLE001
        pass


def _is_reparse(path):
    """是否为联接/符号链接（重解析点）；这类链接只删自身，绝不穿透目标。"""
    try:
        return bool(os.lstat(path).st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT)
    except Exception:  # noqa: BLE001
        return False


def _collect_tree(root):
    """收集目录下全部文件与子目录；遇到联接/符号链接不进入。"""
    files, dirs = [], []
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
        dirnames[:] = [d for d in dirnames
                        if not _is_reparse(os.path.join(dirpath, d))]
        for d in dirnames:
            dirs.append(os.path.join(dirpath, d))
        for f in filenames:
            files.append(os.path.join(dirpath, f))
    return files, dirs


def _collect_files(path):
    """供重启管理器登记的文件清单（目录取前 1000 个文件）。"""
    if os.path.isdir(path):
        files, _ = _collect_tree(path)
        return files[:_RM_MAX_RESOURCES]
    if os.path.isfile(path):
        return [path]
    return []


def _list_tree(path):
    """列出目录下全部文件和子目录（含自身）；文件就只列自己。"""
    out = []
    if os.path.isdir(path):
        files, dirs = _collect_tree(path)
        out = files + dirs
        out.append(path)
    elif os.path.exists(path):
        out.append(path)
    return out


def _cluster_size(path):
    """取文件所在卷的簇字节大小；取不到兜底 4096。"""
    try:
        root = os.path.splitdrive(os.path.abspath(path))[0] + "\\"
        spc = wintypes.DWORD()
        bps = wintypes.DWORD()
        ok = ctypes.windll.kernel32.GetDiskFreeSpaceW(
            wintypes.LPCWSTR(root), byref(spc), byref(bps), None, None)
        if ok and spc.value and bps.value:
            return spc.value * bps.value
    except Exception:  # noqa: BLE001
        pass
    return 4096


def _shred_file(path):
    """删除前覆写文件内容；成功覆写返回 True，被占用/无权限返回 False。

    流程：随机遍次 → 末遍全 0（顺带补满最后一簇的簇尾空隙）→ 末遍回读校验 → 截断为 0。
    覆写失败不中断后续普通删除尝试；SSD 磨损均衡/TRIM 下覆写不保证不可恢复。
    """
    if not os.path.isfile(path) or _is_reparse(path):
        return False
    _reset_attrs(path)
    _clear_ads(path)
    try:
        size = os.stat(path).st_size
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        cluster = _cluster_size(path)
        slack = 0 if size == 0 or size % cluster == 0 else cluster - (size % cluster)
        buf = bytearray(_SHRED_BUFFER)
        with open(path, "r+b") as f:
            last_idx = len(_SHRED_PATTERN_PASSES) - 1
            for idx, pattern in enumerate(_SHRED_PATTERN_PASSES):
                f.seek(0)
                remain = size
                while remain > 0:
                    n = min(_SHRED_BUFFER, remain)
                    if pattern is None:
                        buf[:n] = os.urandom(n)
                    else:
                        buf[:n] = bytearray([pattern]) * n
                    f.write(buf[:n])
                    remain -= n
                # 末遍把最后一簇里文件长度之外的空隙也填满，避免残留半截旧数据。
                if idx == last_idx and slack:
                    f.seek(size)
                    tail = bytearray(slack)
                    if pattern is None:
                        tail[:] = os.urandom(slack)
                    else:
                        tail[:] = bytearray([pattern]) * slack
                    f.write(tail)
                f.flush()
                os.fsync(f.fileno())
            # 末遍（全 0）回读校验：有任何非 0 字节即判覆写失败。
            if _SHRED_PATTERN_PASSES[-1] == 0:
                f.seek(0)
                chunk = f.read(_SHRED_BUFFER)
                while chunk:
                    if any(chunk):
                        return False
                    chunk = f.read(_SHRED_BUFFER)
            f.truncate(0)
        return True
    except Exception:  # noqa: BLE001
        return False


def _try_rename_temp(path):
    """占用句柄没开“可删除共享”时，改名有时比删除更容易成功；重试 5 次。

    成功返回同目录下的临时新路径，失败返回 None。
    """
    d = os.path.dirname(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    for _ in range(5):
        new = os.path.join(d, f".{stem}.{random.randrange(0x100000):x}{_DEL_SUFFIX}")
        try:
            os.rename(path, new)
            return new
        except Exception:  # noqa: BLE001
            time.sleep(0.02)
    return None


def _remove_file(path, failed):
    """先覆写再删；删不掉先试改名到临时名再删。成功返回 True。"""
    if os.path.islink(path) or _is_reparse(path):
        try:
            os.remove(_long_path(path))
            return True
        except Exception:  # noqa: BLE001
            failed.append(path)
            return False
    _shred_file(path)
    _reset_attrs(path)
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        os.remove(_long_path(path))
        return True
    except FileNotFoundError:
        return True
    except Exception:  # noqa: BLE001
        # 权限型拒绝：取得当前目标所有权并补完全控制后重试一次；句柄占用型锁定仍交给改名/重启删除。
        _grant_full_control(path)
        _reset_attrs(path)
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            os.remove(_long_path(path))
            return True
        except Exception:  # noqa: BLE001
            new = _try_rename_temp(path)
            if new:
                try:
                    os.remove(_long_path(new))
                    return True
                except Exception:  # noqa: BLE001
                    failed.append(new)
                    return False
            failed.append(path)
            return False


def _delete_target(path, is_dir):
    """尝试删除；返回 (status, reason, remaining)。

    status: deleted / missing / partial / delete_failed。
    删完会回头校验路径是否还在，不再把“没删干净”报成“已删除”。
    """
    failed = []

    if is_dir:
        _grant_full_control(path)
        files, dirs = _collect_tree(path)
        for f in files:
            _remove_file(f, failed)
        for d in sorted(dirs, key=len, reverse=True):
            _reset_attrs(d)
            try:
                os.rmdir(_long_path(d))
            except Exception:  # noqa: BLE001
                failed.append(d)
        _reset_attrs(path)
        try:
            os.rmdir(_long_path(path))
        except Exception:  # noqa: BLE001
            failed.append(path)
        if not os.path.exists(path):
            return "deleted", "已删除", []
        return "partial", "部分文件被占用或受保护，未删干净", _list_tree(path)

    if _remove_file(path, failed):
        return "deleted", "已删除", []
    if not os.path.exists(path):
        return "missing", "已不存在", []
    return "delete_failed", "权限不足：文件被占用或受保护", failed or [path]


def _delete_path_entry(lookup, lookup_is_dir, rec):
    """删除单个文件/目录本体，回填 rec 的状态与残留清单。

    返回 (del_status, del_reason, remaining)。删不掉的占用/受保护项登记重启后删除。
    """
    del_status, del_reason, remaining = _delete_target(lookup, lookup_is_dir)
    rec["remaining"].extend(remaining)
    if del_status in ("deleted", "missing"):
        return del_status, del_reason, remaining

    scheduled, failed = _schedule_reboot_delete(remaining)
    if scheduled:
        note = f"{len(remaining)} 项被占用或受保护，已登记重启后删除，重启电脑后生效"
        if failed:
            detail = "；".join(f["reason"] for f in failed[:3])
            note += f"；{len(failed)} 项未能登记（{detail}）"
        return "partial", note, remaining
    return del_status, del_reason, remaining


_MOVEFILE_DELAY_UNTIL_REBOOT = 0x4


def _schedule_reboot_delete(items):
    """把删不掉的文件/目录登记为重启后删除（系统公开接口 MoveFileExW）。

    先文件后目录、目录从深到浅；返回 (scheduled, failed)。
    登记前清掉只读/隐藏/系统属性并补长路径前缀；失败带错误原因回传。
    这只是让系统在下次开机时删，不绕过任何正在运行的保护。
    """
    scheduled, failed = [], []
    try:
        move_file_ex = ctypes.windll.kernel32.MoveFileExW
        move_file_ex.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        move_file_ex.restype = wintypes.BOOL
    except Exception as exc:  # noqa: BLE001
        return scheduled, [{"path": "", "reason": f"MoveFileEx 接口不可用：{exc}"}]

    files, dirs = [], []
    for p in items:
        if not p:
            continue
        (dirs if os.path.isdir(p) else files).append(p)
    files.sort(key=lambda x: -len(x))
    dirs.sort(key=lambda x: -len(x))

    for p in files + dirs:
        if not os.path.exists(p):
            continue
        # 只读/隐藏/系统属性会挡住开机时的删除，先清掉再登记。
        _reset_attrs(p)
        lp = _long_path(p)
        try:
            ok = move_file_ex(lp, None, _MOVEFILE_DELAY_UNTIL_REBOOT)
        except Exception as exc:  # noqa: BLE001
            failed.append({"path": p, "reason": str(exc)})
            continue
        if ok:
            scheduled.append(p)
            terminator._log(f"登记重启后删除：{p}")
        else:
            err = ctypes.windll.kernel32.GetLastError()
            if err == 5:
                reason = "权限不足：需要管理员身份运行本工具"
            elif err == 2:
                reason = "路径不存在"
            else:
                reason = f"登记失败（系统错误码 {err}）"
            failed.append({"path": p, "reason": reason})
    return scheduled, failed


def close_and_drop(file_paths, self_pid):
    """对拖入的文件/文件夹/快捷方式逐个清理。

    返回结果列表，每条：
        path, name, target, family, status, reason, procs, services, startups, tasks
    status: deleted / protected / missing / bad_type / delete_failed / partial
    """
    results = []
    for path in file_paths:
        is_dir = os.path.isdir(path)
        rec = {
            "path": path, "name": os.path.basename(path.rstrip("\\/")),
            "target": "", "family": detect_family(path),
            "status": "", "reason": "",
            "target_status": "", "target_reason": "",
            "procs": [], "services": [], "startups": [], "startup_files": [],
            "tasks": [], "firewall": [], "regs": [], "remaining": [],
        }

        if not os.path.exists(path):
            rec["status"] = "missing"
            rec["reason"] = "目标已不存在"
            results.append(rec)
            continue

        if not is_dir and os.path.splitext(path)[1].lower() not in EXEC_EXTS:
            rec["status"] = "bad_type"
            rec["reason"] = "只支持程序文件、快捷方式或文件夹"
            results.append(rec)
            continue

        ok, why = safe_delete_check(path, self_pid, is_dir)
        if not ok:
            rec["status"] = "protected"
            rec["reason"] = why
            results.append(rec)
            continue

        # 快捷方式：解析目标，目标是目录则按目录清理。
        target = resolve_lnk(path) if path.lower().endswith(".lnk") else path
        rec["target"] = target or ""
        lookup = target or path
        lookup_is_dir = os.path.isdir(lookup)
        stem = risk.stem_of(lookup)

        # 1) 停/删匹配服务（含注册表口径的内核驱动残留项）。
        # 除文件名外，再按家族品牌词匹配，避免只认 stem 漏掉同名驱动。
        brand_keys = [stem]
        norm_lookup = config.normalize_path(lookup)
        for token in ("360", "2345", "qihoo", "qhsafe", "ludashi"):
            if token in norm_lookup or token in stem:
                if token not in brand_keys:
                    brand_keys.append(token)
        seen_svc = set()
        for key in brand_keys:
            for svc in services.match_services(lookup, key):
                if svc["name"] in seen_svc:
                    continue
                seen_svc.add(svc["name"])
                ok_s, msg = services.delete_service(svc["name"])
                rec["services"].append({
                    "name": svc["name"], "status": "removed" if ok_s else "denied",
                    "reason": msg,
                })
            for svc in services.match_driver_services(lookup, key):
                if svc["name"] in seen_svc:
                    continue
                seen_svc.add(svc["name"])
                ok_s, msg = services.delete_service(svc["name"])
                rec["services"].append({
                    "name": svc["name"], "status": "removed" if ok_s else "denied",
                    "reason": msg,
                })

        # 2) 结束占用进程：先按 exe 路径/同名匹配，再用重启管理器按句柄反查占用者。
        if lookup_is_dir:
            procs = _match_processes_under(lookup)
        else:
            procs = _match_process_by_file(lookup)
        rm_lockers = _rm_find_lockers(_collect_files(lookup))
        rm_meta = {}
        proc_map = {p.pid: p for p in procs}
        for lk in rm_lockers:
            rm_meta[lk["pid"]] = lk
            if lk["pid"] not in proc_map:
                try:
                    proc_map[lk["pid"]] = psutil.Process(lk["pid"])
                except psutil.NoSuchProcess:
                    rec["procs"].append({
                        "pid": lk["pid"], "name": lk["name"],
                        "status": "already_gone", "reason": "进程已退出",
                    })
        procs = list(proc_map.values())

        denied_procs = 0
        for proc in procs:
            lk = rm_meta.get(proc.pid)
            info = _build_info(proc, self_pid, override_name=lk["name"] if lk else None)
            if lk and lk["critical"]:
                rec["procs"].append({
                    "pid": info.pid, "name": info.name,
                    "status": "protected",
                    "reason": "系统关键进程（重启管理器标记），未结束",
                })
                denied_procs += 1
                continue
            if info.protected or info.pid == self_pid:
                rec["procs"].append({
                    "pid": info.pid, "name": info.name,
                    "status": "protected", "reason": info.protect_reason or "自身",
                })
                denied_procs += 1
                continue
            r = terminator.terminate_one(info, self_pid)
            if lk and r["status"] in ("ended", "already_gone"):
                r["reason"] = "占用文件；" + r["reason"]
            if r["status"] in ("denied", "failed"):
                denied_procs += 1
            rec["procs"].append({
                "pid": r["pid"], "name": r["name"],
                "status": r["status"], "reason": r["reason"],
            })

        # 3) 清自启项（注册表 Run 键 + 启动文件夹快捷方式）与计划任务。
        for item in services.match_startup(lookup, stem):
            ok_k, msg = services.delete_startup_value(item)
            rec["startups"].append({
                "name": item["value_name"], "status": "removed" if ok_k else "denied",
                "reason": msg,
            })
        for lnk in services.match_startup_folder(lookup, stem):
            ok_f, msg_f = services.delete_startup_file(lnk["path"])
            rec["startup_files"].append({
                "name": lnk["name"], "status": "removed" if ok_f else "denied",
                "reason": msg_f,
            })
        for rule in services.match_firewall_rules(lookup, stem):
            ok_w, msg_w = services.delete_firewall_rule(rule["name"])
            rec["firewall"].append({
                "name": rule["display"] or rule["name"],
                "status": "removed" if ok_w else "denied", "reason": msg_w,
            })
        deleted_tasks, task_errors = services.delete_matching_tasks(lookup, stem)
        for t in deleted_tasks:
            rec["tasks"].append({"name": t, "status": "removed", "reason": "已删除计划任务"})
        for e in task_errors:
            rec["tasks"].append({"name": "", "status": "denied", "reason": e})

        # 3.5) 连带清扫 SOFTWARE 下的厂商残留注册表主键（删前自动导出备份）。
        try:
            from . import uninstaller
            for reg in uninstaller.match_vendor_reg(lookup, stem):
                ok_r, msg_r = uninstaller.delete_reg_key_by_path(reg["hive"], reg["path"])
                rec["regs"].append({
                    "name": reg["path"], "status": "removed" if ok_r else "denied",
                    "reason": msg_r,
                })
        except Exception:  # noqa: BLE001
            pass

        # 4) 先删拖入的本体（快捷方式/文件/目录），删完回头校验。
        if procs or rec["services"]:
            time.sleep(0.5)
        del_status, del_reason, remaining = _delete_path_entry(path, is_dir, rec)

        # 4b) 快捷方式级联：再删它指向的程序/目录本体；仍走同一套保护口径，
        #     系统目录/关键目录/本工具自身会被直接拦下，不会穿透。
        if path.lower().endswith(".lnk") and target and os.path.exists(target):
            same = os.path.normcase(os.path.abspath(target)) == os.path.normcase(os.path.abspath(path))
            if not same:
                ok_t, why_t = safe_delete_check(target, self_pid, lookup_is_dir)
                if ok_t:
                    t_status, t_reason, _ = _delete_path_entry(target, lookup_is_dir, rec)
                    rec["target_status"] = t_status
                    rec["target_reason"] = t_reason
                else:
                    rec["target_status"] = "protected"
                    rec["target_reason"] = why_t

        # 汇总本体与级联目标的状态。
        if rec["target_status"] == "protected":
            rec["status"] = del_status
            rec["reason"] = f"快捷方式已删；指向的程序受保护未删（{rec['target_reason']}）"
        elif rec["target_status"]:
            combined = [del_status, rec["target_status"]]
            parts = [x for x in (del_reason, rec["target_reason"]) if x]
            if all(s in ("deleted", "missing") for s in combined):
                rec["status"] = "deleted"
                rec["reason"] = "；".join(parts) or "已删除"
            elif "delete_failed" in combined:
                rec["status"] = "delete_failed"
                rec["reason"] = "；".join(parts)
            else:
                rec["status"] = "partial"
                rec["reason"] = "；".join(parts)
        else:
            rec["status"] = del_status
            rec["reason"] = del_reason

        if denied_procs:
            rec["reason"] += "（有进程未能结束，可能正占用文件）"
        rec["remaining"] = rec["remaining"][:10]
        results.append(rec)

    return results
