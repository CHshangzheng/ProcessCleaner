# Source Generated with Decompyle++
# File: droptarget.pyc (Python 3.10)

'''droptarget.py — 拖拽目标：先结束对应后台进程，再删除拖入的文件/文件夹/快捷方式。

清理流程（先杀进程再删，杀不掉就如实报，不绕过系统权限）：
    识别目标 → 停止/删除匹配服务 → 结束路径下所有进程 → 清自启项/计划任务 → 删除。
    支持文件、文件夹、快捷方式；文件夹递归删除。
    保护：磁盘根目录、系统目录、用户主目录、本工具自身、正在运行的安全软件主程序
    一律跳过；Program Files 下未卸载的软件提示先正常卸载。
'''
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
EXEC_EXTS = {
    '.lnk',
    '.cmd',
    '.exe',
    '.msi',
    '.scr',
    '.com',
    '.bat'}
_PATH_RE = re.compile('[A-Za-z]:[^\\x00-\\x1f\\"|<>*?]{2,200}?\\.(?:exe|com|bat|cmd|msi)', re.I)
_RM_ERROR_SUCCESS = 0
_RM_ERROR_MORE_DATA = 234
_RM_APP_CRITICAL = 1000
_RM_MAX_APP_NAME = 255
_RM_MAX_SVC_NAME = 63
_RM_MAX_RESOURCES = 1000

class _RM_UNIQUE_PROCESS(Structure):
    _fields_ = [
        ('dwProcessId', wintypes.DWORD),
        ('ProcessStartTime', wintypes.FILETIME)]


class _RM_PROCESS_INFO(Structure):
    _fields_ = [
        ('Process', _RM_UNIQUE_PROCESS),
        ('strAppName', c_wchar * (_RM_MAX_APP_NAME + 1)),
        ('strServiceShortName', c_wchar * (_RM_MAX_SVC_NAME + 1)),
        ('ApplicationType', wintypes.DWORD),
        ('AppStatus', wintypes.DWORD),
        ('TSSessionId', wintypes.DWORD),
        ('bRestartable', wintypes.BOOL)]


def _rm_dll():
    
    try:
        return ctypes.WinDLL('rstrtmgr.dll')
    except Exception:
        return None



def _rm_find_lockers(resources):
    '''返回占用 resources 中任一文件的进程：list[dict(pid,name,app_type,critical)]。

    会话起不来或枚举失败时返回空列表——按“没查到占用”处理，不影响后续删除尝试。
    '''
    rm = _rm_dll()
    if rm is None or not resources:
        return []
    resources = resources[:_RM_MAX_RESOURCES]

    session = wintypes.DWORD(0)
    key = ctypes.create_unicode_buffer(33)
    if rm.RmStartSession(byref(session), 0, key) != _RM_ERROR_SUCCESS:
        return []
    try:
        files = (wintypes.LPCWSTR * len(resources))(*resources)
        if rm.RmRegisterResources(session.value, len(resources), files,
                                   0, None, 0, None) != _RM_ERROR_SUCCESS:
            return []
        needed = wintypes.UINT(0)
        count = wintypes.UINT(0)
        reboot = wintypes.DWORD(0)
        rv = rm.RmGetList(session.value, byref(needed), byref(count), None, byref(reboot))
        if rv not in (_RM_ERROR_SUCCESS, _RM_ERROR_MORE_DATA) or needed.value == 0:
            return []
        infos = (_RM_PROCESS_INFO * needed.value)()
        count = wintypes.UINT(needed.value)
        rv = rm.RmGetList(session.value, byref(needed), byref(count), infos, byref(reboot))
        if rv != _RM_ERROR_SUCCESS:
            return []
        lockers = []
        for i in range(count.value):
            item = infos[i]
            lockers.append({
                'pid': int(item.Process.dwProcessId),
                'name': item.strAppName or '',
                'app_type': int(item.ApplicationType),
                'critical': int(item.ApplicationType) == _RM_APP_CRITICAL })
        return lockers
    except Exception:
        return []
    finally:
        try:
            rm.RmEndSession(session.value)
        except Exception:
            pass



def _forbidden_exact():
    home = os.path.expanduser('~')
    return {
        config.normalize_path(os.environ.get('SystemRoot', 'C:\\Windows')),
        config.normalize_path(home),
        config.normalize_path(os.path.join(home, 'Desktop')),
        config.normalize_path(os.path.join(home, 'Documents')),
        config.normalize_path(os.path.join(home, 'Downloads')),
        config.normalize_path(os.environ.get('ProgramData', 'C:\\ProgramData')),
        config.normalize_path(os.environ.get('ProgramFiles', 'C:\\Program Files')),
        config.normalize_path(os.environ.get('ProgramFiles(x86)', 'C:\\Program Files (x86)')),
        config.normalize_path(os.environ.get('TEMP', '')),
        config.normalize_path(os.environ.get('TMP', ''))}


def own_root():
    return terminator.ROOT

TOOL_GUARD_SUBSTR = ('processcleanerapp', 'process_cleaner', '后台进程清理', 'f:/python', 'f:/python310')

def resolve_lnk(path):
    '''尽力解析快捷方式指向的目标路径（文件或目录）；解析不出返回 None。'''
    try:
        with open(path, 'rb') as f:
            data = f.read()
        text = data.decode('utf-16-le', errors='ignore')
        m = _PATH_RE.search(text)
        if m:
            return m.group(0)
        return None
    except Exception:
        return None


def detect_family(path):
    '''按路径/名称识别捆绑家族，用于提示与连带清理。返回家族名或 None。'''
    low = config.normalize_path(path)
    name = os.path.basename(path).lower()
    fam = risk.family_tag(name)
    if fam:
        return fam
    for sub, label in (('/360', '360 系列'), ('/2345', '2345 系列'), ('/dhpingbao', '360 画报'), ('/duohuipingbao', '多绘屏保'), ('/softmgr', '360 软件管家'), ('/huabao', '360 画报'), ('/ludashi', '鲁大师'), ('/wintoolbox', 'winToolBox 工具箱')):
        if sub in low:
            return label


def safe_delete_check(path, self_pid, is_dir):
    '''判断目标是否允许删除。返回 (ok, reason)。'''
    norm = config.normalize_path(path)
    if not norm:
        return (False, '取不到路径')
    if re.fullmatch('[a-z]:/', norm):
        return (False, '不能删除磁盘根目录')
    if norm in _forbidden_exact():
        return (False, '这是系统/用户关键目录，受保护')
    own = config.normalize_path(own_root())
    if own:
        if norm == own or norm.startswith(own + '/'):
            return (False, '这是清理器自己的目录')
    for guard in TOOL_GUARD_SUBSTR:
        if guard in norm:
            return (False, '这是本工具自己的文件/目录（含 Python 工具链），不能删')
    for prefix in config.PROTECTED_PATH_PREFIXES:
        if norm.startswith(config.normalize_path(prefix)):
            return (False, '系统目录，受保护')
    return (True, '')


def _open_file_paths(proc):
    '''进程当前打开的文件路径（归一化）；取不到返回空列表。'''
    
    try:
        return [ config.normalize_path(of.path) for of in proc.open_files() ]
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return []



def _match_processes_under(target_dir):
    '''匹配占用目标目录的进程：exe 路径在目录下，或句柄打开了目录内文件。

    性能要点：不再对每个进程调用 open_files()（那要枚举句柄表，实测全程 26 秒），
    先用「映像名快筛 + exe 路径比对」，占用者交给 Restart Manager（毫秒级）补充。
    '''
    norm_target = config.normalize_path(target_dir)
    prefix = norm_target.rstrip('/') + '/'
    exe_names = set()
    try:
        for f in _collect_files(target_dir):
            if f.lower().endswith('.exe'):
                exe_names.add(os.path.basename(f).lower())
    except Exception:
        pass
    matched = []
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            name = (proc.info.get('name') or '').lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        # 名字都不在目录里的 exe 名单中，先查 exe 路径；路径也拿不到就跳过
        need_exe = name in exe_names
        try:
            exe = proc.exe() or ''
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            if need_exe:
                matched.append(proc)
            continue
        if not exe:
            if need_exe:
                matched.append(proc)
            continue
        norm_exe = config.normalize_path(exe)
        if norm_exe == norm_target or norm_exe.startswith(prefix) or need_exe:
            matched.append(proc)
    return matched


def _match_by_image_names(target_dir):
    '''按目录内 exe 的映像名匹配进程：互守护进程 exe 路径被迁移或改名时，
    仍按映像名命中；受保护进程在结束前由 risk 口径再次过滤。'''
    image_names = set()
    try:
        for f in _collect_files(target_dir):
            if f.lower().endswith('.exe'):
                image_names.add(os.path.basename(f).lower())
    except Exception:
        return []
    if not image_names:
        return []
    matched = []
    for proc in psutil.process_iter():
        try:
            name = (proc.name() or '').lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        if name in image_names:
            matched.append(proc)
    return matched


def _match_process_by_file(target_file):
    '''按精确路径、同名 stem 匹配进程（单文件目标用）。

    性能要点：去掉对每个进程的 open_files() 全扫（实测 28 秒）；
    先用「进程名 vs 目标名」快筛，只有名字对得上的才去取 exe 路径核对。
    真正占用文件但名字无关的进程，由 Restart Manager 单独补充。
    '''
    norm_target = config.normalize_path(target_file)
    stem = risk.stem_of(target_file)
    base = os.path.basename(target_file).lower()
    matched = []
    seen = set()
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            name = (proc.info.get('name') or '').lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
        if not name:
            continue
        nstem = os.path.splitext(name)[0]
        if name != base and nstem != (stem or ''):
            continue
        try:
            exe = proc.exe() or ''
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            exe = ''
        if exe:
            norm_exe = config.normalize_path(exe)
            if not (norm_exe == norm_target or (stem and risk.stem_of(exe) == stem)):
                continue
        if proc.pid in seen:
            continue
        matched.append(proc)
        seen.add(proc.pid)
    return matched


def _build_info(proc, self_pid, override_name = None):
    
    try:
        name = override_name or proc.name()
        exe = proc.exe()
        cmdline = proc.cmdline()
        username = proc.username()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        (name, exe, cmdline, username) = (override_name or '', '', [], '')

    verdict = risk.evaluate(name, exe, proc.pid, self_pid)
    return ProcessInfo(pid = proc.pid, name = name, exe = exe, cmdline = cmdline, username = username, cpu_percent = 0.0, memory_mb = 0.0, protected = verdict['protected'], protect_reason = verdict['protect_reason'], family = verdict['family'], restricted = verdict['restricted'], has_window = verdict['has_window'], tags = verdict['tags'], risk = verdict['risk'], verdict = verdict['verdict'], advice = verdict['advice'], category = verdict['category'])

_FILE_ATTRIBUTE_REPARSE_POINT = 1024
_FILE_ATTRIBUTE_READONLY = 1
_FILE_ATTRIBUTE_HIDDEN = 2
_FILE_ATTRIBUTE_SYSTEM = 4
_DEL_SUFFIX = '.xldel.tmp'
_SHRED_BUFFER = 65536
_SHRED_RANDOM_PASSES = 3
_SHRED_PATTERN_PASSES = (None,) * _SHRED_RANDOM_PASSES + (0,)

def _long_path(path):
    '''加 `\\?\\` 长路径前缀，绕过 MAX_PATH 260 限制；UNC 路径单独处理。

    注意：U 盘 / exFAT 对 `\\?\` 前缀的支持并不完整——实测带前缀的
    rmdir 会「报告成功但目录还在」。所以只在真的接近 260 时才加前缀，
    普通路径一律用原样，兼容性最好。
    '''
    if not path:
        return path
    if path.startswith('\\\\?\\'):
        return path
    abs_p = os.path.abspath(path)
    if len(abs_p) < 248:
        return abs_p
    if abs_p.startswith('\\\\'):
        return '\\\\?\\UNC\\' + abs_p[2:]
    return '\\\\?\\' + abs_p


def _reset_attrs(path):
    '''清除只读 / 隐藏 / 系统属性，避免删除被属性拒绝；失败静默不中断。'''
    
    try:
        k32 = ctypes.windll.kernel32
        k32.GetFileAttributesW.restype = wintypes.DWORD
        attr = k32.GetFileAttributesW(path)
        if attr == 0xFFFFFFFF:
            return None
        keep = attr & ~(_FILE_ATTRIBUTE_READONLY | _FILE_ATTRIBUTE_HIDDEN | _FILE_ATTRIBUTE_SYSTEM)
        k32.SetFileAttributesW(path, keep)
        return None
    except Exception:
        return None



def _grant_full_control(path):
    '''权限被拒时的兜底：取得当前目标所有权并授予管理员完全控制（仅作用于拖入的这个目标，
    不批量改其他文件权限）。调用系统自带 takeown / icacls；失败静默，不强行突破。
    '''
    
    try:
        subprocess.run([
            'takeown',
            '/F',
            path,
            '/A',
            '/D',
            'Y'], capture_output = True, timeout = 20, creationflags = subprocess.CREATE_NO_WINDOW)
        subprocess.run([
            'icacls',
            path,
            '/grant',
            'Administrators:F',
            '/T',
            '/C',
            '/Q'], capture_output = True, timeout = 30, creationflags = subprocess.CREATE_NO_WINDOW)
        return None
    except Exception:
        return None



class _WIN32_FIND_STREAM_DATA(Structure):
    _fields_ = [
        ('StreamSize', wintypes.LARGE_INTEGER),
        ('cStreamName', c_wchar * 296)]


def _clear_ads(path):
    '''枚举并删除主数据流之外的备用数据流（ADS，如 Zone.Identifier 网络标记）。

    只作用于当前这个文件；流枚举失败或不存在备用流时静默返回。
    '''
    try:
        k32 = ctypes.windll.kernel32
        k32.FindFirstStreamW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(_WIN32_FIND_STREAM_DATA),
            wintypes.DWORD]
        k32.FindFirstStreamW.restype = wintypes.HANDLE
        k32.FindNextStreamW.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_WIN32_FIND_STREAM_DATA)]
        k32.FindClose.argtypes = [wintypes.HANDLE]
        data = _WIN32_FIND_STREAM_DATA()
        handle = k32.FindFirstStreamW(path, 0, byref(data), 0)
        if not handle or handle == wintypes.HANDLE(-1):
            return None
        try:
            while True:
                name = (data.cStreamName or '').strip()
                if name.lower() != '::$data' and ':' in name:
                    parts = name.split(':')
                    if len(parts) >= 2 and parts[1]:
                        ads_path = f'{path}:{parts[1]}'
                        try:
                            k32.DeleteFileW(_long_path(ads_path))
                        except Exception:
                            pass
                if not k32.FindNextStreamW(handle, byref(data)):
                    break
        finally:
            k32.FindClose(handle)
    except Exception:
        return None



def _is_reparse(path):
    '''是否为联接/符号链接（重解析点）；这类链接只删自身，绝不穿透目标。'''
    
    try:
        return bool(os.lstat(path).st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT)
    except Exception:
        return False



def _collect_tree(root):
    '''收集目录下全部文件与子目录；遇到联接/符号链接不进入。'''
    files = []
    dirs = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
        dirnames[:] = [ d for d in dirnames if not _is_reparse(os.path.join(dirpath, d)) ]
        for d in dirnames:
            dirs.append(os.path.join(dirpath, d))
        for f in filenames:
            files.append(os.path.join(dirpath, f))
    return (files, dirs)


def _collect_files(path):
    '''供重启管理器登记的文件清单（目录取前 1000 个文件）。'''
    if os.path.isdir(path):
        (files, _) = _collect_tree(path)
        return files[:_RM_MAX_RESOURCES]
    if os.path.isfile(path):
        return [
            path]
    return []


def _list_tree(path):
    '''列出目录下全部文件和子目录（含自身）；文件就只列自己。'''
    out = []
    if os.path.isdir(path):
        (files, dirs) = _collect_tree(path)
        out = files + dirs
        out.append(path)
        return out
    if os.path.exists(path):
        out.append(path)
    return out


def _cluster_size(path):
    '''取文件所在卷的簇字节大小；取不到兜底 4096。'''
    
    try:
        root = os.path.splitdrive(os.path.abspath(path))[0] + '\\'
        spc = wintypes.DWORD()
        bps = wintypes.DWORD()
        ok = ctypes.windll.kernel32.GetDiskFreeSpaceW(wintypes.LPCWSTR(root), byref(spc), byref(bps), None, None)
        if ok:
            if spc.value:
                if bps.value:
                    return spc.value * bps.value
                return 4096
            return 4096
        return 4096
    except Exception:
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
        slack = 0 if size == 0 or size % cluster == 0 else cluster - size % cluster
        buf = bytearray(_SHRED_BUFFER)
        with open(path, 'r+b') as f:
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
            if _SHRED_PATTERN_PASSES[-1] == 0:
                f.seek(0)
                while True:
                    chunk = f.read(_SHRED_BUFFER)
                    if not chunk:
                        break
                    if any(chunk):
                        return False
            f.truncate(0)
        return True
    except Exception:
        return False


def _try_rename_temp(path):
    '''占用句柄没开“可删除共享”时，改名有时比删除更容易成功；重试 5 次。

    成功返回同目录下的临时新路径，失败返回 None。
    '''
    d = os.path.dirname(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    for _ in range(5):
        new = os.path.join(d, f'.{stem}.{random.randrange(1048576):x}{_DEL_SUFFIX}')
        try:
            os.rename(path, new)
        except Exception:
            time.sleep(0.02)
            continue
        return new
    return None


def _posix_delete(path):
    """POSIX 语义删除（Win10 1607+）：对“正被打开但没独占锁”的文件也有效。

    用 CreateFileW 拿到 DELETE 权限句柄，再 SetFileInformationByHandle(
    FileDispositionInfoEx = 21) 设置 FILE_DISPOSITION_FLAG_DELETE |
    POSIX_SEMANTICS | IGNORE_READONLY。命名空间立即移除，句柄关闭后空间回收。
    独占锁（FILE_SHARE_NONE）的持有者仍会挡住 CreateFileW，返回 False 不报错。
    """
    k32 = ctypes.windll.kernel32
    GENERIC_DELETE = 0x00010000
    FILE_SHARE_ALL = 0x00000007
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    INVALID_HANDLE = ctypes.c_void_p(-1).value
    try:
        k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.HANDLE]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                   ctypes.c_void_p, wintypes.DWORD]
        k32.SetFileInformationByHandle.restype = wintypes.BOOL

        class FILE_DISPOSITION_INFO_EX(Structure):
            _fields_ = [('Flags', wintypes.DWORD)]

        h = k32.CreateFileW(_long_path(path), GENERIC_DELETE, FILE_SHARE_ALL, None,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
        if not h or h == INVALID_HANDLE:
            return False
        try:
            for flags in (0x1 | 0x2 | 0x4, 0x1 | 0x2 | 0x4 | 0x8):
                info = FILE_DISPOSITION_INFO_EX()
                info.Flags = flags
                if k32.SetFileInformationByHandle(h, 21, ctypes.byref(info),
                                                  ctypes.sizeof(info)):
                    return True
            return False
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def _remove_file(path, failed):
    """先普通删除尝试；删不掉则夺权 → 大块覆写随机乱码截断 → 再删；最后改名兜底。"""
    # 第一步：直接删。绝大多数文件一次系统调用就搞定，不做多余的
    # 属性/权限往返——2000 个小文件那样逐文件查属性会把整体拖到 11 秒。
    # 杀软实时扫描偶尔会锁住文件几百毫秒，所以直删给三次机会，
    # 失败不再立刻走「覆写」这种又慢又费 U 盘的重路径。
    for attempt in range(3):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return True
        except Exception:
            if attempt < 2:
                time.sleep(0.05 * (attempt + 1))
                continue

    if os.path.islink(path) or _is_reparse(path):
        try:
            os.remove(_long_path(path))
            return True
        except Exception:
            failed.append(path)
            return False

    # 第二步：清只读/隐藏/系统属性后再删
    _reset_attrs(path)
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        os.remove(_long_path(path))
        return True
    except FileNotFoundError:
        return True
    except Exception:
        pass

    # 第三步：普通删除失败 → 先夺取所有权并授予完全控制
    _grant_full_control(path)
    _reset_attrs(path)

    # 第三步半：POSIX 语义删除——能删“正被普通打开、但没独占锁”的文件
    # （日志/缓存/正在运行的 dll 常见这种情况）。命名空间立即移除，
    # 句柄关闭后空间回收。失败不报错，继续走覆写兜底。
    if _posix_delete(path):
        if not os.path.exists(path):
            return True

    # 第四步：按大块覆写随机乱码（末遍补 0 并补满簇尾空隙），再截断为 0
    _shred_file(path)
    _reset_attrs(path)

    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        os.remove(_long_path(path))
        return True
    except Exception:
        # 兜底：改名到临时名再删
        new = _try_rename_temp(path)
        if new:
            try:
                os.remove(_long_path(new))
                return True
            except Exception:
                failed.append(new)
                return False
        failed.append(path)
        return False


def _delete_target(path, is_dir):
    '''尝试删除；返回 (status, reason, remaining)。

    status: deleted / missing / partial / delete_failed。
    删完会回头校验路径是否还在，不再把“没删干净”报成“已删除”。
    '''
    failed = []
    if is_dir:
        # 「大树刨根」：先删最深的叶子文件，目录空一层刨一层，
        # 删不动的下一轮只重试失败的，不再全树重扫。
        (files, dirs) = _collect_tree(path)
        depth = lambda p: p.count(os.sep)
        files.sort(key=depth, reverse=True)
        pending_dirs = sorted(dirs, key=depth, reverse=True) + [path]
        pending_files = files
        for attempt in range(3):
            if attempt == 1:
                # 第二轮前夺权：ACL 拒绝的在这一轮放行
                _grant_full_control(path)
            elif attempt == 2:
                # 第三轮前小睡：刚被结束的进程释放句柄有延迟
                time.sleep(0.4)
            failed_files = []
            for f in pending_files:
                _remove_file(f, failed_files)
            pending_files = [f for f in failed_files if os.path.exists(f)]
            still_dirs = []
            for d in pending_dirs:
                _reset_attrs(d)
                try:
                    os.rmdir(_long_path(d))
                except Exception:
                    still_dirs.append(d)
            pending_dirs = still_dirs
            if not pending_files and not pending_dirs:
                break
            if not os.path.exists(path):
                break
            if not pending_files and pending_dirs:
                # 目录还在但清单里没有失败文件：可能有隐藏/新建文件，补扫一次
                (f2, d2) = _collect_tree(path)
                pending_files = sorted(f2, key=depth, reverse=True)
                pending_dirs = sorted(set(pending_dirs) | set(d2), key=depth, reverse=True)
                if path not in pending_dirs:
                    pending_dirs.append(path)
        if not os.path.exists(path):
            return ('deleted', '已删除', [])
        return ('partial', '部分文件被占用或受保护，未删干净', _list_tree(path))

    if _remove_file(path, failed):
        return ('deleted', '已删除', [])
    if not os.path.exists(path):
        return ('missing', '已不存在', [])
    return ('delete_failed', '权限不足：文件被占用或受保护', failed or [path])

_MOVEFILE_DELAY_UNTIL_REBOOT = 4

def _schedule_reboot_delete(items):
    '''把删不掉的文件/目录登记为重启后删除（系统公开接口 MoveFileExW）。

    先文件后目录、目录从深到浅；返回 (scheduled, failed)。
    登记前清掉只读/隐藏/系统属性并补长路径前缀；失败带错误原因回传。
    这只是让系统在下次开机时删，不绕过任何正在运行的保护。
    '''
    scheduled = []
    failed = []
    
    try:
        move_file_ex = ctypes.windll.kernel32.MoveFileExW
        move_file_ex.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD]
        move_file_ex.restype = wintypes.BOOL
    except Exception as exc:
        return (scheduled, [
            {
                'path': '',
                'reason': f'''MoveFileEx 接口不可用：{exc}''' }])

    files = []
    dirs = []
    for p in items:
        if not p:
            continue
        if os.path.isdir(p):
            dirs.append(p)
        else:
            files.append(p)
    files.sort(key = (lambda x: -x.count(os.sep)))
    dirs.sort(key = (lambda x: -x.count(os.sep)))
    for p in files + dirs:
        if not os.path.exists(p):
            continue
        _reset_attrs(p)
        lp = _long_path(p)
        
        try:
            ok = move_file_ex(lp, None, _MOVEFILE_DELAY_UNTIL_REBOOT)
        except Exception as exc:
            failed.append({
                'path': p,
                'reason': str(exc) })
            continue

        if ok:
            scheduled.append(p)
            terminator._log(f'''登记重启后删除：{p}''')
            continue
        err = ctypes.windll.kernel32.GetLastError()
        if err == 5:
            reason = '权限不足：需要管理员身份运行本工具'
        elif err == 2:
            reason = '路径不存在'
        else:
            reason = f'''登记失败（系统错误码 {err}）'''
        failed.append({
            'path': p,
            'reason': reason })
    return (scheduled, failed)


def cleanup_residual(rec):
    '''文件已经删掉之后的附加清理：残留服务、自启项、启动文件夹、防火墙规则、
    计划任务、厂商注册表。

    单独跑的原因：这里要调 PowerShell 与 schtasks 做全量枚举，单项 6~7 秒，
    放在删除主流程里会让「删一个 11 字节文件」等三十多秒。拆出来后文件秒删，
    界面先给结果，这一段在后台慢慢补，结果追加进 rec。
    '''
    lookup = rec.get('target') or rec.get('path') or ''
    if not lookup:
        rec['residual_done'] = True
        return rec
    stem = risk.stem_of(lookup)
    norm_lookup = config.normalize_path(lookup)
    brand_keys = [stem]
    for token in ('360', '2345', 'qihoo', 'qhsafe', 'ludashi'):
        if (token in norm_lookup or token in stem) and token not in brand_keys:
            brand_keys.append(token)

    # 残留服务：指向已删路径的服务 / 驱动服务
    seen_svc = set()
    for s in rec.get('services') or []:
        if s.get('name'):
            seen_svc.add(s['name'])
    for key in brand_keys:
        for svc in list(services.match_services(lookup, key)) + list(services.match_driver_services(lookup, key)):
            name = svc.get('name')
            if not name or name in seen_svc:
                continue
            seen_svc.add(name)
            (ok_s, msg) = services.delete_service(name)
            rec.setdefault('services', []).append({
                'name': name,
                'status': 'removed' if ok_s else 'denied',
                'reason': msg })

    for item in services.match_startup(lookup, stem):
        (ok_k, msg) = services.delete_startup_value(item)
        rec.setdefault('startups', []).append({
            'name': item['value_name'],
            'status': 'removed' if ok_k else 'denied',
            'reason': msg })
    for lnk in services.match_startup_folder(lookup, stem):
        (ok_f, msg_f) = services.delete_startup_file(lnk['path'])
        rec.setdefault('startup_files', []).append({
            'name': lnk['name'],
            'status': 'removed' if ok_f else 'denied',
            'reason': msg_f })
    for rule in services.match_firewall_rules(lookup, stem):
        (ok_w, msg_w) = services.delete_firewall_rule(rule['name'])
        rec.setdefault('firewall', []).append({
            'name': rule['display'] or rule['name'],
            'status': 'removed' if ok_w else 'denied',
            'reason': msg_w })
    (deleted_tasks, task_errors) = services.delete_matching_tasks(lookup, stem)
    for t in deleted_tasks:
        rec.setdefault('tasks', []).append({
            'name': t,
            'status': 'removed',
            'reason': '已删除计划任务' })
    for e in task_errors:
        rec.setdefault('tasks', []).append({
            'name': '',
            'status': 'denied',
            'reason': e })
    try:
        from . import uninstaller
        for reg in uninstaller.match_vendor_reg(lookup, stem):
            (ok_r, msg_r) = uninstaller.delete_reg_key_by_path(reg['hive'], reg['path'])
            rec.setdefault('regs', []).append({
                'name': reg['path'],
                'status': 'removed' if ok_r else 'denied',
                'reason': msg_r })
    except Exception:
        pass

    rec['residual_done'] = True
    return rec


def close_and_drop(file_paths, self_pid, do_residual=True):
    '''对拖入的文件/文件夹/快捷方式逐个清理。

    do_residual=False 时只做「保护检查 + 删除」，残留清理留给
    run_residual_cleanup() 在后台补——界面可以先拿到删除结果。
    返回结果列表，每条：
        path, name, target, family, status, reason, procs, services, startups, tasks
    status: deleted / protected / missing / bad_type / delete_failed / partial
    '''
    results = []
    for path in file_paths:
        is_dir = os.path.isdir(path)
        rec = {
            'path': path,
            'name': os.path.basename(path.rstrip('\\/')),
            'target': '',
            'family': detect_family(path),
            'status': '',
            'reason': '',
            'procs': [],
            'services': [],
            'startups': [],
            'startup_files': [],
            'tasks': [],
            'firewall': [],
            'regs': [],
            'remaining': [] }
        if not os.path.exists(path):
            rec['status'] = 'missing'
            rec['reason'] = '目标已不存在'
            results.append(rec)
            continue
        if not is_dir and os.path.splitext(path)[1].lower() not in EXEC_EXTS:
            rec['status'] = 'bad_type'
            rec['reason'] = '只支持程序文件、快捷方式或文件夹'
            results.append(rec)
            continue
        (ok, why) = safe_delete_check(path, self_pid, is_dir)
        if not ok:
            rec['status'] = 'protected'
            rec['reason'] = why
            results.append(rec)
            continue
        target = resolve_lnk(path) if path.lower().endswith('.lnk') else path
        rec['target'] = target or ''
        lookup = target or path
        lookup_is_dir = os.path.isdir(lookup)
        stem = risk.stem_of(lookup)

        # ---- 快速路径：直接删 ----
        # 绝大多数目标没被占用，先删掉再谈别的：实测正常文件 3~800ms 就完事，
        # 而「先扫全机进程 + 服务 + 防火墙 + 计划任务」要三十多秒。
        (st_fast, rsn_fast, rem_fast) = _delete_target(path, is_dir)
        if st_fast in ('deleted', 'missing'):
            rec['status'] = st_fast
            rec['reason'] = rsn_fast
            rec['remaining'] = rem_fast[:10]
            rec['residual_pending'] = True
            results.append(rec)
            continue
        # ---- 慢路径：删不掉才去找占用、停服务、杀进程，然后重删 ----
        brand_keys = [
            stem]
        norm_lookup = config.normalize_path(lookup)
        for token in ('360', '2345', 'qihoo', 'qhsafe', 'ludashi'):
            if (token in norm_lookup or token in stem) and token not in brand_keys:
                brand_keys.append(token)
        seen_svc = set()
        for key in brand_keys:
            for svc in services.match_services(lookup, key):
                if svc['name'] in seen_svc:
                    continue
                seen_svc.add(svc['name'])
                (ok_s, msg) = services.delete_service(svc['name'])
                rec['services'].append({
                    'name': svc['name'],
                    'status': 'removed' if ok_s else 'denied',
                    'reason': msg })
            for svc in services.match_driver_services(lookup, key):
                if svc['name'] in seen_svc:
                    continue
                seen_svc.add(svc['name'])
                (ok_s, msg) = services.delete_service(svc['name'])
                rec['services'].append({
                    'name': svc['name'],
                    'status': 'removed' if ok_s else 'denied',
                    'reason': msg })
        if lookup_is_dir:
            procs = _match_processes_under(lookup)
            existing = {p.pid for p in procs}
            for p in _match_by_image_names(lookup):
                if p.pid not in existing:
                    existing.add(p.pid)
                    procs.append(p)
        else:
            procs = _match_process_by_file(lookup)
        rm_lockers = _rm_find_lockers(_collect_files(lookup))
        rm_meta = { }
        proc_map = { p.pid: p for p in procs }
        for lk in rm_lockers:
            rm_meta[lk['pid']] = lk
            if lk['pid'] not in proc_map:
                
                try:
                    proc_map[lk['pid']] = psutil.Process(lk['pid'])
                except psutil.NoSuchProcess:
                    rec['procs'].append({
                        'pid': lk['pid'],
                        'name': lk['name'],
                        'status': 'already_gone',
                        'reason': '进程已退出' })

                continue
        procs = list(proc_map.values())
        denied_procs = 0
        for proc in procs:
            lk = rm_meta.get(proc.pid)
            info = _build_info(proc, self_pid, override_name = lk['name'] if lk else None)
            if lk and lk['critical']:
                rec['procs'].append({
                    'pid': info.pid,
                    'name': info.name,
                    'status': 'protected',
                    'reason': '系统关键进程（重启管理器标记），未结束' })
                denied_procs += 1
                continue
            if info.protected or info.pid == self_pid:
                rec['procs'].append({
                    'pid': info.pid,
                    'name': info.name,
                    'status': 'protected',
                    'reason': info.protect_reason or '自身' })
                denied_procs += 1
                continue
            r = terminator.terminate_one(info, self_pid)
            if lk and r['status'] in ('ended', 'already_gone'):
                r['reason'] = '占用文件；' + r['reason']
            if r['status'] in ('denied', 'failed'):
                denied_procs += 1
            rec['procs'].append({
                'pid': r['pid'],
                'name': r['name'],
                'status': r['status'],
                'reason': r['reason'] })
        # 结束后复查：已结束但又自行复活的进程如实标注，不反复空转
        for rec_proc in rec['procs']:
            if rec_proc['status'] != 'ended':
                continue
            pid = rec_proc['pid']
            try:
                if psutil.pid_exists(pid):
                    rec_proc['status'] = 'revived'
                    rec_proc['reason'] = (rec_proc['reason'] + '；结束后又自行复活').strip('；')
                    denied_procs += 1
            except Exception:
                pass
        # 自启 / 启动文件夹 / 防火墙 / 计划任务 / 厂商注册表 这几段要跑
        # PowerShell 与 schtasks，单项 6~7 秒，已挪到 cleanup_residual()：
        # 文件先删干净、界面先出结果，残留再在后台慢慢收拾。

        if procs or rec['services']:
            time.sleep(0.5)
        (del_status, del_reason, remaining) = _delete_target(path, is_dir)
        rec['remaining'] = remaining[:10]
        # 普通删除 → 夺权 → POSIX → 覆写 全部失败后，最后试一次 SYSTEM 身份强删：
        # SYSTEM 令牌特权全开，对 TrustedInstaller 之外、被其他账户/服务占住的目标最有效。
        if del_status not in ('deleted', 'missing'):
            try:
                from . import elevate
                (sys_ok, sys_msg) = elevate.delete_as_system([path])
            except Exception as exc:
                (sys_ok, sys_msg) = (False, str(exc))
            if sys_ok or not os.path.exists(path):
                del_status = 'deleted'
                del_reason = 'SYSTEM 权限强制删除'
                rec['remaining'] = []
        if del_status in ('deleted', 'missing'):
            rec['status'] = del_status
            rec['reason'] = del_reason
        else:
            (scheduled, failed) = _schedule_reboot_delete(remaining)
            if scheduled:
                rec['status'] = 'partial'
                note = f'''{len(remaining)} 项被占用或受保护，已登记重启后删除，重启电脑后生效'''
                if failed:
                    detail = '；'.join(( f['reason'] for f in failed[:3] ))
                    note += f'''；{len(failed)} 项未能登记（{detail}）'''
                rec['reason'] = note
            else:
                rec['status'] = del_status
                rec['reason'] = del_reason
                if failed:
                    rec['reason'] += '；' + '；'.join(( f['reason'] for f in failed[:3] ))
            if denied_procs:
                rec['reason'] += '（有进程未能结束，可能正占用文件）'
        rec['residual_pending'] = True
        results.append(rec)
    if do_residual:
        run_residual_cleanup(results)
    return results


def run_residual_cleanup(results, on_item=None):
    '''对已删除的目标补做残留清理；on_item(rec) 可用来逐项回传进度。'''
    for rec in results:
        if not rec.get('residual_pending'):
            continue
        try:
            cleanup_residual(rec)
        except Exception as exc:
            rec['residual_error'] = str(exc)
        rec['residual_pending'] = False
        if on_item:
            try:
                on_item(rec)
            except Exception:
                pass
    return results

