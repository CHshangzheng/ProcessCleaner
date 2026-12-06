# Source Generated with Decompyle++
# File: memory_cleaner.pyc (Python 3.10)

'''memory_cleaner.py — 极限内存清理（借鉴 Pavise ManualMemoryCleaner）。

只做全局内存整理，**不结束任何进程**；分步执行并记录每步状态。
非管理员 / 特权不足时如实返回“权限不足”，不提权绕过、不重试突破。

六步（对应 Pavise 的手动清理）：
    合并重复页 → 回收全局工作集 → 整理系统文件缓存 →
    整理注册表缓存 → 请求修改页写回 → 清空全部待机缓存
'''
import ctypes
import time
from ctypes import wintypes, c_size_t, c_void_p, c_ulong, Structure, byref, POINTER
_ntdll = ctypes.WinDLL('ntdll.dll')
_psapi = ctypes.WinDLL('psapi.dll')
_kernel32 = ctypes.WinDLL('kernel32.dll', use_last_error = True)
_ntdll.RtlAcquirePrivilege.restype = ctypes.c_long
_ntdll.RtlAcquirePrivilege.argtypes = [
    POINTER(c_ulong),
    wintypes.ULONG,
    wintypes.ULONG,
    POINTER(c_void_p)]
_ntdll.RtlReleasePrivilege.restype = None
_ntdll.RtlReleasePrivilege.argtypes = [
    c_void_p]
_ntdll.NtSetSystemInformation.restype = ctypes.c_long
_ntdll.NtSetSystemInformation.argtypes = [
    ctypes.c_int,
    c_void_p,
    ctypes.c_int]
_psapi.GetPerformanceInfo.restype = wintypes.BOOL
_kernel32.SetSystemFileCacheSize.restype = wintypes.BOOL
_kernel32.SetSystemFileCacheSize.argtypes = [
    c_size_t,
    c_size_t,
    wintypes.DWORD]
_HRESULT_FACILITY_WIN32 = 0x80070000

def _win32_to_ntstatus(err):
    if err and err > 0:
        return ctypes.c_long(_HRESULT_FACILITY_WIN32 | err & 65535).value
    return -1073741823


def _acquire(priv_index):
    '''临时在当前线程启用指定特权；成功返回 opaque state，失败返回 None。

    对齐 Pavise：RtlAcquirePrivilege(PULONG, NumPriv=1, Flags=0, &state)。
    取不到特权不阻断流程，由调用方照常尝试系统调用、按原生返回码分类。
    '''
    p = wintypes.ULONG(priv_index)
    state = c_void_p()
    
    try:
        rc = _ntdll.RtlAcquirePrivilege(byref(p), 1, 0, byref(state))
    except Exception:
        return None

    if rc >= 0 and state.value:
        return state
    if state.value:
        
        try:
            _ntdll.RtlReleasePrivilege(state)
            return None
        except Exception:
            return None



def _release(state):
    if not state or not state.value:
        return
    try:
        _ntdll.RtlReleasePrivilege(state)
    except Exception:
        pass


class _PERFINFO(Structure):
    _fields_ = [
        ('Size', wintypes.DWORD),
        ('CommitTotal', c_size_t),
        ('CommitLimit', c_size_t),
        ('CommitPeak', c_size_t),
        ('PhysicalTotal', c_size_t),
        ('PhysicalAvailable', c_size_t),
        ('SystemCache', c_size_t),
        ('KernelTotal', c_size_t),
        ('KernelPaged', c_size_t),
        ('KernelNonpaged', c_size_t),
        ('PageSize', c_size_t),
        ('HandleCount', wintypes.DWORD),
        ('ProcessCount', wintypes.DWORD),
        ('ThreadCount', wintypes.DWORD)]


class _COMBINE(Structure):
    _fields_ = [
        ('EventHandle', c_void_p),
        ('PagesCombined', c_size_t),
        ('Flags', wintypes.DWORD)]

STEPS = [
    ('combine', '合并重复页', 13),
    ('working_sets', '回收全局工作集', 13),
    ('file_cache', '整理系统文件缓存', 5),
    ('registry_cache', '整理注册表缓存', 13),
    ('modified_pages', '请求修改页写回', 13),
    ('standby_lists', '清空全部待机缓存', 13)]
_UNSUPPORTED = {
    -1073741822,
    -1073741821,
    -1073741637}
_DENIED = {
    -1073741727,
    -2147023582,
    -1073741790,
    -2147024891}
MAX_SIZE = 0xFFFFFFFFFFFFFFFF if c_size_t == ctypes.c_uint64 else 0xFFFFFFFF

def _is_elevated():
    '''当前进程是否以管理员身份运行（IsUserAnAdmin 内部 CheckTokenMembership）。'''
    
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False



def sample():
    '''读取当前物理内存快照；失败返回 None。'''
    pi = _PERFINFO()
    pi.Size = ctypes.sizeof(_PERFINFO)
    if not _psapi.GetPerformanceInfo(byref(pi), pi.Size):
        return None
    page = pi.PageSize
    return {
        'total': pi.PhysicalTotal * page,
        'available': pi.PhysicalAvailable * page }


def classify(status):
    '''把原生状态码分成：succeeded / unsupported / denied / failed。'''
    if status >= 0:
        return 'succeeded'
    if status in _UNSUPPORTED:
        return 'unsupported'
    if status in _DENIED:
        return 'denied'
    return 'failed'


def _exec_step(key):
    '''执行单步原生动作，返回 NTSTATUS。'''
    if key == 'file_cache':
        ok = _kernel32.SetSystemFileCacheSize(MAX_SIZE, MAX_SIZE, 0)
        if ok:
            return 0
        return _win32_to_ntstatus(ctypes.get_last_error())
    if key == 'combine':
        info = _COMBINE()
        return _ntdll.NtSetSystemInformation(130, byref(info), ctypes.sizeof(_COMBINE))
    if key == 'registry_cache':
        return _ntdll.NtSetSystemInformation(155, None, 0)
    cmd = {
        'working_sets': 2,
        'modified_pages': 3,
        'standby_lists': 4 }[key]
    c = ctypes.c_int(cmd)
    return _ntdll.NtSetSystemInformation(80, byref(c), 4)


def cleanup(progress = None, skip_slow = False):
    '''执行六步清理，返回报告 dict。

    skip_slow=True 时跳过“清空全部待机缓存”这一步：它是六步里最慢的
    （内核要把所有待机页全部清掉，内存越大越久），跳过会明显变快，
    但释放的内存也会少一些。

    报告字段：elevated, before, after, available_change, steps, elapsed_ms。
    steps 每项：key, label, status, native, elapsed_ms, error(可选)。
    '''
    before = sample()
    if not _is_elevated():
        return {
            'elevated': False,
            'before': before,
            'after': None,
            'available_change': None,
            'steps': [],
            'elapsed_ms': 0,
            'skipped': [] }
    steps = []
    skipped = []
    t0 = time.time()
    for idx, (key, label, priv) in enumerate(STEPS):
        if skip_slow and key == 'standby_lists':
            skipped.append(label)
            if progress:
                progress(idx + 1, f'''{label}（已跳过）''', {
                    'status': 'skipped' })
            continue
        t1 = time.time()
        state = _acquire(priv)
        
        try:
            
            try:
                rc = _exec_step(key)
                el = int((time.time() - t1) * 1000)
                steps.append({
                    'key': key,
                    'label': label,
                    'status': classify(rc),
                    'native': rc,
                    'elapsed_ms': el })
            except Exception as exc:
                steps.append({
                    'key': key,
                    'label': label,
                    'status': 'failed',
                    'native': None,
                    'elapsed_ms': int((time.time() - t1) * 1000),
                    'error': str(exc) })

        finally:
            _release(state)

        if progress:
            progress(idx + 1, label, steps[-1])
        if key == 'modified_pages' and steps[-1]['status'] == 'succeeded':
            time.sleep(0.5)
            continue
        time.sleep(0.08)
    after = sample()
    change = None
    if before and after and before['total'] == after['total']:
        change = after['available'] - before['available']
    return {
        'elevated': True,
        'before': before,
        'after': after,
        'available_change': change,
        'steps': steps,
        'elapsed_ms': int((time.time() - t0) * 1000),
        'skipped': skipped }

