# Source Generated with Decompyle++
# File: drivers.pyc (Python 3.10)

'''drivers.py — 内核设备驱动枚举与处置（用户态、公开 Win32 API）。

口径（与整个工程一致的安全边界）：
    - 枚举走 psapi.dll 的 EnumDeviceDrivers / GetDeviceDriverBaseNameW /
      GetDeviceDriverFileNameW —— 这是微软公开接口，任务管理器/Process Explorer
      列驱动用的就是它；只读，不挂钩内核、不加载驱动、不注入别的进程。
    - 服务名 / 启动类型来自注册表 Services 分支（复用 services.py 的公开读法）。
    - 保护口径复用 risk.py：系统目录驱动、安全软件驱动（火绒/360/金山）、
      反作弊驱动（BattlEye/EAC/ACE/Vanguard）一律判「别删」，不进入可处置列表。
    - 处置：对「系统目录外」且用户勾选的驱动，先 sc stop/config/delete 停删它
      的服务（内核加载态无法卸载，只能停服务 + 登记重启删除 .sys 文件），
      .sys 文件本体交给 droptarget 的覆写删除 / MoveFileEx 重启删除流程。
    - 不自写 .sys 驱动；卸载内核驱动需要微软签名 + 测试签名模式，蓝屏风险高，
      且不是「防止那些东西回来」需要的能力。这里做的是「识别 + 停服务 + 重启删」，
      与「文件删除」页处理残留服务是同一套公开接口，只是专门针对驱动层。

面向新手的白话结论沿用 risk.py 的四个词：可处理 / 先核对 / 正常 / 别删。
'''
import ctypes
from ctypes import wintypes
from . import config, risk, services
DRIVER_EXTS = ('.sys',)
_SYSTEM_DRIVER_DIRS = ('/windows/system32/drivers/', '/windows/system32/driverstore/', '/windows/syswow64/drivers/')
_VERDICT_CAN = '可处理'
_VERDICT_CHECK = '先核对'
_VERDICT_NORMAL = '正常'
_VERDICT_KEEP = '别删'
VERDICT_ORDER = {
    _VERDICT_KEEP: 3,
    _VERDICT_NORMAL: 2,
    _VERDICT_CHECK: 1,
    _VERDICT_CAN: 0 }

def _psapi():
    
    try:
        return ctypes.WinDLL('psapi.dll')
    except Exception:
        return None



def _query_loaded_drivers():
    '''返回当前已加载进内核的驱动文件名（basename，小写）列表；失败返回 None。'''
    psapi = _psapi()
    if psapi is None:
        return None
    needed = wintypes.DWORD(0)
    arr = (ctypes.c_void_p * 1024)()
    cb = ctypes.sizeof(arr)
    ok = psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed))
    if not ok:
        return None
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    if count == 0:
        return []
    if count > len(arr):
        arr = (ctypes.c_void_p * count)()
        cb = ctypes.sizeof(arr)
        ok = psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed))
        if not ok:
            return None
        count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    names = []
    for i in range(count):
        addr = arr[i]
        if not addr:
            continue
        buf = ctypes.create_unicode_buffer(260)
        
        try:
            psapi.GetDeviceDriverBaseNameW.argtypes = [
                ctypes.c_void_p,
                wintypes.LPWSTR,
                wintypes.DWORD]
        except Exception:
            pass

        
        try:
            if psapi.GetDeviceDriverBaseNameW(addr, buf, 260):
                nm = (buf.value or '').lower()
                if nm:
                    names.append(nm)
            continue
        except Exception:
            continue

        return names


def _driver_fullpath_from_addr():
    '''返回 addr -> 驱动完整文件路径 的映射（用 GetDeviceDriverFileNameW）。'''
    psapi = _psapi()
    if psapi is None:
        return { }
    needed = wintypes.DWORD(0)
    arr = (ctypes.c_void_p * 1024)()
    cb = ctypes.sizeof(arr)
    if not psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed)):
        return { }
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    if count > len(arr):
        arr = (ctypes.c_void_p * count)()
        cb = ctypes.sizeof(arr)
        if not psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed)):
            return { }
        count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    mapping = { }
    
    try:
        psapi.GetDeviceDriverFileNameW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPWSTR,
            wintypes.DWORD]
    except Exception:
        pass

    for i in range(count):
        addr = arr[i]
        if not addr:
            continue
        buf = ctypes.create_unicode_buffer(520)
        
        try:
            if psapi.GetDeviceDriverFileNameW(addr, buf, 520):
                p = buf.value or ''
                if p.startswith('\\??\\'):
                    p = p[4:]
                if p.upper().startswith('\\SYSTEMROOT'):
                    root = config.normalize_path(__import__('os').environ.get('SystemRoot', 'C:\\Windows'))
                    p = root + p[len('\\SystemRoot'):]
                mapping[addr] = p
            continue
        except Exception:
            continue

    return mapping


def _is_system_dir_path(path):
    norm = config.normalize_path(path)
    return any(( norm.startswith(config.normalize_path(d)) or d in norm for d in _SYSTEM_DRIVER_DIRS ))


def _service_by_image(token):
    '''在注册表 Services 里按 ImagePath 命中给定名称 token，返回 list[服务dict]。'''
    hits = []
    low = (token or '').lower()
    if not low:
        return hits
    for svc in services.list_driver_services():
        img = (svc.get('binpath') or '').lower()
        if low in img or low in svc.get('name', '').lower():
            hits.append(svc)
    return hits


def _driver_type_label(t):
    
    try:
        v = int(t)
    except (ValueError, TypeError):
        return '未知'

    return {
        1: '内核驱动',
        2: '文件系统驱动',
        4: '系统服务',
        8: '设备驱动',
        16: 'Win32 独占',
        32: 'Win32 共享',
        80: '网络驱动',
        272: '网络文件系统' }.get(v, '未知')


def evaluate_driver(name, path, service = None):
    '''对单个驱动给白话结论，返回 dict。

    name: 驱动文件名（如 xxx.sys）
    path: 驱动完整路径（可能为空）
    service: 关联服务 dict（含 name / type / start_type），可空
    '''
    stem = risk.stem_of(name)
    norm = config.normalize_path(path)
    family = risk.family_tag(name) or risk.family_tag(stem)
    (protected, protect_reason) = risk.is_protected(name, path, None, 0)
    start_type = ''
    if service:
        start_type = service.get('start_type', '') or ''
    if protected:
        verdict = _VERDICT_KEEP
        risk_level = '受保护'
        advice = '系统 / 安全软件 / 反作弊相关驱动，删了可能导致蓝屏、失去防护或封号，别动。'
    elif _is_system_dir_path(path):
        verdict = _VERDICT_KEEP
        risk_level = '系统驱动'
        advice = 'Windows 自带的系统驱动（位于 Drivers 目录），不是捆绑，别动。'
    elif family:
        verdict = _VERDICT_CAN
        risk_level = '可疑·捆绑家族'
        advice = f'''命中{family}家族且已从内核加载，多半是捆绑/广告组件，可停服务并删驱动文件（需重启清除内核加载）。'''
    elif not norm:
        verdict = _VERDICT_KEEP
        risk_level = '信息受限'
        advice = '取不到驱动完整路径，可能正被系统占用；为安全起见不列入可处理。'
    elif any(( k.replace('\\', '/') in norm for k in config.SUSPICIOUS_PATH_KEYWORDS )):
        verdict = _VERDICT_CAN
        risk_level = '可疑·临时目录'
        advice = '驱动从临时/下载/漫游目录加载，来源存疑，建议先核对再处理。'
    else:
        verdict = _VERDICT_CHECK
        risk_level = '需核对'
        advice = '第三方驱动，已加载进内核；拿不准就先别删，先确认它属于哪个软件。'
    return {
        'name': name,
        'path': path,
        'service_name': (service or { }).get('name', '') if service else '',
        'display_name': (service or { }).get('display_name', '') if service else '',
        'driver_type': _driver_type_label((service or { }).get('type', '')) if service else '驱动',
        'start_type': start_type,
        'family': family or '',
        'protected': protected,
        'verdict': verdict,
        'risk': risk_level,
        'advice': advice }


def list_loaded_drivers():
    '''枚举当前已加载进内核、且能解析出文件的设备驱动，返回可展示/可处置的列表。

    返回 list[dict]，已按「可处理优先、名称」排序；每项含白话结论。
    '''
    import os
    mapping = _driver_fullpath_from_addr() or {}
    by_base = { }
    for _addr, p in mapping.items():
        if not p:
            continue
        base = os.path.basename(p.lower())
        if not base.endswith(DRIVER_EXTS):
            continue
        if base not in by_base:
            by_base[base] = p
    services_all = services.list_driver_services()
    svc_by_name = { s['name'].lower(): s for s in services_all }
    out = []
    for base, path in by_base.items():
        stem = os.path.splitext(base)[0]
        svc = svc_by_name.get(stem)
        if svc is None:
            hits = _service_by_image(stem)
            svc = hits[0] if hits else None
        out.append(evaluate_driver(base, path, svc))
    out.sort(key = (lambda d: (VERDICT_ORDER.get(d['verdict'], 9), d['name'])))
    return out


def count_by_verdict(drivers):
    can = sum(( d['verdict'] == _VERDICT_CAN for d in drivers ))
    check = sum(( d['verdict'] == _VERDICT_CHECK for d in drivers ))
    keep = sum(( d['verdict'] == _VERDICT_KEEP for d in drivers ))
    return (can, check, keep)

