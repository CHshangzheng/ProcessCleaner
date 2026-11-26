# -*- coding: utf-8 -*-
"""drivers.py — 内核设备驱动枚举与处置（用户态、公开 Win32 API）。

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
"""

import ctypes
import os
from ctypes import wintypes

from . import config, risk, services

# 需要管理员权限才能拿到完整驱动列表（普通权限部分进程/驱动信息会缺失）。
# 本 exe 清单已 requireAdministrator，正常运行就是管理员。

# 驱动文件扩展名（内核模块）。
DRIVER_EXTS = (".sys",)

# 系统自带驱动目录前缀（这些属 Windows 本体，绝不可删）。
_SYSTEM_DRIVER_DIRS = (
    "/windows/system32/drivers/",
    "/windows/system32/driverstore/",
    "/windows/syswow64/drivers/",
)

_VERDICT_CAN = "可处理"
_VERDICT_CHECK = "先核对"
_VERDICT_NORMAL = "正常"
_VERDICT_KEEP = "别删"

# 结论排序：可处理在前。
VERDICT_ORDER = {
    _VERDICT_CAN: 0,
    _VERDICT_CHECK: 1,
    _VERDICT_NORMAL: 2,
    _VERDICT_KEEP: 3,
}


def _psapi():
    try:
        return ctypes.WinDLL("psapi.dll")
    except Exception:  # noqa: BLE001
        return None


def _query_loaded_drivers():
    """返回当前已加载进内核的驱动文件名（basename，小写）列表；失败返回 None。"""
    psapi = _psapi()
    if psapi is None:
        return None

    # 先探测需要多少个句柄位。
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
            psapi.GetDeviceDriverBaseNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
        except Exception:  # noqa: BLE001
            pass
        try:
            if psapi.GetDeviceDriverBaseNameW(addr, buf, 260):
                nm = (buf.value or "").lower()
                if nm:
                    names.append(nm)
        except Exception:  # noqa: BLE001
            continue
    return names


def _driver_fullpath_from_addr():
    """返回 addr -> 驱动完整文件路径 的映射（用 GetDeviceDriverFileNameW）。"""
    psapi = _psapi()
    if psapi is None:
        return {}
    needed = wintypes.DWORD(0)
    arr = (ctypes.c_void_p * 1024)()
    cb = ctypes.sizeof(arr)
    if not psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed)):
        return {}
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    if count > len(arr):
        arr = (ctypes.c_void_p * count)()
        cb = ctypes.sizeof(arr)
        if not psapi.EnumDeviceDrivers(ctypes.byref(arr), cb, ctypes.byref(needed)):
            return {}
        count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    mapping = {}
    try:
        psapi.GetDeviceDriverFileNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    except Exception:  # noqa: BLE001
        pass
    for i in range(count):
        addr = arr[i]
        if not addr:
            continue
        buf = ctypes.create_unicode_buffer(520)
        try:
            if psapi.GetDeviceDriverFileNameW(addr, buf, 520):
                p = buf.value or ""
                # 去掉内核设备路径前缀：\??\ 和 \SystemRoot\（后者换成实际系统目录）。
                if p.startswith("\\??\\"):
                    p = p[4:]
                if p.upper().startswith("\\SYSTEMROOT"):
                    root = config.normalize_path(
                        __import__("os").environ.get("SystemRoot", r"C:\Windows"))
                    p = root + p[len("\\SystemRoot"):]
                mapping[addr] = p
        except Exception:  # noqa: BLE001
            continue
    return mapping


def _is_system_dir_path(path):
    norm = config.normalize_path(path)
    return any(norm.startswith(config.normalize_path(d)) or d in norm
               for d in _SYSTEM_DRIVER_DIRS)


def _service_by_image(token):
    """在注册表 Services 里按 ImagePath / 服务名核对给定名称，返回 list[服务dict]。

    短 stem（2 个字母，如 ks）不做宽松子串匹配，避免把别的服务错配到该驱动上；
    只认服务名完全相等，或映像路径里的文件名 stem 相等。
    """
    hits = []
    low = (token or "").lower()
    if not low:
        return hits
    for svc in services.list_driver_services():
        if svc.get("name", "").lower() == low:
            hits.append(svc)
            continue
        img = os.path.basename((svc.get("binpath") or "").lower())
        img_stem = os.path.splitext(img)[0]
        if img_stem == low:
            hits.append(svc)
    return hits


def _driver_type_label(t):
    try:
        v = int(t)
    except (ValueError, TypeError):
        return "未分类"
    return {
        0x1: "内核驱动", 0x2: "文件系统驱动", 0x4: "系统服务",
        0x8: "设备驱动", 0x10: "Win32 独占", 0x20: "Win32 共享",
        0x50: "网络驱动", 0x110: "网络文件系统",
    }.get(v, "未分类")


def evaluate_driver(name, path, service=None):
    """对单个驱动给白话结论，返回 dict。

    name: 驱动文件名（如 xxx.sys）
    path: 驱动完整路径（可能为空）
    service: 关联服务 dict（含 name / type / start_type），可空
    """
    stem = risk.stem_of(name)
    norm = config.normalize_path(path)
    family = risk.family_tag(name) or risk.family_tag(stem)

    # 保护判定（复用 risk.is_protected 的系统/安全软件/反作弊名单，作用于驱动路径）。
    protected, protect_reason = risk.is_protected(name, path, None, 0)

    start_type = ""
    if service:
        start_type = service.get("start_type", "") or ""

    if protected:
        verdict, risk_level = _VERDICT_KEEP, "受保护"
        advice = "系统 / 安全软件 / 反作弊相关驱动，删了可能导致蓝屏、失去防护或封号，别动。"
    elif _is_system_dir_path(path):
        verdict, risk_level = _VERDICT_KEEP, "系统驱动"
        advice = "Windows 自带的系统驱动（位于 Drivers 目录），不是捆绑，别动。"
    elif family:
        verdict, risk_level = _VERDICT_CAN, f"可疑·捆绑家族"
        advice = f"命中{family}家族且已从内核加载，多半是捆绑/广告组件，可停服务并删驱动文件（需重启清除内核加载）。"
    elif not norm:
        verdict, risk_level = _VERDICT_KEEP, "信息受限"
        advice = "取不到驱动完整路径，可能正被系统占用；为安全起见不列入可处理。"
    elif any(k.replace("\\", "/") in norm for k in config.SUSPICIOUS_PATH_KEYWORDS):
        verdict, risk_level = _VERDICT_CAN, "可疑·临时目录"
        advice = "驱动从临时/下载/漫游目录加载，来源存疑，建议先核对再处理。"
    else:
        verdict, risk_level = _VERDICT_CHECK, "需核对"
        advice = "第三方驱动，已加载进内核；拿不准就先别删，先确认它属于哪个软件。"

    return {
        "name": name,
        "path": path,
        "service_name": (service or {}).get("name", "") if service else "",
        "display_name": (service or {}).get("display_name", "") if service else "",
        "driver_type": _driver_type_label((service or {}).get("type", "")) if service else "内核模块",
        "start_type": start_type,
        "family": family or "",
        "protected": protected,
        "verdict": verdict,
        "risk": risk_level,
        "advice": advice,
    }


def list_loaded_drivers():
    """枚举当前已加载进内核、且能解析出文件的设备驱动，返回可展示/可处置的列表。

    返回 list[dict]，已按「可处理优先、名称」排序；每项含白话结论。
    """
    import os

    mapping = _driver_fullpath_from_addr()
    # 按 basename 去重（同名驱动多个地址合并，取第一个能拿到路径的）。
    by_base = {}
    for _addr, p in mapping.items():
        if not p:
            continue
        base = os.path.basename(p.lower())
        if not base.endswith(DRIVER_EXTS):
            continue
        if base not in by_base:
            by_base[base] = p

    services_all = services.list_driver_services()
    svc_by_name = {s["name"].lower(): s for s in services_all}

    out = []
    for base, path in by_base.items():
        stem = os.path.splitext(base)[0]
        svc = svc_by_name.get(stem)
        if svc is None:
            hits = _service_by_image(stem)
            svc = hits[0] if hits else None
        out.append(evaluate_driver(base, path, svc))

    out.sort(key=lambda d: (VERDICT_ORDER.get(d["verdict"], 9), d["name"]))
    return out


def count_by_verdict(drivers):
    can = sum(d["verdict"] == _VERDICT_CAN for d in drivers)
    check = sum(d["verdict"] == _VERDICT_CHECK for d in drivers)
    keep = sum(d["verdict"] == _VERDICT_KEEP for d in drivers)
    return can, check, keep


def list_orphan_driver_services():
    """枚举「登记还在、但对应 .sys 文件已不存在」的残留驱动服务。

    已加载驱动由 list_loaded_drivers 覆盖；这里补注册表 Services 里那些
    卸载残留、或指向失效文件的驱动服务。系统目录下的缺失项保守不判孤儿。
    """
    out = []
    for svc in services.list_driver_services():
        binpath = svc.get("binpath") or ""
        if not binpath:
            continue
        if not services.binpath_missing(binpath):
            continue
        img = services._first_executable(binpath)
        if _is_system_dir_path(img):
            continue
        base = os.path.basename(img) or (svc.get("name", "") + ".sys")
        family = risk.family_tag(base) or risk.family_tag(
            risk.stem_of(base))
        out.append({
            "name": base,
            "path": img,
            "service_name": svc.get("name", ""),
            "display_name": svc.get("display_name", ""),
            "driver_type": _driver_type_label(svc.get("type", "")),
            "start_type": svc.get("start_type", ""),
            "family": family or "",
            "protected": False,
            "verdict": _VERDICT_CHECK,
            "risk": "残留驱动服务",
            "advice": "驱动服务登记还在，但对应的驱动文件已经不存在，多半是卸载残留；核对后可清理服务。",
            "orphan": True,
        })
    out.sort(key=lambda d: (VERDICT_ORDER.get(d["verdict"], 9), d["name"]))
    return out


def match_drivers_for_target(drivers_list, target_path, target_name=""):
    """按拖入的程序/快捷方式归属，挑出属于同一软件的驱动。

    命中条件（任一）：
      - 驱动文件名 stem 与目标 stem 相同或互为前缀；
      - 服务名包含目标 stem；
      - 驱动文件位于目标程序目录之下；
      - 捆绑家族标签相同；
      - 同一厂商别名组（如火绒 HipsTray.exe ↔ sysdiag.sys / HipsDaemon 服务）。
    都不命中时返回空列表，由界面提示“没有找到属于该软件的驱动”。
    """
    import os

    # 同一厂商在不同部件上的映像名/目录名写法不同，归到同一组做归属核对。
    _VENDOR_ALIAS_GROUPS = [
        {"huorong", "sysdiag", "hipsdaemon", "hipstray", "hipslog", "hips"},
        {"360", "qihu", "qihoo", "qhsafe", "zhudongfangyu", "360safe",
         "360box", "360netmon", "360qpesv", "360antihacker", "360hvm",
         "360antihijack", "360antisteal", "360fsflt"},
    ]

    def _alias_hit(a_text, b_text):
        low_a, low_b = a_text.lower(), b_text.lower()
        for group in _VENDOR_ALIAS_GROUPS:
            if any(tok in low_a for tok in group) and any(tok in low_b for tok in group):
                return True
        return False

    norm_target = config.normalize_path(target_path)
    target_stem = risk.stem_of(target_name or target_path)
    target_family = risk.family_tag(target_name or target_path)
    target_dir = os.path.dirname(norm_target)
    target_text = f"{target_path} {target_name}"

    hits = []
    for d in drivers_list:
        d_stem = risk.stem_of(d.get("name", ""))
        d_path = config.normalize_path(d.get("path", ""))
        svc = (d.get("service_name") or "").lower()
        d_text = f"{d.get('name', '')} {d.get('path', '')} {d.get('service_name', '')}"
        if target_stem and (
            d_stem == target_stem
            or d_stem.startswith(target_stem)
            or target_stem.startswith(d_stem)
        ):
            hits.append(d)
            continue
        if target_stem and target_stem in svc:
            hits.append(d)
            continue
        if target_dir and d_path.startswith(target_dir + "/"):
            hits.append(d)
            continue
        if target_family and d.get("family") == target_family:
            hits.append(d)
            continue
        if _alias_hit(target_text, d_text):
            hits.append(d)
            continue
    return hits
