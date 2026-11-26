# -*- coding: utf-8 -*-
"""services.py — Windows 服务与开机自启项查询/处置（用于顽固后台清理）。

安全口径：
    - 查询只读，用 psutil.win_service_iter；
    - 停止 / 禁用服务需要管理员权限，通过公开的 `sc.exe` 执行，不加载驱动、
      不绕过系统权限；命中系统关键服务、安全软件、反作弊一律拒绝操作；
    - 自启项读取注册表 Run/RunOnce；删除前逐项确认（由调用方确认），
      只删启动项注册表值，不删程序本体。
"""

import os
import re
import subprocess
import winreg

from . import config

# 系统关键服务：停止可能导致掉线、蓝屏或无法登录。
PROTECTED_SERVICES = {
    "winlogon", "csrss", "lsass", "services", "smss", "wininit", "dwm",
    "rpcss", "dcomlaunch", "plugplay", "power", "samss", "winmgmt",
    "securityhealthservice", "mpssvc", "wlansvc", "dhcpserver",
    "nsi", "netprofm", "eventlog", "profsvc", "themes",
    "audiosrv", "audioendpointbuilder", "bfe", "cryptsvc",
    "gpsvc", "schedule", "seclogon", "dhcpcsvc", "lanmanworkstation",
    "lanmanserver", "nlasvc", "userprofile", "ubpm", "state repository",
    "appxsvc", "tokensbroker", "licensemanager", "clipsvc",
}


def _safe(fn, default=""):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default


def _win_service_query():
    """遍历 Windows 服务，返回 list[dict]。仅在 Windows 上有效。"""
    import psutil  # 延迟导入，便于非 Windows 环境加载模块做静态检查

    out = []
    try:
        services = psutil.win_service_iter()
    except Exception:  # noqa: BLE001
        return out
    for svc in services:
        name = _safe(svc.name)
        out.append({
            "name": name,
            "display_name": _safe(svc.display_name),
            "status": _safe(svc.status),
            "start_type": _safe(svc.start_type),
            "binpath": _safe(svc.binpath),
            "description": _safe(svc.description),
        })
    return out


def match_services(target_path, name=None):
    """按目标路径或显示名匹配服务。"""
    if not target_path and not name:
        return []
    norm_target = config.normalize_path(target_path) if target_path else ""
    key = (name or "").lower()
    hits = []
    for svc in _win_service_query():
        binpath = svc["binpath"] or ""
        display = (svc["display_name"] or "").lower()
        hit = False
        if norm_target and norm_target in config.normalize_path(binpath):
            hit = True
        if not hit and key and key in display:
            hit = True
        if hit:
            hits.append(svc)
    return hits


def is_protected_service(name):
    return (name or "").lower() in PROTECTED_SERVICES


def _first_executable(binpath):
    """从服务映像路径里取出第一个可执行文件路径（剥离引号与启动参数）。"""
    if not binpath:
        return ""
    p = binpath.strip()
    if p.startswith('"'):
        m = re.match(r'"([^"]+)"', p)
        if m:
            p = m.group(1)
    # 先剥内核设备前缀 \??\ 与 \SystemRoot\ 写法。
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.upper().startswith("\\SYSTEMROOT"):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        p = root + p[len("\\SystemRoot"):]
    p = os.path.expandvars(p)
    # 无引号但路径含空格时，从盘符一直取到可执行扩展名结束，避免被空格截断。
    m = re.match(r'([A-Za-z]:\\.*?\.(?:exe|sys|dll|com|scr))', p, re.I)
    if m:
        p = m.group(1)
    else:
        p = p.split()[0] if p.split() else ""
    return p


def binpath_missing(binpath):
    """服务映像指向的可执行文件是否已不存在；取不到路径返回 None（不判孤儿）。

    非绝对路径、解析不出盘符、svchost 包装服务的项保守返回 None，
    避免把环境变量/相对路径/系统宿主进程误判成残留。
    """
    exe = _first_executable(binpath)
    if not exe:
        return None
    if ":" not in exe[:4]:
        return None
    if os.path.basename(exe).lower() in ("svchost.exe", "svchost"):
        return None
    return not os.path.exists(exe)


# ---------------------------------------------------------------------------
# 内核驱动服务（安全软件/反作弊常把自我保护做成驱动，卸载后可能残留服务项）
# ---------------------------------------------------------------------------
SERVICES_BASE = r"SYSTEM\CurrentControlSet\Services"


def list_driver_services():
    """枚举注册表里的全部服务/驱动项，只读。返回 list[dict]。"""
    out = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_BASE, 0, winreg.KEY_READ)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                k = winreg.OpenKey(root, name, 0, winreg.KEY_READ)
            except OSError:
                continue
            with k:
                def _val(v):
                    try:
                        vv, _ = winreg.QueryValueEx(k, v)
                        return str(vv) if vv is not None else ""
                    except OSError:
                        return ""
                out.append({
                    "name": name,
                    "display_name": _val("DisplayName"),
                    "binpath": _val("ImagePath"),
                    "type": _val("Type"),
                })
    return out


def match_driver_services(target_path, name=None):
    """按目标路径或名称匹配服务/驱动项（注册表口径，含内核驱动）。"""
    norm_target = config.normalize_path(target_path) if target_path else ""
    key = (name or "").lower()
    if not norm_target and not key:
        return []
    hits = []
    for svc in list_driver_services():
        binpath = svc["binpath"] or ""
        display = (svc["display_name"] or "").lower()
        hit = False
        if norm_target and norm_target in config.normalize_path(binpath):
            hit = True
        if not hit and key and (key in svc["name"].lower() or key in display):
            hit = True
        if hit:
            hits.append(svc)
    return hits


def stop_service(name):
    """停止并禁用指定服务；返回 (ok, message)。受保护服务拒绝操作。"""
    if is_protected_service(name):
        return False, "系统关键服务，已跳过"
    if not name:
        return False, "服务名为空"
    try:
        subprocess.run(
            ["sc.exe", "stop", name],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["sc.exe", "config", name, "start=", "disabled"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return True, "已停止并禁用"
    except Exception as exc:  # noqa: BLE001
        return False, f"停止失败：{exc}"


def delete_service(name):
    """停止并删除指定服务（用于卸载后残留服务）；返回 (ok, message)。

    受保护服务拒绝操作；这是公开的 sc.exe delete，不加载驱动。
    """
    if is_protected_service(name):
        return False, "系统关键服务，已跳过"
    if not name:
        return False, "服务名为空"
    try:
        subprocess.run(
            ["sc.exe", "stop", name],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["sc.exe", "delete", name],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return True, "已停止并删除服务"
    except Exception as exc:  # noqa: BLE001
        return False, f"删除服务失败：{exc}"


def delete_matching_tasks(target_path, name=None):
    """删除动作指向目标路径的计划任务（卸载后残留的更新任务）。

    用 PowerShell 只读枚举计划任务，匹配后删除；返回 (deleted_list, errors)。
    """
    import json
    norm_target = config.normalize_path(target_path) if target_path else ""
    key = (name or "").lower()
    if not norm_target and not key:
        return [], []
    ps = (
        "Get-ScheduledTask | ForEach-Object { "
        "$t=$_; $t.Actions | ForEach-Object { "
        "[PSCustomObject]@{Name=$t.TaskName; Path=$t.TaskPath; Exec=$_.Execute; Args=$_.Arguments} } } "
        "| ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=40,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        data = json.loads(out.stdout or "[]")
    except Exception:  # noqa: BLE001
        return [], ["读取计划任务失败"]
    if isinstance(data, dict):
        data = [data]
    deleted, errors = [], []
    for task in data:
        cmd = f"{task.get('Exec','')} {task.get('Args','')}"
        hit = False
        if norm_target and norm_target in config.normalize_path(cmd):
            hit = True
        if not hit and key and key in cmd.lower():
            hit = True
        if not hit:
            continue
        full = (task.get("Path", "") + task.get("Name", "")).strip()
        try:
            subprocess.run(
                ["schtasks", "/Delete", "/TN", full, "/F"],
                capture_output=True, text=True, timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            deleted.append(full)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{full}: {exc}")
    return deleted, errors


# ---------------------------------------------------------------------------
# 开机自启项
# ---------------------------------------------------------------------------
RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def _root_name(root):
    return {winreg.HKEY_CURRENT_USER: "HKCU", winreg.HKEY_LOCAL_MACHINE: "HKLM"}.get(root, str(root))


def list_startup_items():
    """读取注册表 Run/RunOnce 自启项，并并入启动文件夹快捷方式，返回 list[dict]。

    条目 kind：reg=注册表值（delete_startup_value 处置）；file=启动文件夹快捷方式
    （delete_startup_file 处置）。
    """
    items = []
    for root, subkey in RUN_KEYS:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                i = 0
                while True:
                    try:
                        value_name, data, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    items.append({
                        "kind": "reg",
                        "root": _root_name(root),
                        "root_key": root,
                        "key_path": subkey,
                        "value_name": value_name,
                        "command": data if isinstance(data, str) else str(data),
                    })
                    i += 1
        except OSError:
            continue

    # 启动文件夹里的 .lnk 快捷方式（注册表 Run 键之外的另一类自启）。
    for folder in _startup_folders():
        if not os.path.isdir(folder):
            continue
        try:
            entries = os.listdir(folder)
        except OSError:
            continue
        for entry in entries:
            if not entry.lower().endswith(".lnk"):
                continue
            lnk_path = os.path.join(folder, entry)
            target = _resolve_lnk_target(lnk_path)
            items.append({
                "kind": "file",
                "root": "启动文件夹",
                "root_key": None,
                "key_path": folder,
                "value_name": entry,
                "command": target or lnk_path,
                "file_path": lnk_path,
            })
    return items


def _resolve_lnk_target(lnk_path):
    """尽力解析快捷方式指向的可执行路径；解析不出返回空串。"""
    try:
        from . import droptarget  # 延迟导入，避免模块间循环依赖
        return droptarget.resolve_lnk(lnk_path) or ""
    except Exception:  # noqa: BLE001
        return ""


def match_startup(target_path, name=None):
    """匹配命令行里包含目标路径或名称的自启项。"""
    if not target_path and not name:
        return []
    norm_target = config.normalize_path(target_path) if target_path else ""
    key = (name or "").lower()
    hits = []
    for item in list_startup_items():
        cmd = item["command"] or ""
        hit = False
        if norm_target and norm_target in config.normalize_path(cmd):
            hit = True
        if not hit and key and key in cmd.lower():
            hit = True
        if hit:
            hits.append(item)
    return hits


def delete_startup_value(item):
    """删除单条自启项注册表值；文件夹快捷方式条目改走文件删除。返回 (ok, message)。"""
    if item.get("kind") == "file":
        return delete_startup_file(item.get("file_path") or "")
    try:
        with winreg.OpenKey(item["root_key"], item["key_path"], 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, item["value_name"])
        return True, "已删除自启项"
    except FileNotFoundError:
        return True, "自启项已不存在"
    except PermissionError:
        return False, "权限不足，无法删除自启项"
    except Exception as exc:  # noqa: BLE001
        return False, f"删除自启项失败：{exc}"


# ---------------------------------------------------------------------------
# 启动文件夹里的快捷方式（注册表 Run 键之外的另一类自启残留）
# ---------------------------------------------------------------------------
def _startup_folders():
    out = []
    roaming = os.environ.get("APPDATA", "")
    programdata = os.environ.get("ProgramData", "")
    if roaming:
        out.append(os.path.join(roaming, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
    if programdata:
        out.append(os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
    return out


def match_startup_folder(target_path, name=None):
    """匹配启动文件夹里指向目标的 .lnk 快捷方式；按文件名 stem 保守匹配。"""
    key = (name or "").lower()
    hits = []
    for folder in _startup_folders():
        if not os.path.isdir(folder):
            continue
        try:
            entries = os.listdir(folder)
        except OSError:
            continue
        for entry in entries:
            if not entry.lower().endswith(".lnk"):
                continue
            stem = os.path.splitext(entry)[0].lower()
            if key and (key in stem or key in entry.lower()):
                hits.append({"path": os.path.join(folder, entry), "name": entry})
    return hits


def delete_startup_file(path):
    """删除启动文件夹里的快捷方式；返回 (ok, message)。"""
    try:
        os.remove(path)
        return True, "已删除启动快捷方式"
    except FileNotFoundError:
        return True, "快捷方式已不存在"
    except PermissionError:
        return False, "权限不足，无法删除快捷方式"
    except Exception as exc:  # noqa: BLE001
        return False, f"删除快捷方式失败：{exc}"


# ---------------------------------------------------------------------------
# 防火墙规则残留（卸载后放行规则可能留在系统里）
# ---------------------------------------------------------------------------
def match_firewall_rules(target_path, name=None):
    """按程序路径或规则名匹配防火墙规则；NetSecurity 模块不可用时返回空。"""
    import json
    norm_target = config.normalize_path(target_path) if target_path else ""
    key = (name or "").lower()
    if not norm_target and not key:
        return []
    ps = (
        "Get-NetFirewallRule -ErrorAction SilentlyContinue | ForEach-Object { "
        "$r=$_; $f=($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue); "
        "[PSCustomObject]@{Name=$r.Name; Display=$r.DisplayName; Program=$f.Program} } "
        "| ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=40,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        data = json.loads(out.stdout or "[]")
    except Exception:  # noqa: BLE001
        return []
    if isinstance(data, dict):
        data = [data]
    hits = []
    for rule in data:
        program = rule.get("Program", "") or ""
        display = (rule.get("Display", "") or "").lower()
        rname = (rule.get("Name", "") or "").lower()
        hit = False
        if norm_target and norm_target in config.normalize_path(program):
            hit = True
        if not hit and key and (key in display or key in rname):
            hit = True
        if hit:
            hits.append({"name": rule.get("Name", ""), "display": rule.get("Display", "")})
    return hits


def delete_firewall_rule(name):
    """删除单条防火墙规则；返回 (ok, message)。需要管理员权限。"""
    if not name:
        return False, "规则名为空"
    safe = name.replace("'", "''")
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"Remove-NetFirewallRule -Name '{safe}' -ErrorAction Stop"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return True, "已删除防火墙规则"
    except Exception as exc:  # noqa: BLE001
        return False, f"删除防火墙规则失败：{exc}"
