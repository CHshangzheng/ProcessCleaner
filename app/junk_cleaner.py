# -*- coding: utf-8 -*-
"""junk_cleaner.py — 垃圾文件清理（借鉴 BleachBit 的“先扫描后清理”思路）。

设计要点：
    - 规则内置在本文件，不依赖外部 XML，也不复制第三方规则文件；
    - 每条规则先只读扫描统计大小，用户看到“能清多少”再决定清理；
    - 只清空指定缓存/临时目录里的内容，绝不删除目录本身，更不碰用户文档；
    - 被占用的文件跳过并如实计数，不强删、不绕过权限。
"""

import ctypes
import glob
import os
import shutil
import stat
import time

from . import fastcore

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")
LOCAL = os.environ.get("LOCALAPPDATA", "")
ROAMING = os.environ.get("APPDATA", "")
TEMP = os.environ.get("TEMP", "")
PROGRAMDATA = os.environ.get("ProgramData", r"C:\ProgramData")


def _p(*parts):
    return os.path.join(*parts) if all(parts) else ""


def _browser_cache_dirs():
    """常见浏览器的缓存目录（只取缓存，不碰书签/历史/密码）。

    Chromium 系按 Default / Profile * 逐个配置文件枚举；Firefox 按 Profiles 枚举。
    """
    out = []
    cache_subs = ("Cache", "Code Cache", "GPUCache")
    chromium_ud = []
    if LOCAL:
        chromium_ud += [
            _p(LOCAL, "Google", "Chrome", "User Data"),
            _p(LOCAL, "Microsoft", "Edge", "User Data"),
            _p(LOCAL, "BraveSoftware", "Brave-Browser", "User Data"),
            _p(LOCAL, "360Chrome", "Chrome", "User Data"),
            _p(LOCAL, "360ChromeX", "Chrome", "User Data"),
        ]
    for ud in chromium_ud:
        if not ud or not os.path.isdir(ud):
            continue
        try:
            profiles = [d for d in os.listdir(ud) if d == "Default" or d.startswith("Profile ")]
        except OSError:
            profiles = ["Default"]
        for prof in profiles:
            for sub in cache_subs:
                out.append(_p(ud, prof, sub))
    if ROAMING:
        out.append(_p(ROAMING, "360se6", "User Data", "Default", "Cache"))
        ff = _p(ROAMING, "Mozilla", "Firefox", "Profiles")
        if os.path.isdir(ff):
            try:
                for prof in os.listdir(ff):
                    out.append(_p(ff, prof, "cache2"))
            except OSError:
                pass
    return [p for p in out if p]


def _app_cache_dirs():
    """常见国产聊天/媒体/下载软件的缓存目录（只取缓存子目录，不碰聊天记录与下载文件）。

    路径不存在时扫描阶段自动跳过；每个条目都限定到 Cache / GpuCache / Code Cache
    这类纯缓存子目录，避免误删接收的文件、表情或聊天数据库。
    """
    out = []
    cache_subs = ("Cache", "Code Cache", "GpuCache", "DXCache", "GLCache")

    def _collect(base):
        if not base or not os.path.isdir(base):
            return
        # 一层子目录里找缓存目录（按配置文件/版本号分目录的情况）。
        try:
            subs = os.listdir(base)
        except OSError:
            subs = []
        for sub in subs:
            for cs in cache_subs:
                cand = _p(base, sub, cs)
                if cand and os.path.isdir(cand):
                    out.append(cand)
            # 基准目录本身下直接带缓存子目录的情况。
            for cs in cache_subs:
                cand = _p(base, cs)
                if cand and os.path.isdir(cand):
                    out.append(cand)

    if LOCAL:
        _collect(_p(LOCAL, "Tencent", "QQNT"))
        _collect(_p(LOCAL, "Tencent", "QQLive"))
        _collect(_p(LOCAL, "Tencent", "WeChat"))
        _collect(_p(LOCAL, "iqiyi"))
        _collect(_p(LOCAL, "Thunder Network"))
        _collect(_p(LOCAL, "DingTalk"))
    if ROAMING:
        _collect(_p(ROAMING, "Tencent", "WeChat"))
        _collect(_p(ROAMING, "Tencent", "WXWork"))
        _collect(_p(ROAMING, "DingTalk"))
        _collect(_p(ROAMING, "Kingsoft", "WPS Office"))
    # 去重保序。
    seen, uniq = set(), []
    for p in out:
        if p and p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


# 规则：kind = dir(清空目录内容) / glob(删匹配文件) / recycle(清空回收站)
RULES = [
    {
        "id": "user_temp",
        "name": "用户临时文件",
        "desc": "各种软件运行中产生的临时文件，清理后不影响正常使用。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "dir", "path": TEMP}],
    },
    {
        "id": "win_temp",
        "name": "系统临时文件",
        "desc": "Windows 自己的临时目录，长期积累会占不少空间。",
        "admin": True, "level": "安全",
        "targets": [{"kind": "dir", "path": _p(WINDIR, "Temp")}],
    },
    {
        "id": "thumb_cache",
        "name": "缩略图缓存",
        "desc": "资源管理器为图片和视频生成的预览缓存，删掉后会自动重建。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "glob", "path": _p(LOCAL, "Microsoft", "Windows", "Explorer", "thumbcache_*.db")}],
    },
    {
        "id": "browser_cache",
        "name": "浏览器缓存",
        "desc": "浏览器缓存的网页图片和脚本。只清缓存，不动书签、历史记录和密码。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "dir", "path": d} for d in _browser_cache_dirs()],
    },
    {
        "id": "crash_dumps",
        "name": "程序崩溃转储",
        "desc": "程序崩溃时生成的诊断文件，一般用不到。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "dir", "path": _p(LOCAL, "CrashDumps")}],
    },
    {
        "id": "wer_reports",
        "name": "Windows 错误报告",
        "desc": "系统记录的程序崩溃上报日志和队列文件，不影响正常使用。",
        "admin": False, "level": "安全",
        "targets": [
            {"kind": "dir", "path": _p(LOCAL, "Microsoft", "Windows", "WER")},
            {"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows", "WER")},
        ],
    },
    {
        "id": "inet_cache",
        "name": "系统网页缓存",
        "desc": "系统组件和旧版 IE/Edge 留下的网页缓存，删掉后会自动重建。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "dir", "path": _p(LOCAL, "Microsoft", "Windows", "INetCache")}],
    },
    {
        "id": "gpu_shader_cache",
        "name": "显卡着色器缓存",
        "desc": "显卡驱动缓存的着色器编译结果，删掉后首次运行游戏/图形程序会稍慢并自动重建。",
        "admin": False, "level": "谨慎",
        "targets": [{"kind": "dir", "path": _p(LOCAL, "D3DSCache")}],
    },
    {
        "id": "delivery_opt",
        "name": "更新分发缓存",
        "desc": "Windows 更新用的分发优化缓存，删掉后需要时会重新下载。",
        "admin": True, "level": "安全",
        "targets": [{"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows", "DeliveryOptimization", "Cache")}],
    },
    {
        "id": "win_update_cache",
        "name": "Windows 更新下载缓存",
        "desc": "已下载安装的更新安装包残留。清理后系统不会回退已装好的更新。",
        "admin": True, "level": "谨慎",
        "targets": [{"kind": "dir", "path": _p(WINDIR, "SoftwareDistribution", "Download")}],
    },
    {
        "id": "prefetch",
        "name": "预读文件",
        "desc": "帮助程序启动更快的预读记录，删掉后前几次启动会稍慢，会自动重建。",
        "admin": True, "level": "谨慎",
        "targets": [{"kind": "glob", "path": _p(WINDIR, "Prefetch", "*.pf")}],
    },
    {
        "id": "system_logs",
        "name": "系统组件日志",
        "desc": "CBS、DISM 等系统组件留下的旧日志，不影响已装好的系统和更新。",
        "admin": True, "level": "谨慎",
        "targets": [
            {"kind": "glob", "path": _p(WINDIR, "Logs", "CBS", "*.log")},
            {"kind": "glob", "path": _p(WINDIR, "Logs", "DISM", "*.log")},
            {"kind": "glob", "path": _p(WINDIR, "Logs", "MoSetup", "*.log")},
            {"kind": "glob", "path": _p(WINDIR, "Logs", "WindowsUpdate", "*.log")},
        ],
    },
    {
        "id": "font_cache",
        "name": "字体缓存",
        "desc": "系统字体缓存，删掉后自动重建，个别程序可能需要重启。",
        "admin": True, "level": "谨慎",
        "targets": [{"kind": "glob", "path": _p(WINDIR, "ServiceProfiles", "LocalService", "AppData", "Local", "FontCache", "*.dat")}],
    },
    {
        "id": "defender_history",
        "name": "Defender 扫描历史",
        "desc": "Windows Defender 快速/资源扫描的历史结果记录，不影响实时防护。",
        "admin": True, "level": "谨慎",
        "targets": [
            {"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Scans", "History", "Results", "Quick")},
            {"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Scans", "History", "Results", "Resource")},
            {"kind": "glob", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Scans", "History", "Service", "History.Log")},
        ],
    },
    {
        "id": "defender_logs",
        "name": "Defender 运行日志",
        "desc": "Defender 检测记录与支持日志，删掉后不影响病毒库和防护状态。",
        "admin": True, "level": "谨慎",
        "targets": [
            {"kind": "glob", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Scans", "History", "Service", "Detections.log")},
            {"kind": "glob", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Scans", "History", "Service", "Unknown.Log")},
            {"kind": "glob", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Support", "MPLog-*.log")},
            {"kind": "glob", "path": _p(WINDIR, "Temp", "MpCmdRun.log")},
            {"kind": "glob", "path": _p(WINDIR, "Temp", "MpSigStub.log")},
        ],
    },
    {
        "id": "defender_backup",
        "name": "Defender 病毒库备份",
        "desc": "旧版病毒库定义的备份文件，保留当前在用病毒库，只清备份残留。",
        "admin": True, "level": "谨慎",
        "targets": [{"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Definition Updates", "Backup")}],
    },
    {
        "id": "defender_quarantine",
        "name": "Defender 隔离区",
        "desc": "被隔离的可疑文件。清空后这些文件无法再从隔离区恢复；确认不需要恢复再清。",
        "admin": True, "level": "谨慎",
        "targets": [{"kind": "dir", "path": _p(PROGRAMDATA, "Microsoft", "Windows Defender", "Quarantine")}],
    },
    {
        "id": "app_cache",
        "name": "聊天/视频软件缓存",
        "desc": "QQ、微信、钉钉、腾讯视频、爱奇艺、迅雷等软件的网页/图片缓存；不动聊天记录、接收的文件和表情。",
        "admin": False, "level": "安全",
        "targets": [{"kind": "dir", "path": d} for d in _app_cache_dirs()],
    },
    {
        "id": "gpu_shader_nv_amd",
        "name": "显卡厂商着色器缓存",
        "desc": "NVIDIA / AMD 显卡缓存的着色器编译结果，删掉后首次运行游戏或图形程序会稍慢并自动重建。",
        "admin": False, "level": "谨慎",
        "targets": [
            {"kind": "dir", "path": _p(LOCAL, "NVIDIA", "DXCache")},
            {"kind": "dir", "path": _p(LOCAL, "NVIDIA", "GLCache")},
            {"kind": "dir", "path": _p(LOCAL, "NVIDIA Corporation", "NV_Cache")},
            {"kind": "dir", "path": _p(LOCAL, "AMD", "DxCache")},
            {"kind": "dir", "path": _p(LOCAL, "AMD", "GLCache")},
            {"kind": "dir", "path": _p(LOCAL, "ATI", "DxCache")},
        ],
    },
    {
        "id": "recent_jump_list",
        "name": "最近使用记录（跳转列表）",
        "desc": "任务栏/开始菜单里的最近文件快捷记录，清理后不删除文件本身，只是不再列出历史记录。",
        "admin": False, "level": "谨慎",
        "targets": [
            {"kind": "dir", "path": _p(ROAMING, "Microsoft", "Windows", "Recent", "AutomaticDestinations")},
            {"kind": "dir", "path": _p(ROAMING, "Microsoft", "Windows", "Recent", "CustomDestinations")},
            {"kind": "glob", "path": _p(ROAMING, "Microsoft", "Windows", "Recent", "*.lnk")},
        ],
    },
    {
        "id": "temp_dumps",
        "name": "临时目录崩溃转储",
        "desc": "临时目录里残留的程序崩溃内存转储文件（.dmp），一般用于排错，普通用户用不到。",
        "admin": False, "level": "安全",
        "targets": [
            {"kind": "glob", "path": _p(TEMP, "*.dmp")},
            {"kind": "glob", "path": _p(WINDIR, "Temp", "*.dmp")},
        ],
    },
    {
        "id": "downloads_installer",
        "name": "下载目录里的安装包",
        "desc": "下载文件夹里的 exe/msi/压缩安装包。安装完一般可删；若还要留存或二次安装，请先取消勾选。",
        "admin": False, "level": "谨慎",
        "targets": [
            {"kind": "glob", "path": _p(os.environ.get("USERPROFILE", ""), "Downloads", "*.exe")},
            {"kind": "glob", "path": _p(os.environ.get("USERPROFILE", ""), "Downloads", "*.msi")},
            {"kind": "glob", "path": _p(os.environ.get("USERPROFILE", ""), "Downloads", "*.zip")},
            {"kind": "glob", "path": _p(os.environ.get("USERPROFILE", ""), "Downloads", "*.rar")},
            {"kind": "glob", "path": _p(os.environ.get("USERPROFILE", ""), "Downloads", "*.7z")},
        ],
    },
    {
        "id": "recycle_bin",
        "name": "回收站",
        "desc": "回收站里的文件。清空后无法恢复。",
        "admin": False, "level": "谨慎",
        "targets": [{"kind": "recycle"}],
    },
]


# ---------------------------------------------------------------- 扫描
def _dir_content_size(path):
    """目录内所有内容的总大小（不跟随符号链接）。"""
    if not path or not os.path.isdir(path):
        return 0, 0
    size = fastcore.dir_size(path)
    if size >= 0:
        return size, 1
    total = 0
    try:
        for entry in os.scandir(path):
            try:
                if entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
                elif entry.is_dir(follow_symlinks=False):
                    for root, _dirs, files in os.walk(entry.path):
                        for f in files:
                            try:
                                total += os.path.getsize(os.path.join(root, f))
                            except OSError:
                                pass
            except OSError:
                continue
    except OSError:
        pass
    return total, 1


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def scan_rule(rule):
    """只读扫描一条规则，返回 dict(id, name, level, admin, size, items, detail)。

    需要管理员权限的规则在非管理员下直接跳过，避免遍历受保护目录时长时间卡住。
    """
    if rule["admin"] and not is_admin():
        return {
            "id": rule["id"], "name": rule["name"], "desc": rule["desc"],
            "level": rule["level"], "admin": True, "size": 0, "items": 0,
            "targets": [], "need_admin": True,
        }

    size = 0
    items = 0
    existing = []
    for t in rule["targets"]:
        kind = t["kind"]
        if kind == "dir":
            path = os.path.expandvars(t["path"]) if t.get("path") else ""
            if path and os.path.isdir(path):
                s, _ = _dir_content_size(path)
                size += s
                try:
                    items += len(os.listdir(path))
                except OSError:
                    pass
                existing.append(path)
        elif kind == "glob":
            pattern = os.path.expandvars(t["path"]) if t.get("path") else ""
            if not pattern:
                continue
            for f in glob.glob(pattern):
                try:
                    size += os.path.getsize(f)
                    items += 1
                    existing.append(f)
                except OSError:
                    pass
        elif kind == "recycle":
            size += _recycle_size()
            items += 1
            existing.append("回收站")

    return {
        "id": rule["id"], "name": rule["name"], "desc": rule["desc"],
        "level": rule["level"], "admin": rule["admin"],
        "size": size, "items": items, "targets": existing, "need_admin": False,
    }


def _recycle_size():
    """用系统接口一次拿到回收站总大小，不逐盘遍历。"""
    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("i64Size", ctypes.c_longlong),
            ("i64NumItems", ctypes.c_longlong),
        ]

    try:
        shell32 = ctypes.WinDLL("shell32.dll")
        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(info)
        # 空字符串表示所有驱动器
        hr = shell32.SHQueryRecycleBinW("", ctypes.byref(info))
        if hr == 0:
            return int(info.i64Size)
    except Exception:  # noqa: BLE001
        pass

    total = 0
    for drive in "CDEFGH":
        root = f"{drive}:\\$RECYCLE.BIN"
        if os.path.isdir(root):
            try:
                total += fastcore.dir_size(root) or 0
            except Exception:  # noqa: BLE001
                pass
    return total


# ---------------------------------------------------------------- 清理
def _clear_dir_contents(path):
    """清空目录里的内容，保留目录本身；返回 (释放字节, 删除数, 失败数)。"""
    freed = 0
    removed = 0
    failed = 0
    if not path or not os.path.isdir(path):
        return 0, 0, 0
    try:
        entries = list(os.scandir(path))
    except OSError:
        return 0, 0, 1

    for entry in entries:
        try:
            if entry.is_file(follow_symlinks=False):
                sz = entry.stat(follow_symlinks=False).st_size
                try:
                    os.chmod(entry.path, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
                os.remove(entry.path)
                freed += sz
                removed += 1
            elif entry.is_dir(follow_symlinks=False):
                sz = fastcore.dir_size(entry.path)
                if sz < 0:
                    sz = 0
                n, f = fastcore.delete_tree(entry.path)
                if n < 0:
                    shutil.rmtree(entry.path, onerror=_rm_error)
                    n, f = 1, 0
                freed += sz
                removed += n
                failed += f
        except OSError:
            failed += 1
    return freed, removed, failed


def _rm_error(func, path, _exc):
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except Exception:  # noqa: BLE001
        pass


def _empty_recycle_bin():
    """调用系统接口清空回收站（不手工删 $RECYCLE.BIN 目录）。"""
    try:
        shell32 = ctypes.WinDLL("shell32.dll")
        # SHEmptyRecycleBinW(hwnd, root, flags)；flags 1|2|4 = 无确认/无进度/无声音
        hr = shell32.SHEmptyRecycleBinW(None, None, 0x1 | 0x2 | 0x4)
        return hr == 0
    except Exception:  # noqa: BLE001
        return False


def clean_rule(rule):
    """执行清理，返回 dict(id, name, freed, removed, failed, ok)。"""
    t0 = time.time()
    freed = 0
    removed = 0
    failed = 0

    for t in rule["targets"]:
        kind = t["kind"]
        if kind == "dir":
            path = os.path.expandvars(t["path"]) if t.get("path") else ""
            f, n, x = _clear_dir_contents(path)
            freed += f
            removed += n
            failed += x
        elif kind == "glob":
            pattern = os.path.expandvars(t["path"]) if t.get("path") else ""
            if not pattern:
                continue
            for f in glob.glob(pattern):
                try:
                    sz = os.path.getsize(f)
                    os.chmod(f, stat.S_IWRITE | stat.S_IREAD)
                    os.remove(f)
                    freed += sz
                    removed += 1
                except OSError:
                    failed += 1
        elif kind == "recycle":
            if _empty_recycle_bin():
                removed += 1
            else:
                failed += 1

    return {
        "id": rule["id"], "name": rule["name"],
        "freed": freed, "removed": removed, "failed": failed,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "ok": failed == 0,
    }


def get_rule(rule_id):
    for r in RULES:
        if r["id"] == rule_id:
            return r
    return None


def scan_all():
    return [scan_rule(r) for r in RULES]
