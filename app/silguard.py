# -*- coding: utf-8 -*-
"""silguard.py — 流氓软件「静默下载」实时看护（用户态、公开接口）。

要解决的问题：
    360 / 2345 / 鲁大师 / 驱动精灵这类捆绑家族，会趁用户不注意在后台
    悄悄下载安装包（“静默下载”＝不咨询用户就自动下载）。本模块每秒
    查看这些家族进程正打开的文件，发现“可执行/安装包类”文件在被持续
    写入时，先**挂起下载进程（等效暂停）**，再由界面弹醒目问询：
    「某家族正在静默下载文件，是否允许？」——下载很快，必须先暂停住再问，
    不能等下完才拦。

处置口径（用户确认）：
    - 允许 → 恢复进程，它继续下载这个文件（仅放行本次，同文件不再提醒；
      该家族下次再偷偷下载仍会提醒）。
    - 不允许 → 结束该进程 + 删除已下载的文件；当场删不掉登记重启后删除。
    - 极小文件可能在首次采样前就已下完：挂起时文件虽已完整，“不允许”
      照样把它删掉，不会漏。

边界与保护（和整个工程一致）：
    - 用户态无法掐断网络流；NtSuspendProcess 挂起进程是公开、等效的
      “暂停”手段（Process Explorer 同款做法），不挂钩、不注入、不改网络栈。
    - 只观察黑名单家族进程；命中白名单的进程完全不看护。正规安全软件
      不在黑名单。
    - 检测本身只读（进程 + 打开文件 + 大小）；挂起/终止/删除都只发生在
      确认的下载事件上，终止失败会先恢复进程，绝不留“冻死”的僵尸。

名单与防护巡检共用同一份 防护名单.json（见 watchlist）：
    白名单优先，命中完全不看护；内置家族可在名单管理里逐项停用；
    自定义黑/白名单词项两边同时生效。
"""

import ctypes
import os

import psutil

from . import config, watchlist

# 轮询间隔（秒）与增长阈值（字节）：两次采样同一文件增长超过阈值才算“正在下载”。
POLL_INTERVAL_SEC = 1.0
GROWTH_THRESHOLD = 64 * 1024

# 只有“会被拿来安装/解压”的目标才提醒，普通日志/缓存写入不打扰。
DOWNLOAD_TARGET_EXTS = (
    ".exe", ".msi", ".msp", ".appx", ".zip", ".rar", ".7z", ".cab", ".iso",
)

# 内置家族黑名单：id 与 watchlist.BUILTIN_BLACKLIST 对齐，terms 为小写子串，
# 在进程名和路径上同时比对。
SILENT_FAMILIES = [
    {"id": "360", "label": "360",
     "terms": ["softmgr", "softmanager", "qhupdatesrv", "360apsafe",
               "360downloads", "soft.360", "baoku.360", "360se", "360chrome",
               "360zip", "360huabao", "360pic", "360browser"]},
    {"id": "2345", "label": "2345安全卫士",
     "terms": ["2345", "2345start", "2345browser", "2345explorer"]},
    {"id": "ludashi", "label": "鲁大师",
     "terms": ["ludashi", "masterlu", "鲁大师"]},
    {"id": "drivergenius", "label": "驱动精灵",
     "terms": ["drivergenius", "driverlife", "160driver", "驱动精灵", "驱动人生",
               "dgservice", "drivergem", "driver-soft"]},
    {"id": "xunlei", "label": "迅雷后台",
     "terms": ["xunlei", "thunderplatform", "xlservice", "xllive", "thunder"]},
    {"id": "iqiyi", "label": "爱奇艺后台", "terms": ["iqiyi", "qisvcs", "爱奇艺"]},
    {"id": "zip_bundler", "label": "推广压缩软件",
     "terms": ["haozip", "kuaizip", "好压", "快压"]},
    {"id": "game_box", "label": "游戏盒子/模拟器",
     "terms": ["4399", "7k7k", "gamebox", "手游助手", "gameassistant"]},
    {"id": "wallpaper_promo", "label": "壁纸/屏保推广",
     "terms": ["huabao", "wallpaper", "壁纸", "屏保"]},
    {"id": "media_back", "label": "视频/音乐后台",
     "terms": ["youku", "kugou", "qqmusic", "tencentvideo", "qqlive", "kugoumusic"]},
    {"id": "bundler", "label": "捆绑/静默下载器",
     "terms": ["bundle", "bundler", "捆绑安装", "静默安装", "一键安装",
               "高速下载器", "捆绑器", "推广下载"]},
]

# 明显不该管的进程（即便名字碰巧命中也不看）：自身与系统。
_SKIP_SUBSTR = ("processcleaner", "后台进程清理")


def family_display(term):
    """词项对应的内置家族展示名（自定义词项原样返回）。"""
    for fam in SILENT_FAMILIES:
        if term in fam["terms"]:
            return fam["label"]
    return term


def _is_download_target(path):
    ext = os.path.splitext(path or "")[1].lower()
    return ext in DOWNLOAD_TARGET_EXTS


# ---------------- 进程挂起/恢复（等效暂停） ----------------
_PROCESS_SUSPEND_RESUME = 0x0800
_ntdll = None
_k32 = None


def _apis():
    global _ntdll, _k32
    if _ntdll is None:
        _k32 = ctypes.windll.kernel32
        _ntdll = ctypes.WinDLL("ntdll.dll")
        _ntdll.NtSuspendProcess.argtypes = [ctypes.c_void_p]
        _ntdll.NtSuspendProcess.restype = ctypes.c_long
        _ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        _ntdll.NtResumeProcess.restype = ctypes.c_long
        _k32.OpenProcess.restype = ctypes.c_void_p
        _k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    return _ntdll, _k32


def _suspend_resume(pid, suspend):
    """挂起/恢复进程主线程集合（公开 ntdll 接口）。返回 (ok, 说明)。"""
    try:
        ntd, k32 = _apis()
        handle = k32.OpenProcess(_PROCESS_SUSPEND_RESUME, False, int(pid))
        if not handle:
            return False, "无法打开进程（可能已退出或权限不足）"
        try:
            fn = ntd.NtSuspendProcess if suspend else ntd.NtResumeProcess
            status = fn(handle)
            if status == 0:
                return True, ""
            return False, f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"
        finally:
            k32.CloseHandle(handle)
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def suspend_process(pid):
    return _suspend_resume(pid, True)


def resume_process(pid):
    return _suspend_resume(pid, False)


# ---------------- 看护主体 ----------------
class SilDownloadWatcher:
    """每秒采样黑名单家族进程打开的文件，识别“安装包正在被写入”。

    确认事件时立即挂起该进程（等效暂停下载），再交给界面弹窗。
    用户「允许」→ allow_download 恢复进程；「不允许」→ deny_download
    结束进程并删除文件。白/黑名单改动后调 reload() 即刻生效。
    """

    def __init__(self):
        # (pid, 路径) -> 上次采样大小
        self._last = {}
        # 已提醒（已挂起、等用户决定）的 (pid, 路径)
        self._prompted = set()
        # 用户放行过的路径（本次会话内不再提醒）
        self._allowed = set()
        self._black = ()
        self._white = ()
        self._disabled = set()
        self.reload()

    def reload(self):
        """从共用防护名单读取白/黑名单与停用的内置家族。"""
        wl = watchlist.load()
        self._white = tuple(
            [i.get("name", "") for i in wl.get("whitelist", [])]
            + [i.get("path", "") for i in wl.get("whitelist", [])]
        )
        self._black = tuple(
            wl.get("blacklist", {}).get("name", [])
            + wl.get("blacklist", {}).get("path", [])
        )
        self._disabled = set(wl.get("builtin_disabled", []))

    def _match(self, exe_name, exe_path):
        """按映像名/路径匹配看护家族，返回展示名或 None。

        优先级：自身/系统跳过 > 白名单（完全不看护） > 启用中的内置家族
        > 自定义黑名单。
        """
        hay = f"{(exe_name or '').lower()} {(exe_path or '').lower()}"
        if any(s in hay for s in _SKIP_SUBSTR):
            return None
        for t in self._white:
            t = (t or "").lower().strip()
            if t and t in hay:
                return None
        for fam in SILENT_FAMILIES:
            if fam["id"] in self._disabled:
                continue
            for t in fam["terms"]:
                if t in hay:
                    return fam["label"]
        for t in self._black:
            t = (t or "").lower().strip()
            if t and t in hay:
                return t
        return None

    def allow_once(self, path):
        self._allowed.add(config.normalize_path(path))

    def forget(self, path):
        """事件处理完（删除/放行）后清理跟踪状态。"""
        norm = config.normalize_path(path)
        self._allowed.discard(norm)
        self._prompted = {k for k in self._prompted
                          if config.normalize_path(k[1]) != norm}
        self._last = {k: v for k, v in self._last.items()
                      if config.normalize_path(k[1]) != norm}

    def poll(self):
        """扫描一轮，返回新事件 list[dict(pid,family,proc_name,path,size,suspended)]。"""
        events = []
        now_keys = set()
        try:
            procs = list(psutil.process_iter(["pid", "name", "exe"]))
        except Exception:  # noqa: BLE001
            return events

        for p in procs:
            try:
                name = p.info.get("name") or ""
                exe = p.info.get("exe") or ""
            except Exception:  # noqa: BLE001
                continue
            family = self._match(name, exe)
            if not family:
                continue
            pid = p.pid
            try:
                files = p.open_files()
            except (psutil.AccessDenied, psutil.NoSuchProcess,
                    psutil.ZombieProcess, OSError):
                continue

            for of in files:
                path = of.path or ""
                if not _is_download_target(path):
                    continue
                norm = config.normalize_path(path)
                if norm in self._allowed:
                    continue
                try:
                    size = os.stat(path).st_size
                except OSError:
                    continue
                key = (pid, path)
                now_keys.add(key)
                prev = self._last.get(key)
                if prev is None:
                    self._last[key] = size
                    continue
                delta = size - prev
                self._last[key] = size
                if delta < GROWTH_THRESHOLD:
                    continue
                if key in self._prompted:
                    continue  # 已提醒（进程已挂起），等用户决定
                # 确认事件：先挂起进程（暂停下载），再交界面弹窗。
                ok_susp, susp_note = suspend_process(pid)
                self._prompted.add(key)
                events.append({
                    "pid": pid, "family": family, "proc_name": name,
                    "path": path, "delta": delta, "size": size,
                    "suspended": ok_susp, "suspend_note": susp_note,
                })

        # 清掉本轮没再出现的旧句柄记录，避免字典无限增长。
        self._last = {k: v for k, v in self._last.items() if k in now_keys}
        self._prompted = {k for k in self._prompted if k in now_keys}
        return events


def allow_download(event):
    """用户点「允许」：恢复被挂起的进程，让它继续下载这个文件。"""
    notes = []
    if event.get("suspended"):
        ok, err = resume_process(event.get("pid"))
        if ok:
            notes.append("已恢复下载进程，这个文件它会继续下完（同文件不再提醒）。")
        else:
            notes.append(f"恢复进程失败：{err}")
    else:
        notes.append("进程未被挂起（挂起失败或已退出），本次下载直接放行。")
    return notes


def deny_download(event, self_pid):
    """用户点「不允许」：结束下载进程 + 删除已下载的文件。

    终止对挂起中的进程同样有效；终止不成功会先把进程恢复，
    绝不留下“冻死”的半瘫程序。文件删不掉登记重启后删除。
    返回处置说明 list[str]。
    """
    from types import SimpleNamespace

    notes = []
    pid = event.get("pid")
    terminated = False
    if pid and pid != self_pid:
        try:
            from . import terminator

            info = SimpleNamespace(
                protected=False, protect_reason="", pid=pid,
                name=event.get("proc_name", ""), exe="", cmdline=[], username="",
            )
            r = terminator.terminate_one(info, self_pid)
            terminated = r["status"] in ("ended", "already_gone")
            notes.append(f"结束进程 {r['name']}({pid})：{r['reason']}")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"结束进程失败：{exc}")

    if event.get("suspended") and not terminated:
        # 没杀掉就恢复运行，不能让它一直冻着。
        ok, err = resume_process(pid)
        if ok:
            notes.append("进程未能结束，已恢复其运行（未删除成功时会保留现场）。")
        else:
            notes.append(f"进程未能结束且恢复失败：{err}")

    path = event.get("path") or ""
    if path:
        from . import droptarget

        try:
            failed = []
            if droptarget._remove_file(path, failed):
                notes.append("已删除下载的文件。")
            elif not os.path.exists(path):
                notes.append("文件已不存在。")
            else:
                scheduled, _fails = droptarget._schedule_reboot_delete([path])
                if scheduled:
                    notes.append("文件正被占用，当场删不掉，已登记为重启后删除。")
                else:
                    notes.append("文件删除失败：" + path)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"删除文件出错：{exc}")

    return notes
