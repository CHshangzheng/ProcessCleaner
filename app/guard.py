# -*- coding: utf-8 -*-
"""guard.py — 用户黑白名单、游戏识别、一键关停候选筛选。

名单和开关存在 %APPDATA%\\ProcessCleaner\\prefs.json：
    blacklist / whitelist : [{'kind': 'exe'|'dir', 'value': '...'}]
    auto_guard            : 黑名单持续守护，默认开
    protect_games         : 保护游戏，默认开

判定口径（保守优先）：
    系统关键进程、系统目录、安全软件/反作弊、输入法、本工具自己 —— 永远不动；
    白名单、游戏（开关开启时）—— 不动；
    黑名单 —— 优先级最高，见到就结束，持续守护。
"""

import json
import os
import subprocess

from . import config

PREFS_DIR = os.path.join(os.environ.get('APPDATA', ''), 'ProcessCleaner')
PREFS_FILE = os.path.join(PREFS_DIR, 'prefs.json')

# 游戏路径特征（小写、反斜杠）
GAME_PATH_HINTS = (
    '\\steamapps\\common\\', '\\steam\\steamapps\\', '\\epic games\\',
    '\\wegame\\', '\\battle.net\\', '\\gog galaxy\\', '\\ubisoft\\',
    '\\origin games\\', '\\ea games\\', '\\ea play\\', '\\.minecraft\\',
    '\\minecraft', '\\riot games\\', '\\tencent games\\', '\\net ease\\',
    '\\网易游戏\\', '\\腾讯游戏\\', '\\游戏\\',
)

# 游戏进程名特征
GAME_NAME_HINTS = (
    'minecraft', 'javaw', 'steam', 'steamwebhelper', 'wegame',
    'epicgameslauncher', 'battle.net', 'genshinimpact', 'yuanshen',
    'starrail', 'leagueclient', 'league of legends', 'valorant',
    'cs2', 'dota2', 'dnf', 'crossfire',
)


# ---------------------------------------------------------------- 存取

def load_prefs():
    try:
        with open(PREFS_FILE, 'r', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_prefs(data):
    try:
        os.makedirs(PREFS_DIR, exist_ok=True)
        with open(PREFS_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


def get_entries(key):
    v = load_prefs().get(key)
    return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []


def set_entries(key, entries):
    d = load_prefs()
    d[key] = entries
    save_prefs(d)


def get_flag(key, default=False):
    v = load_prefs().get(key)
    return default if v is None else bool(v)


def set_flag(key, value):
    d = load_prefs()
    d[key] = bool(value)
    save_prefs(d)


# ---------------------------------------------------------------- 路径 / 快捷方式

def _norm(p):
    return os.path.normcase(os.path.normpath(p or '')).replace('/', '\\')


def resolve_lnk(lnk_path):
    """解析 .lnk 指向的目标路径；失败返回 None。用系统自带 PowerShell，避免额外依赖。"""
    try:
        cmd = ("(New-Object -ComObject WScript.Shell).CreateShortcut('%s').TargetPath"
               % lnk_path.replace("'", "''"))
        r = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd],
            capture_output=True, text=True, timeout=12,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = (r.stdout or '').strip()
        if out and os.path.exists(out):
            return out
    except Exception:
        pass
    return None


def entry_from_path(path):
    """把拖进来的路径转成名单条目：exe → 进程名；目录 → 目录前缀；快捷方式先解析目标。"""
    if not path:
        return None
    p = str(path).strip().strip('"')
    if not p:
        return None
    if os.path.isdir(p):
        return {'kind': 'dir', 'value': _norm(p)}
    ext = os.path.splitext(p)[1].lower()
    if ext == '.exe':
        return {'kind': 'exe', 'value': os.path.splitext(os.path.basename(p))[0].lower()}
    if ext == '.lnk':
        target = resolve_lnk(p)
        if target:
            return entry_from_path(target)
    return None


def entry_label(entry):
    if not isinstance(entry, dict):
        return ''
    kind = entry.get('kind')
    value = entry.get('value') or ''
    return ('目录 · ' if kind == 'dir' else '程序 · ') + value


# ---------------------------------------------------------------- 匹配

def matches_entries(name, exe, entries):
    if not entries:
        return False
    n = (name or '').lower()
    stem = os.path.splitext(n)[0]
    e = _norm(exe)
    for it in entries:
        kind = it.get('kind')
        v = (it.get('value') or '').lower()
        if not v:
            continue
        if kind == 'exe':
            if stem == v or n == v or n == v + '.exe':
                return True
        elif kind == 'dir':
            if e and e.startswith(v):
                return True
    return False


def is_system_or_security(name, exe, category=''):
    n = (name or '').lower()
    stem = os.path.splitext(n)[0]
    if stem in config.SYSTEM_EXACT_STEMS:
        return True
    low = (exe or '').lower().replace('/', '\\')
    for pref in config.PROTECTED_PATH_PREFIXES:
        p = pref.replace('/', '\\').lower().rstrip('\\')
        if p and low.startswith(p):
            return True
    for s in config.SECURITY_ANTICHEAT_SUBSTR:
        if s in stem or (low and s in low):
            return True
    if category in (config.CATEGORY_SYSTEM, config.CATEGORY_SECURITY,
                    config.CATEGORY_ANTICHEAT, config.CATEGORY_IME):
        return True
    return False


def is_game(name, exe):
    n = (name or '').lower()
    stem = os.path.splitext(n)[0]
    if stem in GAME_NAME_HINTS:
        return True
    low = (exe or '').lower().replace('/', '\\')
    for hint in GAME_PATH_HINTS:
        if hint in low:
            return True
    return False


# 宿主与运行环境：这些进程一旦被关，桌面/助手/脚本环境会当场断掉，一律跳过
HOST_PROTECT_STEMS = (
    'doubao', 'doubaoai', 'aha_doctor', 'deepseek harness', 'deepseek_harness',
    'deepseek', 'node', 'python', 'pythonw', 'crashpad_handler',
    'msedgewebview2', 'windowsterminal', 'conhost', 'cmd', 'powershell',
    'pwsh', 'wscript', 'cscript', 'taskmgr',
)


def is_self(name, exe):
    """是不是本工具自己、或它赖以运行的宿主环境（豆包/脚本运行时等）。"""
    try:
        import sys
        own = os.path.splitext(os.path.basename(sys.executable))[0].lower()
    except Exception:
        own = 'processcleaner'
    stem = os.path.splitext((name or '').lower())[0]
    if stem in (own, 'processcleaner'):
        return True
    if stem in HOST_PROTECT_STEMS:
        return True
    low = (exe or '').lower()
    if 'processcleaner' in low:
        return True
    for hint in ('\\doubao\\', '\\deepseek harness\\', '\\sandbox_runtime\\'):
        if hint in low:
            return True
    return False


# 首次运行时预置进白名单：AI 助手/客户端 + 本工具依赖的运行环境
DEFAULT_WHITELIST_NAMES = (
    'doubao', 'aha_doctor', 'deepseek', 'deepseek harness', 'chatgpt',
    'claude', 'copilot', 'cursor', 'windsurf', 'ollama', 'ollama app',
    'lm studio', 'lmstudio', 'cherrystudio', 'chatbox', 'kimi', 'moonshot',
    'qwen', 'qianwen', 'tongyi', 'chatglm', 'yiyan', 'ernie',
    'node', 'python', 'pythonw', 'processcleaner',
)


def ensure_default_whitelist():
    """第一次运行时灌入默认白名单；之后用户删掉的条目不会再被加回来。"""
    d = load_prefs()
    if d.get('defaults_seeded'):
        return False
    wl = d.get('whitelist')
    if not isinstance(wl, list):
        wl = []
    for name in DEFAULT_WHITELIST_NAMES:
        e = {'kind': 'exe', 'value': name}
        if e not in wl:
            wl.append(e)
    d['whitelist'] = wl
    d['defaults_seeded'] = True
    return save_prefs(d)


def is_blocked_entry(entry):
    """系统程序、安全软件、本工具运行环境：不允许加入黑名单。返回 (blocked, reason)。"""
    if not isinstance(entry, dict):
        return True, '无效条目'
    kind = entry.get('kind')
    v = (entry.get('value') or '').lower()
    if not v:
        return True, '无效条目'
    if kind == 'dir':
        n = v.replace('/', '\\')
        if n.startswith('c:\\windows') or n.startswith('c:\\program files\\windowsapps'):
            return True, '系统目录'
        return False, ''
    if kind == 'exe':
        if v in HOST_PROTECT_STEMS or v in ('processcleaner',):
            return True, '本工具或运行环境'
        if v in config.SYSTEM_EXACT_STEMS:
            return True, '系统关键进程'
        for s in config.SECURITY_ANTICHEAT_SUBSTR:
            if s in v:
                return True, '安全软件/反作弊'
        return False, ''
    return False, ''


# ---------------------------------------------------------------- 一键筛选

# 多进程宿主：它们开窗口时，后台子进程也要保护（杀子进程会搞崩正在用的界面）
MULTIPROC_HOST_STEMS = (
    'msedge', 'chrome', 'firefox', 'brave', 'opera', 'vivaldi',
    'wechat', 'weixin', 'qq', 'tim', 'wxwork', 'dingtalk',
    'doubao', 'code', 'msedgewebview2', 'spotify', 'discord',
)


def _has_windowed_ancestor(pid, windowed_pids, max_depth=3):
    """沿父进程链向上找，看是不是某个有窗口程序的子进程。"""
    if not windowed_pids:
        return False
    try:
        import psutil
        cur = pid
        for _ in range(max_depth):
            try:
                ppid = psutil.Process(cur).ppid()
            except Exception:
                return False
            if ppid in windowed_pids:
                return True
            if ppid <= 4:
                return False
            cur = ppid
    except Exception:
        return False
    return False


def onekey_candidates(infos, my_pid):
    """从进程列表里挑出「可以一键关掉」的后台进程。

    跳过：自己、受保护/信息受限、有窗口（正在用）、系统与安全、白名单、游戏。
    """
    wl = get_entries('whitelist')
    protect_games = get_flag('protect_games', True)

    # 有窗口的进程 = 用户正在用，它自己不动；
    # 浏览器/微信这类多进程宿主，它们的后台子进程也保护，避免杀崩正在用的界面
    windowed_pids = set()
    for info in infos:
        try:
            if not getattr(info, 'has_window', False):
                continue
            stem = os.path.splitext((info.name or '').lower())[0]
            if stem in MULTIPROC_HOST_STEMS:
                windowed_pids.add(info.pid)
        except Exception:
            continue

    out = []
    for info in infos:
        try:
            if info.pid == my_pid:
                continue
            if getattr(info, 'protected', False) or getattr(info, 'restricted', False):
                continue
            if getattr(info, 'has_window', False):
                continue
            if _has_windowed_ancestor(info.pid, windowed_pids):
                continue
            if is_self(info.name, getattr(info, 'exe', '')):
                continue
            if is_system_or_security(info.name, getattr(info, 'exe', ''),
                                     getattr(info, 'category', '')):
                continue
            if matches_entries(info.name, getattr(info, 'exe', ''), wl):
                continue
            if protect_games and is_game(info.name, getattr(info, 'exe', '')):
                continue
            out.append(info)
        except Exception:
            continue
    return out


def blacklist_targets(my_pid):
    """扫描当前进程，返回黑名单命中的 [(pid, name, exe)]。"""
    import psutil
    bl = get_entries('blacklist')
    if not bl:
        return []
    out = []
    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            pid = proc.info.get('pid')
            if pid == my_pid:
                continue
            name = proc.info.get('name') or ''
            exe = proc.info.get('exe') or ''
            if is_self(name, exe) or is_system_or_security(name, exe):
                continue
            if matches_entries(name, exe, bl):
                out.append((pid, name, exe))
        except Exception:
            continue
    return out


def soft_kill(pid):
    """快速结束一个进程：先请求退出，0.4 秒不退再强杀。返回是否成功。"""
    try:
        import psutil
        p = psutil.Process(pid)
        p.terminate()
        try:
            p.wait(timeout=0.4)
        except Exception:
            try:
                p.kill()
                p.wait(timeout=0.6)
            except Exception:
                return False
        return True
    except Exception:
        return False


class SimpleProc(object):
    """给 terminator 用的轻量进程信息壳（黑名单等场景没有 collector 对象时用）。"""

    __slots__ = ('pid', 'name', 'exe', 'cmdline', 'username',
                 'protected', 'protect_reason')

    def __init__(self, pid, name, exe=''):
        self.pid = pid
        self.name = name
        self.exe = exe
        self.cmdline = []
        self.username = ''
        self.protected = False
        self.protect_reason = ''

