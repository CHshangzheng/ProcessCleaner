# -*- coding: utf-8 -*-
"""watchlist.py — 防护巡检的白/黑名单（可编辑、持久化到 JSON）。

口径仿照 U 盘千问版实时防护，接到本工具的防护巡检上：
    - 白名单：信任过的程序/文件，巡检时不再标红/黄打扰，降为绿色背景参考；
    - 黑名单：手动标记（或内置默认捆绑家族）的项，命中强制标红，重点盯防；
    - 未命中名单的项，沿用 patrol 原有的红/黄/绿启发式判断。

匹配维度（均小写、路径归一后子串包含）：
    - name：映像名 / 文件名 / 自启项名称等名称文本；
    - path：程序或文件路径；
    - md5：仅文件类条目可带哈希，添加时算好存着，命中才比对，避免每轮全量哈希。

安全边界：名单只影响巡检的提示等级，不自动结束进程、不自动删文件；
是否处置仍由用户在界面勾选并二次确认。
"""

import hashlib
import json
import os
import time

from . import config, terminator

# 名单配置文件放在工具 exe（或源码根）目录，跟快照/日志同一处。
LIST_FILE = os.path.join(terminator.ROOT, "防护名单.json")

# ---------------------------------------------------------------------------
# 内置默认黑名单：常见捆绑/广告/下载器家族。界面可逐项取消勾选（停用），
# 停用记录写入 builtin_disabled；自定义项删除不影响这套内置表。
# terms 为小写子串，在名称和路径上同时比对。
# ---------------------------------------------------------------------------
BUILTIN_BLACKLIST = [
    {"id": "360", "label": "360 附属程序",
     "terms": ["360se", "360chrome", "360zip", "360huabao", "360pic",
               "360browser", "360看图", "360壁纸", "360压缩"]},
    {"id": "2345", "label": "2345 全家桶",
     "terms": ["2345explorer", "2345mp", "2345pic", "2345好压", "2345browser",
               "2345网址", "2345王牌", "2345start", "2345"]},
    {"id": "ludashi", "label": "鲁大师",
     "terms": ["ludashi", "masterlu", "鲁大师"]},
    {"id": "drivergenius", "label": "驱动精灵/人生",
     "terms": ["drivergenius", "driverlife", "160driver", "驱动精灵", "驱动人生"]},
    {"id": "xunlei", "label": "迅雷后台",
     "terms": ["xunlei", "thunderplatform", "xlservice", "xllive", "thunder"]},
    {"id": "iqiyi", "label": "爱奇艺后台",
     "terms": ["iqiyi", "qisvcs", "爱奇艺"]},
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

# 参与 MD5 比对的巡检类别（进程/服务/自启/任务没有落盘文件可哈希）。
_MD5_KINDS = ("文件", "快捷方式")

# 算哈希时最多读取的字节数，避免超大安装包把巡检拖住。
_MD5_LIMIT = 512 * 1024 * 1024


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _default_data():
    return {
        "whitelist": [],          # [{"name","path","md5","added"}]
        "blacklist": {"name": [], "path": []},
        "builtin_disabled": [],   # 被停用的内置黑名单 id
    }


def load():
    """读取名单；文件缺失/损坏时回退到默认空名单，不抛异常。"""
    data = _default_data()
    try:
        if os.path.isfile(LIST_FILE):
            with open(LIST_FILE, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                wl = raw.get("whitelist")
                if isinstance(wl, list):
                    data["whitelist"] = [
                        dict(item) for item in wl if isinstance(item, dict)
                    ]
                bl = raw.get("blacklist")
                if isinstance(bl, dict):
                    data["blacklist"]["name"] = [
                        str(x) for x in bl.get("name", []) if str(x).strip()
                    ]
                    data["blacklist"]["path"] = [
                        str(x) for x in bl.get("path", []) if str(x).strip()
                    ]
                dis = raw.get("builtin_disabled")
                if isinstance(dis, list):
                    data["builtin_disabled"] = [str(x) for x in dis]
    except (OSError, ValueError, TypeError):
        data = _default_data()
    return data


def save(data):
    """把名单写回 JSON（原子替换，避免写一半损坏）。"""
    tmp = LIST_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, LIST_FILE)


def md5_of_file(path):
    """计算文件 MD5，读不到或超限返回 None。"""
    if not path or not os.path.isfile(path):
        return None
    try:
        h = hashlib.md5()
        read = 0
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(64 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
                if read >= _MD5_LIMIT:
                    break
        return h.hexdigest()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# 匹配
# ---------------------------------------------------------------------------

def _finding_texts(f):
    """返回 (名称小写, 归一化路径)。"""
    name = (f.get("name") or "").lower()
    norm = config.normalize_path(f.get("path") or "")
    return name, norm


def _hit_term(text, norm, term):
    """名称或路径命中某个小写词项即算命中（空词项不算）。"""
    t = (term or "").lower().strip()
    if not t:
        return False
    return t in text or t in norm


def _match_whitelist(f, item):
    name, norm = _finding_texts(f)
    if item.get("name") and _hit_term(name, norm, item["name"]):
        return True
    if item.get("path") and _hit_term(name, norm, item["path"]):
        return True
    md5 = (item.get("md5") or "").lower()
    if md5 and f.get("kind") in _MD5_KINDS:
        if md5_of_file(f.get("path") or "") == md5:
            return True
    return False


def _builtin_enabled(data):
    """返回启用中的内置黑名单条目列表。"""
    disabled = set(data.get("builtin_disabled", []))
    return [b for b in BUILTIN_BLACKLIST if b["id"] not in disabled]


def _match_blacklist(f, data):
    name, norm = _finding_texts(f)
    for term in data["blacklist"]["name"]:
        if _hit_term(name, norm, term):
            return "名称命中自定义黑名单"
    for term in data["blacklist"]["path"]:
        if _hit_term(name, norm, term):
            return "路径命中自定义黑名单"
    for b in _builtin_enabled(data):
        for term in b["terms"]:
            if _hit_term(name, norm, term):
                return f"命中内置黑名单「{b['label']}」"
    return None


def apply(finding, data=None):
    """按名单原地调整单条巡检结论。

    优先级：白名单放行 > 黑名单标红 > 保持原结论。
    白名单命中只降为绿色背景参考，仍保留在列表里，方便追溯。
    """
    if data is None:
        data = load()
    name, norm = _finding_texts(finding)

    for item in data.get("whitelist", []):
        if _match_whitelist(finding, item):
            finding["level"] = "green"
            finding["trusted"] = True
            finding["reason"] = "白名单信任，不再提醒。" + (finding.get("reason") or "")
            return finding

    hit = _match_blacklist(finding, data)
    if hit:
        finding["level"] = "red"
        finding["blacklisted"] = True
        finding["reason"] = f"{hit}，重点盯防。" + (finding.get("reason") or "")
    return finding


def apply_all(findings, data=None):
    """对整批巡检结论统一过一遍名单。"""
    if data is None:
        data = load()
    for f in findings:
        apply(f, data)
    return findings


# ---------------------------------------------------------------------------
# 增删改（供界面调用）
# ---------------------------------------------------------------------------

def add_whitelist(data, name="", path="", md5=""):
    """加入白名单；名称/路径/MD5 任一非空即可，按三元组去重。"""
    name = (name or "").lower().strip()
    path_norm = config.normalize_path(path or "")
    md5 = (md5 or "").lower().strip()
    if not (name or path_norm or md5):
        return False
    for item in data["whitelist"]:
        if (item.get("name", "").lower() == name
                and config.normalize_path(item.get("path", "")) == path_norm
                and (item.get("md5", "").lower() == md5)):
            return False
    data["whitelist"].append({
        "name": name, "path": path_norm, "md5": md5, "added": _now(),
    })
    return True


def remove_whitelist(data, index):
    if 0 <= index < len(data["whitelist"]):
        data["whitelist"].pop(index)
        return True
    return False


def add_blacklist_term(data, kind, term):
    """kind: 'name' 或 'path'；自定义词项去重。"""
    if kind not in ("name", "path"):
        return False
    t = (term or "").lower().strip()
    if not t:
        return False
    bucket = data["blacklist"][kind]
    if t in bucket:
        return False
    bucket.append(t)
    return True


def remove_blacklist_term(data, kind, index):
    if kind not in ("name", "path"):
        return False
    bucket = data["blacklist"][kind]
    if 0 <= index < len(bucket):
        bucket.pop(index)
        return True
    return False


def set_builtin_enabled(data, builtin_id, enabled):
    """启用/停用某个内置黑名单项。"""
    disabled = data.setdefault("builtin_disabled", [])
    if enabled:
        if builtin_id in disabled:
            disabled.remove(builtin_id)
    else:
        if builtin_id not in disabled:
            disabled.append(builtin_id)


def builtin_entries(data):
    """界面展示用：[(id, label, enabled, terms)]，按内置表顺序。"""
    disabled = set(data.get("builtin_disabled", []))
    return [
        (b["id"], b["label"], b["id"] not in disabled, b["terms"])
        for b in BUILTIN_BLACKLIST
    ]
