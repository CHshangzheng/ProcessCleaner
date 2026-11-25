# -*- coding: utf-8 -*-
"""risk.py — 进程保护判定与风险标签。

只做保守的启发式判定：
    - 保护判定命中任一条件即不可结束，并给出原因；
    - 面向不懂电脑的用户，额外输出一句白话结论 verdict 和说明 advice：
        可考虑关 / 先核对 / 正常后台 / 别关；
    - 标签不等于“病毒”，是否处置由用户勾选确认。
"""

import os

from . import config

# 白话结论（面向新手）。
VERDICT_CLOSE = "可考虑关"
VERDICT_CHECK = "先核对"
VERDICT_NORMAL = "正常后台"
VERDICT_KEEP = "别关"

# 结论排序：越靠前越值得先看。
VERDICT_ORDER = {
    VERDICT_CLOSE: 0,
    VERDICT_CHECK: 1,
    VERDICT_NORMAL: 2,
    VERDICT_KEEP: 3,
}


def stem_of(name):
    """取映像名小写 stem（去扩展名）。"""
    if not name:
        return ""
    return os.path.splitext(os.path.basename(name))[0].lower()


def family_tag(name):
    """命中捆绑/广告家族返回家族名，否则 None。"""
    low = (name or "").lower()
    if not low:
        return None
    for fam in config.JUNK_FAMILIES:
        for pre in fam.get("prefixes", []):
            if low.startswith(pre.lower()):
                return fam["name"]
        for sub in fam.get("contains", []):
            if sub.lower() in low:
                return fam["name"]
    return None


def is_protected(name, path, pid, self_pid):
    """返回 (protected: bool, reason: str)。

    保护条件按优先级：自身 > 系统关键进程 > 系统目录 > 安全软件/反作弊。
    """
    if pid is not None and pid == self_pid:
        return True, "本工具自身"

    stem = stem_of(name)
    if stem in config.SYSTEM_EXACT_STEMS:
        return True, "系统关键进程"

    if stem in config.self_process_markers():
        return True, "本工具自身"

    norm = config.normalize_path(path)
    for prefix in config.PROTECTED_PATH_PREFIXES:
        if norm.startswith(config.normalize_path(prefix)):
            return True, "系统目录进程"

    low_name = (name or "").lower()
    for sub in config.SECURITY_ANTICHEAT_SUBSTR:
        if sub in low_name:
            return True, "安全软件/反作弊"

    # 安全软件安装目录（按路径命中）。
    for sub in config.SECURITY_PATH_KEYWORDS:
        if sub in norm:
            return True, "安全软件目录"

    # 输入法进程。
    for sub in config.IME_NAME_SUBSTR:
        if sub in low_name:
            return True, "输入法"
    for sub in config.IME_PATH_KEYWORDS:
        if sub in norm:
            return True, "输入法"

    return False, ""


_PROTECT_ADVICE = {
    "本工具自身": "这是清理器自己，不能关。",
    "系统关键进程": "Windows 系统进程，关了可能蓝屏、掉线或无法开机，别动。",
    "系统目录进程": "系统目录里的程序，别动。",
    "安全软件/反作弊": "安全防护或游戏反作弊程序，关了会失去保护或导致封号。",
    "安全软件目录": "安全软件目录下的程序，别动。",
    "输入法": "输入法程序，关了可能打不了字。",
}


# 反作弊特征子串（用于在“安全软件/反作弊”里再细分出反作弊）。
_ANTICHEAT_HINTS = (
    "beservice", "bedaisy", "battleye", "easyanticheat", "eac",
    "ace-base", "ace-game", "aceservice", "anticheat", "anti-cheat",
    "vgc", "vgk", "vanguard",
)


def categorize(name, family, has_window, protected, protect_reason):
    """返回中文类型类别，说明这是哪一类程序（面向新手）。"""
    low = (name or "").lower()

    if protected:
        if protect_reason in ("安全软件/反作弊", "安全软件目录"):
            if any(h in low for h in _ANTICHEAT_HINTS):
                return config.CATEGORY_ANTICHEAT
            return config.CATEGORY_SECURITY
        if protect_reason == "输入法":
            return config.CATEGORY_IME
        return config.CATEGORY_SYSTEM

    if family:
        return config.CATEGORY_ADWARE
    if any(h in low for h in config.BROWSER_HINTS):
        return config.CATEGORY_BROWSER
    if any(h in low for h in config.MEDIA_HINTS):
        return config.CATEGORY_MEDIA
    if any(h in low for h in config.CHAT_HINTS):
        return config.CATEGORY_CHAT
    if any(h in low for h in config.OFFICE_HINTS):
        return config.CATEGORY_OFFICE
    if any(h in low for h in config.CLOUD_HINTS):
        return config.CATEGORY_CLOUD
    if any(h in low for h in config.DOWNLOAD_HINTS):
        return config.CATEGORY_DOWNLOAD
    if any(h in low for h in config.DRIVER_HINTS):
        return config.CATEGORY_DRIVER
    if has_window:
        return config.CATEGORY_DESKTOP
    return config.CATEGORY_BACKGROUND


def evaluate(name, path, pid, self_pid, cpu_percent=0.0, has_window=False):
    """汇总判定，返回 dict。

    字段：
        protected, protect_reason, family, tags, risk, restricted,
        has_window, verdict, advice
    """
    protected, reason = is_protected(name, path, pid, self_pid)
    family = family_tag(name)

    tags = []
    if family:
        tags.append(family)

    norm = config.normalize_path(path)
    in_program_files = "/program files/" in norm
    path_suspicious = (
        any(k.replace("\\", "/") in norm for k in config.SUSPICIOUS_PATH_KEYWORDS)
        and not in_program_files
    )
    if path_suspicious:
        tags.append("需核对路径")

    high_cpu = cpu_percent >= config.HIGH_CPU_PERCENT
    if high_cpu:
        tags.append("占用偏高")

    restricted = not (path or "").strip()

    # ---- 白话结论与说明 ----
    if protected:
        verdict = VERDICT_KEEP
        advice = _PROTECT_ADVICE.get(reason, "受保护程序，别动。")
        risk = "受保护"
    elif restricted:
        verdict = VERDICT_KEEP
        advice = "取不到程序路径，为安全起见不允许结束。"
        risk = "信息受限"
    elif has_window:
        verdict = VERDICT_KEEP
        advice = "这个程序正开着窗口在用，先别关，以免影响手头操作。"
        risk = "正在使用"
    elif family:
        verdict = VERDICT_CLOSE
        advice = f"疑似{family}后台/广告捆绑程序，可考虑关闭。"
        risk = "可疑·捆绑家族"
    elif path_suspicious:
        verdict = VERDICT_CHECK
        advice = "装在临时目录或下载目录，身份不明，建议核对后再决定。"
        risk = "需核对"
    elif high_cpu:
        verdict = VERDICT_CHECK
        advice = "CPU 占用偏高，建议先核对它是什么程序。"
        risk = "占用偏高"
    else:
        verdict = VERDICT_NORMAL
        advice = "普通后台程序，拿不准就先别关。"
        risk = "正常"

    category = categorize(name, family, has_window, protected, reason)

    return {
        "protected": protected,
        "protect_reason": reason,
        "family": family,
        "tags": tags,
        "risk": risk,
        "restricted": restricted,
        "has_window": has_window,
        "verdict": verdict,
        "advice": advice,
        "category": category,
    }
