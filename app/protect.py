# -*- coding: utf-8 -*-
'''protect.py — 三层保护判定：系统关键进程 / 用户白名单 / 规则托管。

供 ProBalance 候选筛选、巡检与名单复用：命中任一层即视为受保护，
跳过降级 / 结束等改动操作。

分层口径：
1. 系统关键进程：复用 config.SYSTEM_EXACT_STEMS，按精确 stem 命中；
2. 用户保护名单：支持精确名与通配符（exact / wildcard）；
3. 规则托管名单：按规则自带的 match_type 走 matcher.rule_matches。

本模块只做“是否受保护”的保守判定，不结束进程、不改优先级。
'''
from . import config
from . import matcher


def system_protected_stems():
    '''系统关键进程 stem 集合（只读返回副本）。'''
    return set(config.SYSTEM_EXACT_STEMS)


def _match_user_whitelist(name, whitelist):
    for w in whitelist:
        if matcher.name_matches(name, w) or matcher.glob_match(w, name) or matcher.glob_match(w, matcher.trim_exe(name)):
            return True
    return False


def _self_stems():
    '''本工具自己的进程名（打包后的 exe 名一起算上，改名也不会误杀自己）。'''
    import os as _os
    import sys as _sys
    names = {'processcleaner', '后台进程处理器'}
    try:
        names.add(_os.path.splitext(_os.path.basename(_sys.executable))[0].lower())
    except Exception:
        pass
    return names


def is_protected(name, image_path=None, protect_rules=(), user_whitelist=()):
    '''返回 (protected: bool, reason: str)。

    依次检查：本工具自身 → 系统关键进程 → 用户白名单 → 规则托管名单；
    任一层命中即返回 True 并给出原因，全未命中返回 (False, '')。
    '''
    if matcher.stem_of(name).lower() in _self_stems():
        return True, '本工具自身'
    if matcher.stem_of(name) in system_protected_stems():
        return True, '系统关键进程'
    if _match_user_whitelist(name, user_whitelist):
        return True, '用户保护名单'
    for rule in protect_rules:
        if matcher.rule_matches(rule, name, image_path):
            return True, '规则托管进程'
    return False, ''
