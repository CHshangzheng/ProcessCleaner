# -*- coding: utf-8 -*-
'''matcher.py — 进程名 / 路径三模式匹配（纯 Python，无平台依赖）。

匹配模式：
- exact    精确映像名匹配（大小写不敏感，.exe 后缀容忍）
- wildcard glob 通配符匹配映像名（`*` 任意序列，`?` 单字符）
- path     glob 通配符匹配完整映像路径（无路径样本直接不命中）

边界约定（对齐参考项目 cpum 的 matcher.rs）：
- 大小写：进程名与路径两侧统一转小写比较；日志展示仍保留原始大小写。
- .exe 容忍：exact 与 wildcard 自动容忍有无 `.exe`；path 模式不去补 .exe。
- 路径分隔符：path 匹配前把两侧 `/` 归一为 `\\`，避免斜杠写法不一致导致静默失配。
- 空通配：空 pattern 视为不保护任何进程，入口直接返回 False。
- 本匹配器只用于保护性 / 确定性名单；恶意、可疑判定仍走 risk.py 的
  家族 + 路径 + 窗口启发式，不用通配名单做启发式恶意判定。
'''
import os


def trim_exe(name):
    '''去掉映像名末尾的 .exe 后缀并小写化。'''
    s = (name or '').lower()
    return s[:-4] if s.endswith('.exe') else s


def stem_of(name):
    '''取 basename 的小写 stem（去扩展名），空名返回空串。'''
    if not name:
        return ''
    return os.path.splitext(os.path.basename(name))[0].lower()


def name_matches(process_name, rule_name):
    '''精确匹配：大小写不敏感，容忍 .exe 后缀有无。'''
    p = (process_name or '').lower()
    r = (rule_name or '').lower()
    if not p or not r:
        return False
    return p == r or p == r + '.exe' or trim_exe(p) == r


def glob_match(pattern, text):
    '''两指针回溯的 `*`/`?` 通配匹配，两侧均已小写化比较。'''
    p = list((pattern or '').lower())
    t = list((text or '').lower())
    pi = 0
    ti = 0
    star = -1
    mark = 0
    while ti < len(t):
        if pi < len(p) and (p[pi] == '?' or p[pi] == t[ti]):
            pi += 1
            ti += 1
        elif pi < len(p) and p[pi] == '*':
            star = pi
            mark = ti
            pi += 1
        elif star != -1:
            pi = star + 1
            mark += 1
            ti = mark
        else:
            return False
    while pi < len(p) and p[pi] == '*':
        pi += 1
    return pi == len(p)


def _norm_path(p):
    '''路径归一：小写并把正斜杠统一为反斜杠。'''
    return (p or '').lower().replace('/', '\\')


def rule_matches(rule, process_name, image_path=None):
    '''按规则声明的模式匹配进程。

    rule 可为 dict（含 match_type / process_name）或带同名属性的对象；
    match_type 取值 exact / wildcard / path，默认 exact。
    '''
    if isinstance(rule, dict):
        mtype = rule.get('match_type', 'exact')
        pattern = rule.get('process_name', '')
    else:
        mtype = getattr(rule, 'match_type', 'exact')
        pattern = getattr(rule, 'process_name', '')

    if not str(pattern).strip():
        return False

    if mtype == 'exact':
        return name_matches(process_name, pattern)
    if mtype == 'wildcard':
        return glob_match(pattern, process_name) or glob_match(pattern, trim_exe(process_name))
    if mtype == 'path':
        if not image_path:
            return False
        return glob_match(_norm_path(pattern), _norm_path(image_path))
    return False
