# Source Generated with Decompyle++
# File: risk.pyc (Python 3.10)

'''risk.py — 进程保护判定与风险标签。

只做保守的启发式判定：
    - 保护判定命中任一条件即不可结束，并给出原因；
    - 面向不懂电脑的用户，额外输出一句白话结论 verdict 和说明 advice：
        可考虑关 / 先核对 / 正常后台 / 别关；
    - 标签不等于“病毒”，是否处置由用户勾选确认。
'''
import os
from . import config
VERDICT_CLOSE = '可考虑关'
VERDICT_CHECK = '先核对'
VERDICT_NORMAL = '正常后台'
VERDICT_KEEP = '别关'
VERDICT_ORDER = {
    VERDICT_KEEP: 3,
    VERDICT_NORMAL: 2,
    VERDICT_CHECK: 1,
    VERDICT_CLOSE: 0 }

def stem_of(name):
    '''取映像名小写 stem（去扩展名）。'''
    if not name:
        return ''
    return os.path.splitext(os.path.basename(name))[0].lower()


def _match_families(name, families):
    '''在给定家族表里命中，返回家族名，否则 None。

    匹配优先级：精确 stem（去扩展名完全相等）> 前缀 > 高置信子串。
    前缀/stem 基于映像名 basename，避免整条路径干扰。
    '''
    low = (name or '').lower()
    if not low:
        return None
    stem = stem_of(name)
    for fam in families:
        exact = {s.lower() for s in fam.get('exact_stems', [])}
        if stem and stem in exact:
            return fam['name']
        for pre in fam.get('prefixes', []):
            if stem.startswith(pre.lower()):
                return fam['name']
        for sub in fam.get('contains', []):
            if sub.lower() in low:
                return fam['name']
    return None


def _match_families_any(name, path, families):
    '''先按映像名匹配；name 未命中时，按 path 的 basename 再匹配一次。'''
    hit = _match_families(name, families)
    if hit:
        return hit
    if path:
        base = os.path.splitext(os.path.basename(str(path)))[0]
        if base and base.lower() != (name or '').lower():
            return _match_families(base, families)
    return None


def family_tag(name):
    '''命中捆绑/广告家族返回家族名，否则 None。'''
    return _match_families(name, config.JUNK_FAMILIES)


def miner_tag(name):
    '''命中已知后台挖矿程序返回家族名，否则 None。'''
    return _match_families(name, config.MINER_FAMILIES)


def malware_tag(name):
    '''命中木马/盗号/远控/按键记录嫌疑返回家族名，否则 None。'''
    return _match_families(name, config.MALWARE_FAMILIES)


def is_protected(name, path, pid, self_pid):
    '''返回 (protected: bool, reason: str)。

    保护条件按优先级：自身 > 系统关键进程 > 系统目录 > 安全软件/反作弊。
    '''
    if pid is not None and pid == self_pid:
        return (True, '本工具自身')
    stem = stem_of(name)
    if stem in config.SYSTEM_EXACT_STEMS:
        return (True, '系统关键进程')
    if stem in config.self_process_markers():
        return (True, '本工具自身')
    norm = config.normalize_path(path)
    for prefix in config.PROTECTED_PATH_PREFIXES:
        if norm.startswith(config.normalize_path(prefix)):
            return (True, '系统目录进程')
    low_name = (name or '').lower()
    for sub in config.SECURITY_ANTICHEAT_SUBSTR:
        if sub in low_name:
            return (True, '安全软件/反作弊')
    for sub in config.SECURITY_PATH_KEYWORDS:
        if sub in norm:
            return (True, '安全软件目录')
    for sub in config.IME_NAME_SUBSTR:
        if sub in low_name:
            return (True, '输入法')
    for sub in config.IME_PATH_KEYWORDS:
        if sub in norm:
            return (True, '输入法')
    return (False, '')

_PROTECT_ADVICE = {
    '本工具自身': '这是清理器自己，不能关。',
    '系统关键进程': 'Windows 系统进程，关了可能蓝屏、掉线或无法开机，别动。',
    '系统目录进程': '系统目录里的程序，别动。',
    '安全软件/反作弊': '安全防护或游戏反作弊程序，关了会失去保护或导致封号。',
    '安全软件目录': '安全软件目录下的程序，别动。',
    '输入法': '输入法程序，关了可能打不了字。' }
_ANTICHEAT_HINTS = ('beservice', 'bedaisy', 'battleye', 'easyanticheat', 'eac', 'ace-base', 'ace-game', 'aceservice', 'anticheat', 'anti-cheat', 'vgc', 'vgk', 'vanguard')

def categorize(name, family, has_window, protected, protect_reason):
    '''返回中文类型类别，说明这是哪一类程序（面向新手）。'''
    low = (name or '').lower()
    if protected:
        if protect_reason in ('安全软件/反作弊', '安全软件目录'):
            if any(( h in low for h in _ANTICHEAT_HINTS )):
                return config.CATEGORY_ANTICHEAT
            return config.CATEGORY_SECURITY
        if protect_reason == '输入法':
            return config.CATEGORY_IME
        return config.CATEGORY_SYSTEM
    if family:
        return config.CATEGORY_ADWARE
    if any(( h in low for h in config.BROWSER_HINTS )):
        return config.CATEGORY_BROWSER
    if any(( h in low for h in config.MEDIA_HINTS )):
        return config.CATEGORY_MEDIA
    if any(( h in low for h in config.CHAT_HINTS )):
        return config.CATEGORY_CHAT
    if any(( h in low for h in config.OFFICE_HINTS )):
        return config.CATEGORY_OFFICE
    if any(( h in low for h in config.CLOUD_HINTS )):
        return config.CATEGORY_CLOUD
    if any(( h in low for h in config.DOWNLOAD_HINTS )):
        return config.CATEGORY_DOWNLOAD
    if any(( h in low for h in config.DRIVER_HINTS )):
        return config.CATEGORY_DRIVER
    if has_window:
        return config.CATEGORY_DESKTOP
    return config.CATEGORY_BACKGROUND


def evaluate(name, path, pid, self_pid, cpu_percent = 0.0, has_window = False):
    '''汇总判定，返回 dict。

    字段：
        protected, protect_reason, family, tags, risk, restricted,
        has_window, verdict, advice
    '''
    (protected, reason) = is_protected(name, path, pid, self_pid)
    family = _match_families_any(name, path, config.JUNK_FAMILIES)
    miner = _match_families_any(name, path, config.MINER_FAMILIES)
    malware = _match_families_any(name, path, config.MALWARE_FAMILIES)
    tags = []
    if family:
        tags.append(family)
    if miner:
        tags.append(miner)
    if malware:
        tags.append(malware)
    norm = config.normalize_path(path)
    in_program_files = '/program files/' in norm
    path_suspicious = any(( k.replace('\\', '/') in norm for k in config.SUSPICIOUS_PATH_KEYWORDS )) and not in_program_files
    if path_suspicious:
        tags.append('需核对路径')
    high_cpu = cpu_percent >= config.HIGH_CPU_PERCENT
    if high_cpu:
        tags.append('占用偏高')
    restricted = not (path or '').strip()
    if protected:
        verdict = VERDICT_KEEP
        advice = _PROTECT_ADVICE.get(reason, '受保护程序，别动。')
        risk = '受保护'
        category = categorize(name, family, has_window, protected, reason)
    elif restricted:
        verdict = VERDICT_KEEP
        advice = '取不到程序路径，为安全起见不允许结束。'
        risk = '信息受限'
        category = config.CATEGORY_UNKNOWN
    elif malware:
        verdict = VERDICT_CHECK
        advice = f'''命中{malware}特征，可能是盗号/远控/按键记录程序；先核对来源，必要时用杀毒软件全盘扫描，确认后再处置。'''
        risk = '可疑·木马盗号'
        category = config.CATEGORY_MALWARE
    elif miner:
        verdict = VERDICT_CLOSE
        advice = f'''命中{miner}特征，疑似后台挖矿程序；确认不是你自己运行的矿机后可关闭。'''
        risk = '可疑·后台挖矿'
        category = config.CATEGORY_MINER
    elif has_window:
        verdict = VERDICT_KEEP
        advice = '这个程序正开着窗口在用，先别关，以免影响手头操作。'
        risk = '正在使用'
        category = categorize(name, family, has_window, protected, reason)
    elif family:
        verdict = VERDICT_CLOSE
        advice = f'''疑似{family}后台/广告捆绑程序，可考虑关闭。'''
        risk = '可疑·捆绑家族'
        category = config.CATEGORY_ADWARE
    elif path_suspicious:
        verdict = VERDICT_CHECK
        advice = '装在临时目录或下载目录，身份不明，建议核对后再决定。'
        risk = '需核对'
        category = categorize(name, family, has_window, protected, reason)
    elif high_cpu:
        verdict = VERDICT_CHECK
        advice = 'CPU 占用偏高，建议先核对它是什么程序。'
        risk = '占用偏高'
        category = categorize(name, family, has_window, protected, reason)
    else:
        verdict = VERDICT_NORMAL
        advice = '普通后台程序，拿不准就先别关。'
        risk = '正常'
        category = categorize(name, family, has_window, protected, reason)
    return {
        'protected': protected,
        'protect_reason': reason,
        'family': family,
        'tags': tags,
        'risk': risk,
        'restricted': restricted,
        'has_window': has_window,
        'verdict': verdict,
        'advice': advice,
        'category': category }

