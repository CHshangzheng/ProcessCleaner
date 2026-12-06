# Source Generated with Decompyle++
# File: patrol.pyc (Python 3.10)

'''patrol.py — 防护巡检（用户态、只读启发式）。

口径（与主程序一致的安全边界）：
    - 只扫描、只标注风险等级，不自动结束进程、不自动删文件；处置由用户在界面确认；
    - 命中捆绑家族、伪装双重扩展名、临时/下载目录运行等情况标红/黄；
    - 系统进程、安全软件、反作弊、输入法等受保护对象不列入风险；
    - 不注入别的进程、不挂钩系统接口、不加载驱动，全部走公开只读接口。

风险等级：
    red   红色：命中已知捆绑/广告家族，或伪装成文档的可执行文件，建议优先核对；
    amber 黄色：位置或身份存疑（下载/桌面/临时目录、取不到路径、占用偏高），先核对；
    green 绿色：当前看是正常项，仅作背景参考。
'''
import json
import os
import subprocess
import sys
import time
import psutil
from . import collector, config, droptarget, persistence, risk, services
RISK_RED = 'red'
RISK_AMBER = 'amber'
RISK_GREEN = 'green'
EXEC_EXTS = {
    '.ps1',
    '.cmd',
    '.exe',
    '.vbs',
    '.jar',
    '.msi',
    '.js',
    '.scr',
    '.com',
    '.bat'}
_DOC_DECOY_EXTS = ('.txt', '.doc', '.docx', '.pdf', '.jpg', '.jpeg', '.png', '.zip', '.rar', '.7z', '.xlsx', '.xls', '.ppt', '.pptx')
MAX_FILE_FINDINGS = 200
RECENT_DAYS = 14

def _family_of(name, path = ''):
    '''返回命中的捆绑家族名，没命中返回 None。'''
    fam = risk.family_tag(name or '')
    if fam:
        return fam
    base = os.path.basename((path or '').lower())
    return risk.family_tag(base)


def _miner_of(name, path = ''):
    '''命中后台挖矿程序返回家族名，否则 None。'''
    hit = risk.miner_tag(name or '')
    if hit:
        return hit
    return risk.miner_tag(os.path.basename((path or '').lower()))


def _malware_of(name, path = ''):
    '''命中木马/盗号/远控嫌疑返回家族名，否则 None。'''
    hit = risk.malware_tag(name or '')
    if hit:
        return hit
    return risk.malware_tag(os.path.basename((path or '').lower()))


def _double_ext(filename):
    '''判断是不是「报表.txt.exe」这类双重扩展名伪装。'''
    parts = (filename or '').lower().split('.')
    if len(parts) < 3:
        return False
    ext = '.' + parts[-1]
    prev = '.' + parts[-2]
    return ext in EXEC_EXTS and prev in _DOC_DECOY_EXTS


def _suspicious_loc(norm_path):
    '''路径是否落在临时/下载/桌面/漫游目录这类身份存疑位置。'''
    if not norm_path:
        return True
    return any(( k in norm_path for k in config.SUSPICIOUS_PATH_KEYWORDS ))


def _watched_roots():
    '''文件巡检目录：下载、桌面，以及当前挂载的可移动磁盘。'''
    roots = []
    for env in ('USERPROFILE',):
        home = os.environ.get(env, '')
        if home:
            for sub in ('Downloads', 'Desktop'):
                p = os.path.join(home, sub)
                if os.path.isdir(p):
                    roots.append(p)
    
    try:
        for part in psutil.disk_partitions(all = False):
            if 'removable' in (part.opts or '').lower() and os.path.isdir(part.mountpoint):
                roots.append(part.mountpoint)
    except Exception:
        pass

    seen = set()
    out = []
    for r in roots:
        nr = os.path.normcase(os.path.abspath(r))
        if nr not in seen:
            seen.add(nr)
            out.append(r)
    return out


def _scan_processes(self_pid):
    findings = []
    
    try:
        infos = collector.collect(self_pid)
    except Exception:
        return findings

    for info in infos:
        if info.protected:
            continue
        norm = config.normalize_path(info.exe)
        fam = info.family or _family_of(info.name, info.exe)
        miner = risk.miner_tag(info.name) or risk.miner_tag(info.exe)
        malware = risk.malware_tag(info.name) or risk.malware_tag(info.exe)
        key = f'''proc:{info.pid}:{norm}'''
        if malware:
            findings.append({
                'kind': '进程',
                'level': RISK_RED,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': '命中木马/盗号/远控/按键记录嫌疑特征，建议先核对来源，必要时用杀毒软件全盘扫描。' })
            continue
        if miner:
            findings.append({
                'kind': '进程',
                'level': RISK_RED,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': '命中后台挖矿程序特征，疑似偷偷占用电脑挖矿；确认不是自己运行的矿机后再处置。' })
            continue
        if fam:
            findings.append({
                'kind': '进程',
                'level': RISK_RED,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': f'''疑似{fam}后台/捆绑程序，建议核对后再决定是否结束。''' })
            continue
        if info.restricted or not (info.exe):
            findings.append({
                'kind': '进程',
                'level': RISK_GREEN,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': '',
                'reason': '取不到路径（常见于系统服务），先不打扰。' })
            continue
        if _suspicious_loc(norm):
            findings.append({
                'kind': '进程',
                'level': RISK_AMBER,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': '运行在下载/桌面/临时目录，来源不明，建议核对。' })
            continue
        if '占用偏高' in info.tags:
            findings.append({
                'kind': '进程',
                'level': RISK_AMBER,
                'key': key,
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': 'CPU 占用偏高，建议先核对它是什么程序。' })
            continue
        findings.append({
            'kind': '进程',
            'level': RISK_GREEN,
            'key': key,
            'name': info.name,
            'pid': info.pid,
            'path': info.exe,
            'reason': '普通后台程序，当前看正常。' })
    return findings


def _scan_files():
    findings = []
    cutoff = time.time() - RECENT_DAYS * 86400
    self_name = os.path.splitext(os.path.basename(sys.executable))[0].lower()
    for root in _watched_roots():
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
            depth = os.path.relpath(dirpath, root).count(os.sep)
            if depth >= 2:
                dirnames[:] = []
                continue
            for fn in filenames:
                if len(findings) >= MAX_FILE_FINDINGS:
                    return findings
                ext = os.path.splitext(fn)[1].lower()
                full = os.path.join(dirpath, fn)
                if ext == '.lnk':
                    target = droptarget.resolve_lnk(full)
                    mal = _malware_of(fn, target or full)
                    mnr = _miner_of(fn, target or full)
                    fam = _family_of(fn, target or full)
                    if mal:
                        findings.append({
                            'kind': '快捷方式',
                            'level': RISK_RED,
                            'key': f'''lnk:{config.normalize_path(full)}''',
                            'name': fn,
                            'pid': None,
                            'path': target or full,
                            'reason': '快捷方式指向木马/盗号嫌疑程序，建议核对来源，必要时全盘扫描。' })
                    elif mnr:
                        findings.append({
                            'kind': '快捷方式',
                            'level': RISK_RED,
                            'key': f'''lnk:{config.normalize_path(full)}''',
                            'name': fn,
                            'pid': None,
                            'path': target or full,
                            'reason': '快捷方式指向挖矿程序，建议核对来源。' })
                    elif fam:
                        findings.append({
                            'kind': '快捷方式',
                            'level': RISK_RED,
                            'key': f'''lnk:{config.normalize_path(full)}''',
                            'name': fn,
                            'pid': None,
                            'path': target or full,
                            'reason': f'''快捷方式指向{fam}家族程序，建议核对来源。''' })
                    continue
                if ext not in EXEC_EXTS:
                    continue
                
                try:
                    st = os.stat(full)
                except OSError:
                    continue

                if st.st_mtime < cutoff:
                    continue
                norm = config.normalize_path(full)
                if self_name and self_name in norm:
                    continue
                mal = _malware_of(fn, full)
                mnr = _miner_of(fn, full)
                fam = _family_of(fn, full)
                key = f'''file:{norm}'''
                if mal:
                    reason = '文件名命中木马/盗号/远控嫌疑特征，先查来源再运行，必要时全盘扫描。'
                    findings.append({
                        'kind': '文件', 'level': RISK_RED, 'key': key,
                        'name': fn, 'pid': None, 'path': full, 'reason': reason })
                    continue
                if mnr:
                    reason = '文件名命中挖矿程序特征，先查来源再运行。'
                    findings.append({
                        'kind': '文件', 'level': RISK_RED, 'key': key,
                        'name': fn, 'pid': None, 'path': full, 'reason': reason })
                    continue
                if _double_ext(fn) or fam:
                    reason = '伪装成文档的可执行文件，建议先查来源再运行。' if _double_ext(fn) else f'''文件名命中{fam}家族，建议核对。'''
                    findings.append({
                        'kind': '文件',
                        'level': RISK_RED,
                        'key': key,
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': reason })
                    continue
                findings.append({
                    'kind': '文件',
                    'level': RISK_AMBER,
                    'key': key,
                    'name': fn,
                    'pid': None,
                    'path': full,
                    'reason': '下载/桌面/U盘里的可执行文件，运行前建议核对来源。' })
    return findings


def _scan_startups():
    findings = []
    
    try:
        items = services.list_startup_items()
    except Exception:
        return findings

    for item in items:
        cmd = item.get('command', '') or ''
        name = item.get('value_name', '') or ''
        norm = config.normalize_path(cmd)
        mal = _malware_of(name, cmd)
        mnr = _miner_of(name, cmd)
        fam = _family_of(name, cmd)
        key = f'''startup:{item['root']}:{name}'''
        if mal:
            findings.append({
                'kind': '自启项',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '开机自启命中木马/盗号嫌疑特征，建议核对，必要时全盘扫描。' })
            continue
        if mnr:
            findings.append({
                'kind': '自启项',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '开机自启命中挖矿程序特征，建议核对。' })
            continue
        if fam:
            findings.append({
                'kind': '自启项',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': f'''开机自启项命中{fam}家族，建议核对。''' })
            continue
        if _suspicious_loc(norm):
            findings.append({
                'kind': '自启项',
                'level': RISK_AMBER,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '自启命令指向临时/下载目录，建议核对。' })
            continue
        findings.append({
            'kind': '自启项',
            'level': RISK_GREEN,
            'key': key,
            'name': name,
            'pid': None,
            'path': cmd,
            'reason': '普通开机自启项。' })
    return findings


def _scan_services():
    findings = []
    
    try:
        svcs = list(services._win_service_query())
    except Exception:
        return findings

    for svc in svcs:
        name = svc.get('name', '') or ''
        if services.is_protected_service(name):
            continue
        display = svc.get('display_name', '') or ''
        binpath = svc.get('binpath', '') or ''
        mal = _malware_of(display, binpath) or _malware_of(name, binpath)
        mnr = _miner_of(display, binpath) or _miner_of(name, binpath)
        fam = _family_of(display, binpath) or _family_of(name, binpath)
        norm = config.normalize_path(binpath)
        key = f'''service:{name}'''
        if mal:
            findings.append({
                'kind': '服务',
                'level': RISK_RED,
                'key': key,
                'name': display or name,
                'pid': None,
                'path': binpath,
                'reason': '服务命中木马/盗号嫌疑特征，建议核对，必要时全盘扫描。' })
            continue
        if mnr:
            findings.append({
                'kind': '服务',
                'level': RISK_RED,
                'key': key,
                'name': display or name,
                'pid': None,
                'path': binpath,
                'reason': '服务命中挖矿程序特征，建议核对。' })
            continue
        if fam:
            findings.append({
                'kind': '服务',
                'level': RISK_RED,
                'key': key,
                'name': display or name,
                'pid': None,
                'path': binpath,
                'reason': f'''服务命中{fam}家族，建议核对。''' })
            continue
        if binpath and _suspicious_loc(norm):
            findings.append({
                'kind': '服务',
                'level': RISK_AMBER,
                'key': key,
                'name': display or name,
                'pid': None,
                'path': binpath,
                'reason': '服务程序位于临时/下载目录，建议核对。' })
    return findings


def _scan_tasks():
    '''枚举计划任务命令行，命中家族或指向临时/下载目录的列入核对（只读）。'''
    findings = []
    ps = 'Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $t=$_; $t.Actions | ForEach-Object { [PSCustomObject]@{Name=$t.TaskName; Path=$t.TaskPath; Exec=$_.Execute; Args=$_.Arguments} } } | ConvertTo-Json -Compress'
    
    try:
        out = subprocess.run([
            'powershell',
            '-NoProfile',
            '-Command',
            ps], capture_output = True, text = True, timeout = 40, creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        data = json.loads(out.stdout or '[]')
    except Exception:
        return findings

    if isinstance(data, dict):
        data = [
            data]
    for task in data:
        name = task.get('Name', '') or ''
        cmd = f'''{task.get('Exec', '')} {task.get('Args', '')}'''.strip()
        if not cmd:
            continue
        mal = _malware_of(name, cmd)
        mnr = _miner_of(name, cmd)
        fam = _family_of(name, cmd)
        norm = config.normalize_path(cmd)
        key = f'''task:{task.get('Path', '')}:{name}'''
        if mal:
            findings.append({
                'kind': '计划任务',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '计划任务命中木马/盗号嫌疑特征，建议核对，必要时全盘扫描。' })
            continue
        if mnr:
            findings.append({
                'kind': '计划任务',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '计划任务命中挖矿程序特征，建议核对。' })
            continue
        if fam:
            findings.append({
                'kind': '计划任务',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': f'''计划任务命中{fam}家族，建议核对。''' })
            continue
        if _suspicious_loc(norm):
            findings.append({
                'kind': '计划任务',
                'level': RISK_AMBER,
                'key': key,
                'name': name,
                'pid': None,
                'path': cmd,
                'reason': '计划任务指向临时/下载目录，建议核对。' })
    return findings


def scan_all(self_pid):
    '''跑一遍全部巡检项，返回 findings 列表（只读，不改系统）。'''
    findings = []
    findings.extend(_scan_processes(self_pid))
    findings.extend(_scan_files())
    findings.extend(_scan_startups())
    findings.extend(_scan_services())
    findings.extend(_scan_tasks())
    findings.extend(persistence.scan_persistence())
    return findings


def count_by_level(findings):
    '''按红/黄/绿统计条数。'''
    red = sum(( f['level'] == RISK_RED for f in findings ))
    amber = sum(( f['level'] == RISK_AMBER for f in findings ))
    green = sum(( f['level'] == RISK_GREEN for f in findings ))
    return (red, amber, green)


def red_findings(findings):
    '''未处理的红色风险项（退出前复检用）。'''
    return [ f for f in findings if f['level'] == RISK_RED ]

