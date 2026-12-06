# Source Generated with Decompyle++
# File: persistence.pyc (Python 3.10)

'''persistence.py — 持久化残留只读扫描（WMI 订阅 / LSP 条目 / 散落目录）。

安全口径：
    - 本模块只枚举、只标注，不删除、不禁用、不改注册表；
    - 全部走公开命令行接口（wmic / netsh）与目录遍历，不注入、不挂钩、不加载驱动；
    - 命中系统自带条目直接跳过；存疑项交用户在界面核对后，再走既有确认流程处置。
'''
import os
import subprocess
import winreg
from . import config
RISK_RED = 'red'
RISK_AMBER = 'amber'
RISK_GREEN = 'green'
_CMD_TIMEOUT = 12
_FAMILY_TOKENS = ('360', '2345', 'qihoo', 'qhsafe', 'ludashi', 'masterlu', '鲁大师', 'drivergenius', '160driver', '驱动精灵', '驱动人生', 'xunlei', 'thunderplatform', 'iqiyi', 'qisvcs')

def _run(args):
    '''跑只读命令，超时/缺失命令时返回空串，不抛到界面。'''
    
    try:
        p = subprocess.run(args, capture_output = True, text = True, timeout = _CMD_TIMEOUT, encoding = 'gbk', errors = 'replace', creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return p.stdout or ''
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return ''



def _family_hit(text):
    low = (text or '').lower()
    for tok in _FAMILY_TOKENS:
        if tok.lower() in low:
            return tok


def _scan_wmi_consumers():
    '''枚举 root\\subscription 下的命令行事件消费者（只读）。

    WMI 事件订阅是后台程序常见的持久化位置之一；这里只列出名称和命令行，
    不做删除——删除 WMI 订阅需要在确认用途后单独处理。
    '''
    out = []
    text = _run([
        'wmic',
        '/namespace:\\\\root\\subscription',
        'PATH',
        'CommandLineEventConsumer',
        'get',
        'Name,CommandLineTemplate',
        '/format:list'])
    if not text:
        return out
    (name, cmd) = ('', '')
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('Name='):
            name = line[len('Name='):].strip()
            continue
        if line.startswith('CommandLineTemplate='):
            cmd = line[len('CommandLineTemplate='):].strip()
            continue
        if not line:
            if name or cmd:
                out.append((name, cmd))
                (name, cmd) = ('', '')
    if name or cmd:
        out.append((name, cmd))
    findings = []
    for name, cmd in out:
        if not name and not cmd:
            continue
        norm = config.normalize_path(cmd)
        fam = _family_hit(name) or _family_hit(cmd)
        key = f'''wmi:{name}:{cmd}'''
        if fam:
            findings.append({
                'kind': 'WMI订阅',
                'level': RISK_RED,
                'key': key,
                'name': name or '(未命名)',
                'pid': None,
                'path': cmd,
                'reason': f'''WMI 事件订阅命中{fam}家族，命令行：{cmd}；建议核对后在安全模式或官方卸载流程中处理。''' })
            continue
        if any(( k in norm for k in config.SUSPICIOUS_PATH_KEYWORDS )):
            findings.append({
                'kind': 'WMI订阅',
                'level': RISK_AMBER,
                'key': key,
                'name': name or '(未命名)',
                'pid': None,
                'path': cmd,
                'reason': 'WMI 事件订阅指向临时/下载/桌面目录，建议核对命令来源。' })
            continue
        findings.append({
            'kind': 'WMI订阅',
            'level': RISK_GREEN,
            'key': key,
            'name': name or '(未命名)',
            'pid': None,
            'path': cmd,
            'reason': '普通 WMI 事件订阅，先记录备查。' })
    return findings


def _scan_lsp_entries():
    '''枚举 Winsock LSP 目录（只读）。

    LSP 被劫持会影响联网；这里只列出路径存疑的条目，不做移除——
    误删 LSP 可能直接断网，需要人工核对。
    '''
    out = []
    text = _run([
        'netsh',
        'winsock',
        'show',
        'catalog'])
    if not text:
        return out
    (desc, path) = ('', '')
    for line in text.splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith('描述') or low.startswith('description'):
            desc = line.split(':', 1)[-1].strip()
            continue
        if not (not low.startswith('条目路径') and not low.startswith('provider path')) or low.startswith('entry path'):
            path = line.split(':', 1)[-1].strip()
            continue
        if not line:
            if desc or path:
                out.append((desc, path))
                (desc, path) = ('', '')
    if desc or path:
        out.append((desc, path))
    findings = []
    for desc, path in out:
        if not path:
            continue
        norm = config.normalize_path(path)
        if norm.startswith('c:/windows/'):
            continue
        fam = _family_hit(desc) or _family_hit(path)
        key = f'''lsp:{path}'''
        level = RISK_RED if fam else RISK_AMBER
        findings.append({
            'kind': 'LSP条目',
            'level': level,
            'key': key,
            'name': desc or os.path.basename(path),
            'pid': None,
            'path': path,
            'reason': 'Winsock LSP 条目命中家族词，建议核对；' if fam else '非系统目录的 Winsock LSP 条目，建议核对，误删可能断网。' })
    return findings


def _scattered_roots():
    roots = []
    home = os.environ.get('USERPROFILE', '')
    if home:
        roots += [
            os.path.join(home, 'AppData', 'Roaming'),
            os.path.join(home, 'AppData', 'Local')]
    program_data = os.environ.get('ProgramData', '')
    if program_data:
        roots.append(program_data)
    return [ r for r in roots if os.path.isdir(r) ]


def _scan_scattered_dirs():
    '''在 ProgramData / AppData 下找命中家族词的残留目录（只读，一层深度）。'''
    findings = []
    seen = set()
    for root in _scattered_roots():
        
        try:
            entries = os.listdir(root)
        except OSError:
            continue

        for entry in entries:
            full = os.path.join(root, entry)
            if not os.path.isdir(full) or os.path.islink(full):
                continue
            fam = _family_hit(entry)
            if not fam:
                continue
            norm = config.normalize_path(full)
            if norm in seen:
                continue
            seen.add(norm)
            findings.append({
                'kind': '残留目录',
                'level': RISK_AMBER,
                'key': f'''dir:{norm}''',
                'name': entry,
                'pid': None,
                'path': full,
                'reason': f'''目录名命中{fam}家族，可能是卸载残留；核对程序确实不用后再删除。''' })
    return findings

_REG_SCALAR = [
    (winreg.HKEY_CURRENT_USER, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'load', 'Windows 加载项'),
    (winreg.HKEY_CURRENT_USER, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'run', 'Windows 运行项'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'load', 'Windows 加载项'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'run', 'Windows 运行项'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'AppInit_DLLs', 'AppInit_DLLs'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Shell', '登录外壳 Shell'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Userinit', '登录初始化 Userinit')]
_REG_ENUM_VALUES = [
    (winreg.HKEY_CURRENT_USER, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Run', '资源管理器自启'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Run', '资源管理器自启')]
_IFEO_KEY = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options'
_ACTIVE_SETUP_KEY = 'SOFTWARE\\Microsoft\\Active Setup\\Installed Components'

def _read_reg(root, subkey, name):
    """读单个注册表值；不存在/无权限返回 None。"""
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            (v, _) = winreg.QueryValueEx(k, name)
        if v is not None:
            return str(v)
        return None
    except OSError:
        return None



def _root_label(root):
    if root == winreg.HKEY_CURRENT_USER:
        return 'HKCU'
    return 'HKLM'


def _reg_finding(label, text, root_label, key_path, default_ok = True):
    '''把一条注册表值包装成 finding；空值返回 None。'''
    text = (text or '').strip()
    if not text:
        return None
    fam = _family_hit(label) or _family_hit(text)
    norm = config.normalize_path(text)
    if fam:
        level = RISK_RED
        reason = f'''注册表项命中{fam}家族：{text}；建议核对后再处理。'''
    elif not default_ok:
        level = RISK_RED
        reason = f'''{label} 不是系统默认值，可能被篡改：{text}；建议先核对来源。'''
    elif any(( k in norm for k in config.SUSPICIOUS_PATH_KEYWORDS )):
        level = RISK_AMBER
        reason = f'''{label} 指向临时/下载目录，建议核对：{text}。'''
    else:
        level = RISK_GREEN
        reason = f'''{label}：{text}。'''
    return {
        'kind': '注册表持久化',
        'level': level,
        'key': f'''reg:{root_label}:{key_path}:{label}''',
        'name': label,
        'pid': None,
        'path': text,
        'reason': reason }


def _scan_registry_persistence():
    '''枚举 Windows 加载项 / 运行项 / AppInit_DLLs / Winlogon / Explorer Run。'''
    out = []
    for root, subkey, value, label in _REG_SCALAR:
        text = _read_reg(root, subkey, value)
        if text is None:
            continue
        default_ok = True
        low = text.lower()
        if value == 'Shell':
            default_ok = 'explorer.exe' in low
        elif value == 'Userinit':
            default_ok = 'userinit.exe' in low
        elif value == 'AppInit_DLLs':
            default_ok = True
        f = _reg_finding(label, text, _root_label(root), subkey, default_ok)
        if f:
            if not (f['level'] == RISK_GREEN) or not default_ok:
                out.append(f)
    for root, subkey, label in _REG_ENUM_VALUES:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        (name, data, _) = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    f = _reg_finding(name or label, str(data), _root_label(root), subkey)
                    if f:
                        out.append(f)
                    i += 1
        except OSError:
            continue
    return out


def _scan_ifeo():
    """枚举 IFEO 下挂了 Debugger 的程序（调试器挂载，经典劫持位置之一）。"""
    out = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _IFEO_KEY, 0, winreg.KEY_READ)
    except OSError:
        return out

    with root:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            dbg = _read_reg(winreg.HKEY_LOCAL_MACHINE, _IFEO_KEY + '\\' + sub, 'Debugger')
            if not dbg or not dbg.strip():
                continue
            fam = _family_hit(sub) or _family_hit(dbg)
            level = RISK_RED if fam else RISK_AMBER
            if fam:
                reason = f'IFEO 调试器命中{fam}家族：{sub} → {dbg}；'
            else:
                reason = f'程序 {sub} 被挂了调试器（IFEO Debugger），常见于调试或劫持，建议核对：{dbg}。'
            out.append({
                'kind': 'IFEO调试器',
                'level': level,
                'key': f'ifeo:{sub}',
                'name': sub,
                'pid': None,
                'path': dbg,
                'reason': reason})
    return out


def _scan_active_setup():
    """枚举 Active Setup 的 StubPath（安装器残留常见位置）。"""
    out = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _ACTIVE_SETUP_KEY, 0, winreg.KEY_READ)
    except OSError:
        return out

    with root:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            stub = _read_reg(winreg.HKEY_LOCAL_MACHINE, _ACTIVE_SETUP_KEY + '\\' + sub, 'StubPath')
            if stub is None or not stub.strip():
                continue
            fam = _family_hit(sub) or _family_hit(stub)
            norm = config.normalize_path(stub)
            level = None
            reason = ''
            if fam:
                level = RISK_RED
                reason = f'Active Setup 命中{fam}家族：{stub}；建议核对。'
            elif any((k in norm for k in config.SUSPICIOUS_PATH_KEYWORDS)):
                level = RISK_AMBER
                reason = f'Active Setup 指向临时/下载目录，建议核对：{stub}。'
            if level:
                out.append({
                    'kind': 'ActiveSetup',
                    'level': level,
                    'key': f'setup:{sub}',
                    'name': sub,
                    'pid': None,
                    'path': stub,
                    'reason': reason})
    return out


def _scan_hosts_file():
    """只读 hosts 文件，列出生效的域名映射（劫持/广告重定向核对用）。"""
    out = []
    path = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'System32', 'drivers', 'etc', 'hosts')
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
    except OSError:
        return out
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith('#'):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        host = parts[1]
        fam = _family_hit(host) or _family_hit(s)
        level = RISK_RED if fam else RISK_AMBER
        reason = f'''hosts 映射 {ip} → {host}，命中家族词，建议核对是否被劫持。''' if fam else f'''hosts 映射 {ip} → {host}；核对是否为手动屏蔽或广告重定向。'''
        out.append({
            'kind': 'hosts映射',
            'level': level,
            'key': f'''hosts:{host}:{ip}''',
            'name': host,
            'pid': None,
            'path': s,
            'reason': reason })
    return out
# WARNING: Decompyle incomplete


def _browser_ext_roots():
    local = os.environ.get('LOCALAPPDATA', '')
    roaming = os.environ.get('APPDATA', '')
    roots = []
    chromium = (
        os.path.join(local, 'Google', 'Chrome', 'User Data'),
        os.path.join(local, 'Microsoft', 'Edge', 'User Data'),
        os.path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data'),
    )
    for ud in chromium:
        if not os.path.isdir(ud):
            continue
        try:
            for prof in os.listdir(ud):
                if prof == 'Default' or prof.startswith('Profile '):
                    roots.append(os.path.join(ud, prof, 'Extensions'))
        except OSError:
            continue
    ff = os.path.join(roaming, 'Mozilla', 'Firefox', 'Profiles')
    if os.path.isdir(ff):
        try:
            for prof in os.listdir(ff):
                roots.append(os.path.join(ff, prof, 'extensions'))
        except OSError:
            pass
    return roots


def _scan_browser_extensions():
    '''浏览器扩展目录里命中家族词的残留（只读，不卸扩展）。'''
    out = []
    seen = set()
    for root in _browser_ext_roots():
        if not os.path.isdir(root):
            continue
        
        try:
            entries = os.listdir(root)
        except OSError:
            continue

        for entry in entries:
            fam = _family_hit(entry)
            if not fam:
                continue
            full = os.path.join(root, entry)
            norm = config.normalize_path(full)
            if norm in seen:
                continue
            seen.add(norm)
            out.append({
                'kind': '浏览器扩展残留',
                'level': RISK_AMBER,
                'key': f'''ext:{norm}''',
                'name': entry,
                'pid': None,
                'path': full,
                'reason': f'''浏览器扩展目录命中{fam}家族词，可能是捆绑插件残留；核对浏览器确实不用后再清。''' })
    return out

_BROWSER_STEMS = ('msedge', 'chrome', 'firefox', 'brave', 'opera', 'vivaldi', 'maxthon', 'qqbrowser', '360se', '360chrome', '2345explorer', 'sogouexplorer', 'ucbrowser', 'iexplore', 'edgewebview')

def _scan_url_protocol():
    '''核对 http/https 协议的打开命令（浏览器劫持常见位置，只读）。'''
    out = []
    for root, root_label in ((winreg.HKEY_CURRENT_USER, 'HKCU'), (winreg.HKEY_LOCAL_MACHINE, 'HKLM')):
        for proto in ('http', 'https'):
            cmd = _read_reg(root, f'''Software\\Classes\\{proto}\\shell\\open\\command''', '')
            if not cmd:
                continue
            fam = _family_hit(cmd)
            low = cmd.lower()
            is_browser = any(( b in low for b in _BROWSER_STEMS ))
            key = f'''proto:{root_label}:{proto}'''
            if fam:
                level = RISK_RED
                reason = f'''{proto} 协议打开命令命中{fam}家族：{cmd}；疑似浏览器劫持，建议核对。'''
            elif not is_browser:
                level = RISK_AMBER
                reason = f'''{proto} 协议打开命令不是常见浏览器：{cmd}；建议核对是否被篡改。'''
            else:
                # 常见浏览器且无家族命中，属白名单，不记录
                continue
            
            out.append({
                'kind': '协议劫持',
                'level': level,
                'key': key,
                'name': f'''{proto} 协议''',
                'pid': None,
                'path': cmd,
                'reason': reason })
    return out


def scan_persistence():
    '''汇总持久化残留扫描结果（只读）。'''
    findings = []
    findings.extend(_scan_wmi_consumers())
    findings.extend(_scan_lsp_entries())
    findings.extend(_scan_scattered_dirs())
    findings.extend(_scan_registry_persistence())
    findings.extend(_scan_ifeo())
    findings.extend(_scan_active_setup())
    findings.extend(_scan_hosts_file())
    findings.extend(_scan_browser_extensions())
    findings.extend(_scan_url_protocol())
    return findings

