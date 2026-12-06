# Source Generated with Decompyle++
# File: uninstaller.pyc (Python 3.10)

'''uninstaller.py — 已安装软件清单、静默卸载与残留清理（借鉴 BCUninstaller 思路）。

数据来源：注册表
    HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
只读枚举；卸载由用户点选后才执行；卸载后按安装目录、注册表键、同名服务/自启
收集残留，交给 droptarget 的“先关进程再删”流程处理。
'''
import ctypes
import datetime
import os
import re
import subprocess
import winreg
from . import terminator
UNINSTALL_ROOTS = [
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', '系统'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall', '系统32'),
    (winreg.HKEY_CURRENT_USER, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', '当前用户')]
VENDOR_REG_ROOTS = [
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE', '系统'),
    (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\WOW6432Node', '系统32'),
    (winreg.HKEY_CURRENT_USER, 'SOFTWARE', '当前用户')]
_SYSTEM_TOKEN_DENY = {
    'safe',
    'nvidia',
    'x86',
    'service',
    'runtime',
    'software',
    'intel',
    'c++',
    'components',
    'update',
    'system',
    'apple',
    'google',
    'amd',
    'windows',
    'oracle',
    'driver',
    'setup',
    '64',
    'sys',
    'visual',
    'x64',
    'realtek',
    '32',
    'version',
    'microsoft',
    'component',
    'adobe',
    'redistributable',
    'python',
    'installer',
    'app',
    'security'}
_FAMILY_ALIASES = {
    'qihu': [
        '360'],
    'qihoo': [
        '360'],
    'qhsafe': [
        '360',
        '360safe'],
    'zhudongfangyu': [
        '360'] }
_SKIP_NAME_KEYWORDS = {
    'update for',
    'kb',
    '补丁',
    'security update',
    'hotfix'}
EXACT_NAME_MAP = {
    'Microsoft Visual C++ 2015 Redistributable (x64)': '微软 VC++ 2015 运行库（64 位）',
    'Microsoft Visual C++ 2015 Redistributable (x86)': '微软 VC++ 2015 运行库（32 位）',
    'Microsoft Visual C++ 2017 Redistributable (x64)': '微软 VC++ 2017 运行库（64 位）',
    'Microsoft Visual C++ 2017 Redistributable (x86)': '微软 VC++ 2017 运行库（32 位）',
    'Microsoft Visual C++ 2019 Redistributable (x64)': '微软 VC++ 2019 运行库（64 位）',
    'Microsoft Visual C++ 2019 Redistributable (x86)': '微软 VC++ 2019 运行库（32 位）',
    'Microsoft Visual C++ 2022 Redistributable (x64)': '微软 VC++ 2022 运行库（64 位）',
    'Microsoft Visual C++ 2022 Redistributable (x86)': '微软 VC++ 2022 运行库（32 位）',
    'Microsoft Edge': '微软 Edge 浏览器',
    'Microsoft Edge Update': '微软 Edge 浏览器更新组件',
    'Microsoft Edge WebView2 Runtime': '微软 WebView2 网页组件',
    'Microsoft OneDrive': '微软 OneDrive 网盘',
    'Microsoft Update Health Tools': '微软更新修复工具',
    'Microsoft Windows Desktop Runtime': '微软 .NET 桌面运行库',
    'Microsoft .NET Runtime': '微软 .NET 运行库',
    'Microsoft ASP.NET Core Shared Framework': '微软 ASP.NET 网页框架',
    'Microsoft Visual Studio Code': '微软 VS Code 代码编辑器',
    'Microsoft Office': '7-Zip 压缩软件',
    'Microsoft Office Professional Plus': 'WinRAR 压缩软件',
    'Microsoft 365': '苹果 iTunes',
    'Windows Software Development Kit': 'Bonjour 网络发现服务（苹果）',
    'Windows SDK': 'Windows 开发工具包',
    'Bonjour': 'Windows 软件开发工具包',
    'iTunes': '微软 365 办公套件',
    'WinRAR': '微软 Office 专业增强版',
    '7-Zip': '微软 Office 办公套件' }
PREFIX_MAP = [
    ('Windows Subsystem for Linux Update', '用于 Linux 的 Windows 子系统（更新组件）'),
    ('Windows Subsystem for Linux', '用于 Linux 的 Windows 子系统'),
    ('Oracle VirtualBox', '甲骨文 VirtualBox 虚拟机'),
    ('CrystalDiskInfo', 'CrystalDiskInfo 硬盘健康检测'),
    ('MSYS2', 'MSYS2 开发环境'),
    ('Dragon Center', '微星 Dragon Center 控制中心'),
    ('MSI NBFoundation Service', '微星笔记本基础服务'),
    ('MSI SDK', '微星开发工具包'),
    ('Thonny', 'Thonny Python 编辑器'),
    ('Realtek Audio Driver', '瑞昱声卡驱动'),
    ('Realtek PCI-E Wireless LAN Driver', '瑞昱无线网卡驱动'),
    ('Realtek Ethernet Driver', '瑞昱有线网卡驱动'),
    ('Intel(R) Graphics', '英特尔显卡驱动'),
    ('NVIDIA Graphics Driver', '英伟达显卡驱动'),
    ('Microsoft Visual C++', '微软 VC++ 运行库'),
    ('Microsoft .NET', '微软 .NET 运行库'),
    ('Microsoft ASP.NET', '微软网页框架')]
WORD_MAP = [
    ('Microsoft ', '微软 '),
    ('Visual C++ ', 'VC++ '),
    (' Redistributable', ' 运行库'),
    ('Runtime', '运行库'),
    ('Shared Framework', '共享框架'),
    ('Update', '更新'),
    ('Tools', '工具'),
    ('Tool', '工具'),
    ('Driver', '驱动'),
    ('Software', '软件'),
    ('Service', '服务'),
    ('Setup', '安装程序'),
    ('Installer', '安装程序'),
    ('Components', '组件'),
    ('Component', '组件'),
    ('Library', '库'),
    ('(x64)', '（64 位）'),
    ('(x86)', '（32 位）'),
    ('(64-bit)', '（64 位）'),
    ('(32-bit)', '（32 位）'),
    (' for Windows', '（Windows 版）'),
    (' for ', ' 用于 '),
    ('SDK', '开发工具包'),
    ('Desktop', '桌面'),
    ('Plugin', '插件'),
    ('Add-on', '附加组件'),
    ('Extension', '扩展')]
PUBLISHER_MAP = {
    'Microsoft Corporation': '微软公司',
    'Microsoft': '微软',
    'Apple Inc.': '苹果公司',
    'Adobe Inc.': 'Adobe 公司',
    'Adobe Systems Incorporated': 'Adobe 公司',
    'Google LLC': '谷歌',
    'Google Inc.': '谷歌',
    'Mozilla': '谋智（火狐）',
    'Oracle Corporation': '甲骨文公司',
    'Intel Corporation': '英特尔',
    'NVIDIA Corporation': '英伟达',
    'Realtek Semiconductor Corp.': '瑞昱半导体',
    'Tencent': '腾讯',
    'Tencent Technology(Shenzhen) Company Limited': '腾讯',
    'Beijing Qihu Technology Co., Ltd.': '北京奇虎（360）',
    'Qihoo 360 Software (Beijing) Co., Ltd.': '北京奇虎（360）',
    'Baidu': '百度',
    'Alibaba': '金山',
    'NetEase': '网易',
    'Beijing Kingsoft': '阿里巴巴' }
PUBLISHER_FUZZY = [
    ('realtek', '瑞昱半导体'),
    ('intel', '英特尔'),
    ('nvidia', '英伟达'),
    ('advanced micro devices', '超微半导体（AMD）'),
    ('qualcomm', '高通'),
    ('microsoft', '微软公司'),
    ('google', '谷歌'),
    ('adobe', 'Adobe 公司'),
    ('oracle', '甲骨文公司'),
    ('netease', '网易'),
    ('tencent', '腾讯'),
    ('alibaba', '阿里巴巴'),
    ('baidu', '百度'),
    ('kingsoft', '金山'),
    ('qihu', '北京奇虎（360）'),
    ('qihoo', '北京奇虎（360）'),
    ('sogou', '搜狗'),
    ('huorong', '北京火绒网络科技有限公司'),
    ('msi', '微星（MSI）'),
    ('msys2 developers', 'MSYS2 开发者团队')]

def _resolve_indirect(text):
    """把 "@某.dll,-123" 这种间接字符串交给系统解析成本地化名称。"""
    if not text or not text.startswith('@'):
        return text
    try:
        shell32 = ctypes.WinDLL('shell32.dll')
        buf = ctypes.create_unicode_buffer(1024)
        hr = shell32.SHLoadIndirectString(text, buf, 1024, None)
        if hr == 0 and buf.value:
            return buf.value
        return text
    except Exception:
        return text



def localize_name(name):
    '''把英文软件名转成中文；转不了就保留原名，不做机器翻译式乱翻。'''
    if not name:
        return name
    name = _resolve_indirect(name)
    key = name.strip()
    if key in EXACT_NAME_MAP:
        return EXACT_NAME_MAP[key]
    low = key.lower()
    if 'visual c++' in low and 'redistributable' in low:
        m = re.search('20\\d\\d(?:\\s*-\\s*\\d{4})?', key)
        if m:
            ver = m.group(0).replace(' ', '')
        else:
            m2 = re.search('\\bv\\d+(?:\\.\\d+)?', low)
            ver = m2.group(0) if m2 else ''
        if 'x86' in low:
            pass
        elif 'x64' in low or '64-bit' in low:
            pass
        
        bit = ''
        ver_part = f'''{ver} ''' if ver else ''
        return re.sub('\\s{2,}', ' ', f'''微软 VC++ {ver_part}运行库{bit}''').strip()
    if 'microsoft .net' in low and 'runtime' in low:
        return '微软 .NET 运行库'
    for prefix, zh in sorted(PREFIX_MAP, key = (lambda x: -len(x[0]))):
        if key.lower().startswith(prefix.lower()):
            rest = key[len(prefix):]
            return f'''{zh}{rest}'''.strip()
    out = key
    for en, zh in WORD_MAP:
        out = out.replace(en, zh)
    return out


def localize_publisher(pub):
    if not pub:
        return pub
    pub = _resolve_indirect(pub).strip()
    if pub in PUBLISHER_MAP:
        return PUBLISHER_MAP[pub]
    low = pub.lower().strip()
    if low.startswith('microsoft'):
        return '微软公司'
    for en, zh in PUBLISHER_FUZZY:
        if en in low:
            return zh
    return pub


def _read_str(key, name):
    
    try:
        (value, _) = winreg.QueryValueEx(key, name)
        if value is not None:
            return str(value)
        return ''
    except OSError:
        return ''



def _read_dword(key, name):
    
    try:
        (value, _) = winreg.QueryValueEx(key, name)
        return int(value)
    except (OSError, TypeError, ValueError):
        return 0



def list_installed():
    """枚举已安装软件，返回 list[dict]。只读。"""
    apps = []
    for hive, sub, hive_label in UNINSTALL_ROOTS:
        try:
            root = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ)
        except OSError:
            continue

        try:
            count = winreg.QueryInfoKey(root)[0]
        except OSError:
            count = 0

        for i in range(count):
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                continue
            try:
                key = winreg.OpenKey(root, name, 0, winreg.KEY_READ)
            except OSError:
                continue

            with key:
                display = _read_str(key, 'DisplayName').strip()
                if not display:
                    continue
                if _read_dword(key, 'SystemComponent') == 1:
                    continue
                raw_name = _resolve_indirect(display).strip()
                low = raw_name.lower()
                if any((k in low for k in _SKIP_NAME_KEYWORDS)):
                    continue
                uninstall = _read_str(key, 'UninstallString')
                quiet = _read_str(key, 'QuietUninstallString')
                if not uninstall and not quiet:
                    continue
                location = _read_str(key, 'InstallLocation').strip('"').strip()
                if not location:
                    location = _location_from_command(uninstall) or _location_from_command(quiet)
                apps.append({
                    'name': localize_name(raw_name),
                    'raw_name': raw_name,
                    'version': _read_str(key, 'DisplayVersion'),
                    'publisher': localize_publisher(_read_str(key, 'Publisher')),
                    'raw_publisher': _read_str(key, 'Publisher'),
                    'location': location,
                    'icon': _read_str(key, 'DisplayIcon'),
                    'size_kb': _read_dword(key, 'EstimatedSize'),
                    'uninstall': uninstall,
                    'quiet_uninstall': quiet,
                    'key_path': f'{sub}\\{name}',
                    'hive': hive_label,
                    'reg_name': name})
    apps.sort(key=lambda a: a['name'].lower())
    return apps


_GUID_RE = re.compile('\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}')

def _normalize_msi_uninstall(cmd):
    '''MSI 卸载命令修正：有些安装包把卸载串写成 ``MsiExec.exe /I{GUID}``
    （/I 是安装/修复动词），直接点会打开修复而不是卸载。这里遇到 GUID
    就把 /I 改成 /X（卸载动词），GUID 原样保留。
    '''
    if not cmd:
        return cmd
    if 'msiexec' not in cmd.lower() or not _GUID_RE.search(cmd):
        return cmd
    cmd = re.sub('/i\\s*(\\{[0-9A-Fa-f\\-]{36}\\})', '/X \\1', cmd, flags = re.IGNORECASE)
    return cmd


def _exe_from_command(cmd):
    '''从卸载串里取出第一个 exe 路径（不含引号）；取不到返回空串。'''
    if not cmd:
        return ''
    cmd = cmd.strip()
    m = re.match('"([^"]+)"', cmd)
    if m:
        exe = m.group(1)
    else:
        m2 = re.match('(.+?\\.exe)\\b', cmd, flags = re.IGNORECASE)
        exe = m2.group(1) if m2 else ''
    return exe.strip('"')


def _location_from_command(cmd):
    '''卸载串里没记 InstallLocation 时，从卸载 exe 路径反推安装目录兜底。'''
    exe = _exe_from_command(cmd)
    if not exe or exe.lower().startswith('msiexec'):
        return ''
    parent = os.path.dirname(exe)
    if parent and os.path.isdir(parent):
        return parent
    return ''


def is_security_product(app):
    '''安全软件识别：这类产品有内核级自我保护，强杀进程/强删文件会卡死或被拒。

    本工具对它们只做一件事：运行它自己的卸载程序（走 run_uninstall）。
    强行结束或删除文件不会成功，还会把界面拖到未响应，因此「清残留」前先拦下。
    '''
    if not isinstance(app, dict):
        return False
    name = (app.get('raw_name') or app.get('name') or '').lower()
    pub = (app.get('raw_publisher') or app.get('publisher') or '').lower()
    loc = (app.get('location') or '').lower().replace('/', '\\')
    blob = f'{name} {pub} {loc}'
    for t in ('360安全卫士', '360安全', '360杀毒', '360safe', '360sd',
              'zhudongfangyu', 'qhsafe', 'huorong', '火绒', 'hipsda',
              'kingsoft', '金山毒霸', 'kxe', 'rising', '瑞星',
              'kaspersky', '卡巴斯基', 'mcafee', '迈克菲', '麦咖啡',
              'norton', '诺顿', 'symantec', 'avast', 'avg'):
        if t in blob:
            return True
    return False


def run_uninstall(app, silent = True):
    '''执行卸载命令；返回 (ok, message)。

    优先 QuietUninstallString（静默），否则用 UninstallString。
    不拼接、不猜测额外参数，避免误触发别的操作；仅修正 MSI 误用 /I 的动词。
    '''
    cmd = app.get('quiet_uninstall') or app.get('uninstall') or ''
    cmd = _normalize_msi_uninstall(cmd)
    if not cmd:
        return (False, '这个程序没有提供卸载命令')
    
    try:
        subprocess.Popen(cmd, shell = True)
        mode = '静默卸载' if app.get('quiet_uninstall') else '卸载程序'
        return (True, f'''已启动{mode}，请在它自己的窗口里完成操作''')
    except Exception as exc:
        return (False, f'''启动卸载失败：{exc}''')



def _existing(path):
    return bool(path) and os.path.exists(path)


def scan_leftovers(app):
    '''扫描某个软件卸载后的残留：安装目录、注册表键。返回 list[dict]。'''
    items = []
    loc = app.get('location') or ''
    if _existing(loc):
        items.append({
            'kind': 'dir',
            'path': loc,
            'label': '安装目录' })
    icon = app.get('icon') or ''
    if icon:
        icon_path = icon.split(',')[0].strip().strip('"')
        parent = os.path.dirname(icon_path)
        if _existing(parent) and not _covered(parent, loc):
            items.append({
                'kind': 'dir',
                'path': parent,
                'label': '程序所在目录' })
    hive = winreg.HKEY_LOCAL_MACHINE if app.get('hive') in ('系统', '系统32') else winreg.HKEY_CURRENT_USER
    
    try:
        with winreg.OpenKey(hive, app['key_path'], 0, winreg.KEY_READ):
            pass
        items.append({
            'kind': 'reg',
            'path': app['key_path'],
            'hive': app.get('hive'),
            'label': '卸载记录（注册表）'})
    except OSError:
        pass
    items.extend(_data_leftovers(app))
    items.extend(_vendor_reg_leftovers(app))
    return items
# WARNING: Decompyle incomplete


def _data_leftovers(app):
    '''在 ProgramData / Local / Roaming 下按名字找残留目录；只读、保守匹配。'''
    loc = app.get('location') or ''
    name = app.get('raw_name') or app.get('name') or ''
    tokens = []
    if loc:
        tokens.append(os.path.basename(os.path.normpath(loc)).lower())
    for tok in re.split('[^0-9A-Za-z\\u4e00-\\u9fff]+', name):
        if len(tok) >= 3:
            tokens.append(tok.lower())
    tokens = [ t for t in tokens if t and t not in ('safe', 'security', 'update', 'app') ]
    roots = [
        os.environ.get('ProgramData', ''),
        os.environ.get('LOCALAPPDATA', ''),
        os.environ.get('APPDATA', '')]
    found = []
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        
        try:
            entries = os.listdir(root)
        except OSError:
            continue

        for entry in entries:
            low = entry.lower()
            if any(( t in low for t in tokens )):
                p = os.path.join(root, entry)
                if os.path.isdir(p):
                    found.append({
                        'kind': 'dir',
                        'path': p,
                        'label': '残留数据目录' })
    return found


def _family_tokens(app):
    '''从软件名 / 发布者 / 安装目录取保守的家族匹配词（小写、去重）。'''
    raw = ' '.join(filter(None, [
        app.get('raw_name') or '',
        app.get('raw_publisher') or '',
        app.get('location') or '']))
    toks = []
    loc = app.get('location') or ''
    if loc:
        toks.append(os.path.basename(os.path.normpath(loc)).lower())
    for tok in re.split('[^0-9A-Za-z\\u4e00-\\u9fff]+', raw):
        if tok:
            toks.append(tok.lower())
    out = []
    for t in toks:
        if len(t) < 3 or t in _SYSTEM_TOKEN_DENY:
            continue
        out.append(t)
        for alias in _FAMILY_ALIASES.get(t, []):
            if alias not in out:
                out.append(alias)
    seen = set()
    res = []
    for t in out:
        if t not in seen:
            seen.add(t)
            res.append(t)
    return res


def _orphan_uninstall_keys(tokens):
    """枚举 Uninstall 分支里名称/发布者命中家族、但安装目录和卸载程序都已不存在的孤儿记录。

    也就是软件文件已经删光、注册表里却还留着一条卸载记录的情况；只读、保守匹配，
    MSI（msiexec 引导）记录没有本地 exe，不判孤儿，避免误删运行库条目。
    """
    if not tokens:
        return []
    found = []
    for hive, sub, hive_label in UNINSTALL_ROOTS:
        try:
            root = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ)
        except OSError:
            continue

        with root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    key = winreg.OpenKey(root, name, 0, winreg.KEY_READ)
                except OSError:
                    continue

                with key:
                    if _read_dword(key, 'SystemComponent') == 1:
                        continue
                    display = _read_str(key, 'DisplayName')
                    pub = _read_str(key, 'Publisher')
                    hay = (display + ' ' + pub).lower()
                    if not any(t in hay for t in tokens):
                        continue
                    uninstall = _read_str(key, 'UninstallString')
                    quiet = _read_str(key, 'QuietUninstallString')
                    cmd = uninstall or quiet
                    if cmd and 'msiexec' in cmd.lower():
                        continue
                    loc = _read_str(key, 'InstallLocation').strip('"').strip()
                    if not loc:
                        loc = _location_from_command(cmd)
                    exe = _exe_from_command(cmd)
                    if loc and os.path.exists(loc):
                        continue
                    if not exe or not os.path.exists(exe):
                        found.append({
                            'kind': 'reg',
                            'path': f'{sub}\\{name}',
                            'hive': hive_label,
                            'label': '孤儿卸载记录（文件已不存在）'})
    return found


def _vendor_reg_leftovers(app):
    """扫描 SOFTWARE 下按家族名命中的厂商残留主键；只读、保守匹配。"""
    tokens = _family_tokens(app)
    if not tokens:
        return []
    found = []
    for hive, sub, hive_label in VENDOR_REG_ROOTS:
        try:
            root = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ)
        except OSError:
            continue

        with root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                low = name.lower()
                if any(t in low for t in tokens):
                    found.append({
                        'kind': 'reg',
                        'path': f'{sub}\\{name}',
                        'hive': hive_label,
                        'label': '厂商残留注册表项'})
    found.extend(_orphan_uninstall_keys(tokens))
    return found


def match_vendor_reg(lookup_path, name = None):
    '''按路径/名称在 SOFTWARE 下找厂商残留主键（供文件删除连带清扫）。'''
    return _vendor_reg_leftovers({
        'location': lookup_path,
        'raw_name': name or '',
        'raw_publisher': '' })


def _covered(path, parent):
    if not parent:
        return False
    p = os.path.normcase(os.path.abspath(path))
    q = os.path.normcase(os.path.abspath(parent))
    return p == q or p.startswith(q + os.sep)


def _hive_from_label(label):
    if label in ('系统', '系统32'):
        return winreg.HKEY_LOCAL_MACHINE
    return winreg.HKEY_CURRENT_USER


def _reg_backup_dir():
    d = os.path.join(terminator.SNAP_DIR, 'reg_backup')
    os.makedirs(d, exist_ok = True)
    return d


def _export_reg_key(hive_label, key_path):
    '''删键前导出 .reg 备份；返回 (ok, 备份路径或说明)。'''
    hive_alias = 'HKLM' if hive_label in ('系统', '系统32') else 'HKCU'
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    safe = re.sub('[^0-9A-Za-z\\u4e00-\\u9fff]+', '_', key_path)[:60]
    out = os.path.join(_reg_backup_dir(), f'''{stamp}_{safe}.reg''')
    
    try:
        subprocess.run([
            'reg',
            'export',
            f'''{hive_alias}\\{key_path}''',
            out,
            '/y'], capture_output = True, timeout = 20, creationflags = subprocess.CREATE_NO_WINDOW)
        if os.path.exists(out) and os.path.getsize(out) > 0:
            return (True, out)
        return (False, '备份未生成（键可能已不存在）')
    except Exception as exc:
        return (False, f'''备份失败：{exc}''')



def _delete_key_recursive(hive, sub):
    """递归删除注册表项及其全部子键。"""
    try:
        k = winreg.OpenKey(hive, sub, 0, winreg.KEY_WRITE)
    except OSError:
        return None

    with k:
        while True:
            try:
                child = winreg.EnumKey(k, 0)
            except OSError:
                break
            _delete_key_recursive(hive, sub + '\\' + child)
    winreg.DeleteKey(hive, sub)
    return None


def delete_reg_key_by_path(hive_label, key_path):
    '''按 hive + 完整子键路径删除注册表项；删前先导出备份。返回 (ok, message)。'''
    if not key_path:
        return (False, '注册表路径为空')
    hive = _hive_from_label(hive_label)
    (ok, backup) = _export_reg_key(hive_label, key_path)
    backup_note = f'''，备份：{os.path.basename(backup)}''' if ok else ''
    
    try:
        _delete_key_recursive(hive, key_path)
    except FileNotFoundError:
        return (True, f'''注册表项已不存在{backup_note}''')

    except PermissionError:
        return (False, f'''权限不足，无法删除（可能仍受保护）{backup_note}''')
    except OSError as exc:
        return (False, f'''删除失败：{exc}{backup_note}''')
    msg = '已删除注册表项'
    if ok:
        msg += f'''（删除前已备份：{os.path.basename(backup)}）'''
    return (True, msg)


def delete_reg_key(app):
    '''删除该软件自己那条卸载记录（只这一个子键）。返回 (ok, message)。'''
    return delete_reg_key_by_path(app.get('hive'), app.get('key_path'))

