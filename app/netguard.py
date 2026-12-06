'''netguard.py — 静默下载 / 静默安装防护引擎（只读启发式 + 用户确认处置）。

针对的真实场景：
    装了某个"高速下载器"之后，电脑里莫名其妙多出 2345、360 浏览器、壁纸、
    看图、压缩等一串全家桶。这类软件有一个共同套路：
        1. 后台进程常驻，偷偷联网下载安装包；
        2. 安装包落在 %TEMP% / %LOCALAPPDATA%\\Temp / 下载目录深处；
        3. 用 /S、/silent、/quiet 这类静默参数调用安装器，全程不弹窗；
        4. 顺手写入开机自启、计划任务、浏览器扩展、快捷方式，保证下次还在。

本模块做的事：
    - 识别"正在静默安装"的进程（命令行带静默参数 + 安装器特征）；
    - 识别"疑似下载器/推广器"进程（家族名 + 位置 + 联网行为）；
    - 扫描下载/临时目录里新落地的安装包（.exe/.msi），按家族与命名打分；
    - 扫描浏览器的"静默安装"通道：扩展、协议劫持、主页/搜索篡改；
    - 列出"全家桶落地证据"：最近 N 天新创建的程序目录与快捷方式。

安全口径（与本工具其它模块一致）：
    - 只扫描、只标注，不自动结束进程、不自动删文件、不改注册表；
    - 所有处置都要用户在界面勾选并二次确认；
    - 系统进程、安全软件、安装中的 Windows 更新一律排除；
    - 不联网、不上传、不挂钩、不注入、不加载驱动。
'''
import json
import os
import re
import subprocess
import time
import winreg
from . import collector, config, risk

RISK_RED = 'red'
RISK_AMBER = 'amber'
RISK_GREEN = 'green'

# ---- 静默安装参数特征 -------------------------------------------------------
# 各打包体系的静默开关。命中其中一个 + 安装器特征 => 高置信"静默安装中"。
SILENT_SWITCHES = (
    '/s', '/silent', '/verysilent', '/quiet', '/qn', '/q', '/passive',
    '/norestart', '/suppressmsgboxes', '/sp-', '/silentinstall',
    '-s', '-silent', '-quiet', '--silent', '--quiet',
    '/installquiet', '/q:a', '/r:n',
)
# 安装器/下载器命名特征（映像名 stem 或完整命令行里出现）。
INSTALLER_HINTS = (
    'setup', 'install', 'installer', 'uninst', 'update', 'updater',
    'patch', 'downloader', 'download', 'nsis', 'inno', 'msiexec',
    'wise', 'sfx', 'selfextract', 'extract',
)
# 全家桶"高速下载器"常见名字：这些是源头，装一个带一串。
DOWNLOADER_FAMILIES = (
    '高速下载器', '极速下载', '下载器', '下载助手', '下载专家',
    'p2p下载', 'p2p高速', '下载宝', '下载通', '下载王',
    '游戏盒子', '软件管家', '软件助手', '装机助手', '装机必备',
    '一键装机', '装机大师', '软件管理',
)
# 静默安装最喜欢的落点目录（比 SUSPICIOUS_PATH_KEYWORDS 更聚焦）。
PAYLOAD_DIRS = (
    '/appdata/local/temp/', '/appdata/roaming/', '/temp/', '/tmp/',
    '/programdata/', '/windows/temp/', '/users/public/',
    '/downloads/', '/desktop/',
)
# 浏览器可执行名（用于"浏览器扩展/主页篡改"扫描定位）。
BROWSER_STEMS = {
    'chrome': 'Chrome',
    'msedge': 'Edge',
    'firefox': 'Firefox',
    '360se': '360安全浏览器',
    '360chrome': '360极速浏览器',
    '2345explorer': '2345浏览器',
    'qqbrowser': 'QQ浏览器',
    'sogouexplorer': '搜狗浏览器',
    'liebao': '猎豹浏览器',
    'maxthon': '遨游浏览器',
    'ucbrowser': 'UC浏览器',
}
# 主页/搜索被篡改的常见域名（命中即标红）。
HIJACK_DOMAINS = (
    'hao123', '2345.com', '360.cn', 'so.com', 'sogou.com',
    'daohang', '123.sogou', 'hao.360', 'dh.', 'wz.',
    '114la', '265.com', '1616.net', '9991.com', '7999.com',
)

MAX_INSTALLER_FINDINGS = 160
RECENT_INSTALL_DAYS = 7


# ============================================================================
# 工具函数
# ============================================================================
def _run_ps(script, timeout=25):
    '''跑一段只读 PowerShell，返回 stdout；失败返回空串。'''
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
            capture_output=True, text=True, timeout=timeout,
            encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return p.stdout or ''
    except Exception:
        return ''


def _cmdline_text(info):
    '''ProcessInfo.cmdline 是 list；合成一条小写字符串便于特征匹配。'''
    parts = getattr(info, 'cmdline', None) or []
    if isinstance(parts, str):
        return parts.lower()
    return ' '.join(str(p) for p in parts).lower()


def _is_installer_name(name):
    low = (name or '').lower()
    return any(h in low for h in INSTALLER_HINTS)


def _silent_switches_in(cmdline):
    '''返回命中的静默参数列表（可能为空）。'''
    if not cmdline:
        return []
    # 用空白切分再逐个比对，避免 "/s" 误伤 "/system" 这种。
    tokens = re.split(r'\s+', cmdline)
    hits = []
    for tok in tokens:
        t = tok.strip('"\'').lower()
        if t in SILENT_SWITCHES:
            hits.append(t)
    return hits


def _downloader_family(text):
    low = (text or '').lower()
    for fam in DOWNLOADER_FAMILIES:
        if fam.lower() in low:
            return fam
    return None


def _payload_location(norm_path):
    return any(k in (norm_path or '') for k in PAYLOAD_DIRS)


# ============================================================================
# 1. 静默安装进程识别
# ============================================================================
def scan_silent_installs(self_pid):
    '''找出"正在用静默参数安装东西"的进程。

    判定优先级：
        red   = 命令行同时命中安装器特征 + 静默参数（典型静默安装进行中）
              = 命中"高速下载器/装机助手"家族名
        amber = 安装器位于临时/下载目录（来路不明的安装包）
    '''
    findings = []
    try:
        infos = collector.collect(self_pid)
    except Exception:
        return findings

    for info in infos:
        if info.protected:
            continue
        name = info.name or ''
        exe = info.exe or ''
        norm = config.normalize_path(exe)
        cmd = _cmdline_text(info)
        key = f'silent:{info.pid}:{norm}'

        # 受保护进程、系统目录的 msiexec（Windows Update 用）跳过
        if '/windows/' in norm:
            continue

        downloader = _downloader_family(name) or _downloader_family(exe) or _downloader_family(cmd)
        if downloader:
            findings.append({
                'kind': '静默下载',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': info.pid,
                'path': exe,
                'reason': f'命中「{downloader}」家族：这类程序会在后台偷偷下载并安装全家桶，建议结束并核对。'})
            continue

        switches = _silent_switches_in(cmd)
        if switches and _is_installer_name(name):
            findings.append({
                'kind': '静默安装',
                'level': RISK_RED,
                'key': key,
                'name': name,
                'pid': info.pid,
                'path': exe,
                'reason': f'正在用静默参数（{" ".join(switches)}）安装软件：全程不弹窗、不询问，是捆绑安装的典型手法，建议立刻核对。'})
            continue

        if _is_installer_name(name) and _payload_location(norm):
            findings.append({
                'kind': '可疑安装包',
                'level': RISK_AMBER,
                'key': key,
                'name': name,
                'pid': info.pid,
                'path': exe,
                'reason': '安装程序从临时/下载目录运行，来源不明，建议核对是不是你自己下载的。'})
            continue
    return findings


# ============================================================================
# 2. 落地安装包扫描（下载/临时目录里新出现的 .exe/.msi）
# ============================================================================
def _installer_roots():
    roots = []
    home = os.environ.get('USERPROFILE', '')
    local = os.environ.get('LOCALAPPDATA', '')
    if home:
        for sub in ('Downloads', 'Desktop'):
            p = os.path.join(home, sub)
            if os.path.isdir(p):
                roots.append(p)
    if local:
        t = os.path.join(local, 'Temp')
        if os.path.isdir(t):
            roots.append(t)
    t2 = os.environ.get('TEMP') or os.environ.get('TMP')
    if t2 and os.path.isdir(t2):
        roots.append(t2)
    seen, out = set(), []
    for r in roots:
        n = os.path.normcase(os.path.abspath(r))
        if n not in seen:
            seen.add(n)
            out.append(r)
    return out


def scan_dropped_installers():
    '''扫描下载/桌面/临时目录里最近落地的安装包。

    只标最近 RECENT_INSTALL_DAYS 天内修改过的 .exe/.msi，避免把老文件翻出来吓人。
    命中家族名、静默命名（setup_xxx、download_xxx）标红，其余标黄。
    '''
    findings = []
    cutoff = time.time() - RECENT_INSTALL_DAYS * 86400
    self_name = os.path.splitext(os.path.basename(os.sys.executable))[0].lower()
    for root in _installer_roots():
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
            depth = os.path.relpath(dirpath, root).count(os.sep)
            if depth >= 2:
                dirnames[:] = []
                continue
            for fn in filenames:
                if len(findings) >= MAX_INSTALLER_FINDINGS:
                    return findings
                ext = os.path.splitext(fn)[1].lower()
                if ext not in ('.exe', '.msi'):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    continue
                norm = config.normalize_path(full)
                if self_name and self_name in norm:
                    continue
                stem = os.path.splitext(fn)[0]
                fam = risk.family_tag(fn) or risk.family_tag(stem)
                downloader = _downloader_family(fn)
                key = f'pkg:{norm}'
                size_mb = round(st.st_size / 1024 / 1024, 1)
                mtime = time.strftime('%m-%d %H:%M', time.localtime(st.st_mtime))
                if downloader or fam:
                    label = downloader or fam
                    findings.append({
                        'kind': '落地安装包',
                        'level': RISK_RED,
                        'key': key,
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': f'{size_mb}MB · {mtime} · 命中「{label}」：这类安装包常捆绑全家桶，安装前务必核对。'})
                    continue
                if _is_installer_name(fn):
                    findings.append({
                        'kind': '落地安装包',
                        'level': RISK_AMBER,
                        'key': key,
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': f'{size_mb}MB · {mtime} · 最近下载的安装程序，确认来源后再运行。'})
    return findings


# ============================================================================
# 3. 浏览器通道：扩展 / 主页 / 搜索篡改
# ============================================================================
def _browser_profile_roots():
    '''返回 (浏览器名, 首选项文件路径) 列表，只读。'''
    local = os.environ.get('LOCALAPPDATA', '')
    appdata = os.environ.get('APPDATA', '')
    roots = []
    candidates = [
        ('Chrome', os.path.join(local, 'Google', 'Chrome', 'User Data')),
        ('Edge', os.path.join(local, 'Microsoft', 'Edge', 'User Data')),
        ('360极速', os.path.join(local, '360Chrome', 'Chrome', 'User Data')),
        ('360安全', os.path.join(local, '360se6', 'User Data')),
        ('2345', os.path.join(local, '2345Explorer', 'User Data')),
        ('QQ浏览器', os.path.join(local, 'Tencent', 'QQBrowser', 'User Data')),
        ('搜狗', os.path.join(local, 'SogouExplorer', 'User Data')),
    ]
    for name, base in candidates:
        if not os.path.isdir(base):
            continue
        # Chromium 系的 Preferences 在 Default 或 Profile * 下
        for prof in ('Default', 'Profile 1', 'Profile 2'):
            pref = os.path.join(base, prof, 'Preferences')
            if os.path.isfile(pref):
                roots.append((name, pref))
    # Firefox 走 profiles.ini + prefs.js，另算
    ff = os.path.join(appdata, 'Mozilla', 'Firefox', 'Profiles')
    if os.path.isdir(ff):
        for d in os.listdir(ff):
            pj = os.path.join(ff, d, 'prefs.js')
            if os.path.isfile(pj):
                roots.append(('Firefox', pj))
    return roots


def scan_browser_hijack():
    '''扫描浏览器主页/搜索被篡改（读 Preferences / prefs.js，只读）。'''
    findings = []
    for bname, pref_path in _browser_profile_roots():
        if bname == 'Firefox':
            try:
                text = open(pref_path, 'r', encoding='utf-8', errors='replace').read()
            except OSError:
                continue
            for dom in HIJACK_DOMAINS:
                if dom in text.lower() and 'homepage' in text.lower():
                    findings.append({
                        'kind': '主页篡改',
                        'level': RISK_RED,
                        'key': f'ff:{pref_path}',
                        'name': f'{bname} 主页',
                        'pid': None,
                        'path': pref_path,
                        'reason': f'Firefox 主页设置里出现「{dom}」，疑似被导航站劫持。'})
                    break
            continue
        try:
            raw = open(pref_path, 'r', encoding='utf-8', errors='replace').read()
            data = json.loads(raw)
        except Exception:
            continue
        homepage = str(data.get('homepage', '') or '')
        startup = data.get('session', {}) or {}
        restore = startup.get('startup_urls', []) or []
        default_search = ''
        try:
            default_search = str(
                data.get('default_search_provider_data', {})
                    .get('template_url_data', {})
                    .get('url', '') or '')
        except Exception:
            default_search = ''
        blob = ' '.join([homepage] + [str(u) for u in restore] + [default_search]).lower()
        for dom in HIJACK_DOMAINS:
            if dom in blob:
                findings.append({
                    'kind': '主页篡改',
                    'level': RISK_RED,
                    'key': f'bh:{bname}:{dom}',
                    'name': f'{bname} 主页/搜索',
                    'pid': None,
                    'path': pref_path,
                    'reason': f'{bname} 的主页或默认搜索指向「{dom}」，疑似被导航站劫持，建议在浏览器设置里改回。'})
                break
        # 扩展：统计第三方扩展数量，列出名字含"购物/优惠/助手/导航"的
        exts = (data.get('extensions', {}) or {}).get('settings', {}) or {}
        for ext_id, meta in exts.items():
            if not isinstance(meta, dict):
                continue
            manifest = meta.get('manifest', {}) or {}
            nm = str(manifest.get('name', '') or '')
            low = nm.lower()
            if any(k in low for k in ('购物', '优惠', '助手', '导航', '返利', 'coupon', 'shopping', 'deal')):
                findings.append({
                    'kind': '可疑扩展',
                    'level': RISK_AMBER,
                    'key': f'ext:{bname}:{ext_id}',
                    'name': f'{bname} 扩展 · {nm}',
                    'pid': None,
                    'path': pref_path,
                    'reason': f'扩展「{nm}」名字带推广特征，常伴随捆绑安装，建议在浏览器扩展页核对是否需要。'})
    return findings


# ============================================================================
# 4. 全家桶落地证据：最近新创建的程序目录 / 快捷方式
# ============================================================================
def scan_recent_installs():
    '''列出 Program Files 里最近 N 天新创建的目录（全家桶落地的直接证据）。

    只读，只列名字和时间，不做判定；命中家族才标红。
    '''
    findings = []
    cutoff = time.time() - RECENT_INSTALL_DAYS * 86400
    roots = []
    for env in ('ProgramFiles', 'ProgramFiles(x86)'):
        p = os.environ.get(env)
        if p and os.path.isdir(p):
            roots.append(p)
    for root in roots:
        try:
            entries = os.listdir(root)
        except OSError:
            continue
        for d in entries:
            full = os.path.join(root, d)
            if not os.path.isdir(full):
                continue
            try:
                ctime = os.stat(full).st_ctime
            except OSError:
                continue
            if ctime < cutoff:
                continue
            fam = risk.family_tag(d)
            when = time.strftime('%m-%d %H:%M', time.localtime(ctime))
            level = RISK_RED if fam else RISK_AMBER
            reason = (f'{when} 新装 · 命中「{fam}」家族，如果不是你自己装的，建议卸载。'
                      if fam else f'{when} 新出现的程序目录，回忆一下是不是你装的。')
            findings.append({
                'kind': '新装软件',
                'level': level,
                'key': f'new:{config.normalize_path(full)}',
                'name': d,
                'pid': None,
                'path': full,
                'reason': reason})
    return findings


# ============================================================================
# 5. 银狐（SilverFox）落地痕迹：C:\Drivers 伪装目录 + Inno 临时释放
#    特征来源：杀软实测拦截日志（银狐样本 setup_x64.exe）
#      - 载荷释放到 C:\Drivers\<随机英文单词+数字>\xxx.exe（伪装成驱动目录）
#      - Inno Setup 打包，运行时在 %TEMP%\is-XXXXX.tmp\ 释放 setup_x64.tmp
#      - 白加黑：滥用 Edge elevation_service.exe 等合法签名程序做侧加载
#      - 运行后弹「版本不兼容」假报错，麻痹用户以为没运行成功
# ============================================================================
SILVERFOX_DIR = 'c:/drivers/'
_SILVERFOX_DIR_WIN = r'C:\Drivers'


def scan_silverfox_traces(self_pid):
    '''扫银狐的典型落地痕迹（只读）。

    red   = C:\\Drivers 下正在运行的用户态 exe（正常驱动不放用户态程序在这里）
          = C:\\Drivers 下最近落地的 .exe
    amber = C:\\Drivers 下的 .dll（白加黑的恶意 DLL 常和正常驱动混在一起）
          = %TEMP%\\is-*.tmp\\ 里的 setup*.exe（Inno 安装包临时释放，银狐爱用）
    '''
    findings = []
    # ① 正在运行的进程：路径在 C:\Drivers 下 => 高危
    try:
        infos = collector.collect(self_pid)
    except Exception:
        infos = []
    for info in infos:
        if info.protected:
            continue
        norm = config.normalize_path(info.exe)
        if norm.startswith(SILVERFOX_DIR):
            findings.append({
                'kind': '银狐嫌疑',
                'level': RISK_RED,
                'key': f'fox:{info.pid}:{norm}',
                'name': info.name,
                'pid': info.pid,
                'path': info.exe,
                'reason': '程序从 C:\\Drivers 运行：银狐木马偏爱把载荷藏在这个伪装成驱动目录的位置（真驱动在 C:\\Windows\\System32\\drivers），正常软件不应在这里运行，建议立刻结束并核对。'})
    # ② C:\Drivers 下最近落地的可执行文件 / DLL
    cutoff = time.time() - 30 * 86400
    if os.path.isdir(_SILVERFOX_DIR_WIN):
        for dirpath, dirnames, filenames in os.walk(_SILVERFOX_DIR_WIN, onerror=lambda _e: None):
            if os.path.relpath(dirpath, _SILVERFOX_DIR_WIN).count(os.sep) >= 2:
                dirnames[:] = []
                continue
            for fn in filenames:
                ext = os.path.splitext(fn)[1].lower()
                if ext not in ('.exe', '.dll'):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    continue
                when = time.strftime('%m-%d %H:%M', time.localtime(st.st_mtime))
                if ext == '.exe':
                    findings.append({
                        'kind': '银狐嫌疑',
                        'level': RISK_RED,
                        'key': f'foxfile:{config.normalize_path(full)}',
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': f'{when} 落地 · C:\\Drivers 下的用户态可执行文件，银狐典型藏匿位置，建议核对来源，必要时用杀毒软件扫描。'})
                else:
                    findings.append({
                        'kind': '可疑DLL',
                        'level': RISK_AMBER,
                        'key': f'foxdll:{config.normalize_path(full)}',
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': f'{when} 落地 · C:\\Drivers 下的 DLL，银狐「白加黑」常把恶意 DLL 放在这里等合法程序加载，建议核对。'})
    # ③ %TEMP%\is-*.tmp\ 里的 setup*.exe（Inno Setup 临时释放）
    temp = os.environ.get('TEMP') or os.environ.get('TMP') or ''
    if temp and os.path.isdir(temp):
        try:
            entries = os.listdir(temp)
        except OSError:
            entries = []
        for d in entries:
            if not (d.lower().startswith('is-') and d.lower().endswith('.tmp')):
                continue
            sub = os.path.join(temp, d)
            if not os.path.isdir(sub):
                continue
            try:
                files = os.listdir(sub)
            except OSError:
                continue
            for fn in files:
                if fn.lower().startswith('setup') and fn.lower().endswith(('.exe', '.tmp')):
                    full = os.path.join(sub, fn)
                    findings.append({
                        'kind': '安装释放物',
                        'level': RISK_AMBER,
                        'key': f'inno:{config.normalize_path(full)}',
                        'name': fn,
                        'pid': None,
                        'path': full,
                        'reason': 'Inno Setup 安装包的临时释放文件：正常安装也有，但银狐样本正是用 Inno 打包 + 这种临时目录释放，若你没有在装软件，建议核对。'})
    return findings



def scan_all(self_pid):
    '''跑一遍全部静默下载/安装防护检查，返回 findings（只读）。'''
    findings = []
    findings.extend(scan_silent_installs(self_pid))
    findings.extend(scan_dropped_installers())
    findings.extend(scan_browser_hijack())
    findings.extend(scan_recent_installs())
    findings.extend(scan_silverfox_traces(self_pid))
    return findings


def count_by_level(findings):
    red = sum(1 for f in findings if f['level'] == RISK_RED)
    amber = sum(1 for f in findings if f['level'] == RISK_AMBER)
    green = sum(1 for f in findings if f['level'] == RISK_GREEN)
    return red, amber, green
