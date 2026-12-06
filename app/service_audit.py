'''service_audit.py — 服务提权风险审计（只读，不改任何配置）。

为什么需要它
    很多"普通账号秒变最高权限"的问题，根源不在系统漏洞，而在服务配置：
        Windows 里以 SYSTEM / LocalService / NetworkService 身份运行的服务，
        如果它的可执行文件本身、或可执行文件所在目录，
        对普通用户（Users / Everyone / Authenticated Users / INTERACTIVE）有写权限，
        那么任何普通账号都能把这个程序换成自己的，服务下次启动就等于以 SYSTEM 跑你的代码。
    二是「未加引号的带空格路径」：ImagePath 写成
        C:\\Program Files\\Some App\\svc.exe   而不加引号时，
        系统会依次尝试 C:\\Program.exe、C:\\Program Files\\Some.exe ……，
        中间某个位置若普通用户可写，同样能劫持。

    Steam 客户端服务、各类游戏平台、旧版驱动/优化工具都出过这类配置问题。

本模块口径
    - 只读：只用 Get-CimInstance 枚举服务、Get-Acl 读 ACL，不启动/停止/修改服务；
    - 只标注风险与原因，处置由用户在界面上另行判断；
    - Windows 自带服务（System32 下的）默认跳过，避免满屏噪音；
    - 不提供任何利用手段，只做检测与给出加固方向。
'''
import json
import os
import subprocess
import time

RISK_RED = 'red'
RISK_AMBER = 'amber'
RISK_GREEN = 'green'

_PRIV_ACCOUNTS = ('localsystem', 'localservice', 'networkservice')

_PS_SCRIPT = r'''
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ErrorActionPreference='SilentlyContinue'
$aclCache=@{}
function Get-AclInfo($p){
  if($aclCache.ContainsKey($p)){ return ,$aclCache[$p] }
  $r=@()
  if(Test-Path -LiteralPath $p){
    $a=Get-Acl -LiteralPath $p
    if($a){ $r=@($a.Access | ForEach-Object {
      @{ Who=([string]$_.IdentityReference.Value); Rights=([string]$_.FileSystemRights); Allow=([string]$_.AccessControlType) }
    }) }
  }
  $aclCache[$p]=$r
  return ,$r
}
$out=@()
Get-CimInstance Win32_Service | ForEach-Object {
  $svc=$_
  $sn=([string]$svc.StartName).ToLower()
  if($sn -notmatch 'localsystem|localservice|networkservice'){ return }
  $bn=[string]$svc.PathName
  if(-not $bn){ return }
  $exe=$null
  if($bn -match '^\s*"([^"]+)"'){ $exe=$Matches[1] }
  elseif($bn -match '^\s*([^\s]+?\.exe)'){ $exe=$Matches[1] }
  if(-not $exe){ return }
  # Windows 自带服务一律跳过，省掉绝大部分 ACL 读取
  $low=$exe.ToLower()
  if($low -like '*\windows\system32\*' -or $low -like '*\windows\syswow64\*'){ return }
  $quoted = ($bn -match '^\s*"')
  $out += [PSCustomObject]@{
    Name=$svc.Name; Display=$svc.DisplayName; Start=$svc.StartName
    BinPath=$bn; Exe=$exe; Quoted=$quoted; ExeAcl=$null; DirAcl=$null
  }
}
foreach($s in $out){
  if($s.Exe){
    $s.ExeAcl = Get-AclInfo $s.Exe
    $d = Split-Path -Parent $s.Exe
    if($d){ $s.DirAcl = Get-AclInfo $d }
  }
}
$out | ConvertTo-Json -Depth 6 -Compress
'''


def _run_ps(script, timeout=90):
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
            capture_output=True, text=True, timeout=timeout,
            encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return p.stdout or ''
    except Exception:
        return ''


def _is_priv_account(name):
    return (name or '').strip().lower() in _PRIV_ACCOUNTS


# 普通用户能被授予的「写得进去」的权限位
_WRITE_TOKENS = ('write', 'modify', 'fullcontrol', 'takeownership', 'changepermissions',
                 'appenddata', 'createdirectories', 'delete', 'deletechild')
# 这些主体代表「低权用户」——它们能写就是提权口子
_LOW_PRIV_SUBJECTS = ('users', 'everyone', 'authenticated users', 'interactive',
                      'domain users', '终端用户')


def _lowpriv_write(acl_entries):
    '''返回 [(主体, 权限)] ，只含低权主体被授予写权限的项。'''
    hits = []
    if not acl_entries:
        return hits
    for e in acl_entries:
        who = (e.get('Who') or '').lower()
        rights = (e.get('Rights') or '').lower()
        allow = (e.get('Allow') or 'Allow').lower()
        if 'deny' in allow:
            continue
        if not any(s in who for s in _LOW_PRIV_SUBJECTS):
            continue
        if any(t in rights for t in _WRITE_TOKENS):
            hits.append((e.get('Who'), e.get('Rights')))
    return hits


def _norm(p):
    return (p or '').replace('\\', '/').lower()


def is_system32(exe):
    n = _norm(exe)
    return '/windows/system32/' in n or '/windows/syswow64/' in n


def audit_services():
    '''审计所有高权限服务，返回 findings 列表。'''
    findings = []
    raw = _run_ps(_PS_SCRIPT)
    if not raw.strip():
        return findings
    try:
        data = json.loads(raw)
    except Exception:
        return findings
    if isinstance(data, dict):
        data = [data]

    for s in data:
        name = s.get('Name') or ''
        display = s.get('Display') or name
        binpath = s.get('BinPath') or ''
        exe = s.get('Exe') or ''
        quoted = bool(s.get('Quoted'))
        key = 'svc:' + name

        if not exe:
            continue
        if is_system32(exe):
            continue  # Windows 自带服务，System32 默认受保护

        exe_w = _lowpriv_write(s.get('ExeAcl'))
        dir_w = _lowpriv_write(s.get('DirAcl'))

        if exe_w or dir_w:
            where = '服务程序本身' if exe_w else '服务程序所在目录'
            who = ', '.join(sorted({h[0] for h in (exe_w or dir_w)}))
            rights = ', '.join(sorted({h[1] for h in (exe_w or dir_w)}))
            findings.append({
                'kind': '服务提权',
                'level': RISK_RED,
                'key': key,
                'name': display,
                'pid': None,
                'path': exe,
                'service': name,
                'reason': (f'该服务以 {s.get("Start")} 身份运行，但{where}对普通用户可写（{who} 拥有 {rights}）：'
                           f'任何普通账号都可能替换这个程序，服务下次启动就以最高权限运行它。'
                           f'建议把权限收紧为只允许 SYSTEM/Administrators 写入。')})
            continue

        # 未加引号 + 路径含空格
        if (not quoted) and (' ' in exe) and binpath.strip().lower().startswith(exe.lower()):
            findings.append({
                'kind': '路径未加引号',
                'level': RISK_AMBER,
                'key': key,
                'name': display,
                'pid': None,
                'path': binpath,
                'service': name,
                'reason': (f'服务路径含空格却没加引号：{binpath}。'
                           f'系统会按空格逐段尝试执行，若中间位置有人能放文件，存在被劫持的可能；'
                           f'正常情况下应由安装程序写成带引号的完整路径。')})
    return findings


def count_by_level(findings):
    red = sum(1 for f in findings if f['level'] == RISK_RED)
    amber = sum(1 for f in findings if f['level'] == RISK_AMBER)
    green = sum(1 for f in findings if f['level'] == RISK_GREEN)
    return red, amber, green
