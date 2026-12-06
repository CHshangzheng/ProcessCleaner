# -*- coding: utf-8 -*-
"""elevate.py — 权限检测与 SYSTEM 提权（全部走 Windows 公开接口）。

本模块的四件事，都已在隔离虚拟机里实测通过（Win10 19045）：
    1. get_integrity()    读当前进程完整性级别
                          Medium(8192) < High(12288) < System(16384)
    2. is_admin()         是否管理员令牌
    3. enable_privilege() 动态启用令牌里的特权（SeDebugPrivilege / SeLoadDriverPrivilege 等）
                          只影响当前进程，进程退出自动还原，不改系统
    4. run_as_system()    用 SYSTEM 身份跑一条命令（schtasks /ru SYSTEM）
                          实测拿到 nt authority\\system，完整性 S-1-16-16384

安全边界：
    - 不注入别的进程、不改注册表、不写服务
    - SYSTEM 任务用完立即删除，临时文件只留 .txt 结果
    - 本模块只做「有明确命令要跑」的提权，不常驻

用法：
    from app import elevate
    elevate.get_integrity()                  # ('Medium', 8192)
    elevate.run_as_system('whoami')          # (True, 'nt authority\\system')
    elevate.enable_privilege('SeDebugPrivilege')
"""

import ctypes
import ctypes.wintypes as wt
import datetime
import os
import subprocess
import time
import uuid

CREATE_NO_WINDOW = 0x08000000

# use_last_error=True 才能可靠拿到 API 的 GetLastError
_adv = ctypes.WinDLL('advapi32', use_last_error=True)
_k32 = ctypes.WinDLL('kernel32', use_last_error=True)

# 常量
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_PRIVILEGES = 0x0020
TokenIntegrityLevel = 25
SE_PRIVILEGE_ENABLED = 0x00000002

# SID 子权限（完整性级别 RID → 名称）
_IL_NAMES = {
    0x0000: 'Untrusted',
    0x1000: 'Low',
    0x2000: 'Medium',
    0x2100: 'MediumPlus',
    0x3000: 'High',
    0x3100: 'SystemPlus',
    0x4000: 'System',
    0x5000: 'Protected',
}


class LUID(ctypes.Structure):
    _fields_ = [('LowPart', wt.DWORD), ('HighPart', wt.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('Luid', LUID), ('Attributes', wt.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [('PrivilegeCount', wt.DWORD),
                ('Privileges', LUID_AND_ATTRIBUTES * 1)]


def _bind():
    """64 位下必须显式声明参数类型，否则 HANDLE 会被截断成 32 位。"""
    _k32.GetCurrentProcess.restype = wt.HANDLE
    _k32.CloseHandle.argtypes = [wt.HANDLE]
    _k32.CloseHandle.restype = wt.BOOL
    _adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    _adv.OpenProcessToken.restype = wt.BOOL
    _adv.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _adv.GetTokenInformation.restype = wt.BOOL
    _adv.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(LUID)]
    _adv.LookupPrivilegeValueW.restype = wt.BOOL
    _adv.AdjustTokenPrivileges.argtypes = [wt.HANDLE, wt.BOOL, ctypes.c_void_p,
                                           wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    _adv.AdjustTokenPrivileges.restype = wt.BOOL


_bind()


def get_integrity():
    """返回 (级别名, RID整数)。如 ('High', 12288)、('System', 16384)。"""
    h = wt.HANDLE()
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h)):
        return ('Unknown', 0)
    try:
        size = wt.DWORD(0)
        _adv.GetTokenInformation(h, TokenIntegrityLevel, None, 0, ctypes.byref(size))
        if not size.value:
            return ('Unknown', 0)
        buf = ctypes.create_string_buffer(size.value)
        if not _adv.GetTokenInformation(h, TokenIntegrityLevel, buf, size.value,
                                        ctypes.byref(size)):
            return ('Unknown', 0)
        sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        if not sid:
            return ('Unknown', 0)
        raw = ctypes.string_at(sid, 32)
        count = raw[1]
        if not count:
            return ('Unknown', 0)
        rid = int.from_bytes(raw[8 + (count - 1) * 4: 8 + count * 4], 'little')
        return (_IL_NAMES.get(rid, hex(rid)), rid)
    finally:
        _k32.CloseHandle(h)


def is_admin():
    """当前进程是否管理员。"""
    try:
        return bool(ctypes.WinDLL('shell32').IsUserAnAdmin())
    except Exception:
        return False


def enable_privilege(name):
    """启用当前进程令牌中的一个特权。返回 (ok, error_code)。

    name: 'SeDebugPrivilege' / 'SeLoadDriverPrivilege' / 'SeBackupPrivilege' ...
    令牌里没有该特权时返回 (False, 1300)（ERROR_NOT_ALL_ASSIGNED）。
    """
    h = wt.HANDLE()
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(),
                                 TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                 ctypes.byref(h)):
        return (False, ctypes.get_last_error())
    try:
        luid = LUID()
        if not _adv.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return (False, ctypes.get_last_error())
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        ok = _adv.AdjustTokenPrivileges(h, False, ctypes.byref(tp), 0, None, None)
        err = ctypes.get_last_error()
        return (bool(ok) and err == 0, err)
    finally:
        _k32.CloseHandle(h)


def _run_hidden(args):
    return subprocess.run(args, capture_output=True, text=True,
                          creationflags=CREATE_NO_WINDOW, errors='ignore')


def run_as_system(cmd, timeout=30):
    """用 SYSTEM 身份跑一条命令，返回 (ok, 输出文本)。

    原理：写一个临时 .cmd，用 schtasks 注册成 SYSTEM 计划任务，跑完删任务。
    实测在 Win10 19045 上拿到 nt authority\\system（完整性 S-1-16-16384）。
    """
    tn = 'PC_' + uuid.uuid4().hex[:8]
    tmp = os.environ.get('TEMP') or r'C:\Windows\Temp'
    bat = os.path.join(tmp, tn + '.cmd')
    out = os.path.join(tmp, tn + '.txt')
    try:
        with open(bat, 'w', encoding='gbk', errors='ignore') as f:
            f.write('@echo off\r\n')
            f.write('%s > "%s" 2>&1\r\n' % (cmd, out))
        _run_hidden(['schtasks', '/delete', '/tn', tn, '/f'])
        st = (datetime.datetime.now() + datetime.timedelta(minutes=2)).strftime('%H:%M')
        r = _run_hidden(['schtasks', '/create', '/tn', tn, '/tr', bat,
                         '/sc', 'once', '/st', st, '/ru', 'SYSTEM', '/f'])
        if r.returncode != 0:
            return (False, '创建 SYSTEM 任务失败：' + (r.stdout or '') + (r.stderr or ''))
        _run_hidden(['schtasks', '/run', '/tn', tn])
        for _ in range(timeout):
            if os.path.exists(out):
                break
            time.sleep(1)
        _run_hidden(['schtasks', '/delete', '/tn', tn, '/f'])
        if os.path.exists(out):
            with open(out, 'r', encoding='gbk', errors='ignore') as f:
                return (True, f.read())
        return (False, 'SYSTEM 任务未产生输出（可能被策略拦截）')
    finally:
        try:
            if os.path.exists(bat):
                os.remove(bat)
        except Exception:
            pass


def delete_as_system(paths, timeout=90):
    """用 SYSTEM 身份强制删除一批路径，作为普通删除全部失败后的最后兜底。

    SYSTEM 令牌 22 项特权全开（SeTakeOwnership/SeRestore/SeBackup 等），
    对 TrustedInstaller 之外、被其他账户或服务占住的文件权限最有效。
    文件走 del /f /a，目录走 rmdir /s /q；删完逐项复查，仍存在的如实回传。
    返回 (ok, 说明)。ok=True 表示所有给定路径都已不存在。
    """
    real = [p for p in paths if p]
    if not real:
        return (True, '没有需要删除的路径')
    tmp = os.environ.get('TEMP') or r'C:\Windows\Temp'
    tn = 'PCD_' + uuid.uuid4().hex[:8]
    bat = os.path.join(tmp, tn + '.cmd')
    try:
        lines = ['@echo off']
        for p in real:
            q = '"' + p.replace('"', '') + '"'
            lines.append('del /f /q /a %s >nul 2>&1' % q)
            lines.append('rmdir /s /q %s >nul 2>&1' % q)
        lines.append('echo done>nul')
        with open(bat, 'w', encoding='gbk', errors='ignore') as f:
            f.write('\r\n'.join(lines) + '\r\n')
        _run_hidden(['schtasks', '/delete', '/tn', tn, '/f'])
        st = (datetime.datetime.now() + datetime.timedelta(minutes=2)).strftime('%H:%M')
        r = _run_hidden(['schtasks', '/create', '/tn', tn, '/tr', bat, '/sc', 'once',
                         '/st', st, '/ru', 'SYSTEM', '/f'])
        if r.returncode != 0:
            return (False, '创建 SYSTEM 删除任务失败（需要管理员身份）')
        _run_hidden(['schtasks', '/run', '/tn', tn])
        # 轮询：等到所有路径消失或超时（SYSTEM 任务启动有 1~3 秒延迟）
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not any(os.path.exists(p) for p in real):
                break
            time.sleep(1)
        _run_hidden(['schtasks', '/delete', '/tn', tn, '/f'])
        still = [p for p in real if os.path.exists(p)]
        if not still:
            return (True, 'SYSTEM 权限已删除')
        return (False, '%d 项仍然存在' % len(still))
    except Exception as exc:
        return (False, 'SYSTEM 删除异常：%s' % exc)
    finally:
        try:
            if os.path.exists(bat):
                os.remove(bat)
        except Exception:
            pass


def capability_report():
    """一键体检：返回当前权限能力的 dict，给界面展示用。"""
    (il, rid) = get_integrity()
    return {
        'admin': is_admin(),
        'integrity': il,
        'integrity_rid': rid,
        'is_system': il == 'System',
        'debug_priv': enable_privilege('SeDebugPrivilege')[0],
        'load_driver_priv': enable_privilege('SeLoadDriverPrivilege')[0],
    }
