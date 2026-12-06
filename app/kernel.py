# -*- coding: utf-8 -*-
"""kernel.py — 内核驱动（PCKiller.sys）的加载、卸载与 IOCTL 客户端。

本模块封装两件事：
  1) 把一个 .sys 注册成内核服务并启动（sc create / start / query / stop）
  2) 通过 \\\\.\\PCKiller 设备的 DeviceIoControl 调用内核能力：
       - INFO   查询驱动版本
       - KILL   内核强杀进程（PsLookupProcessByProcessId + ObOpenObjectByPointer + ZwTerminateProcess）
       - DELETE 内核强删文件（多向量：FILE_DELETE_ON_CLOSE / IoCreateFileEx 忽略共享检查 / POSIX 语义 / ZwDeleteFile）

隔离虚拟机（Win10 19045，testsigning on）实测结论：
    - 自制 PCKiller.sys 经自签 CA + 代码签名后可被内核接受并 RUNNING
    - INFO 返回 version=0x00010001
    - KILL 可终止用户态进程（返回 ntstatus=0）
    - DELETE 可删除普通文件；对 FILE_SHARE_NONE 独占锁文件会返回共享冲突（NT 安全模型的设计边界，
      此类场景应走重启后删除队列）

安全边界：
    - 只有持有 SeDebugPrivilege 的调用方能打开设备（驱动内已校验）
    - 只处理调用方明确给出的 PID / 路径，pid 0 与 4 永远拒绝
    - 不常驻、不注册开机启动；服务默认 demand 启动
"""

import ctypes
import os
import shutil
import subprocess
import tempfile
import time
from ctypes import wintypes

CREATE_NO_WINDOW = 0x08000000


def is_admin():
    """当前进程是否具备管理员令牌。装/卸内核服务必须有。"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- 常量

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

IOCTL_PCK_KILL = 0x00222000
IOCTL_PCK_DELETE = 0x00222004
IOCTL_PCK_INFO = 0x00222008
IOCTL_PCK_DELETE_EX = 0x0022200C

PCK_DEVICE_PATH = r'\\.\PCKiller'
PCK_SERVICE_NAME = 'PCKiller'
PCK_DRIVER_NAME = 'PCKiller.sys'
PCK_VERSION_EXPECTED = 0x00010001


# ---------------------------------------------------------------- 结构体

class PCK_KILL_REQ(ctypes.Structure):
    _fields_ = [
        ('Pid', wintypes.ULONG),
        ('Reserved', wintypes.ULONG),
        ('Status', ctypes.c_long),
    ]


class PCK_DEL_REQ(ctypes.Structure):
    _fields_ = [
        ('Path', ctypes.c_wchar * 520),
        ('Status', ctypes.c_long),
    ]


class PCK_INFO_REQ(ctypes.Structure):
    _fields_ = [
        ('Version', wintypes.ULONG),
        ('Flags', wintypes.ULONG),
    ]


# ---------------------------------------------------------------- 内核32

_k32 = ctypes.WinDLL('kernel32', use_last_error=True)

_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                             ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                             ctypes.c_void_p]
_k32.CreateFileW.restype = wintypes.HANDLE

_k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.DeviceIoControl.restype = wintypes.BOOL

_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.restype = wintypes.BOOL

_advapi = ctypes.WinDLL('advapi32', use_last_error=True)


# ---------------------------------------------------------------- 设备句柄

def open_device():
    """打开 \\\\.\\PCKiller，失败返回 None。"""
    h = _k32.CreateFileW(PCK_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE,
                         0, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE_VALUE or not h:
        return None
    return h


def close_device(h):
    try:
        if h:
            _k32.CloseHandle(h)
    except Exception:
        pass


def _ioctl(h, code, in_obj):
    """发起一次 DeviceIoControl，返回 (ok, ret_bytes, win32err)。"""
    size = ctypes.sizeof(in_obj)
    out = ctypes.create_string_buffer(size)
    ret = wintypes.DWORD(0)
    ok = _k32.DeviceIoControl(h, code, ctypes.byref(in_obj), size,
                              out, size, ctypes.byref(ret), None)
    return (bool(ok), out.raw, ctypes.get_last_error())


# ---------------------------------------------------------------- 能力封装

def pck_info():
    """查询驱动版本。返回 dict(ok, version, raw_status)。"""
    h = open_device()
    if not h:
        return {'ok': False, 'version': 0, 'error': 'cannot open device (err=%d)' % ctypes.get_last_error()}
    try:
        req = PCK_INFO_REQ()
        ok, raw, err = _ioctl(h, IOCTL_PCK_INFO, req)
        if not ok:
            return {'ok': False, 'version': 0, 'error': 'ioctl failed err=%d' % err}
        r = PCK_INFO_REQ.from_buffer_copy(raw)
        return {'ok': True, 'version': int(r.Version), 'flags': int(r.Flags)}
    finally:
        close_device(h)


def pck_kill(pid):
    """内核强杀进程。返回 dict(ok, ntstatus)。"""
    h = open_device()
    if not h:
        return {'ok': False, 'ntstatus': None,
                'error': 'cannot open device (err=%d)' % ctypes.get_last_error()}
    try:
        req = PCK_KILL_REQ()
        req.Pid = int(pid) & 0xFFFFFFFF
        ok, raw, err = _ioctl(h, IOCTL_PCK_KILL, req)
        r = PCK_KILL_REQ.from_buffer_copy(raw)
        st = int(r.Status) & 0xFFFFFFFF
        if not ok:
            return {'ok': False, 'ntstatus': st, 'error': 'ioctl failed err=%d' % err}
        return {'ok': (st == 0), 'ntstatus': st}
    finally:
        close_device(h)


def pck_delete(path, posix_only=False):
    """内核强删文件。path 传 Win32 路径（C:\\...），内部转 \\??\\ 前缀。"""
    h = open_device()
    if not h:
        return {'ok': False, 'ntstatus': None,
                'error': 'cannot open device (err=%d)' % ctypes.get_last_error()}
    try:
        nt = '\\??\\' + os.path.abspath(path)
        req = PCK_DEL_REQ()
        req.Path = nt
        code = IOCTL_PCK_DELETE_EX if posix_only else IOCTL_PCK_DELETE
        ok, raw, err = _ioctl(h, code, req)
        r = PCK_DEL_REQ.from_buffer_copy(raw)
        st = int(r.Status) & 0xFFFFFFFF
        deleted = not os.path.exists(path)
        if not ok:
            return {'ok': False, 'ntstatus': st, 'deleted': deleted,
                    'error': 'ioctl failed err=%d' % err}
        return {'ok': (st == 0 and deleted), 'ntstatus': st, 'deleted': deleted}
    finally:
        close_device(h)


# ---------------------------------------------------------------- 服务装载

def _run(args):
    r = subprocess.run(args, capture_output=True, text=True,
                       creationflags=CREATE_NO_WINDOW, errors='ignore')
    return (r.returncode, ((r.stdout or '') + (r.stderr or '')).strip())


def load_driver(sys_path, name='PCDrvTest'):
    """把 sys_path 注册成内核服务并启动，返回 (ok, 详情)。"""
    if not os.path.isfile(sys_path):
        return (False, '文件不存在：' + str(sys_path))
    _run(['sc.exe', 'delete', name])
    rc, out = _run(['sc.exe', 'create', name, 'binPath=', sys_path,
                    'type=', 'kernel', 'start=', 'demand'])
    if rc != 0:
        return (False, '创建服务失败：' + out)
    rc2, out2 = _run(['sc.exe', 'start', name])
    return (rc2 == 0, out2)


def query_driver(name):
    """查询服务状态，返回 (running, 原始输出)。"""
    rc, out = _run(['sc.exe', 'query', name])
    return ('RUNNING' in out, out)


def stop_driver(name):
    """停止并删除内核服务（Best effort）。"""
    _run(['sc.exe', 'stop', name])
    time.sleep(0.5)
    _run(['sc.exe', 'delete', name])


def install_pckiller(sys_path, ca_cert=None, publisher_cert=None):
    """安装 PCKiller：可选导入自签 CA/发布者证书，落位驱动，建服务并启动。

    返回 dict(ok, steps=[...], running, info)
    """
    steps = []

    for cert, store in ((ca_cert, 'Root'), (publisher_cert, 'TrustedPublisher')):
        if cert:
            if not os.path.isfile(cert):
                steps.append('证书缺失：%s' % cert)
                continue
            rc, out = _run(['certutil', '-addstore', '-f', store, cert])
            steps.append('导入 %s -> %s rc=%d' % (os.path.basename(cert), store, rc))

    dst = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                       'System32', 'drivers', PCK_DRIVER_NAME)
    try:
        shutil.copy2(sys_path, dst)
        steps.append('驱动落位：%s (%d bytes)' % (dst, os.path.getsize(dst)))
    except Exception as e:
        steps.append('驱动落位失败：%s' % e)
        return {'ok': False, 'steps': steps, 'running': False, 'info': None}

    _run(['sc.exe', 'stop', PCK_SERVICE_NAME])
    time.sleep(0.3)
    _run(['sc.exe', 'delete', PCK_SERVICE_NAME])
    rc, out = _run(['sc.exe', 'create', PCK_SERVICE_NAME, 'type=', 'kernel',
                    'start=', 'demand', 'binPath=', 'System32\\drivers\\' + PCK_DRIVER_NAME])
    steps.append('sc create rc=%d' % rc)
    rc2, out2 = _run(['sc.exe', 'start', PCK_SERVICE_NAME])
    steps.append('sc start rc=%d %s' % (rc2, out2.replace('\n', ' ')[:160]))

    running, q = query_driver(PCK_SERVICE_NAME)
    info = pck_info() if running else None
    return {'ok': bool(running and info and info.get('ok')), 'steps': steps,
            'running': running, 'info': info, 'query': q}


def uninstall_pckiller():
    """停止服务并清除驱动文件。"""
    stop_driver(PCK_SERVICE_NAME)
    dst = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                       'System32', 'drivers', PCK_DRIVER_NAME)
    try:
        if os.path.isfile(dst):
            os.remove(dst)
            return (True, '已删除 ' + dst)
    except Exception as e:
        return (False, '删除失败：%s' % e)
    return (True, '服务已停止，驱动文件不存在')


def self_check():
    """供 UI 调用的一键自检：设备可打开 + 版本匹配。"""
    h = open_device()
    if not h:
        return {'ok': False, 'detail': '设备未就绪（驱动未加载或无 SeDebugPrivilege）'}
    close_device(h)
    info = pck_info()
    if not info.get('ok'):
        return {'ok': False, 'detail': 'INFO 调用失败：%s' % info.get('error')}
    v = info.get('version', 0)
    return {'ok': v == PCK_VERSION_EXPECTED,
            'detail': 'version=0x%08X (期望 0x%08X)' % (v, PCK_VERSION_EXPECTED),
            'version': v}


def test_capability():
    """拿一个系统自带驱动副本，检测本机内核驱动加载通道是否可用。

    返回 dict：ok / running / detail / query / src
    注意：这只证明「加载通道可用」，不代表能加载自制未签名驱动。
    """
    src = r'C:\Windows\System32\drivers\msisadrv.sys'
    if not os.path.isfile(src):
        src = r'C:\Windows\System32\drivers\null.sys'
    if not os.path.isfile(src):
        return {'ok': False, 'running': False, 'detail': '找不到可复制的系统驱动', 'src': ''}
    dst = os.path.join(tempfile.gettempdir(), 'pc_kernel_test.sys')
    try:
        shutil.copy2(src, dst)
    except Exception as e:
        return {'ok': False, 'running': False, 'detail': '复制驱动失败：%s' % e, 'src': src}
    (ok, detail) = load_driver(dst, 'PCKernelTest')
    (running, q) = query_driver('PCKernelTest')
    stop_driver('PCKernelTest')
    try:
        os.remove(dst)
    except Exception:
        pass
    return {'ok': ok and running, 'running': running, 'detail': detail,
            'query': q, 'src': src}
