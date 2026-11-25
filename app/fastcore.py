# -*- coding: utf-8 -*-
"""fastcore.py — C++ 加速核心（fastcore.dll）的 Python 封装。

用途：一次系统调用批量枚举全部进程（pid / 名称 / 路径 / 工作集 / CPU累计），
比 psutil 逐进程查询快一个数量级；另外提供目录统计与递归删除。
DLL 加载失败时所有函数返回 None / 0，调用方自动回退到 psutil 实现。
"""

import ctypes
import os
import sys
from ctypes import wintypes

_dll = None
_loaded = False


def _dll_path():
    """在多种打包布局下定位 fastcore.dll：解压根目录 / exe 旁边 / 模块目录 / 上级目录。"""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(meipass)
    candidates.append(os.path.dirname(os.path.abspath(sys.executable)))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(here)
    candidates.append(os.path.dirname(here))
    for base in candidates:
        if base:
            p = os.path.join(base, "fastcore.dll")
            if os.path.exists(p):
                return p
    return os.path.join(here, "fastcore.dll")


def _load():
    global _dll, _loaded
    if _loaded:
        return _dll
    _loaded = True
    path = _dll_path()
    if not os.path.exists(path):
        return None
    try:
        lib = ctypes.WinDLL(path)
        lib.fc_enum_processes.restype = ctypes.c_int
        lib.fc_enum_processes.argtypes = [ctypes.c_wchar_p, ctypes.c_int]
        lib.fc_trim_working_sets.restype = ctypes.c_int
        lib.fc_trim_working_sets.argtypes = []
        lib.fc_dir_size.restype = ctypes.c_longlong
        lib.fc_dir_size.argtypes = [ctypes.c_wchar_p]
        lib.fc_delete_tree.restype = ctypes.c_int
        lib.fc_delete_tree.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
        lib.fc_multi_dir_size.restype = ctypes.c_longlong
        lib.fc_multi_dir_size.argtypes = [ctypes.c_wchar_p]
        _dll = lib
    except Exception:  # noqa: BLE001
        _dll = None
    return _dll


def available():
    return _load() is not None


def enum_processes():
    """返回 list[dict(pid,name,exe,memory_bytes,cpu_100ns)]；DLL 不可用返回 None。"""
    lib = _load()
    if not lib:
        return None
    size = 4 * 1024 * 1024
    buf = ctypes.create_unicode_buffer(size)
    count = lib.fc_enum_processes(buf, size)
    if count <= 0:
        return []
    out = []
    for line in buf.value.split("\n"):
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        try:
            out.append({
                "pid": int(parts[0]),
                "name": parts[1],
                "exe": parts[2],
                "memory_bytes": int(parts[3]),
                "cpu_100ns": int(parts[4]),
            })
        except ValueError:
            continue
    return out


def trim_working_sets():
    """批量回收所有可访问进程的工作集；返回成功数（DLL 不可用返回 -1）。"""
    lib = _load()
    if not lib:
        return -1
    return lib.fc_trim_working_sets()


def dir_size(path):
    """递归统计目录字节数；DLL 不可用返回 -1。"""
    lib = _load()
    if not lib:
        return -1
    try:
        return lib.fc_dir_size(path)
    except Exception:  # noqa: BLE001
        return -1


def multi_dir_size(paths):
    """一次统计多个目录的总字节数；DLL 不可用返回 -1。"""
    lib = _load()
    if not lib or not paths:
        return -1
    try:
        joined = "\0".join(paths) + "\0\0"
        return lib.fc_multi_dir_size(joined)
    except Exception:  # noqa: BLE001
        return -1


def delete_tree(path):
    """递归删除目录；返回 (删除条目数, 失败数)，DLL 不可用返回 (-1, -1)。"""
    lib = _load()
    if not lib:
        return -1, -1
    failed = ctypes.c_int(0)
    try:
        removed = lib.fc_delete_tree(path, ctypes.byref(failed))
        return removed, failed.value
    except Exception:  # noqa: BLE001
        return -1, -1
