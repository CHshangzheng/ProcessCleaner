'''fastcore.py — C++ 加速核心（fastcore.dll）的 Python 封装。

DLL 加载失败时各函数按原有约定返回 None / -1 / (-1, -1)，
调用方可回退纯 Python 实现。

注意：
- trim_working_sets(skip_names) 的保护名单由 Python 预处理：小写、去扩展名。
- dir_size / multi_dir_size 现在返回 (结果, 失败数)。
'''
import ctypes
import os
import sys
from ctypes import wintypes

_dll = None
_loaded = False


def _dll_path():
    base = getattr(sys, '_MEIPASS', None) or os.path.dirname(
        os.path.abspath(__file__)
    )
    return os.path.join(base, 'fastcore.dll')


def _load():
    global _loaded, _dll
    if _loaded:
        return _dll
    _loaded = True

    path = _dll_path()
    if not os.path.exists(path):
        return None

    try:
        lib = ctypes.WinDLL(path)

        lib.fc_enum_processes.restype = ctypes.c_int
        lib.fc_enum_processes.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_int,
        ]

        lib.fc_trim_working_sets.restype = ctypes.c_int
        # 双 NUL 结束的宽字符名单，用 wchar_t* 指针接收。
        lib.fc_trim_working_sets.argtypes = [
            ctypes.POINTER(ctypes.c_wchar),
        ]

        lib.fc_dir_size.restype = ctypes.c_longlong
        lib.fc_dir_size.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_int),
        ]

        lib.fc_delete_tree.restype = ctypes.c_int
        lib.fc_delete_tree.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_int),
        ]

        lib.fc_multi_dir_size.restype = ctypes.c_longlong
        lib.fc_multi_dir_size.argtypes = [
            ctypes.POINTER(ctypes.c_wchar),
            ctypes.POINTER(ctypes.c_int),
        ]

        _dll = lib
    except Exception:
        _dll = None

    return _dll


def available():
    return _load() is not None


def _normalize_skip_names(skip_names):
    '''保护进程名预处理：basename、去扩展名、小写。'''
    if not skip_names:
        return []

    if isinstance(skip_names, str):
        skip_names = [skip_names]

    out = []
    for raw in skip_names:
        if not raw:
            continue
        s = os.path.basename(str(raw).strip())
        s = os.path.splitext(s)[0].lower()
        if s:
            out.append(s)
    return out


def _pack_wide_list(items):
    '''生成 NUL 分隔、双 NUL 结束的宽字符缓冲区。

    返回 (buffer, pointer)，调用期间必须保留 buffer 引用。
    '''
    if items:
        text = '\x00'.join(items) + '\x00\x00'
    else:
        text = '\x00\x00'

    buf = (ctypes.c_wchar * (len(text) + 1))()
    for i, ch in enumerate(text):
        buf[i] = ch
    return buf, ctypes.cast(buf, ctypes.POINTER(ctypes.c_wchar))


def enum_processes():
    '''返回 list[dict(pid,name,exe,memory_bytes,cpu_100ns)]；DLL 不可用返回 None。'''
    lib = _load()
    if not lib:
        return None

    size = 4194304
    buf = ctypes.create_unicode_buffer(size)
    count = lib.fc_enum_processes(buf, size)
    if count <= 0:
        return []

    out = []
    for line in buf.value.split('\n'):
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) < 5:
            continue

        try:
            out.append({
                'pid': int(parts[0]),
                'name': parts[1],
                'exe': parts[2],
                'memory_bytes': int(parts[3]),
                'cpu_100ns': int(parts[4]),
            })
        except ValueError:
            continue

    return out


def trim_working_sets(skip_names=None):
    '''批量回收工作集；skip_names 内进程不回收。

    skip_names 可为进程名/路径列表，Python 会转小写并去扩展名。
    返回成功回收数；DLL 不可用返回 -1。
    '''
    lib = _load()
    if not lib:
        return -1

    names = _normalize_skip_names(skip_names)
    _buf, ptr = _pack_wide_list(names)

    try:
        return lib.fc_trim_working_sets(ptr)
    except Exception:
        return -1


def dir_size(path):
    '''递归统计目录字节数；返回 (size, failed)。DLL 不可用返回 (-1, -1)。'''
    lib = _load()
    if not lib:
        return (-1, -1)

    failed = ctypes.c_int(0)
    try:
        size = lib.fc_dir_size(path, ctypes.byref(failed))
        return (int(size), int(failed.value))
    except Exception:
        return (-1, -1)


def multi_dir_size(paths):
    '''一次统计多个目录总字节数；返回 (total, failed)。

    空字符串路径会被过滤。DLL 不可用或无有效路径返回 (-1, -1)。
    '''
    lib = _load()
    if not lib:
        return (-1, -1)

    if not paths:
        return (-1, -1)

    if isinstance(paths, str):
        paths = [paths]

    clean = [p for p in paths if p]
    if not clean:
        return (-1, -1)

    failed = ctypes.c_int(0)
    _buf, ptr = _pack_wide_list(clean)

    try:
        total = lib.fc_multi_dir_size(ptr, ctypes.byref(failed))
        return (int(total), int(failed.value))
    except Exception:
        return (-1, -1)


def delete_tree(path):
    '''递归删除目录；返回 (删除条目数, 失败数)，DLL 不可用返回 (-1, -1)。'''
    lib = _load()
    if not lib:
        return (-1, -1)

    failed = ctypes.c_int(0)
    try:
        removed = lib.fc_delete_tree(path, ctypes.byref(failed))
        return (removed, failed.value)
    except Exception:
        return (-1, -1)
