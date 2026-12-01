# -*- coding: utf-8 -*-
'''priorities.py — CPU 优先级类读写原语（纯 ctypes + kernel32，Win7 原生可用）。

口径（与工具整体红线一致）：
- 只读写 CPU 优先级类，不碰 CPU Sets、不碰未文档化的 IO / 内存优先级；
- 不经过 psutil ``nice()``：psutil 7.x 的 nice() 返回 ``Priority`` 枚举，
  5.9.8 返回整数，类型契约不稳定；优先级读写直接走 Win32 原生 API；
- 读用 ``PROCESS_QUERY_LIMITED_INFORMATION``，写用 ``PROCESS_SET_INFORMATION``，
  不申请 ``PROCESS_ALL_ACCESS``；
- 权限不足 / 进程已退出 / 其它异常一律静默返回错误码，由调用方计数，不弹窗。

优先级类比较必须走 :data:`PRIORITY_RANK` 显式映射，不能直接比原始数值：
NORMAL(0x20)、HIGH(0x80)、REALTIME(0x100) 数值上都小于 BELOW_NORMAL(0x4000)，
但调度优先级顺序并非如此。
'''
import ctypes
from ctypes import wintypes

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

# Win7 可用的六个 CPU 优先级类常量
IDLE_PRIORITY_CLASS = 0x00000040
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
NORMAL_PRIORITY_CLASS = 0x00000020
ABOVE_NORMAL_PRIORITY_CLASS = 0x00008000
HIGH_PRIORITY_CLASS = 0x00000080
REALTIME_PRIORITY_CLASS = 0x00000100

VALID_PRIORITY_CLASSES = {
    IDLE_PRIORITY_CLASS,
    BELOW_NORMAL_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS,
    ABOVE_NORMAL_PRIORITY_CLASS,
    HIGH_PRIORITY_CLASS,
    REALTIME_PRIORITY_CLASS,
}

# 调度优先级由低到高的显式档位映射
PRIORITY_RANK = {
    IDLE_PRIORITY_CLASS: 0,
    BELOW_NORMAL_PRIORITY_CLASS: 1,
    NORMAL_PRIORITY_CLASS: 2,
    ABOVE_NORMAL_PRIORITY_CLASS: 3,
    HIGH_PRIORITY_CLASS: 4,
    REALTIME_PRIORITY_CLASS: 5,
}

# 原始值 -> 中文标签（面向新手，不用“低/高”这类相对词）
PRIORITY_LABEL = {
    IDLE_PRIORITY_CLASS: '空闲',
    BELOW_NORMAL_PRIORITY_CLASS: '低于正常',
    NORMAL_PRIORITY_CLASS: '正常',
    ABOVE_NORMAL_PRIORITY_CLASS: '高于正常',
    HIGH_PRIORITY_CLASS: '高',
    REALTIME_PRIORITY_CLASS: '实时',
}

# rank -> 原始值，便于按档位升降一档
_RANK_TO_CLASS = {rank: cls for cls, rank in PRIORITY_RANK.items()}

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_SET_INFORMATION = 0x0200

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetPriorityClass.argtypes = [wintypes.HANDLE]
kernel32.GetPriorityClass.restype = wintypes.DWORD
kernel32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.SetPriorityClass.restype = wintypes.BOOL

# 错误分类常量
ERR_GONE = 'gone'            # 进程已退出 / 不存在
ERR_DENIED = 'denied'        # 权限不足
ERR_ERROR = 'error'          # 其它异常
ERR_INVALID_CLASS = 'invalid_class'  # 目标值不在合法常量内


def _classify_error(err: int) -> str:
    if err == 87:          # ERROR_INVALID_PARAMETER
        return ERR_GONE
    if err == 5:           # ERROR_ACCESS_DENIED
        return ERR_DENIED
    return ERR_ERROR


def read_priority(pid: int):
    '''读取进程优先级类。

    返回 ``(priority_class, error)``：成功时 ``error`` 为 None，
    ``priority_class`` 为六个合法常量之一；失败时 ``priority_class`` 为 None，
    ``error`` 为 gone / denied / error 之一。读不到不抛错。
    '''
    h = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None, _classify_error(ctypes.get_last_error())
    try:
        pc = kernel32.GetPriorityClass(h)
        if not pc:
            return None, _classify_error(ctypes.get_last_error())
        return int(pc), None
    finally:
        kernel32.CloseHandle(h)


def write_priority(pid: int, target_class: int):
    '''设置进程优先级类。

    返回 ``(ok, error)``。保护 / 自身 / REALTIME 等前置校验由调用方负责；
    本函数只做目标值合法性与系统调用结果判断。
    '''
    if target_class not in VALID_PRIORITY_CLASSES:
        return False, ERR_INVALID_CLASS
    h = kernel32.OpenProcess(_PROCESS_SET_INFORMATION, False, pid)
    if not h:
        return False, _classify_error(ctypes.get_last_error())
    try:
        ok = kernel32.SetPriorityClass(h, target_class)
        if not ok:
            return False, _classify_error(ctypes.get_last_error())
        return True, None
    finally:
        kernel32.CloseHandle(h)


def label_for(priority_class) -> str:
    '''原始优先级类 -> 中文标签；None 或未知值返回“未知”。'''
    if priority_class is None:
        return '未知'
    return PRIORITY_LABEL.get(priority_class, '未知')


def rank_for(priority_class):
    '''原始优先级类 -> 调度档位（0..5）；None 或未知值返回 None。'''
    if priority_class is None:
        return None
    return PRIORITY_RANK.get(priority_class)


def adjust_one_step(priority_class, direction: int):
    '''按档位升降一档。

    ``direction`` 为 -1 降一档，+1 升一档。返回目标优先级类；
    已在最低/最高档、原值未知时返回原值（不越界）。

    REALTIME 不在手动调整范围：输入为 REALTIME 时原样返回；提高方向
    最高只到 HIGH，不跨进 REALTIME。调用方仍应在前置校验中拦截 REALTIME。
    '''
    rank = rank_for(priority_class)
    if rank is None:
        return priority_class
    if priority_class == REALTIME_PRIORITY_CLASS:
        return priority_class
    target_rank = rank + direction
    target_rank = max(0, min(4, target_rank))
    return _RANK_TO_CLASS[target_rank]
