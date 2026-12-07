# -*- coding: utf-8 -*-
'''probalance.py — 后台进程处理器（原 ProBalance 动态优先级调度）。

定位：
    - 会话内、纯内存状态，默认关闭；关闭或退出时全量还原；不落盘 journal/config；
    - 三档处理强度：
        priority  只把“正常 / 高于正常”的后台进程降到“低于正常”，不结束；
        standard  降级后仍持续高占用超过 KILL_AFTER_SECS 秒，结束它；
        boost     后台进程内存超 BOOST_MEM_MB 或持续高 CPU，直接结束；
    - 统一红线：系统程序、受保护进程、有窗口的、前台进程、自身、白名单一律不动；
    - 纯用户态、Win7 原生 API，不申请未文档化的 IO / 内存优先级。

已知边界：GUI 被强杀时跟踪表丢失，被降进程保持“低于正常”直到
进程退出或用户手动改回；同应用多进程只跳过前台 PID。
'''
import ctypes
import time
from ctypes import wintypes
from dataclasses import dataclass, field

from . import config, priorities

# —— 保守默认值（口径与现有 HIGH_CPU_PERCENT 一致：单核基线百分比，可 >100）——
BG_CPU_THRESHOLD = config.HIGH_CPU_PERCENT      # 50.0
SUSTAIN_SECS = 10          # 连续超阈值 10 秒才降级，过滤编译/解压/短时峰值
RESTORE_AFTER_SECS = 20    # 降级后低于阈值持续 20 秒才还原，避免降-还拉锯
MAX_DOWNGRADE_SECS = 120   # 单次降级最长 2 分钟，到点强制还原进冷却
COOLDOWN_SECS = 60         # 还原后 60 秒内不再降同一 PID
MAX_DOWNGRADES_PER_PID = 3 # 单 PID 本会话降级次数上限，到上限标 blocked

# —— 处理强度 ——
MODE_OFF = 'off'
MODE_PRIORITY = 'priority'   # 只降优先级
MODE_STANDARD = 'standard'   # 降级后仍高占用 → 结束
MODE_BOOST = 'boost'         # 内存/CPU 超线 → 直接结束

KILL_AFTER_SECS = 45         # standard：降级后持续高占用超过 45 秒 → 结束
BOOST_MEM_MB = 350.0         # boost：后台进程内存超过 350MB → 结束
BOOST_CPU_PERCENT = 25.0     # boost：持续 CPU 超过 25%（单核基线）→ 结束
BOOST_SUSTAIN_SECS = 8       # boost：连续满足 8 秒才动手，避开瞬时峰值

_TICK_SECS = 1.0           # 主窗口 QTimer 节拍（秒）
_SNAPSHOT_FRESH_SECS = 6.0 # 快照新鲜度：超时后只推进已跟踪项的计时


@dataclass
class _Tracked:
    pid: int
    name: str
    create_time: float
    original_class: int
    since: float
    downgrade_count: int = 1
    last_cpu: float = 0.0
    clear_ticks: int = 0
    fail_count: int = 0
    state: str = 'tracked'          # tracked / cooldown / blocked
    cooldown_until: float = 0.0


class ProBalanceEngine:
    '''后台进程处理状态机。线程约束：由主线程 QTimer 驱动，不在此开线程。'''

    def __init__(self, self_pid: int, mode: str = MODE_PRIORITY):
        self.self_pid = self_pid
        self.mode = mode
        self.enabled = False
        self.ignore_whitelist = False           # 仅“用户保护名单”可被忽略，系统关键进程永远不动
        self.tracked: dict[int, _Tracked] = {}
        self._observing: dict[int, dict] = {}   # pid -> {since, ticks}
        self._boost_obs: dict[int, int] = {}    # pid -> 连续满足 boost 条件的秒数
        self._blocked: set[int] = set()         # 达到次数上限，本会话不再降
        self.engaged = False                    # 仅 UI：本会话是否曾处理
        self.killed = 0                         # 本会话结束的后台进程数
        self._last_infos = []
        self._last_snapshot_at = 0.0
        self._notes: list[str] = []             # 内存级排障日志，不写盘

    # ------------------------------------------------------------------ 开关
    def set_mode(self, mode: str):
        self.mode = mode or MODE_PRIORITY

    def set_enabled(self, on: bool):
        if on and not self.enabled:
            self.enabled = True
            self._note('后台进程处理器已开启（仅本次运行有效）')
        elif not on and self.enabled:
            self.shutdown()

    def update_snapshot(self, infos):
        self._last_infos = list(infos or [])
        self._last_snapshot_at = time.monotonic()

    # ------------------------------------------------------------------ 节拍
    def tick(self, infos=None, now=None):
        if not self.enabled:
            return
        now = now or time.monotonic()
        if infos is not None:
            self.update_snapshot(infos)

        for pid in list(self.tracked):
            self._tick_one(pid, now)

        if now - self._last_snapshot_at <= _SNAPSHOT_FRESH_SECS:
            self._scan_candidates(now)

    def _tick_one(self, pid: int, now: float):
        t = self.tracked[pid]
        if t.state == 'cooldown':
            if now >= t.cooldown_until:
                self.tracked.pop(pid, None)
            return
        if t.state == 'blocked':
            return

        cur, err = priorities.read_priority(pid)
        if err == priorities.ERR_GONE:
            self.tracked.pop(pid, None)
            self._observing.pop(pid, None)
            return
        if err is not None:
            # 权限不足/其它读失败：不重试突破，累计到上限后保守移除
            t.fail_count += 1
            if t.fail_count >= 3:
                self.tracked.pop(pid, None)
            return
        if cur != priorities.BELOW_NORMAL_PRIORITY_CLASS:
            # 外部已改值：不写回，直接移出跟踪
            self.tracked.pop(pid, None)
            self._observing.pop(pid, None)
            self._note(f'PID {pid} 优先级被外部改动，停止跟踪')
            return

        info = self._find(pid)
        if info is None or not self._same_process(t, info):
            self.tracked.pop(pid, None)
            self._observing.pop(pid, None)
            self._note(f'PID {pid} 身份核对不一致（疑似复用），停止跟踪')
            return

        t.last_cpu = info.cpu_percent
        if info.cpu_percent < BG_CPU_THRESHOLD:
            t.clear_ticks += 1
        else:
            t.clear_ticks = 0

        # 标准档：降级后仍持续高占用够久 → 直接结束，别一直拖着
        if (self.mode == MODE_STANDARD
                and now - t.since >= KILL_AFTER_SECS
                and t.last_cpu >= BG_CPU_THRESHOLD):
            self._kill(pid, t, info)
            return

        if t.clear_ticks >= RESTORE_AFTER_SECS or now - t.since >= MAX_DOWNGRADE_SECS:
            self._restore(pid, t, now)

    # ------------------------------------------------------------------ 候选
    def _scan_candidates(self, now: float):
        fg_pid = _foreground_pid()
        if fg_pid is None:
            # 拿不到前台窗口：本轮不降任何新进程，宁可漏降不可误降
            return
        for info in self._last_infos:
            pid = info.pid
            if pid in self.tracked or pid in self._blocked:
                continue

            # 强力档：内存或 CPU 超线的后台进程，连续满足若干秒直接结束
            if self.mode == MODE_BOOST:
                if self._boost_eligible(info, fg_pid):
                    n = self._boost_obs.get(pid, 0) + 1
                    self._boost_obs[pid] = n
                    if n >= BOOST_SUSTAIN_SECS:
                        self._kill_direct(info)
                    continue
                self._boost_obs.pop(pid, None)

            if not self._eligible(info, fg_pid):
                self._observing.pop(pid, None)
                continue

            obs = self._observing.get(pid)
            if obs is None:
                self._observing[pid] = {'since': now, 'ticks': 1}
                continue
            obs['ticks'] += 1
            if obs['ticks'] >= SUSTAIN_SECS:
                if self._downgrade(info, now):
                    self._observing.pop(pid, None)
                else:
                    self._observing.pop(pid, None)

    def _boost_eligible(self, info, fg_pid: int) -> bool:
        """强力档候选：无窗口、非保护、非前台、非自身、非高优先级。"""
        if self._is_protected(info) or info.restricted or info.has_window:
            return False
        if info.pid == fg_pid or info.pid == self.self_pid:
            return False
        if info.priority_class in (
                priorities.HIGH_PRIORITY_CLASS,
                priorities.REALTIME_PRIORITY_CLASS):
            return False
        if not info.exe or info.create_time <= 0:
            return False
        return (info.memory_mb >= BOOST_MEM_MB) or (info.cpu_percent >= BOOST_CPU_PERCENT)

    def _kill(self, pid: int, t: _Tracked, info):
        """结束已跟踪的后台进程，成功与否都移出跟踪表。"""
        self.tracked.pop(pid, None)
        self._observing.pop(pid, None)
        self._boost_obs.pop(pid, None)
        ok = self._do_terminate(info)
        if ok:
            self.killed += 1
            self._note(f'已结束后台进程 {t.name}({pid})：持续占用过高')
        else:
            self._note(f'结束 {t.name}({pid}) 未成功，转为还原优先级')
            self._restore(pid, t, time.monotonic())

    def _kill_direct(self, info):
        """强力档：未降级直接结束。"""
        pid = info.pid
        self._boost_obs.pop(pid, None)
        self._observing.pop(pid, None)
        ok = self._do_terminate(info)
        if ok:
            self.killed += 1
            self.engaged = True
            self._note(f'已结束后台进程 {info.name}({pid})：内存 {info.memory_mb:.0f}MB / CPU {info.cpu_percent:.0f}%')
        else:
            self._note(f'结束 {info.name}({pid}) 未成功（权限或已退出）')

    def _do_terminate(self, info) -> bool:
        try:
            from . import terminator
            r = terminator.terminate_one(info, self.self_pid)
            return r.get('status') in ('ended', 'already_gone')
        except Exception as exc:
            self._note(f'结束进程异常：{exc}')
            return False

    def _is_protected(self, info) -> bool:
        """三层保护：系统关键进程永远跳过；用户白名单可按开关忽略。"""
        if not info.protected:
            return False
        if self.ignore_whitelist and info.protect_reason == '用户保护名单':
            return False
        return True

    def _eligible(self, info, fg_pid: int) -> bool:
        if self._is_protected(info) or info.restricted or info.has_window:
            return False
        if info.pid == fg_pid or info.pid == self.self_pid:
            return False
        # 只降 NORMAL / ABOVE_NORMAL；HIGH、REALTIME、BELOW_NORMAL、IDLE 均不降
        if info.priority_class not in (
                priorities.NORMAL_PRIORITY_CLASS,
                priorities.ABOVE_NORMAL_PRIORITY_CLASS):
            return False
        if info.create_time <= 0 or not info.exe:
            return False
        if info.cpu_percent < BG_CPU_THRESHOLD:
            return False
        return True

    # ------------------------------------------------------------------ 写入
    def _downgrade(self, info, now: float) -> bool:
        cur, err = priorities.read_priority(info.pid)
        if err is not None or cur != info.priority_class:
            return False
        ok, _ = priorities.write_priority(info.pid, priorities.BELOW_NORMAL_PRIORITY_CLASS)
        if not ok:
            return False
        actual, _ = priorities.read_priority(info.pid)
        if actual != priorities.BELOW_NORMAL_PRIORITY_CLASS:
            return False
        self.tracked[info.pid] = _Tracked(
            pid=info.pid, name=info.name, create_time=info.create_time,
            original_class=cur, since=now)
        self.engaged = True
        self._note(f'已降低后台进程 {info.name}({info.pid}) 优先级')
        return True

    def _restore(self, pid: int, t: _Tracked, now: float, for_shutdown: bool = False):
        ok, err = priorities.write_priority(pid, t.original_class)
        if ok:
            actual, _ = priorities.read_priority(pid)
            ok = actual == t.original_class
        if not ok:
            t.fail_count += 1
            t.downgrade_count += 1
            self._note(f'还原 {t.name}({pid}) 失败：{err or "校验未通过"}')
            if t.downgrade_count >= MAX_DOWNGRADES_PER_PID:
                t.state = 'blocked'
                self._blocked.add(pid)
            return
        self._note(f'已还原 {t.name}({pid}) 优先级')
        if for_shutdown:
            self.tracked.pop(pid, None)
            return
        # 正常还原后进冷却，避免同 PID 立即再次被降
        t.state = 'cooldown'
        t.cooldown_until = now + COOLDOWN_SECS
        t.clear_ticks = 0
        t.fail_count = 0

    # ------------------------------------------------------------------ 互斥/关闭
    def forget(self, pid: int):
        '''结束进程前调用：只移除跟踪，不尝试还原（进程都要结束了，还原无意义）。'''
        self.tracked.pop(pid, None)
        self._observing.pop(pid, None)

    def shutdown(self):
        '''全量还原并清空状态。单个还原失败只记内存日志，不阻塞关闭、不重试轰炸。'''
        self.enabled = False
        now = time.monotonic()
        for pid in list(self.tracked):
            try:
                self._restore(pid, self.tracked[pid], now, for_shutdown=True)
            except Exception as exc:  # 关闭路径必须兜底，不让异常卡住退出
                self._note(f'关闭时还原 PID {pid} 异常：{exc}')
        self.tracked.clear()
        self._observing.clear()
        self._boost_obs.clear()
        self._blocked.clear()
        self.engaged = False

    # ------------------------------------------------------------------ 工具
    def status_text(self) -> str:
        if not self.enabled:
            return '后台进程处理：未启用'
        active = sum(1 for t in self.tracked.values() if t.state == 'tracked')
        label = {
            MODE_PRIORITY: '只降优先级',
            MODE_STANDARD: '降优先级并自动结束',
            MODE_BOOST: '强力清理',
        }.get(self.mode, '')
        return f'后台进程处理（{label}）：正在压 {active} 个，本次已结束 {self.killed} 个'

    def recent_notes(self, limit: int = 10) -> list[str]:
        return self._notes[-limit:]

    def _find(self, pid: int):
        for i in self._last_infos:
            if i.pid == pid:
                return i
        return None

    @staticmethod
    def _same_process(t: _Tracked, info) -> bool:
        return (abs(info.create_time - t.create_time) <= 1.0
                and info.name.lower() == t.name.lower())

    def _note(self, line: str):
        self._notes.append(line)
        if len(self._notes) > 200:
            self._notes = self._notes[-100:]


def _foreground_pid():
    '''取当前前台窗口所属 PID；拿不到返回 None（本轮不降新进程）。'''
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return int(pid.value) if pid.value else None
    except Exception:
        return None
