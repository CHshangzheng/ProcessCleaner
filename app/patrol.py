# -*- coding: utf-8 -*-
"""patrol.py — 防护巡检（用户态、只读启发式）。

口径（与主程序一致的安全边界）：
    - 只扫描、只标注风险等级，不自动结束进程、不自动删文件；处置由用户在界面确认；
    - 命中捆绑家族、伪装双重扩展名、临时/下载目录运行等情况标红/黄；
    - 系统进程、安全软件、反作弊、输入法等受保护对象不列入风险；
    - 不注入别的进程、不挂钩系统接口、不加载驱动，全部走公开只读接口。

风险等级：
    red   红色：命中已知捆绑/广告家族，或伪装成文档的可执行文件，建议优先核对；
    amber 黄色：位置或身份存疑（下载/桌面/临时目录、取不到路径、占用偏高），先核对；
    green 绿色：当前看是正常项，仅作背景参考。
"""

import json
import os
import subprocess
import sys
import time

import psutil

from . import collector, config, droptarget, persistence, risk, services, watchlist

RISK_RED = "red"
RISK_AMBER = "amber"
RISK_GREEN = "green"

# 纳入文件巡检的可执行/脚本扩展名。
EXEC_EXTS = {
    ".exe", ".com", ".scr", ".msi", ".bat", ".cmd",
    ".ps1", ".vbs", ".js", ".jar",
}

# 伪装文档：双重扩展名里夹在真实扩展名前面的“文档后缀”。
_DOC_DECOY_EXTS = (
    ".txt", ".doc", ".docx", ".pdf", ".jpg", ".jpeg", ".png",
    ".zip", ".rar", ".7z", ".xlsx", ".xls", ".ppt", ".pptx",
)

# 文件巡检最多列出多少条，避免大目录把界面淹了。
MAX_FILE_FINDINGS = 200

# 只看最近 14 天内改动过的可执行文件，老文件不重复打扰。
RECENT_DAYS = 14


def _family_of(name, path=""):
    """返回命中的捆绑家族名，没命中返回 None。"""
    fam = risk.family_tag(name or "")
    if fam:
        return fam
    base = os.path.basename((path or "").lower())
    return risk.family_tag(base)


def _double_ext(filename):
    """判断是不是「报表.txt.exe」这类双重扩展名伪装。"""
    parts = (filename or "").lower().split(".")
    if len(parts) < 3:
        return False
    ext = "." + parts[-1]
    prev = "." + parts[-2]
    return ext in EXEC_EXTS and prev in _DOC_DECOY_EXTS


def _suspicious_loc(norm_path):
    """路径是否落在临时/下载/桌面/漫游目录这类身份存疑位置。"""
    if not norm_path:
        return True
    return any(k in norm_path for k in config.SUSPICIOUS_PATH_KEYWORDS)


def _watched_roots():
    """文件巡检目录：下载、桌面，以及当前挂载的可移动磁盘。"""
    roots = []
    for env in ("USERPROFILE",):
        home = os.environ.get(env, "")
        if home:
            for sub in ("Downloads", "Desktop"):
                p = os.path.join(home, sub)
                if os.path.isdir(p):
                    roots.append(p)
    try:
        for part in psutil.disk_partitions(all=False):
            if "removable" in (part.opts or "").lower():
                if os.path.isdir(part.mountpoint):
                    roots.append(part.mountpoint)
    except Exception:  # noqa: BLE001
        pass
    # 去重，保持顺序。
    seen, out = set(), []
    for r in roots:
        nr = os.path.normcase(os.path.abspath(r))
        if nr not in seen:
            seen.add(nr)
            out.append(r)
    return out


def _scan_processes(self_pid):
    findings = []
    try:
        infos = collector.collect(self_pid)
    except Exception:  # noqa: BLE001
        return findings

    for info in infos:
        if info.protected:
            continue  # 系统/安全软件/输入法等受保护对象不进风险表

        norm = config.normalize_path(info.exe)
        fam = info.family or _family_of(info.name, info.exe)
        key = f"proc:{info.pid}:{norm}"

        if fam:
            findings.append({
                "kind": "进程", "level": RISK_RED, "key": key,
                "name": info.name, "pid": info.pid, "path": info.exe,
                "reason": f"疑似{fam}后台/捆绑程序，建议核对后再决定是否结束。",
            })
            continue

        if info.restricted or not info.exe:
            # 取不到路径多为系统服务（权限隔离），按保守口径归为正常，不打扰用户。
            findings.append({
                "kind": "进程", "level": RISK_GREEN, "key": key,
                "name": info.name, "pid": info.pid, "path": "",
                "reason": "取不到路径（常见于系统服务），先不打扰。",
            })
            continue

        if _suspicious_loc(norm):
            findings.append({
                "kind": "进程", "level": RISK_AMBER, "key": key,
                "name": info.name, "pid": info.pid, "path": info.exe,
                "reason": "运行在下载/桌面/临时目录，来源不明，建议核对。",
            })
            continue

        if "占用偏高" in info.tags:
            findings.append({
                "kind": "进程", "level": RISK_AMBER, "key": key,
                "name": info.name, "pid": info.pid, "path": info.exe,
                "reason": "CPU 占用偏高，建议先核对它是什么程序。",
            })
            continue

        findings.append({
            "kind": "进程", "level": RISK_GREEN, "key": key,
            "name": info.name, "pid": info.pid, "path": info.exe,
            "reason": "普通后台程序，当前看正常。",
        })
    return findings


def _scan_files():
    findings = []
    cutoff = time.time() - RECENT_DAYS * 86400
    self_markers = config.self_process_markers()

    for root in _watched_roots():
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
            # 可移动盘/目录可能很深，限制两层深度。
            depth = os.path.relpath(dirpath, root).count(os.sep)
            if depth >= 2:
                dirnames[:] = []
                continue
            for fn in filenames:
                if len(findings) >= MAX_FILE_FINDINGS:
                    return findings
                ext = os.path.splitext(fn)[1].lower()
                full = os.path.join(dirpath, fn)

                # 快捷方式：解析指向，只核对家族命中（不把普通 lnk 列出来打扰）。
                if ext == ".lnk":
                    target = droptarget.resolve_lnk(full)
                    fam = _family_of(fn, target or full)
                    if fam:
                        findings.append({
                            "kind": "快捷方式", "level": RISK_RED,
                            "key": f"lnk:{config.normalize_path(full)}",
                            "name": fn, "pid": None, "path": target or full,
                            "reason": f"快捷方式指向{fam}家族程序，建议核对来源。",
                        })
                    continue
                if ext not in EXEC_EXTS:
                    continue
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    continue
                norm = config.normalize_path(full)
                if any(m and m in norm for m in self_markers):
                    continue  # 本工具自己的安装包不算风险

                fam = _family_of(fn, full)
                key = f"file:{norm}"

                if _double_ext(fn) or fam:
                    reason = "伪装成文档的可执行文件，建议先查来源再运行。" if _double_ext(fn) \
                        else f"文件名命中{fam}家族，建议核对。"
                    findings.append({
                        "kind": "文件", "level": RISK_RED, "key": key,
                        "name": fn, "pid": None, "path": full, "reason": reason,
                    })
                else:
                    findings.append({
                        "kind": "文件", "level": RISK_AMBER, "key": key,
                        "name": fn, "pid": None, "path": full,
                        "reason": "下载/桌面/U盘里的可执行文件，运行前建议核对来源。",
                    })
    return findings


def _scan_startups():
    findings = []
    try:
        items = services.list_startup_items()
    except Exception:  # noqa: BLE001
        return findings

    for item in items:
        cmd = item.get("command", "") or ""
        name = item.get("value_name", "") or ""
        norm = config.normalize_path(cmd)
        fam = _family_of(name, cmd)
        key = f"startup:{item['root']}:{name}"

        if fam:
            findings.append({
                "kind": "自启项", "level": RISK_RED, "key": key,
                "name": name, "pid": None, "path": cmd,
                "reason": f"开机自启项命中{fam}家族，建议核对。",
            })
        elif _suspicious_loc(norm):
            findings.append({
                "kind": "自启项", "level": RISK_AMBER, "key": key,
                "name": name, "pid": None, "path": cmd,
                "reason": "自启命令指向临时/下载目录，建议核对。",
            })
        else:
            findings.append({
                "kind": "自启项", "level": RISK_GREEN, "key": key,
                "name": name, "pid": None, "path": cmd, "reason": "普通开机自启项。",
            })
    return findings


def _scan_services():
    findings = []
    try:
        svcs = list(services._win_service_query())
    except Exception:  # noqa: BLE001
        return findings

    for svc in svcs:
        name = svc.get("name", "") or ""
        if services.is_protected_service(name):
            continue
        display = svc.get("display_name", "") or ""
        binpath = svc.get("binpath", "") or ""
        fam = _family_of(display, binpath) or _family_of(name, binpath)
        norm = config.normalize_path(binpath)
        missing = services.binpath_missing(binpath)
        key = f"service:{name}"

        if fam:
            findings.append({
                "kind": "服务", "level": RISK_RED, "key": key,
                "name": display or name, "pid": None, "path": binpath,
                "reason": f"服务命中{fam}家族，建议核对。",
            })
        elif missing:
            findings.append({
                "kind": "服务", "level": RISK_AMBER, "key": key,
                "name": display or name, "pid": None, "path": binpath,
                "reason": "服务登记还在，但对应的程序文件已经不存在，多半是卸载残留服务，建议核对后清理。",
            })
        elif binpath and _suspicious_loc(norm):
            findings.append({
                "kind": "服务", "level": RISK_AMBER, "key": key,
                "name": display or name, "pid": None, "path": binpath,
                "reason": "服务程序位于临时/下载目录，建议核对。",
            })
    return findings


def _scan_tasks():
    """枚举计划任务命令行，命中家族或指向临时/下载目录的列入核对（只读）。"""
    findings = []
    ps = (
        "Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { "
        "$t=$_; $t.Actions | ForEach-Object { "
        "[PSCustomObject]@{Name=$t.TaskName; Path=$t.TaskPath; Exec=$_.Execute; Args=$_.Arguments} } } "
        "| ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=40,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        data = json.loads(out.stdout or "[]")
    except Exception:  # noqa: BLE001
        return findings
    if isinstance(data, dict):
        data = [data]
    for task in data:
        name = task.get("Name", "") or ""
        exec_path = (task.get("Exec", "") or "").strip()
        args = (task.get("Args", "") or "").strip()
        cmd = f"{exec_path} {args}".strip()
        if not cmd:
            continue
        fam = _family_of(name, cmd)
        norm = config.normalize_path(cmd)
        key = f"task:{task.get('Path','')}:{name}"
        # 可执行文件是否已不存在（剥离参数后核对）。
        exe = exec_path.strip('"')
        exe_exists = (not exe) or os.path.exists(exe)
        if fam:
            findings.append({
                "kind": "计划任务", "level": RISK_RED, "key": key,
                "name": name, "pid": None, "path": cmd,
                "reason": f"计划任务命中{fam}家族，建议核对。",
            })
        elif exe and not exe_exists:
            findings.append({
                "kind": "计划任务", "level": RISK_AMBER, "key": key,
                "name": name, "pid": None, "path": cmd,
                "reason": "计划任务指向的程序已经不存在，多半是卸载残留任务，建议核对后清理。",
            })
        elif _suspicious_loc(norm):
            findings.append({
                "kind": "计划任务", "level": RISK_AMBER, "key": key,
                "name": name, "pid": None, "path": cmd,
                "reason": "计划任务指向临时/下载目录，建议核对。",
            })
    return findings


def scan_all(self_pid):
    """跑一遍全部巡检项，返回 findings 列表（只读，不改系统）。"""
    findings = []
    findings.extend(_scan_processes(self_pid))
    findings.extend(_scan_files())
    findings.extend(_scan_startups())
    findings.extend(_scan_services())
    findings.extend(_scan_tasks())
    findings.extend(persistence.scan_persistence())
    # 再过一遍用户白/黑名单：白名单降为绿色参考，黑名单强制标红。
    watchlist.apply_all(findings)
    return findings


def count_by_level(findings):
    """按红/黄/绿统计条数。"""
    red = sum(f["level"] == RISK_RED for f in findings)
    amber = sum(f["level"] == RISK_AMBER for f in findings)
    green = sum(f["level"] == RISK_GREEN for f in findings)
    return red, amber, green


def red_findings(findings):
    """未处理的红色风险项（退出前复检用）。"""
    return [f for f in findings if f["level"] == RISK_RED]
