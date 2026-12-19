# 后台进程处理器（ProcessCleaner）/ Background Process Manager (ProcessCleaner)

> ## ⚠️ 重要声明（先看）/ Important Notice (Read First)
>
> **本工具仅限本人设备或明确授权的隔离环境使用。** / **This tool may be used only on your own devices or in explicitly authorized isolated environments.**
>
> **禁止在未授权设备上使用，禁止用于对抗、绕过或规避安全软件，禁止任何非法用途。** / **Do not use it on unauthorized devices, do not use it to attack, bypass, or evade security software, and do not use it for any illegal purpose.**
>
> **内核/驱动相关功能只能在断网的隔离虚拟机中、开启测试模式（TESTSIGNING）的情况下使用，风险和后果完全自担。** / **Kernel/driver features must only be used in an offline isolated virtual machine with Test Mode (TESTSIGNING) enabled, and you bear all risks and consequences.**
>
> **本仓库不包含签名证书、私钥或测试签名脚本。** / **This repository contains no signing certificates, private keys, or test-signing scripts.**
>
> 完整声明见 [DISCLAIMER.md](DISCLAIMER.md)。 / See [DISCLAIMER.md](DISCLAIMER.md) for the full disclaimer.

## 快速开始 / Quick Start

1. 下载仓库根目录的 `ProcessCleaner.exe`（约 359 KB）。 / Download `ProcessCleaner.exe` from the repository root (about 359 KB).
2. 双击运行，在 UAC 提示框中点“是”。 / Double-click it and choose "Yes" in the UAC prompt.
3. 程序需要管理员权限才能使用完整功能。 / Administrator privileges are required for the full feature set.
4. 不需要安装 Python，Windows 10/11 自带的 .NET Framework 4.x 即可运行。 / No Python installation is needed; the .NET Framework 4.x included in Windows 10/11 is sufficient.
5. 只勾选你确认要处理的项，不要关闭不认识的系统进程。 / Only select items you understand and intend to handle; do not close unfamiliar system processes.
6. 内核/驱动页签及相关功能只在断网隔离虚拟机、测试模式下使用。 / Use the kernel/driver tab and related features only in an offline isolated virtual machine with Test Mode enabled.

## 它做什么 / What It Does

- **后台进程**：列出进程、CPU、内存、路径和进程树，只结束你勾选并确认的项目。/ **Processes**: Lists processes, CPU, memory, paths, and process trees, and ends only items you select and confirm.
- **垃圾清理**：扫描并清理临时文件、浏览器缓存、缩略图、回收站等。/ **Junk Cleanup**: Scans and cleans temporary files, browser caches, thumbnails, the recycle bin, and more.
- **软件卸载**：调用软件自带卸载程序，并清理卸载后的残留。/ **Uninstaller**: Runs each program's own uninstaller and cleans leftovers afterward.
- **文件粉碎/删除**：拖入文件或文件夹，先解除占用、清自启和计划任务，再覆写或删除目标。/ **File Shredding/Removal**: Drop files or folders; the tool releases locks, removes startup entries and scheduled tasks, then overwrites or deletes the target.
- **防护巡检**：检查新进程、下载目录、自启项、服务、计划任务和常见持久化位置，只标注不自动处置。/ **Patrol**: Checks new processes, download folders, startup entries, services, scheduled tasks, and common persistence locations; it only flags items and does not act automatically.
- **下载防护**：检查下载文件、桌面和 U 盘中的可执行文件及可疑快捷方式。/ **Download Guard**: Inspects downloaded files, executables on the desktop and USB drives, and suspicious shortcuts.
- **内核/驱动**：仅用系统公开接口枚举已加载驱动；系统驱动和安全软件驱动默认保护，内核相关能力只允许在授权测试环境中使用。/ **Kernel/Drivers**: Enumerates loaded drivers through public system APIs only; system and security-software drivers are protected by default, and kernel-related capabilities are allowed only in authorized test environments.
- **提权审计**：检查服务权限、ACL、未加引号的服务路径和常见 API 挂钩迹象。/ **Privilege Audit**: Checks service permissions, ACLs, unquoted service paths, and common API hooking indicators.

## 安全设计 / Safety Design

- 没有“一键全部结束”按钮。/ There is no "kill everything" button.
- 系统关键进程、安全软件、反作弊、输入法、正在使用的窗口程序和工具自身默认保护。/ System-critical processes, security software, anti-cheat, input methods, active windowed programs, and the tool itself are protected by default.
- 结束进程前会二次确认并记录快照和日志。/ A second confirmation is required before ending a process, and snapshots and logs are recorded.
- 不绕过系统权限，不强杀受保护进程。/ The tool does not bypass system permissions or force-kill protected processes.
- 风险标签只是启发式提示，不是病毒判定。/ Risk labels are heuristic hints, not a virus verdict.

## 系统要求 / Requirements

- 运行环境：Windows 10/11 x64，管理员权限，系统自带的 .NET Framework 4.x。/ Runtime: Windows 10/11 x64 with administrator privileges and the built-in .NET Framework 4.x.
- 源码：C# WinForms 单文件实现位于 `native/` 目录，需要自行用 Windows 自带的 `csc.exe` 或 Visual Studio 编译。/ Source: The single-file C# WinForms implementation is in `native/`; compile it with the built-in `csc.exe` or Visual Studio.
- `app/` 是早期 Python 版本源码，仅作参考；`requirements.txt` 和 `run.py` 属于该旧版。/ `app/` is the early Python version for reference only; `requirements.txt` and `run.py` belong to that legacy version.

## 目录结构 / Repository Layout

```text
ProcessCleaner.exe   可直接运行的 C# 单文件程序 / Ready-to-run single-file C# executable
native/              C# WinForms 源码 / C# WinForms source code
app/                 早期 Python 版本源码（旧版）/ Early Python version source (legacy)
logs/                运行日志 / Runtime logs
snapshots/           操作前快照 / Pre-operation snapshots
```

## 说明 / Notes

- 首次运行若遇到 SmartScreen 提示，请先确认文件来源再决定是否运行。/ If SmartScreen appears on first launch, confirm the file source before deciding whether to run it.
- 本仓库公开的是进程管理工具的源码和可执行文件。/ This repository publishes the source code and executable of the process management tool.
- 使用前请阅读 [DISCLAIMER.md](DISCLAIMER.md)。/ Read [DISCLAIMER.md](DISCLAIMER.md) before use.