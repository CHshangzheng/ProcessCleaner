// StrongDelete.cs — 移植自 文件工具/源码/app/strong_delete.py
// 链路：去引号 → 系统目标判定 → 夺取所有权 → Restart Manager 找占用并杀
//       → 内核 API 删除(6 次重试) → \\?\ 扩展长路径删除 → MoveFileEx 重启删除
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace BackendProcessor
{
    static class StrongDelete
    {
        const uint MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;
        const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        const uint FILE_ATTRIBUTE_SYSTEM = 0x4;
        const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetShortPathNameW(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool DeleteFileW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool RemoveDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        // ---------- Restart Manager ----------
        [StructLayout(LayoutKind.Sequential)]
        struct RM_FILETIME { public uint dwLowDateTime; public uint dwHighDateTime; }

        [StructLayout(LayoutKind.Sequential)]
        struct RM_UNIQUE_PROCESS { public uint dwProcessId; public RM_FILETIME ProcessStartTime; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
            public uint ApplicationType;
            public uint AppStatus;
            public uint TSSessionId;
            [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
        }

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

        [DllImport("rstrtmgr.dll")]
        static extern int RmEndSession(uint pSessionHandle);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames,
            uint nApplications, IntPtr rgApplications, uint nServices, string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll")]
        static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps, out uint lpdwRebootReasons);

        // ================= 路径处理 =================
        public static string CleanPath(string raw)
        {
            if (raw == null) return "";
            string p = raw.Trim();
            if (p.Length >= 2 && p[0] == p[p.Length - 1] && (p[0] == '"' || p[0] == '\''))
                p = p.Substring(1, p.Length - 2).Trim();
            else
            {
                if (p.Length > 0 && (p[0] == '"' || p[0] == '\'')) p = p.Substring(1).Trim();
                if (p.Length > 0 && (p[p.Length - 1] == '"' || p[p.Length - 1] == '\'')) p = p.Substring(0, p.Length - 1).Trim();
            }
            return p;
        }

        public static string ToExtendedPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            string e = path.Replace('/', '\\');
            if (e.StartsWith(@"\\?\", StringComparison.Ordinal) || e.StartsWith(@"\\.\", StringComparison.Ordinal)) return e;
            if (e.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + e.Substring(2);
            return @"\\?\" + e;
        }

        public static bool Exists(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                uint a = GetFileAttributesW(ToExtendedPath(path));
                return a != INVALID_FILE_ATTRIBUTES;
            }
            catch { return false; }
        }

        public static bool IsDir(string path)
        {
            try
            {
                uint a = GetFileAttributesW(ToExtendedPath(path));
                if (a == INVALID_FILE_ATTRIBUTES) return false;
                return (a & 0x10) != 0;
            }
            catch { return false; }
        }

        public static bool IsSystemTarget(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string low = path.ToLowerInvariant();
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
            if (low.StartsWith(win, StringComparison.Ordinal)) return true;
            try
            {
                uint a = GetFileAttributesW(ToExtendedPath(path));
                if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_SYSTEM) != 0) return true;
            }
            catch { }
            return false;
        }

        // 受保护目录里禁止整删整个软件目录，只删程序文件
        public static bool IsSafeSoftwareDir(string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            string low = Path.GetFullPath(dir).TrimEnd('\\').ToLowerInvariant();
            string[] vars = { "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE" };
            string[] defs = { @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData", "" };
            List<string> prot = new List<string>();
            for (int i = 0; i < vars.Length; i++)
            {
                string v = Environment.GetEnvironmentVariable(vars[i]);
                if (string.IsNullOrEmpty(v)) v = defs[i];
                if (!string.IsNullOrEmpty(v)) { try { prot.Add(Path.GetFullPath(v).TrimEnd('\\').ToLowerInvariant()); } catch { } }
            }
            for (int i = 0; i < prot.Count; i++)
                if (low == prot[i] || low.StartsWith(prot[i] + "\\", StringComparison.Ordinal)) return false;
            return true;
        }

        public static void ClearAttributes(string path)
        {
            try { SetFileAttributesW(ToExtendedPath(path), FILE_ATTRIBUTE_NORMAL); } catch { }
            try { File.SetAttributes(path, FileAttributes.Normal); } catch { }
        }

        static string GetShortPath(string path)
        {
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                if (GetShortPathNameW(path, sb, 1024) > 0) return sb.ToString();
            }
            catch { }
            return path;
        }

        // ================= 夺取所有权 =================
        public static void TakeOwnership(string path, StringBuilder log)
        {
            try
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string takeown = Path.Combine(Path.Combine(win, "System32"), "takeown.exe");
                string icacls = Path.Combine(Path.Combine(win, "System32"), "icacls.exe");
                if (!File.Exists(takeown) || !File.Exists(icacls)) return;

                string target = ToExtendedPath(path);
                string shortPath = GetShortPath(target);
                bool isDir = IsDir(path);

                if (isDir)
                {
                    Run(takeown, "/F \"" + shortPath + "\" /R /D Y");
                    Run(icacls, "\"" + shortPath + "\" /grant *S-1-5-32-544:F /T /C");
                }
                else
                {
                    Run(takeown, "/F \"" + shortPath + "\"");
                    Run(icacls, "\"" + shortPath + "\" /grant *S-1-5-32-544:F");
                }
            }
            catch { }
        }

        static void Run(string exe, string args)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    try { p.StandardOutput.ReadToEnd(); } catch { }
                    try { p.StandardError.ReadToEnd(); } catch { }
                    p.WaitForExit(12000);
                }
            }
            catch { }
        }

        // ================= Restart Manager 找占用 =================
        public struct Locker
        {
            public uint Pid;
            public string App;
            public bool Critical;
            public string Service;
        }

        public static List<Locker> FindLockingPids(string path)
        {
            List<Locker> result = new List<Locker>();
            uint handle = 0;
            StringBuilder key = new StringBuilder(33);
            if (RmStartSession(out handle, 0, key) != 0) return result;
            try
            {
                string[] files = new string[] { path };
                if (RmRegisterResources(handle, 1, files, 0, IntPtr.Zero, 0, null) != 0) return result;

                uint needed = 0, count = 0, reasons = 0;
                RmGetList(handle, out needed, ref count, null, out reasons);
                if (needed == 0) return result;

                RM_PROCESS_INFO[] infos = new RM_PROCESS_INFO[needed];
                count = needed;
                if (RmGetList(handle, out needed, ref count, infos, out reasons) != 0) return result;

                for (uint i = 0; i < count; i++)
                {
                    Locker l = new Locker();
                    l.Pid = infos[i].Process.dwProcessId;
                    string app = (infos[i].strAppName ?? "").Trim();
                    l.App = app.Length == 0 ? "未知程序" : app;
                    l.Critical = infos[i].ApplicationType == 1;   // RM_CRITICAL
                    l.Service = infos[i].strServiceShortName == null ? "" : infos[i].strServiceShortName;
                    result.Add(l);
                }
            }
            catch { }
            finally { try { RmEndSession(handle); } catch { } }
            return result;
        }

        static void KillPid(uint pid)
        {
            // 绝不杀自己和系统核心进程
            if (pid == 0 || pid == 4) return;
            if (pid == (uint)Process.GetCurrentProcess().Id) return;
            try { Run(Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"), "taskkill.exe"), "/F /T /PID " + pid); }
            catch { }
            try { Process.GetProcessById((int)pid).Kill(); } catch { }
        }

        static void StopService(string name)
        {
            if (string.IsNullOrEmpty(name)) return;
            string sc = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"), "sc.exe");
            Run(sc, "stop " + name);
            Run(sc, "config " + name + " start= disabled");
        }

        static bool PidAlive(uint pid)
        {
            try
            {
                IntPtr h = OpenProcess(0x1000, false, pid);
                if (h == IntPtr.Zero) return false;
                CloseHandle(h);
                return true;
            }
            catch { return true; }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);

        // 目录先按映像名批量杀，再按 Restart Manager 多轮清，自保护的只试一次
        public static void KillBlockingProcesses(string path, StringBuilder log, int rounds = 4)
        {
            try
            {
                if (IsDir(path))
                {
                    HashSet<string> exeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    try
                    {
                        foreach (string f in Directory.GetFiles(path, "*.exe", SearchOption.AllDirectories))
                            exeNames.Add(Path.GetFileName(f));
                    }
                    catch { }
                    string taskkill = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"), "taskkill.exe");
                    foreach (string n in exeNames) Run(taskkill, "/F /T /IM \"" + n + "\"");
                }
            }
            catch { }

            HashSet<uint> stubborn = new HashSet<uint>();
            for (int r = 0; r < rounds; r++)
            {
                List<Locker> locking = FindLockingPids(path);
                List<Locker> targets = new List<Locker>();
                for (int i = 0; i < locking.Count; i++) if (!locking[i].Critical) targets.Add(locking[i]);
                if (targets.Count == 0) break;

                for (int i = 0; i < targets.Count; i++)
                {
                    if (!string.IsNullOrEmpty(targets[i].Service))
                    {
                        if (log != null) log.AppendLine("  停止并禁用服务：" + targets[i].Service);
                        StopService(targets[i].Service);
                    }
                }

                List<Locker> fresh = new List<Locker>();
                for (int i = 0; i < targets.Count; i++) if (!stubborn.Contains(targets[i].Pid)) fresh.Add(targets[i]);
                if (fresh.Count == 0)
                {
                    for (int i = 0; i < targets.Count; i++)
                        if (log != null) log.AppendLine("  " + targets[i].App + " 有自我保护，结束不了，改用重启删除");
                    break;
                }

                for (int i = 0; i < fresh.Count; i++)
                {
                    if (log != null) log.AppendLine("  结束占用进程：" + fresh[i].App + " (PID " + fresh[i].Pid + ")");
                    KillPid(fresh[i].Pid);
                }
                Thread.Sleep(400);

                for (int i = 0; i < fresh.Count; i++)
                    if (PidAlive(fresh[i].Pid)) stubborn.Add(fresh[i].Pid);
            }
        }

        // ================= 删除动作 =================
        static bool KernelDeleteFile(string path)
        {
            try { return DeleteFileW(ToExtendedPath(path)); } catch { return false; }
        }

        static bool KernelRemoveDir(string path)
        {
            try { return RemoveDirectoryW(ToExtendedPath(path)); } catch { return false; }
        }

        public static bool ForceRemoveFile(string path)
        {
            for (int i = 0; i < 6; i++)
            {
                ClearAttributes(path);
                try { File.Delete(path); if (!Exists(path)) return true; } catch { }
                if (KernelDeleteFile(path)) return true;
                Thread.Sleep(1200);
            }
            return !Exists(path);
        }

        static void RmTreeNormal(string dir)
        {
            try
            {
                string[] fs = Directory.GetFiles(dir);
                for (int i = 0; i < fs.Length; i++)
                {
                    ClearAttributes(fs[i]);
                    try { File.Delete(fs[i]); } catch { }
                }
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++) RmTreeNormal(ds[i]);
                try { Directory.Delete(dir, false); } catch { }
            }
            catch { }
        }

        public static bool ForceRemoveTree(string path)
        {
            for (int i = 0; i < 6; i++)
            {
                RmTreeNormal(path);
                if (!Exists(path)) return true;
                if (KernelRemoveDir(path)) return !Exists(path);
                Thread.Sleep(1200);
            }
            return !Exists(path);
        }

        public static bool ExtendedRemoveFile(string path)
        {
            // .NET Framework 的 File.Delete 不认 \\?\ 前缀，必须直调 Win32
            ClearAttributes(path);
            try { SetFileAttributesW(ToExtendedPath(path), FILE_ATTRIBUTE_NORMAL); } catch { }
            try { if (DeleteFileW(ToExtendedPath(path))) return true; } catch { }
            return !Exists(path);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public uint ftCreationLow, ftCreationHigh;
            public uint ftAccessLow, ftAccessHigh;
            public uint ftWriteLow, ftWriteHigh;
            public uint nFileSizeHigh, nFileSizeLow;
            public uint dwReserved0, dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FindClose(IntPtr hFindFile);

        static void RmTreeExtended(string extended)
        {
            WIN32_FIND_DATAW fd;
            IntPtr h = FindFirstFileW(extended + @"\*", out fd);
            if (h != IntPtr.Zero && h != new IntPtr(-1))
            {
                do
                {
                    string n = fd.cFileName;
                    if (string.IsNullOrEmpty(n) || n == "." || n == "..") continue;
                    string child = extended + "\\" + n;
                    if ((fd.dwFileAttributes & 0x10) != 0)     // 目录
                    {
                        RmTreeExtended(child);
                    }
                    else
                    {
                        SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                        DeleteFileW(child);
                    }
                } while (FindNextFileW(h, out fd));
                FindClose(h);
            }
            SetFileAttributesW(extended, FILE_ATTRIBUTE_NORMAL);
            RemoveDirectoryW(extended);
        }

        public static bool ExtendedRemoveTree(string path)
        {
            RmTreeExtended(ToExtendedPath(path));
            return !Exists(path);
        }

        public static bool ScheduleDeleteOnReboot(string path)
        {
            try
            {
                if (IsDir(path))
                {
                    string[] fs = Directory.GetFiles(path, "*", SearchOption.AllDirectories);
                    for (int i = 0; i < fs.Length; i++) MoveFileExW(ToExtendedPath(fs[i]), null, MOVEFILE_DELAY_UNTIL_REBOOT);
                    string[] ds = Directory.GetDirectories(path, "*", SearchOption.AllDirectories);
                    Array.Sort(ds);
                    Array.Reverse(ds);
                    for (int i = 0; i < ds.Length; i++) MoveFileExW(ToExtendedPath(ds[i]), null, MOVEFILE_DELAY_UNTIL_REBOOT);
                }
                return MoveFileExW(ToExtendedPath(path), null, MOVEFILE_DELAY_UNTIL_REBOOT);
            }
            catch { return false; }
        }

        // ================= 对外主流程 =================
        public static bool ExecuteDelete(string rawPath, StringBuilder log)
        {
            string path = CleanPath(rawPath);
            if (path.Length == 0) return false;
            if (!Exists(path))
            {
                if (log != null) log.AppendLine("目标不存在：" + path);
                return false;
            }

            if (log != null) log.AppendLine("准备删除：" + path);
            if (log != null) log.AppendLine("  正在夺取权限…");
            TakeOwnership(path, log);
            if (log != null) log.AppendLine("  正在结束占用进程…");
            KillBlockingProcesses(path, log);

            for (int attempt = 0; attempt < 3; attempt++)
            {
                Thread.Sleep(800);
                if (log != null) log.AppendLine("  删除尝试 " + (attempt + 1) + " …");
                bool ok;
                if (IsDir(path))
                {
                    ok = ForceRemoveTree(path);
                    if (!ok)
                    {
                        if (log != null) log.AppendLine("  常规失败，转扩展长路径…");
                        ok = ExtendedRemoveTree(path);
                    }
                }
                else
                {
                    ok = ForceRemoveFile(path);
                    if (!ok)
                    {
                        if (log != null) log.AppendLine("  常规失败，转扩展长路径…");
                        ok = ExtendedRemoveFile(path);
                    }
                }
                if (ok)
                {
                    if (log != null) log.AppendLine("  删除成功");
                    return true;
                }
            }

            if (log != null) log.AppendLine("  仍被占用，标记为重启后删除");
            if (ScheduleDeleteOnReboot(path))
            {
                if (log != null) log.AppendLine("  已登记，重启后自动删除");
            }
            else if (log != null) log.AppendLine("  登记失败，该目标需手动在安全模式处理");
            return false;
        }

        // .lnk 解析（走 WScript.Shell，免 COM 引用）
        public static string ResolveShortcut(string lnk)
        {
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return null;
                object shell = Activator.CreateInstance(t);
                object sc = t.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, shell, new object[] { lnk });
                Type sct = sc.GetType();
                string target = (string)sct.InvokeMember("TargetPath", System.Reflection.BindingFlags.GetProperty, null, sc, null);
                try { Marshal.ReleaseComObject(sc); } catch { }
                try { Marshal.ReleaseComObject(shell); } catch { }
                return target;
            }
            catch { return null; }
        }

        // Gutmann 35 遍覆写的 27 种固定模式（其余 8 遍随机）
        static readonly byte[][] GUTMANN = {
            new byte[]{0x55,0x55,0x55}, new byte[]{0xAA,0xAA,0xAA},
            new byte[]{0x92,0x49,0x24}, new byte[]{0x49,0x24,0x92}, new byte[]{0x24,0x92,0x49},
            new byte[]{0x00,0x00,0x00}, new byte[]{0x11,0x11,0x11}, new byte[]{0x22,0x22,0x22},
            new byte[]{0x33,0x33,0x33}, new byte[]{0x44,0x44,0x44}, new byte[]{0x55,0x55,0x55},
            new byte[]{0x66,0x66,0x66}, new byte[]{0x77,0x77,0x77}, new byte[]{0x88,0x88,0x88},
            new byte[]{0x99,0x99,0x99}, new byte[]{0xAA,0xAA,0xAA}, new byte[]{0xBB,0xBB,0xBB},
            new byte[]{0xCC,0xCC,0xCC}, new byte[]{0xDD,0xDD,0xDD}, new byte[]{0xEE,0xEE,0xEE},
            new byte[]{0xFF,0xFF,0xFF}, new byte[]{0x92,0x49,0x24}, new byte[]{0x49,0x24,0x92},
            new byte[]{0x24,0x92,0x49}, new byte[]{0x6D,0xB6,0xDB}, new byte[]{0xB6,0xDB,0x6D},
            new byte[]{0xDB,0x6D,0xB6}
        };

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool GetDiskFreeSpaceW(string root, out uint spc, out uint bps, out uint free, out uint total);

        static int ClusterSize(string path)
        {
            try
            {
                string root = Path.GetPathRoot(path);
                if (string.IsNullOrEmpty(root) || root.StartsWith(@"\\")) return 4096;
                uint spc, bps, free, total;
                if (GetDiskFreeSpaceW(root, out spc, out bps, out free, out total) && spc > 0 && bps > 0)
                {
                    long c = (long)spc * bps;
                    if (c >= 512 && c <= 1024 * 1024) return (int)c;
                }
            }
            catch { }
            return 4096;
        }

        // 覆写内容：与文件工具 wipe_file 对齐——
        //   0xFF / 0x55 / 0xAA / 随机 四模式交替，末轮全 0 并补满簇尾空隙，读回校验，最后截断
        // 传 35 则改走 Gutmann 军规序列（27 种固定模式 + 8 遍随机）。
        // 任何失败都不影响后续夺权强删。
        public static void WipeContent(string path, int passes, StringBuilder log)
        {
            long len;
            try { len = new FileInfo(path).Length; } catch { return; }
            if (len <= 0 || len > 4096L * 1024 * 1024) return;
            try { ClearAttributes(path); } catch { }

            bool gutmann = passes >= 35;
            int total = gutmann ? 35 : Math.Max(3, passes);
            bool needVerify = !gutmann;

            try
            {
                byte[] buf = new byte[128 * 1024];
                Random rnd = new Random();
                int cluster = ClusterSize(path);
                int slack = (len % cluster == 0) ? 0 : (int)(cluster - len % cluster);

                // 注意：.NET Framework 的 FileStream 不认 \\?\ 前缀，这里必须用普通路径
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1 << 20))
                {
                    for (int pass = 0; pass < total; pass++)
                    {
                        bool isLast = (pass == total - 1);
                        int patByte = -1;          // -1 表示随机
                        byte[] patArr = null;       // Gutmann 多字节模式

                        if (gutmann)
                        {
                            // 第 1-4 遍随机，第 5-31 遍走 27 种模式，第 32-35 遍随机
                            if (pass >= 4 && pass < 4 + GUTMANN.Length) patArr = GUTMANN[pass - 4];
                        }
                        else if (isLast)
                        {
                            patByte = 0x00;
                        }
                        else
                        {
                            int m = pass % 4;
                            if (m == 0) patByte = 0xFF;
                            else if (m == 1) patByte = 0x55;
                            else if (m == 2) patByte = 0xAA;
                        }

                        if (patArr != null)
                        {
                            for (int i = 0; i < buf.Length; i++) buf[i] = patArr[i % patArr.Length];
                        }
                        else if (patByte >= 0)
                        {
                            // 汇编 rep stosb 一次填满整块缓冲，整遍复用，不用逐块重填
                            if (AsmCore.Available) AsmCore.Fill(buf, 0, buf.Length, (byte)patByte);
                            else for (int i = 0; i < buf.Length; i++) buf[i] = (byte)patByte;
                        }

                        fs.Seek(0, SeekOrigin.Begin);
                        long left = len;
                        while (left > 0)
                        {
                            int n = left > buf.Length ? buf.Length : (int)left;
                            if (patByte < 0 && patArr == null) rnd.NextBytes(buf);
                            fs.Write(buf, 0, n);
                            left -= n;
                        }

                        // 末轮补满簇尾空隙（文件工具同款，防止簇尾残留）
                        if (!gutmann && isLast && slack > 0)
                        {
                            Array.Clear(buf, 0, buf.Length);
                            fs.Seek(len, SeekOrigin.Begin);
                            int s = slack;
                            while (s > 0) { int n = s > buf.Length ? buf.Length : s; fs.Write(buf, 0, n); s -= n; }
                        }
                        fs.Flush();
                    }

                    // 读回校验：末轮应全为 0（SSD 重映射导致不符属正常，只记录不中断）
                    if (needVerify)
                    {
                        bool verified = true;
                        byte[] chk = new byte[128 * 1024];
                        long off = 0;
                        while (off < len)
                        {
                            int n = len - off > chk.Length ? chk.Length : (int)(len - off);
                            fs.Seek(off, SeekOrigin.Begin);
                            int got = fs.Read(chk, 0, n);
                            if (got != n) { verified = false; break; }
                            for (int i = 0; i < n; i++) if (chk[i] != 0) { verified = false; break; }
                            if (!verified) break;
                            off += n;
                        }
                        if (!verified && log != null)
                            log.AppendLine("  覆写校验未通过（SSD 重映射属正常，不影响删除）");
                    }

                    // 截断为 0 字节，与文件工具一致
                    fs.Seek(0, SeekOrigin.Begin);
                    fs.SetLength(0);
                    fs.Flush();
                }
            }
            catch (Exception ex)
            {
                if (log != null) log.AppendLine("  覆写中断（继续强删）：" + ex.Message);
            }
        }
    }
}
