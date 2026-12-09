// PatrolNet.cs — 防护巡检、下载防护、提权审计、文件粉碎
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace BackendProcessor
{
    public class Finding
    {
        public string Level = "橙";     // 红 / 橙 / 绿
        public string Kind = "";        // 来源类别
        public string Name = "";
        public string Path = "";
        public string Detail = "";
        public string Key = "";
        public int Pid;
    }

    // ================= 防护巡检 =================
    static class Patrol
    {
        static readonly string[] DangerousExt = { ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse",
            ".wsf", ".ps1", ".hta", ".pif", ".com", ".msi", ".reg" };

        static readonly string[] DocDecoyExt = { ".txt", ".doc", ".docx", ".pdf", ".jpg", ".jpeg", ".png",
            ".zip", ".rar", ".7z", ".xlsx", ".xls", ".ppt", ".pptx", ".mp4" };

        static bool HasExt(string path, string[] exts)
        {
            string low = path.ToLowerInvariant();
            for (int i = 0; i < exts.Length; i++)
                if (low.EndsWith(exts[i], StringComparison.Ordinal)) return true;
            return false;
        }

        static bool IsDoubleExt(string path)
        {
            string name = Path.GetFileName(path).ToLowerInvariant();
            for (int i = 0; i < DocDecoyExt.Length; i++)
            {
                string d = DocDecoyExt[i];
                int idx = name.IndexOf(d + ".", StringComparison.Ordinal);
                if (idx > 0)
                {
                    string after = name.Substring(idx + d.Length + 1);
                    if (after.Length > 0 && HasExt(after, DangerousExt)) return true;
                }
            }
            return false;
        }

        public static List<Finding> ScanAll(uint selfPid, bool deep)
        {
            List<Finding> f = new List<Finding>();
            ScanProcesses(f, selfPid);
            ScanStartupFolders(f);
            ScanRegistryRun(f);
            ScanServices(f);
            ScanTasks(f);
            if (deep) ScanRiskyDirs(f);
            return f;
        }

        // 1) 进程
        static void ScanProcesses(List<Finding> f, uint selfPid)
        {
            List<ProcInfo> all = Native.Collect();
            for (int i = 0; i < all.Count; i++)
            {
                ProcInfo p = all[i];
                Judge j = RiskEngine.Evaluate(p, selfPid, false, 0);
                if (j.Score < 30) continue;
                Finding x = new Finding();
                x.Level = j.Score >= 55 ? "红" : "橙";
                x.Kind = "进程";
                x.Name = p.Name;
                x.Path = p.FullPath;
                x.Pid = (int)p.Pid;
                x.Key = "proc:" + p.Pid;
                x.Detail = j.Risk + "（风险分 " + j.Score + "）· " + j.Advice;
                f.Add(x);
            }
        }

        // 2) 启动文件夹
        static void ScanStartupFolders(List<Finding> f)
        {
            string[] dirs = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            };
            for (int i = 0; i < dirs.Length; i++)
            {
                try
                {
                    if (!Directory.Exists(dirs[i])) continue;
                    string[] fs = Directory.GetFiles(dirs[i]);
                    for (int k = 0; k < fs.Length; k++)
                    {
                        if (fs[k].ToLowerInvariant().EndsWith(".lnk", StringComparison.Ordinal)) continue;
                        if (!HasExt(fs[k], DangerousExt)) continue;
                        Finding x = new Finding();
                        x.Level = HasExt(fs[k], DangerousExt) ? "红" : "橙";
                        x.Kind = "启动文件夹";
                        x.Name = Path.GetFileName(fs[k]);
                        x.Path = fs[k];
                        x.Key = "startup:" + fs[k].ToLowerInvariant();
                        x.Detail = "开机自启目录里的可执行文件，确认是不是你自己放的。";
                        f.Add(x);
                    }
                }
                catch { }
            }
        }

        // 3) 注册表 Run / RunOnce
        static void ScanRegistryRun(List<Finding> f)
        {
            string[] paths = new string[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
            };
            RegistryHive[] hives = new RegistryHive[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser };
            for (int h = 0; h < hives.Length; h++)
            {
                for (int i = 0; i < paths.Length; i++)
                {
                    try
                    {
                        using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hives[h], RegistryView.Registry64))
                        using (RegistryKey k = baseKey.OpenSubKey(paths[i]))
                        {
                            if (k == null) continue;
                            string[] names = k.GetValueNames();
                            for (int n = 0; n < names.Length; n++)
                            {
                                object v = k.GetValue(names[n]);
                                if (v == null) continue;
                                string cmd = v.ToString();
                                if (cmd.Length == 0) continue;
                                Finding x = new Finding();
                                x.Level = SuspectCmd(cmd) ? "红" : "橙";
                                x.Kind = "开机自启";
                                x.Name = names[n];
                                x.Path = cmd;
                                x.Key = "run:" + hives[h].ToString() + ":" + names[n];
                                x.Detail = "注册表自启项，确认这条命令是不是你装的软件。";
                                f.Add(x);
                            }
                        }
                    }
                    catch { }
                }
            }
        }

        static bool SuspectCmd(string cmd)
        {
            string low = cmd.ToLowerInvariant();
            string[] bad = { "\\temp\\", "\\appdata\\roaming\\", "\\users\\public\\", "\\downloads\\",
                             "powershell -enc", "powershell -e ", "mshta", "rundll32 javascript",
                             "cmd /c start", "regsvr32 /s /u /i:" };
            for (int i = 0; i < bad.Length; i++)
                if (low.IndexOf(bad[i], StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        // 4) 服务
        static void ScanServices(List<Finding> f)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey svcs = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    if (svcs == null) return;
                    string[] names = svcs.GetSubKeyNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey k = svcs.OpenSubKey(names[i]))
                            {
                                if (k == null) continue;
                                object ip = k.GetValue("ImagePath");
                                if (ip == null) continue;
                                string img = ip.ToString();
                                string exe = ExtractImagePath(img);
                                if (exe.Length == 0) continue;
                                string norm = exe.Replace('\\', '/').ToLowerInvariant();
                                if (norm.IndexOf("/windows/system32/", StringComparison.Ordinal) >= 0) continue;
                                if (norm.IndexOf("/windows/syswow64/", StringComparison.Ordinal) >= 0) continue;
                                if (norm.IndexOf("/programdata/microsoft/", StringComparison.Ordinal) >= 0) continue;

                                bool bad = false;
                                string[] keys = { "/temp/", "/appdata/", "/users/public/", "/downloads/", "/programdata/temp/" };
                                for (int b = 0; b < keys.Length; b++)
                                    if (norm.IndexOf(keys[b], StringComparison.Ordinal) >= 0) { bad = true; break; }

                                if (!bad) continue;
                                Finding x = new Finding();
                                x.Level = "红";
                                x.Kind = "服务";
                                x.Name = names[i];
                                x.Path = exe;
                                x.Key = "svc:" + names[i];
                                x.Detail = "服务程序指向临时/公共目录，正常软件不会这样装。";
                                f.Add(x);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        public static string ExtractImagePath(string img)
        {
            if (img == null) return "";
            string s = img.Trim();
            if (s.Length == 0) return "";
            if (s.StartsWith(@"\??\", StringComparison.Ordinal)) s = s.Substring(4).Trim();
            if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), s.Substring(12));
            if (s.Length == 0) return "";
            if (s[0] == '"')
            {
                int e = s.IndexOf('"', 1);
                return e > 1 ? s.Substring(1, e - 1) : "";
            }
            int sp = s.IndexOf(' ');
            string first = sp < 0 ? s : s.Substring(0, sp);
            if (first.ToLowerInvariant().EndsWith(".exe", StringComparison.Ordinal) ||
                first.ToLowerInvariant().EndsWith(".sys", StringComparison.Ordinal)) return first;
            // 带空格且未加引号：返回整段去掉参数后的部分（取到 .exe 结尾）
            int idx = s.ToLowerInvariant().IndexOf(".exe", StringComparison.Ordinal);
            if (idx > 0) return s.Substring(0, idx + 4);
            return s;
        }

        // 5) 计划任务
        static void ScanTasks(List<Finding> f)
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\System32\\Tasks";
            WalkTasks(root, f, 0);
        }

        static void WalkTasks(string dir, List<Finding> f, int depth)
        {
            if (depth > 4) return;
            try
            {
                if (!Directory.Exists(dir)) return;
                string[] fs = Directory.GetFiles(dir);
                for (int i = 0; i < fs.Length; i++)
                {
                    string txt = "";
                    try
                    {
                        string[] lines = File.ReadAllLines(fs[i]);
                        txt = string.Join("\n", lines);
                    }
                    catch { continue; }
                    if (txt.IndexOf("<Command>", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    string cmd = Between(txt, "<Command>", "</Command>");
                    if (cmd.Length == 0) continue;
                    string low = cmd.ToLowerInvariant();
                    bool bad = false;
                    string[] keys = { "\\temp\\", "\\appdata\\roaming\\", "\\users\\public\\", "\\downloads\\",
                                      "powershell", "mshta", "wscript", "cscript", "cmd.exe", "rundll32" };
                    for (int k = 0; k < keys.Length; k++)
                        if (low.IndexOf(keys[k], StringComparison.Ordinal) >= 0) { bad = true; break; }
                    if (!bad) continue;

                    Finding x = new Finding();
                    x.Level = "红";
                    x.Kind = "计划任务";
                    x.Name = Path.GetFileName(fs[i]);
                    x.Path = cmd;
                    x.Key = "task:" + fs[i].ToLowerInvariant();
                    x.Detail = "计划任务调用脚本解释器或在临时目录执行，常见于木马驻留。";
                    f.Add(x);
                }
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++) WalkTasks(ds[i], f, depth + 1);
            }
            catch { }
        }

        static string Between(string s, string a, string b)
        {
            int i = s.IndexOf(a, StringComparison.OrdinalIgnoreCase);
            if (i < 0) return "";
            i += a.Length;
            int j = s.IndexOf(b, i, StringComparison.OrdinalIgnoreCase);
            if (j < 0) return "";
            return s.Substring(i, j - i).Trim();
        }

        // 6) 高风险目录
        static void ScanRiskyDirs(List<Finding> f)
        {
            string[] dirs = { "C:\\Drivers", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" };
            for (int i = 0; i < dirs.Length; i++)
            {
                try
                {
                    if (!Directory.Exists(dirs[i])) continue;
                    string[] fs = Directory.GetFiles(dirs[i]);
                    for (int k = 0; k < fs.Length; k++)
                    {
                        if (!HasExt(fs[k], DangerousExt)) continue;
                        Finding x = new Finding();
                        x.Level = "红";
                        x.Kind = "可疑目录";
                        x.Name = Path.GetFileName(fs[k]);
                        x.Path = fs[k];
                        x.Key = "dir:" + fs[k].ToLowerInvariant();
                        x.Detail = i == 0 ? "C:\\Drivers 不是 Windows 标准目录，常见于银狐等木马的驱动落地。" : "公共启动目录，任何用户都能写入。";
                        f.Add(x);
                    }
                }
                catch { }
            }
        }

        public static int CountLevel(List<Finding> list, string level)
        {
            int n = 0;
            for (int i = 0; i < list.Count; i++) if (list[i].Level == level) n++;
            return n;
        }
    }

    // ================= 下载防护 =================
    static class NetGuard
    {
        public static List<Finding> ScanAll(uint selfPid, bool deep)
        {
            List<Finding> f = new List<Finding>();
            ScanSilentInstalls(f, selfPid);
            ScanDropped(f, deep);
            ScanBrowser(f);
            ScanRecent(f);
            ScanSilverFox(f);
            return f;
        }

        static readonly string[] InstallerHint = { "setup", "install", "update", "安装", "升级", "下载",
            "downloader", "installer", "patch", "bundle" };

        static bool IsInstallerName(string name)
        {
            string low = (name == null ? "" : name.ToLowerInvariant());
            for (int i = 0; i < InstallerHint.Length; i++)
                if (low.IndexOf(InstallerHint[i], StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        static bool HasSilentSwitch(string cmd)
        {
            if (cmd == null) return false;
            string low = cmd.ToLowerInvariant();
            string[] sw = { " /s", " /silent", " /verysilent", " /quiet", " /qn", " /passive",
                            " -silent", " /q ", " /sp-", " /norestart", " /suppressmsgboxes" };
            for (int i = 0; i < sw.Length; i++)
                if (low.IndexOf(sw[i], StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        // 1) 正在跑的静默安装
        static void ScanSilentInstalls(List<Finding> f, uint selfPid)
        {
            try
            {
                ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine, ExecutablePath FROM Win32_Process");
                foreach (ManagementObject mo in searcher.Get())
                {
                    try
                    {
                        int pid = Convert.ToInt32(mo["ProcessId"]);
                        if (pid == (int)selfPid) continue;
                        string name = Convert.ToString(mo["Name"]);
                        string cmd = Convert.ToString(mo["CommandLine"]);
                        string path = Convert.ToString(mo["ExecutablePath"]);
                        if (!IsInstallerName(name)) continue;
                        if (!HasSilentSwitch(cmd)) continue;

                        Finding x = new Finding();
                        x.Level = "红";
                        x.Kind = "静默安装";
                        x.Name = name;
                        x.Path = path;
                        x.Pid = pid;
                        x.Key = "silent:" + pid;
                        x.Detail = "安装器带静默参数在跑，可能正在未经同意装东西。命令：" + Shorten(cmd, 160);
                        f.Add(x);
                    }
                    catch { }
                }
            }
            catch { }
        }

        static string Shorten(string s, int n)
        {
            if (s == null) return "";
            return s.Length <= n ? s : s.Substring(0, n) + "…";
        }

        // 2) 刚落地的安装包
        static void ScanDropped(List<Finding> f, bool deep)
        {
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + "\\Downloads",
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                Path.GetTempPath()
            };
            string[] ext = { ".exe", ".msi", ".bat", ".cmd", ".scr", ".vbs", ".js", ".ps1", ".hta" };
            DateTime cut = DateTime.Now.AddDays(deep ? -30 : -7);
            for (int i = 0; i < roots.Length; i++)
            {
                try
                {
                    if (!Directory.Exists(roots[i])) continue;
                    string[] fs = Directory.GetFiles(roots[i]);
                    for (int k = 0; k < fs.Length; k++)
                    {
                        bool ok = false;
                        string low = fs[k].ToLowerInvariant();
                        for (int e = 0; e < ext.Length; e++)
                            if (low.EndsWith(ext[e], StringComparison.Ordinal)) { ok = true; break; }
                        if (!ok) continue;
                        DateTime t;
                        try { t = File.GetLastWriteTime(fs[k]); } catch { continue; }
                        if (t < cut) continue;

                        Finding x = new Finding();
                        x.Level = "橙";
                        x.Kind = "新落地安装包";
                        x.Name = Path.GetFileName(fs[k]);
                        x.Path = fs[k];
                        x.Key = "dropped:" + low;
                        x.Detail = "最近 " + (deep ? "30" : "7") + " 天新增的可执行文件，确认是你自己下的。";
                        f.Add(x);
                    }
                }
                catch { }
            }
        }

        // 3) 浏览器主页/启动页
        static void ScanBrowser(List<Finding> f)
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string[] prefs = new string[]
            {
                local + "\\Google\\Chrome\\User Data\\Default\\Preferences",
                local + "\\Microsoft\\Edge\\User Data\\Default\\Preferences"
            };
            string[] names = new string[] { "Chrome", "Edge" };
            for (int i = 0; i < prefs.Length; i++)
            {
                try
                {
                    if (!File.Exists(prefs[i])) continue;
                    string txt = File.ReadAllText(prefs[i]);
                    string val = Between(txt, "\"homepage\":\"", "\"");
                    if (val.Length == 0) val = Between(txt, "\"homepage\": \"", "\"");
                    if (val.Length == 0) continue;
                    bool odd = false;
                    string[] good = { "about:blank", "chrome://newtab", "edge://newtab", "www.baidu.com",
                                      "www.bing.com", "www.google.com", "www.msn.com", "hao123.com" };
                    for (int g = 0; g < good.Length; g++)
                        if (val.IndexOf(good[g], StringComparison.OrdinalIgnoreCase) >= 0) { odd = false; break; }
                    if (val.IndexOf("http", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        odd = true;
                        for (int g = 0; g < good.Length; g++)
                            if (val.IndexOf(good[g], StringComparison.OrdinalIgnoreCase) >= 0) { odd = false; break; }
                    }
                    if (!odd) continue;
                    Finding x = new Finding();
                    x.Level = "橙";
                    x.Kind = "主页设置";
                    x.Name = names[i] + " 主页";
                    x.Path = prefs[i];
                    x.Key = "home:" + names[i];
                    x.Detail = "主页被设成了 " + val + "，如果不是你自己设的，多半是捆绑软件改的。";
                    f.Add(x);
                }
                catch { }
            }
        }

        static string Between(string s, string a, string b)
        {
            int i = s.IndexOf(a, StringComparison.Ordinal);
            if (i < 0) return "";
            i += a.Length;
            int j = s.IndexOf(b, i, StringComparison.Ordinal);
            if (j < 0) return "";
            return s.Substring(i, j - i);
        }

        // 4) 近期安装
        static void ScanRecent(List<Finding> f)
        {
            List<AppInfo> apps = Apps.Scan();
            DateTime now = DateTime.Now;
            for (int i = 0; i < apps.Count; i++)
            {
                string d = apps[i].InstallDate;
                if (d == null || d.Length != 8) continue;
                int y, m, dd;
                if (!int.TryParse(d.Substring(0, 4), out y)) continue;
                if (!int.TryParse(d.Substring(4, 2), out m)) continue;
                if (!int.TryParse(d.Substring(6, 2), out dd)) continue;
                DateTime t;
                try { t = new DateTime(y, m, dd); } catch { continue; }
                if ((now - t).TotalDays > 10) continue;

                Finding x = new Finding();
                x.Level = "橙";
                x.Kind = "近期安装";
                x.Name = apps[i].Name;
                x.Path = apps[i].InstallLocation;
                x.Key = "recent:" + apps[i].KeyName + ":" + apps[i].Machine;
                x.Detail = "安装于 " + y + "-" + m.ToString("00") + "-" + dd.ToString("00") +
                           "，发行方 " + (apps[i].Publisher.Length == 0 ? "未知" : apps[i].Publisher) + "。";
                f.Add(x);
            }
        }

        // 5) 银狐类痕迹
        static void ScanSilverFox(List<Finding> f)
        {
            string drv = "C:\\Drivers";
            if (Directory.Exists(drv))
            {
                Finding x = new Finding();
                x.Level = "红";
                x.Kind = "银狐痕迹";
                x.Name = "C:\\Drivers";
                x.Path = drv;
                x.Key = "fox:cdrivers";
                x.Detail = "Windows 没有 C:\\Drivers 这个标准目录。近年银狐木马常用它放驱动和载荷，建议查来源。";
                f.Add(x);
            }
            // 计划任务里带 mshta / powershell -enc
            string taskRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\System32\\Tasks";
            ScanTaskPattern(taskRoot, f, 0);
        }

        static void ScanTaskPattern(string dir, List<Finding> f, int depth)
        {
            if (depth > 4) return;
            try
            {
                if (!Directory.Exists(dir)) return;
                string[] fs = Directory.GetFiles(dir);
                for (int i = 0; i < fs.Length; i++)
                {
                    string txt = "";
                    try { txt = string.Join("\n", File.ReadAllLines(fs[i])); } catch { continue; }
                    string low = txt.ToLowerInvariant();
                    bool hit = false;
                    if (low.IndexOf("mshta", StringComparison.Ordinal) >= 0) hit = true;
                    if (low.IndexOf("powershell", StringComparison.Ordinal) >= 0 &&
                        (low.IndexOf("-enc", StringComparison.Ordinal) >= 0 || low.IndexOf("-e ", StringComparison.Ordinal) >= 0)) hit = true;
                    if (!hit) continue;
                    Finding x = new Finding();
                    x.Level = "红";
                    x.Kind = "银狐痕迹";
                    x.Name = "计划任务 " + Path.GetFileName(fs[i]);
                    x.Path = fs[i];
                    x.Key = "fox:task:" + fs[i].ToLowerInvariant();
                    x.Detail = "任务里调用 mshta 或 powershell 加密参数，是常见的无文件驻留手法。";
                    f.Add(x);
                }
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++) ScanTaskPattern(ds[i], f, depth + 1);
            }
            catch { }
        }
    }

    // ================= 提权审计 =================
    static class SvcAudit
    {
        public static List<Finding> ScanAll()
        {
            List<Finding> f = new List<Finding>();
            int nTotal = 0, nSys = 0, nOut = 0, nWrite = 0, nUnq = 0;
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey svcs = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    if (svcs == null) return f;
                    string[] names = svcs.GetSubKeyNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        Finding x = null;
                        try
                        {
                            using (RegistryKey k = svcs.OpenSubKey(names[i]))
                            {
                                if (k == null) continue;
                                nTotal++;
                                object so = k.GetValue("StartName");
                                string startName = so == null ? "" : so.ToString().ToLowerInvariant();
                                if (startName.Length == 0) startName = "localsystem";
                                if (startName.IndexOf("localsystem") < 0 &&
                                    startName.IndexOf("localservice") < 0 &&
                                    startName.IndexOf("networkservice") < 0) continue;
                                nSys++;

                                object ip = k.GetValue("ImagePath");
                                if (ip == null) continue;
                                string img = ip.ToString();
                                string exe = Patrol.ExtractImagePath(img);
                                if (exe.Length == 0) continue;
                                string norm = exe.Replace('\\', '/').ToLowerInvariant();
                                if (norm.IndexOf("/windows/system32/", StringComparison.Ordinal) >= 0) continue;
                                if (norm.IndexOf("/windows/syswow64/", StringComparison.Ordinal) >= 0) continue;
                                nOut++;

                                bool quoted = img.TrimStart().StartsWith("\"", StringComparison.Ordinal);
                                string exeWrite = WritableByLowPriv(exe);
                                string dirWrite = exeWrite.Length == 0 ? WritableByLowPriv(Path.GetDirectoryName(exe)) : "";

                                if (exeWrite.Length > 0 || dirWrite.Length > 0)
                                {
                                    nWrite++;
                                    x = new Finding();
                                    x.Level = norm.IndexOf("/program files", StringComparison.Ordinal) >= 0 ? "橙" : "红";
                                    x.Kind = "服务提权";
                                    x.Name = names[i];
                                    x.Path = exe;
                                    x.Key = "audit:" + names[i];
                                    x.Detail = "服务以 " + (startName.Length == 0 ? "SYSTEM" : startName) +
                                        " 运行，但" + (exeWrite.Length > 0 ? "程序本身" : "所在目录") +
                                        "对普通用户可写（" + (exeWrite.Length > 0 ? exeWrite : dirWrite) +
                                        "）：任何普通账号都能替换它，下次服务启动就以最高权限运行。";
                                }
                                else if (!quoted && exe.IndexOf(' ') >= 0 && img.Trim().ToLowerInvariant().StartsWith(exe.ToLowerInvariant(), StringComparison.Ordinal))
                                {
                                    x = new Finding();
                                    x.Level = "橙";
                                    x.Kind = "路径未加引号";
                                    x.Name = names[i];
                                    x.Path = img;
                                    x.Key = "audit:" + names[i];
                                    x.Detail = "服务路径含空格却没加引号，系统会逐段尝试执行，中间位置可被劫持。";
                                    nUnq++;
                                }
                            }
                        }
                        catch { }
                        if (x != null) f.Add(x);
                    }
                }
            }
            catch { }
            return f;
        }

        static bool IsLowPriv(string who)
        {
            if (who == null) return false;
            string w = who.ToLowerInvariant();
            if (w.IndexOf("\\users", StringComparison.Ordinal) >= 0) return true;
            if (w == "everyone" || w.IndexOf("everyone", StringComparison.Ordinal) >= 0) return true;
            if (w.IndexOf("authenticated users", StringComparison.Ordinal) >= 0) return true;
            if (w.IndexOf("interactive", StringComparison.Ordinal) >= 0) return true;
            if (w.IndexOf("domain users", StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        static bool IsWriteRight(FileSystemRights r)
        {
            if ((r & FileSystemRights.FullControl) == FileSystemRights.FullControl) return true;
            if ((r & FileSystemRights.Modify) == FileSystemRights.Modify) return true;
            if ((r & FileSystemRights.Write) == FileSystemRights.Write) return true;
            if ((r & FileSystemRights.WriteData) == FileSystemRights.WriteData) return true;
            if ((r & FileSystemRights.AppendData) == FileSystemRights.AppendData) return true;
            if ((r & FileSystemRights.ChangePermissions) == FileSystemRights.ChangePermissions) return true;
            if ((r & FileSystemRights.TakeOwnership) == FileSystemRights.TakeOwnership) return true;
            return false;
        }

        // 返回可写主体名，空表示安全
        static string WritableByLowPriv(string path)
        {
            if (path == null || path.Length == 0) return "";
            try
            {
                if (Directory.Exists(path))
                {
                    DirectorySecurity ds = Directory.GetAccessControl(path);
                    foreach (FileSystemAccessRule r in ds.GetAccessRules(true, true, typeof(NTAccount)))
                    {
                        if (r.AccessControlType != AccessControlType.Allow) continue;
                        if (!IsLowPriv(r.IdentityReference.Value)) continue;
                        if (IsWriteRight(r.FileSystemRights)) return r.IdentityReference.Value;
                    }
                }
                else if (File.Exists(path))
                {
                    FileSecurity fs = File.GetAccessControl(path);
                    foreach (FileSystemAccessRule r in fs.GetAccessRules(true, true, typeof(NTAccount)))
                    {
                        if (r.AccessControlType != AccessControlType.Allow) continue;
                        if (!IsLowPriv(r.IdentityReference.Value)) continue;
                        if (IsWriteRight(r.FileSystemRights)) return r.IdentityReference.Value;
                    }
                }
            }
            catch { }
            return "";
        }
    }

    // ================= 粉碎 =================
    static class Shredder
    {
        public static volatile bool Cancel;
        public static long TotalBytes;
        public static long DoneBytes;

        public static void RunFile(string path, int passes, StringBuilder log)
        {
            if (Cancel) return;
            if (!StrongDelete.Exists(path)) return;

            // 快捷方式：解析它指向的软件，连带删除
            if (path.ToLowerInvariant().EndsWith(".lnk", StringComparison.Ordinal))
            {
                string target = StrongDelete.ResolveShortcut(path);
                if (!string.IsNullOrEmpty(target) && StrongDelete.Exists(target))
                {
                    log.AppendLine("快捷方式指向：" + target);
                    if (StrongDelete.IsDir(target))
                    {
                        RunDir(target, passes, log);
                    }
                    else
                    {
                        string softDir = null;
                        try { softDir = Path.GetDirectoryName(target); } catch { }
                        if (!string.IsNullOrEmpty(softDir) && softDir.Length > 3 && StrongDelete.IsSafeSoftwareDir(softDir))
                        {
                            log.AppendLine("连带删除软件目录：" + softDir);
                            RunDir(softDir, passes, log);
                        }
                        else
                        {
                            StrongDelete.WipeContent(target, passes, log);
                            StrongDelete.ExecuteDelete(target, log);
                        }
                    }
                }
                else
                {
                    log.AppendLine("快捷方式目标已不存在，只删快捷方式");
                }
                StrongDelete.ExecuteDelete(path, log);
                return;
            }

            if (StrongDelete.IsDir(path)) { RunDir(path, passes, log); return; }

            StrongDelete.WipeContent(path, passes, log);
            bool ok = StrongDelete.ExecuteDelete(path, log);
            if (!ok && log != null) log.AppendLine("注意：这项已登记重启后删除，重启才会消失　" + path);
        }

        public static void RunDir(string dir, int passes, StringBuilder log)
        {
            if (Cancel) return;
            if (!StrongDelete.Exists(dir)) return;

            // 先把目录内文件逐个覆写（长路径失败就跳过覆写，交给强删）
            List<string> files = new List<string>();
            CollectFiles(dir, files, 0);
            for (int i = 0; i < files.Count && !Cancel; i++)
            {
                try { StrongDelete.WipeContent(files[i], passes, log); } catch { }
            }

            bool ok = StrongDelete.ExecuteDelete(dir, log);
            if (!ok && log != null) log.AppendLine("注意：目录已登记重启后删除　" + dir);
        }

        static void CollectFiles(string dir, List<string> outList, int depth)
        {
            if (depth > 24) return;
            try
            {
                string[] fs = Directory.GetFiles(dir);
                for (int i = 0; i < fs.Length; i++) outList.Add(fs[i]);
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++) CollectFiles(ds[i], outList, depth + 1);
            }
            catch { }
        }
        public static long Size(string path)
        {
            try
            {
                if (File.Exists(path)) return new FileInfo(path).Length;
                if (!Directory.Exists(path)) return 0;
                long sum = 0;
                string[] fs = Directory.GetFiles(path);
                for (int i = 0; i < fs.Length; i++) { try { sum += new FileInfo(fs[i]).Length; } catch { } }
                string[] ds = Directory.GetDirectories(path);
                for (int i = 0; i < ds.Length; i++) sum += Size(ds[i]);
                return sum;
            }
            catch { return 0; }
        }
    }
}
