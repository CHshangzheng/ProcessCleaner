// JunkUninstall.cs — 垃圾清理（19 类目标）+ 软件卸载（注册表全表扫描）
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace BackendProcessor
{
    public class JunkTarget
    {
        public string Name;
        public string[] Paths;
        public string Filter;          // 只删匹配的文件名，空表示全删
        public bool Deep;              // 需要"深度清理"才出现
        public bool Risky;             // 需要二次确认
        public bool Recycle;           // 回收站
        public string Note;
        public long Size;
        public bool Selected = true;
        public int Files;
    }

    static class Junk
    {
        public static List<JunkTarget> BuildTargets(bool deep)
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            List<JunkTarget> l = new List<JunkTarget>();

            Add(l, "用户临时文件", new string[] { Path.GetTempPath() }, "", deep, false, false, "程序运行时的临时文件，正在用的会自动跳过");
            Add(l, "Windows 临时文件", new string[] { win + "\\Temp" }, "", deep, false, false, "系统级临时文件");
            Add(l, "应用本地临时", new string[] { local + "\\Temp" }, "", deep, false, false, "应用缓存临时目录");
            Add(l, "系统网络缓存", new string[] { local + "\\Microsoft\\Windows\\INetCache" }, "", deep, false, false, "网页与系统组件缓存");
            Add(l, "缩略图/图标缓存", new string[] { local + "\\Microsoft\\Windows\\Explorer" }, "*.db", deep, false, false, "只删 thumbcache_/iconcache_ 缓存库");
            Add(l, "Windows 更新缓存", new string[] { win + "\\SoftwareDistribution\\Download" }, "", true, false, false, "已下载的更新包，删了会重下");
            Add(l, "传递优化缓存", new string[] { win + "\\SoftwareDistribution\\DeliveryOptimization", progData + "\\Microsoft\\Network\\Downloader" }, "", true, false, false, "P2P 更新分发缓存");
            Add(l, "错误报告存档", new string[] { progData + "\\Microsoft\\Windows\\WER", local + "\\Microsoft\\Windows\\WER" }, "", deep, false, false, "崩溃报告转储");
            Add(l, "字体缓存", new string[] { win + "\\ServiceProfiles\\LocalService\\AppData\\Local\\FontCache" }, "", true, false, false, "删后首次开机会重建");
            Add(l, "预读取 Prefetch", new string[] { win + "\\Prefetch" }, "", true, true, false, "删了会略拖慢首次启动，一般不建议常清");
            Add(l, "系统日志", new string[] { win + "\\Logs" }, "", true, false, false, "系统与服务日志");
            Add(l, "崩溃转储", new string[] { local + "\\CrashDumps", win + "\\Minidump" }, "", deep, false, false, "蓝屏与程序崩溃转储");
            Add(l, "最近使用记录", new string[] { roaming + "\\Microsoft\\Windows\\Recent" }, "", deep, false, false, "快捷方式记录，不影响文件本身");
            Add(l, "显卡着色器缓存", new string[] { local + "\\D3DSCache", local + "\\Microsoft\\DirectX" }, "", deep, false, false, "游戏/图形程序着色器缓存");
            Add(l, "Chrome 缓存", new string[] { local + "\\Google\\Chrome\\User Data\\Default\\Cache", local + "\\Google\\Chrome\\User Data\\Default\\Code Cache", local + "\\Google\\Chrome\\User Data\\Default\\GPUCache" }, "", deep, false, false, "浏览器缓存，不影响书签密码");
            Add(l, "Edge 缓存", new string[] { local + "\\Microsoft\\Edge\\User Data\\Default\\Cache", local + "\\Microsoft\\Edge\\User Data\\Default\\Code Cache", local + "\\Microsoft\\Edge\\User Data\\Default\\GPUCache" }, "", deep, false, false, "浏览器缓存，不影响收藏与登录");
            Add(l, "未完成下载", new string[] { userProfile + "\\Downloads" }, "*.crdownload", deep, false, false, "下载中断留下的半截文件");
            Add(l, "Windows.old 旧系统", new string[] { "C:\\Windows.old" }, "", deep, true, true, "升级前的旧系统备份，删了无法回退系统");
            Add(l, "回收站", new string[] { }, "", deep, false, true, "清空所有分区的回收站");

            return l;
        }

        static void Add(List<JunkTarget> l, string name, string[] paths, string filter,
                        bool deep, bool risky, bool recycle, string note)
        {
            JunkTarget t = new JunkTarget();
            t.Name = name; t.Paths = paths; t.Filter = filter; t.Deep = deep;
            t.Risky = risky; t.Recycle = recycle; t.Note = note;
            if (!deep) t.Deep = false;
            l.Add(t);
        }

        // ---------- 体积统计 ----------
        public static void Measure(JunkTarget t, int maxFiles)
        {
            if (t.Recycle) { t.Size = 0; t.Files = 0; return; }
            long sum = 0; int cnt = 0;
            for (int i = 0; i < t.Paths.Length; i++)
                MeasureDir(t.Paths[i], t.Filter, ref sum, ref cnt, maxFiles);
            t.Size = sum; t.Files = cnt;
        }

        static void MeasureDir(string dir, string filter, ref long sum, ref int cnt, int maxFiles)
        {
            if (cnt > maxFiles) return;
            try
            {
                if (!Directory.Exists(dir)) return;
                if (filter.Length == 0)
                {
                    string[] fs = Directory.GetFiles(dir);
                    for (int i = 0; i < fs.Length; i++)
                    {
                        if (cnt > maxFiles) return;
                        try { sum += new FileInfo(fs[i]).Length; cnt++; } catch { }
                    }
                }
                else
                {
                    string[] fs = Directory.GetFiles(dir, filter);
                    for (int i = 0; i < fs.Length; i++)
                    {
                        if (cnt > maxFiles) return;
                        try { sum += new FileInfo(fs[i]).Length; cnt++; } catch { }
                    }
                }
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++)
                    MeasureDir(ds[i], filter, ref sum, ref cnt, maxFiles);
            }
            catch { }
        }

        // ---------- 清理 ----------
        public class CleanResult
        {
            public long Freed;
            public int Deleted;
            public int Skipped;
            public int Errors;
            public StringBuilder Log = new StringBuilder();
        }

        public static CleanResult Clean(List<JunkTarget> targets)
        {
            CleanResult r = new CleanResult();
            for (int i = 0; i < targets.Count; i++)
            {
                JunkTarget t = targets[i];
                if (!t.Selected) continue;
                if (t.Recycle)
                {
                    int hr = Native.SHEmptyRecycleBin(IntPtr.Zero, null, 0x00000001 | 0x00000002 | 0x00000004);
                    r.Log.AppendLine("[回收站] " + (hr == 0 ? "已清空" : "返回码 " + hr));
                    continue;
                }
                long before = r.Freed;
                for (int k = 0; k < t.Paths.Length; k++)
                    CleanDir(t.Paths[k], t.Filter, r);
                r.Log.AppendLine(string.Format("[{0}] 释放 {1} MB", t.Name, (r.Freed - before) / 1048576));
            }
            return r;
        }

        static void CleanDir(string dir, string filter, CleanResult r)
        {
            try
            {
                if (!Directory.Exists(dir)) return;
                string[] fs = filter.Length == 0 ? Directory.GetFiles(dir) : Directory.GetFiles(dir, filter);
                for (int i = 0; i < fs.Length; i++)
                {
                    try
                    {
                        long len = new FileInfo(fs[i]).Length;
                        File.SetAttributes(fs[i], FileAttributes.Normal);
                        File.Delete(fs[i]);
                        r.Freed += len; r.Deleted++;
                    }
                    catch { r.Skipped++; }
                }
                string[] ds = Directory.GetDirectories(dir);
                for (int i = 0; i < ds.Length; i++)
                {
                    CleanDir(ds[i], filter, r);
                    try { Directory.Delete(ds[i], false); } catch { }
                }
            }
            catch { r.Errors++; }
        }
    }

    // ================= 软件卸载 =================
    public class AppInfo
    {
        public string Name = "";
        public string Version = "";
        public string Publisher = "";
        public string InstallLocation = "";
        public string UninstallString = "";
        public string QuietUninstallString = "";
        public long SizeKb;
        public string KeyName = "";
        public bool Machine;
        public string InstallDate = "";
        public bool Missing;      // 安装目录已不存在
    }

    static class Apps
    {
        public static List<AppInfo> Scan()
        {
            List<AppInfo> list = new List<AppInfo>();
            ReadHive(list, RegistryHive.LocalMachine, RegistryView.Registry64, true);
            ReadHive(list, RegistryHive.LocalMachine, RegistryView.Registry32, true);
            ReadHive(list, RegistryHive.CurrentUser, RegistryView.Registry64, false);
            ReadHive(list, RegistryHive.CurrentUser, RegistryView.Registry32, false);

            // 32/64 位两处注册表常出现同一条，按名称+版本+安装目录去重
            List<AppInfo> uniq = new List<AppInfo>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < list.Count; i++)
            {
                string key = list[i].Name + "|" + list[i].Version + "|" + list[i].InstallLocation;
                if (seen.ContainsKey(key)) continue;
                seen[key] = true;
                uniq.Add(list[i]);
            }
            list = uniq;
            list.Sort(delegate(AppInfo a, AppInfo b) { return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase); });
            return list;
        }

        static void ReadHive(List<AppInfo> list, RegistryHive hive, RegistryView view, bool machine)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey un = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
                {
                    if (un == null) return;
                    string[] names = un.GetSubKeyNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey k = un.OpenSubKey(names[i]))
                            {
                                if (k == null) continue;
                                object dn = k.GetValue("DisplayName");
                                if (dn == null) continue;
                                string nm = dn.ToString();
                                if (nm.Trim().Length == 0) continue;
                                object sc = k.GetValue("SystemComponent");
                                if (sc != null && sc.ToString() == "1") continue;
                                if (k.GetValue("ParentKeyName") != null) continue;

                                AppInfo a = new AppInfo();
                                a.Name = nm;
                                a.KeyName = names[i];
                                a.Machine = machine;
                                a.Version = Str(k.GetValue("DisplayVersion"));
                                a.Publisher = Str(k.GetValue("Publisher"));
                                a.InstallLocation = Str(k.GetValue("InstallLocation"));
                                a.UninstallString = Str(k.GetValue("UninstallString"));
                                a.QuietUninstallString = Str(k.GetValue("QuietUninstallString"));
                                a.InstallDate = Str(k.GetValue("InstallDate"));
                                object es = k.GetValue("EstimatedSize");
                                if (es != null)
                                {
                                    long v;
                                    if (long.TryParse(es.ToString(), out v)) a.SizeKb = v;
                                }
                                if (a.UninstallString.Length == 0 && a.QuietUninstallString.Length == 0) continue;
                                if (a.InstallLocation.Length > 0 && !Directory.Exists(a.InstallLocation)) a.Missing = true;
                                list.Add(a);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        static string Str(object o) { return o == null ? "" : o.ToString().Trim(); }

        // 执行卸载，返回是否已发起
        public static bool Uninstall(AppInfo a, out string msg)
        {
            string cmd = a.QuietUninstallString;
            bool silent = cmd.Length > 0;
            if (cmd.Length == 0) cmd = a.UninstallString;
            if (cmd.Length == 0) { msg = "没有卸载命令"; return false; }

            string exe, args;
            SplitCmd(cmd, out exe, out args);
            if (exe.Length == 0) { msg = "卸载命令解析失败"; return false; }

            string low = (exe + " " + args).ToLowerInvariant();
            if (!silent)
            {
                if (low.IndexOf("msiexec") >= 0)
                {
                    if (low.IndexOf("/x") < 0) { /* 保持原样 */ }
                    if (low.IndexOf("/q") < 0) args = args + " /qn /norestart";
                    silent = true;
                }
                else if (low.IndexOf("unins") >= 0 || low.IndexOf("uninstall") >= 0)
                {
                    if (low.IndexOf("/s") < 0 && low.IndexOf("/silent") < 0 && low.IndexOf("/quiet") < 0)
                    {
                        args = args + " /S";
                        silent = true;
                    }
                }
            }

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = silent;
                psi.WorkingDirectory = Path.GetDirectoryName(exe);
                Process.Start(psi);
                msg = silent ? "已静默卸载" : "已调起卸载向导";
                return true;
            }
            catch (Exception ex)
            {
                msg = "启动失败：" + ex.Message;
                return false;
            }
        }

        public static void SplitCmd(string cmd, out string exe, out string args)
        {
            exe = ""; args = "";
            cmd = cmd.Trim();
            if (cmd.Length == 0) return;
            if (cmd[0] == '"')
            {
                int end = cmd.IndexOf('"', 1);
                if (end < 0) { exe = cmd.Trim('"'); return; }
                exe = cmd.Substring(1, end - 1);
                args = end + 1 < cmd.Length ? cmd.Substring(end + 1).Trim() : "";
                return;
            }
            int sp = cmd.IndexOf(' ');
            if (sp < 0) { exe = cmd; return; }
            exe = cmd.Substring(0, sp);
            args = cmd.Substring(sp + 1).Trim();
        }

        // 残留：卸载项还在，但安装目录/卸载程序已消失
        public static List<AppInfo> FindOrphans(List<AppInfo> all)
        {
            List<AppInfo> r = new List<AppInfo>();
            for (int i = 0; i < all.Count; i++)
            {
                AppInfo a = all[i];
                bool dead = false;
                if (a.InstallLocation.Length > 0 && !Directory.Exists(a.InstallLocation)) dead = true;
                else if (a.InstallLocation.Length == 0 && a.UninstallString.Length > 0)
                {
                    string exe, args;
                    SplitCmd(a.UninstallString, out exe, out args);
                    if (exe.Length > 0 && File.Exists(exe) == false && Directory.Exists(exe) == false) dead = true;
                }
                if (dead) r.Add(a);
            }
            return r;
        }
    }
}
