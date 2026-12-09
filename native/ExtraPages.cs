// ExtraPages.cs — 软件卸载 / 防护巡检 / 下载防护 / 提权审计 四页
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace BackendProcessor
{
    public partial class MainForm
    {
        // ---------- 软件卸载 ----------
        TextBox _uaSearch;
        DarkList _uaList;
        Label _uaStat;
        List<AppInfo> _uaAll = new List<AppInfo>();
        List<AppInfo> _uaView = new List<AppInfo>();

        // ---------- 防护巡检 ----------
        DarkList _patrolList;
        Label _patrolStat;
        List<Finding> _patrolFindings = new List<Finding>();
        System.Windows.Forms.Timer _patrolTimer;
        bool _patrolAuto;

        // ---------- 下载防护 ----------
        DarkList _ngList;
        Label _ngStat;
        List<Finding> _ngFindings = new List<Finding>();

        // ---------- 提权审计 ----------
        DarkList _auditList;
        Label _auditStat;
        List<Finding> _auditFindings = new List<Finding>();

        // ---------- 通用异步 ----------
        void RunAsync(MethodInvoker work, MethodInvoker done)
        {
            Thread t = new Thread(delegate()
            {
                try { work(); }
                catch { }
                if (done != null)
                {
                    try { BeginInvoke(done); }
                    catch { }
                }
            });
            t.IsBackground = true;
            t.Start();
        }

        // ==================== 软件卸载 ====================
        void BuildUninstallPage()
        {
            Panel pg = _pages[2];

            Label t = new Label();
            t.Text = "软件卸载 · 残留清理";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 400, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "扫描注册表里所有已安装程序，支持静默卸载和孤儿项清理。卸载由原程序自己执行，本工具只负责调起。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 1040, 22);
            pg.Controls.Add(d);

            _uaSearch = new TextBox();
            _uaSearch.SetBounds(20, 84, 260, 28);
            _uaSearch.BorderStyle = BorderStyle.FixedSingle;
            _uaSearch.BackColor = T.PanelAlt;
            _uaSearch.ForeColor = T.Text;
            _uaSearch.Font = T.F;
            _uaSearch.TextChanged += delegate { ApplyAppFilter(); };
            pg.Controls.Add(_uaSearch);

            Label sl = new Label();
            sl.Text = "搜名称 / 发行方";
            sl.ForeColor = T.Sub;
            sl.SetBounds(288, 88, 120, 20);
            pg.Controls.Add(sl);

            FlatBtn scan = new FlatBtn("扫描已安装");
            scan.SetBounds(410, 82, 110, 32);
            scan.Click += delegate { ScanApps(); };
            pg.Controls.Add(scan);

            FlatBtn un = new FlatBtn("卸载选中");
            un.SetBounds(528, 82, 100, 32);
            un.Base = Color.FromArgb(96, 38, 40);
            un.Hover = Color.FromArgb(126, 48, 50);
            un.Border = Color.FromArgb(140, 62, 62);
            un.Click += delegate { UninstallSelected(); };
            pg.Controls.Add(un);

            FlatBtn quiet = new FlatBtn("静默卸载");
            quiet.SetBounds(636, 82, 100, 32);
            quiet.Click += delegate { QuietUninstallSelected(); };
            pg.Controls.Add(quiet);

            FlatBtn res = new FlatBtn("查残留项");
            res.SetBounds(744, 82, 100, 32);
            res.Base = Color.FromArgb(64, 48, 28);
            res.Hover = Color.FromArgb(86, 64, 36);
            res.Border = Color.FromArgb(120, 90, 46);
            res.Click += delegate { ShowOrphans(); };
            pg.Controls.Add(res);

            _uaStat = new Label();
            _uaStat.SetBounds(856, 88, 208, 20);
            _uaStat.ForeColor = T.Sub;
            _uaStat.TextAlign = ContentAlignment.MiddleRight;
            _uaStat.Text = "还没扫描";
            pg.Controls.Add(_uaStat);

            _uaList = new DarkList();
            _uaList.SetBounds(20, 124, 1044, 350);
            _uaList.Columns.Add("软件名称", 320);
            _uaList.Columns.Add("版本", 110);
            _uaList.Columns.Add("发行方", 220);
            _uaList.Columns.Add("大小", 90);
            _uaList.Columns.Add("安装目录（双击打开）", 300);
            _uaList.DoubleClick += delegate { OpenAppFolder(); };
            pg.Controls.Add(_uaList);

            Label hint = new Label();
            hint.SetBounds(20, 480, 1044, 22);
            hint.ForeColor = T.Sub;
            hint.Text = "提示：静默卸载优先用软件自带的静默参数，不弹向导；不支持的会回退到普通卸载。";
            pg.Controls.Add(hint);
        }

        void ScanApps()
        {
            _uaStat.Text = "正在扫描注册表…";
            RunAsync(delegate { _uaAll = Apps.Scan(); }, delegate
            {
                ApplyAppFilter();
            });
        }

        void ApplyAppFilter()
        {
            string kw = _uaSearch == null ? "" : _uaSearch.Text.Trim().ToLowerInvariant();
            _uaView = new List<AppInfo>();
            for (int i = 0; i < _uaAll.Count; i++)
            {
                AppInfo a = _uaAll[i];
                if (kw.Length > 0)
                {
                    string hay = (a.Name + " " + a.Publisher + " " + a.Version).ToLowerInvariant();
                    if (hay.IndexOf(kw, StringComparison.Ordinal) < 0) continue;
                }
                _uaView.Add(a);
            }
            _uaList.BeginUpdate();
            _uaList.Items.Clear();
            for (int i = 0; i < _uaView.Count; i++)
            {
                AppInfo a = _uaView[i];
                ListViewItem it = new ListViewItem(a.Name);
                it.SubItems.Add(a.Version);
                it.SubItems.Add(a.Publisher);
                it.SubItems.Add(a.SizeKb > 0 ? (a.SizeKb / 1024.0).ToString("0.0") + " MB" : "");
                it.SubItems.Add(a.InstallLocation);
                if (a.Missing) it.ForeColor = T.Warn;
                _uaList.Items.Add(it);
            }
            _uaList.EndUpdate();
            _uaStat.Text = "共 " + _uaView.Count + " 个程序";
        }

        AppInfo PickedApp()
        {
            if (_uaList.SelectedIndices.Count == 0) return null;
            int i = _uaList.SelectedIndices[0];
            if (i < 0 || i >= _uaView.Count) return null;
            return _uaView[i];
        }

        void UninstallSelected() { DoUninstall(false); }
        void QuietUninstallSelected() { DoUninstall(true); }

        void DoUninstall(bool forceQuiet)
        {
            AppInfo a = PickedApp();
            if (a == null)
            {
                MessageBox.Show("先在列表里选一个软件。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string tip = string.Format("要卸载「{0}」？\r\n\r\n卸载由它自己的卸载程序执行，过程中可能弹出向导窗口。", a.Name);
            if (MessageBox.Show(tip, "确认卸载", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            string msg;
            bool ok = Apps.Uninstall(a, out msg);
            if (!ok)
            {
                MessageBox.Show("没卸载成功：" + msg, "卸载", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            MessageBox.Show(msg + "\r\n卸载完成后可以点「查残留项」看看有没有剩目录。", "已发起",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        void ShowOrphans()
        {
            if (_uaAll.Count == 0) { ScanApps(); return; }
            List<AppInfo> orph = Apps.FindOrphans(_uaAll);
            _uaView = orph;
            _uaList.BeginUpdate();
            _uaList.Items.Clear();
            for (int i = 0; i < orph.Count; i++)
            {
                AppInfo a = orph[i];
                ListViewItem it = new ListViewItem(a.Name);
                it.SubItems.Add(a.Version);
                it.SubItems.Add(a.Publisher);
                it.SubItems.Add(a.SizeKb > 0 ? (a.SizeKb / 1024.0).ToString("0.0") + " MB" : "");
                it.SubItems.Add(a.InstallLocation.Length > 0 ? a.InstallLocation : "（目录已不存在）");
                it.ForeColor = T.Warn;
                _uaList.Items.Add(it);
            }
            _uaList.EndUpdate();
            _uaStat.Text = "残留项 " + orph.Count + " 个";
            if (orph.Count == 0)
                MessageBox.Show("没发现残留项：注册表里的卸载记录都还能找到对应程序。", "结果",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        void OpenAppFolder()
        {
            AppInfo a = PickedApp();
            if (a == null) return;
            string p = a.InstallLocation;
            if (p == null || p.Length == 0 || !Directory.Exists(p))
            {
                MessageBox.Show("这个软件没有记录安装目录，或者目录已经不在了。", "打不开",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Process.Start("explorer.exe", "\"" + p + "\""); }
            catch { }
        }

        // ==================== 防护巡检 ====================
        void BuildPatrolPage()
        {
            Panel pg = _pages[4];

            Label t = new Label();
            t.Text = "防护巡检 · 五路扫描";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 400, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "进程 / 文件 / 开机自启 / 服务 / 计划任务 五路一起查，按红橙分级。只提示，不替你动手。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 1040, 22);
            pg.Controls.Add(d);

            FlatBtn scan = new FlatBtn("立即巡检");
            scan.SetBounds(20, 84, 110, 32);
            scan.Base = Color.FromArgb(28, 62, 52);
            scan.Hover = Color.FromArgb(36, 84, 68);
            scan.Border = Color.FromArgb(50, 110, 88);
            scan.Click += delegate { RunPatrol(true); };
            pg.Controls.Add(scan);

            FlatBtn fix = new FlatBtn("处置选中");
            fix.SetBounds(138, 84, 110, 32);
            fix.Base = Color.FromArgb(96, 38, 40);
            fix.Hover = Color.FromArgb(126, 48, 50);
            fix.Border = Color.FromArgb(140, 62, 62);
            fix.Click += delegate { HandlePatrolSelected(); };
            pg.Controls.Add(fix);

            FlatBtn auto = new FlatBtn("自动巡检：关");
            auto.SetBounds(256, 84, 130, 32);
            auto.Click += delegate(object s, EventArgs e)
            {
                FlatBtn b = (FlatBtn)s;
                _patrolAuto = !_patrolAuto;
                b.Text = "自动巡检：" + (_patrolAuto ? "开" : "关");
                if (_patrolAuto) { _patrolTimer.Start(); RunPatrol(true); }
                else _patrolTimer.Stop();
            };
            pg.Controls.Add(auto);

            FlatBtn export = new FlatBtn("导出报告");
            export.SetBounds(394, 84, 100, 32);
            export.Click += delegate { ExportFindings(_patrolFindings, "巡检报告"); };
            pg.Controls.Add(export);

            _patrolStat = new Label();
            _patrolStat.SetBounds(504, 90, 560, 20);
            _patrolStat.ForeColor = T.Sub;
            _patrolStat.TextAlign = ContentAlignment.MiddleRight;
            _patrolStat.Text = "还没巡检";
            pg.Controls.Add(_patrolStat);

            _patrolList = new DarkList();
            _patrolList.SetBounds(20, 126, 1044, 348);
            _patrolList.Columns.Add("级别", 56);
            _patrolList.Columns.Add("类别", 100);
            _patrolList.Columns.Add("名称", 210);
            _patrolList.Columns.Add("路径", 320);
            _patrolList.Columns.Add("说明", 330);
            _patrolList.DoubleClick += delegate { OpenFindingPath(_patrolFindings, _patrolList); };
            pg.Controls.Add(_patrolList);

            Label hint = new Label();
            hint.SetBounds(20, 480, 1044, 22);
            hint.ForeColor = T.Sub;
            hint.Text = "提示：处置只会结束进程或把文件移进隔离区，不会动注册表和计划任务；这类改动请自己确认后再做。";
            pg.Controls.Add(hint);

            _patrolTimer = new System.Windows.Forms.Timer();
            _patrolTimer.Interval = 120000;
            _patrolTimer.Tick += delegate { if (_patrolAuto) RunPatrol(false); };
        }

        void RunPatrol(bool showMsg)
        {
            if (showMsg) _patrolStat.Text = "正在巡检…";
            uint self = (uint)Process.GetCurrentProcess().Id;
            List<Finding> got = null;
            RunAsync(delegate { got = Patrol.ScanAll(self, true); }, delegate
            {
                _patrolFindings = got == null ? new List<Finding>() : got;
                RenderFindings(_patrolFindings, _patrolList);
                int red = Patrol.CountLevel(_patrolFindings, "红");
                int amber = Patrol.CountLevel(_patrolFindings, "橙");
                _patrolStat.Text = string.Format("红 {0} 项 · 橙 {1} 项 · 共 {2} 项（{3}）",
                    red, amber, _patrolFindings.Count, DateTime.Now.ToString("HH:mm:ss"));
            });
        }

        void RenderFindings(List<Finding> list, DarkList target)
        {
            target.BeginUpdate();
            target.Items.Clear();
            for (int i = 0; i < list.Count; i++)
            {
                Finding f = list[i];
                ListViewItem it = new ListViewItem(f.Level);
                it.SubItems.Add(f.Kind);
                it.SubItems.Add(f.Name);
                it.SubItems.Add(f.Path);
                it.SubItems.Add(f.Detail);
                if (f.Level == "红") it.ForeColor = Color.FromArgb(240, 130, 130);
                else if (f.Level == "橙") it.ForeColor = Color.FromArgb(235, 190, 120);
                target.Items.Add(it);
            }
            target.EndUpdate();
        }

        void OpenFindingPath(List<Finding> list, DarkList lv)
        {
            if (lv.SelectedIndices.Count == 0) return;
            int i = lv.SelectedIndices[0];
            if (i < 0 || i >= list.Count) return;
            string p = list[i].Path;
            if (p == null || p.Length == 0) return;
            try
            {
                if (File.Exists(p)) Process.Start("explorer.exe", "/select,\"" + p + "\"");
                else if (Directory.Exists(p)) Process.Start("explorer.exe", "\"" + p + "\"");
            }
            catch { }
        }

        void HandlePatrolSelected()
        {
            List<int> sel = new List<int>();
            foreach (int i in _patrolList.SelectedIndices) sel.Add(i);
            if (sel.Count == 0)
            {
                MessageBox.Show("先选几行。红色项才是建议处置的。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            int killed = 0, moved = 0, skipped = 0;
            string qdir = QuarantineDir();
            for (int k = 0; k < sel.Count; k++)
            {
                int i = sel[k];
                if (i < 0 || i >= _patrolFindings.Count) continue;
                Finding f = _patrolFindings[i];
                if (f.Kind == "进程" && f.Pid > 0)
                {
                    if (Native.Kill((uint)f.Pid)) killed++;
                    else skipped++;
                }
                else if (f.Path != null && f.Path.Length > 0 && File.Exists(f.Path))
                {
                    try
                    {
                        string dest = Path.Combine(qdir, DateTime.Now.ToString("yyyyMMdd_HHmmss_") + Path.GetFileName(f.Path));
                        File.Move(f.Path, dest);
                        moved++;
                    }
                    catch { skipped++; }
                }
                else skipped++;
            }
            MessageBox.Show(string.Format("结束进程 {0} 个，移入隔离区 {1} 个，跳过 {2} 个。\r\n隔离目录：{3}",
                killed, moved, skipped, qdir), "处置结果", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RunPatrol(false);
        }

        static string QuarantineDir()
        {
            string d = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) + "\\CHStudio\\Quarantine";
            try { if (!Directory.Exists(d)) Directory.CreateDirectory(d); } catch { }
            return d;
        }

        void ExportFindings(List<Finding> list, string title)
        {
            try
            {
                string p = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory) +
                    "\\CHStudio_" + title + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt";
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("后台进程处理器 · " + title);
                sb.AppendLine("生成时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("系统：" + Native.WinName());
                sb.AppendLine();
                for (int i = 0; i < list.Count; i++)
                {
                    Finding f = list[i];
                    sb.AppendLine(string.Format("[{0}] {1} | {2}", f.Level, f.Kind, f.Name));
                    sb.AppendLine("    路径：" + f.Path);
                    sb.AppendLine("    说明：" + f.Detail);
                    sb.AppendLine();
                }
                File.WriteAllText(p, sb.ToString(), Encoding.UTF8);
                MessageBox.Show("报告已保存到桌面：\r\n" + p, "已导出", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("导出失败：" + ex.Message, "导出", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        // ==================== 下载防护 ====================
        void BuildNetGuardPage()
        {
            Panel pg = _pages[5];

            Label t = new Label();
            t.Text = "下载防护 · 静默安装 / 落地包 / 主页劫持";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 700, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "盯住正在跑的静默安装、刚下载的可执行文件、被改过的浏览器主页、近期新装软件和银狐类痕迹。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 1040, 22);
            pg.Controls.Add(d);

            FlatBtn scan = new FlatBtn("开始扫描");
            scan.SetBounds(20, 84, 110, 32);
            scan.Base = Color.FromArgb(28, 62, 52);
            scan.Hover = Color.FromArgb(36, 84, 68);
            scan.Border = Color.FromArgb(50, 110, 88);
            scan.Click += delegate { RunNetGuard(); };
            pg.Controls.Add(scan);

            FlatBtn handle = new FlatBtn("处置选中");
            handle.SetBounds(138, 84, 110, 32);
            handle.Base = Color.FromArgb(96, 38, 40);
            handle.Hover = Color.FromArgb(126, 48, 50);
            handle.Border = Color.FromArgb(140, 62, 62);
            handle.Click += delegate { HandleNetSelected(); };
            pg.Controls.Add(handle);

            FlatBtn loc = new FlatBtn("打开位置");
            loc.SetBounds(256, 84, 100, 32);
            loc.Click += delegate { OpenFindingPath(_ngFindings, _ngList); };
            pg.Controls.Add(loc);

            FlatBtn export = new FlatBtn("导出报告");
            export.SetBounds(364, 84, 100, 32);
            export.Click += delegate { ExportFindings(_ngFindings, "下载防护报告"); };
            pg.Controls.Add(export);

            _ngStat = new Label();
            _ngStat.SetBounds(474, 90, 590, 20);
            _ngStat.ForeColor = T.Sub;
            _ngStat.TextAlign = ContentAlignment.MiddleRight;
            _ngStat.Text = "还没扫描";
            pg.Controls.Add(_ngStat);

            _ngList = new DarkList();
            _ngList.SetBounds(20, 126, 1044, 348);
            _ngList.Columns.Add("级别", 56);
            _ngList.Columns.Add("类别", 120);
            _ngList.Columns.Add("名称", 200);
            _ngList.Columns.Add("位置", 300);
            _ngList.Columns.Add("说明", 340);
            _ngList.DoubleClick += delegate { OpenFindingPath(_ngFindings, _ngList); };
            pg.Controls.Add(_ngList);

            Label hint = new Label();
            hint.SetBounds(20, 480, 1044, 22);
            hint.ForeColor = T.Sub;
            hint.Text = "提示：可疑安装包会被移进隔离区而不是直接删除，确认没问题可以自己还原。";
            pg.Controls.Add(hint);
        }

        void RunNetGuard()
        {
            _ngStat.Text = "正在扫描…";
            uint self = (uint)Process.GetCurrentProcess().Id;
            List<Finding> got = null;
            RunAsync(delegate { got = NetGuard.ScanAll(self, true); }, delegate
            {
                _ngFindings = got == null ? new List<Finding>() : got;
                RenderFindings(_ngFindings, _ngList);
                int red = Patrol.CountLevel(_ngFindings, "红");
                _ngStat.Text = string.Format("红 {0} · 橙 {1} · 共 {2} 项", red, _ngFindings.Count - red, _ngFindings.Count);
            });
        }

        void HandleNetSelected()
        {
            if (_ngList.SelectedIndices.Count == 0)
            {
                MessageBox.Show("先选要处置的行。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            int killed = 0, moved = 0, skipped = 0;
            string qdir = QuarantineDir();
            foreach (int i in _ngList.SelectedIndices)
            {
                if (i < 0 || i >= _ngFindings.Count) continue;
                Finding f = _ngFindings[i];
                if (f.Kind == "静默安装" && f.Pid > 0)
                {
                    if (Native.Kill((uint)f.Pid)) killed++; else skipped++;
                }
                else if (f.Path != null && File.Exists(f.Path))
                {
                    try
                    {
                        string dest = Path.Combine(qdir, DateTime.Now.ToString("yyyyMMdd_HHmmss_") + Path.GetFileName(f.Path));
                        File.Move(f.Path, dest);
                        moved++;
                    }
                    catch { skipped++; }
                }
                else skipped++;
            }
            MessageBox.Show(string.Format("结束进程 {0}，隔离 {1}，跳过 {2}。\r\n隔离目录：{3}",
                killed, moved, skipped, qdir), "处置结果", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RunNetGuard();
        }

        // ==================== 提权审计 ====================
        void BuildAuditPage()
        {
            Panel pg = _pages[7];

            Label t = new Label();
            t.Text = "提权审计 · 服务 ACL / 未加引号路径 / API 挂钩";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 700, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "只读审计：看哪些 SYSTEM 服务能被普通账号替换、哪些服务路径没加引号、ntdll 里哪些系统函数被改成了跳转。不改任何配置。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 1040, 22);
            pg.Controls.Add(d);

            FlatBtn scan = new FlatBtn("开始审计");
            scan.SetBounds(20, 84, 110, 32);
            scan.Base = Color.FromArgb(28, 62, 52);
            scan.Hover = Color.FromArgb(36, 84, 68);
            scan.Border = Color.FromArgb(50, 110, 88);
            scan.Click += delegate { RunAudit(); };
            pg.Controls.Add(scan);

            FlatBtn loc = new FlatBtn("打开位置");
            loc.SetBounds(138, 84, 100, 32);
            loc.Click += delegate { OpenFindingPath(_auditFindings, _auditList); };
            pg.Controls.Add(loc);

            FlatBtn export = new FlatBtn("导出报告");
            export.SetBounds(246, 84, 100, 32);
            export.Click += delegate { ExportFindings(_auditFindings, "提权审计报告"); };
            pg.Controls.Add(export);

            _auditStat = new Label();
            _auditStat.SetBounds(356, 90, 708, 20);
            _auditStat.ForeColor = T.Sub;
            _auditStat.TextAlign = ContentAlignment.MiddleRight;
            _auditStat.Text = "还没审计";
            pg.Controls.Add(_auditStat);

            _auditList = new DarkList();
            _auditList.SetBounds(20, 126, 1044, 348);
            _auditList.Columns.Add("级别", 56);
            _auditList.Columns.Add("类别", 110);
            _auditList.Columns.Add("服务名", 180);
            _auditList.Columns.Add("程序路径", 320);
            _auditList.Columns.Add("说明", 350);
            _auditList.DoubleClick += delegate { OpenFindingPath(_auditFindings, _auditList); };
            pg.Controls.Add(_auditList);

            Label hint = new Label();
            hint.SetBounds(20, 480, 1044, 22);
            hint.ForeColor = T.Sub;
            hint.Text = "提示：修补方法是用 icacls 把程序目录的写权限收回到 SYSTEM 和 Administrators，别让 Users 可写。";
            pg.Controls.Add(hint);
        }

        void RunAudit()
        {
            _auditStat.Text = "正在读 ACL…（服务多的时候要等十几秒）";
            List<Finding> got = null;
            int hooked = 0, probed = 0;
            RunAsync(delegate
            {
                List<Finding> list = SvcAudit.ScanAll();
                try
                {
                    // 顺带扫一遍 ntdll：哪些系统函数被人改成了跳转（EDR/杀软用户态挂钩）
                    List<HookScan.Hit> hits = HookScan.Scan(null);
                    probed = hits.Count;
                    for (int i = 0; i < hits.Count; i++)
                    {
                        if (!hits[i].Suspicious) continue;
                        hooked++;
                        Finding f = new Finding();
                        f.Level = "橙";
                        f.Kind = "API 挂钩";
                        f.Name = hits[i].Name;
                        f.Path = @"C:\Windows\System32\ntdll.dll";
                        f.Detail = hits[i].Verdict + "　" + hits[i].Bytes;
                        f.Key = hits[i].Name;
                        list.Add(f);
                    }
                }
                catch { }
                got = list;
            }, delegate
            {
                _auditFindings = got == null ? new List<Finding>() : got;
                RenderFindings(_auditFindings, _auditList);
                int red = Patrol.CountLevel(_auditFindings, "红");
                _auditStat.Text = string.Format("红 {0} · 橙 {1} · 共 {2} 项　｜　API 挂钩 {3}/{4}",
                    red, _auditFindings.Count - red, _auditFindings.Count, hooked, probed);
            });
        }
    }
}
