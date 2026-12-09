// 后台进程处理器 · 原生版
// C# / WinForms / Win32 API，单文件，无第三方依赖。
// 目标：同样功能，体积 1MB 上下。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace BackendProcessor
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            bool created = false;
            Mutex mtx = new Mutex(true, "Local\\CHStudio_BackendProcessor_Native_1_0", out created);
            if (!created)
            {
                MessageBox.Show("后台进程处理器已经在运行了。", "后台进程处理器",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            Image logo = null;
            try
            {
                Icon ico = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (ico != null) logo = ico.ToBitmap();
            }
            catch { }

            SplashForm sp = new SplashForm(logo);
            sp.Show();
            sp.Refresh();

            DateTime t0 = DateTime.Now;
            for (int i = 0; i < 6; i++) { Application.DoEvents(); Thread.Sleep(20); }

            MainForm f = new MainForm();
            while ((DateTime.Now - t0).TotalMilliseconds < 1500)
            {
                Application.DoEvents();
                Thread.Sleep(25);
            }
            try { sp.Close(); } catch { }

            Application.Run(f);
            GC.KeepAlive(mtx);
        }
    }

    // ---------------- 配色 ----------------
    static class T
    {
        public static readonly Color Bg = Color.FromArgb(15, 20, 27);
        public static readonly Color Panel = Color.FromArgb(22, 29, 39);
        public static readonly Color PanelAlt = Color.FromArgb(27, 36, 48);
        public static readonly Color Head = Color.FromArgb(31, 41, 55);
        public static readonly Color Line = Color.FromArgb(40, 52, 68);
        public static readonly Color Text = Color.FromArgb(232, 238, 246);
        public static readonly Color Sub = Color.FromArgb(147, 163, 184);
        public static readonly Color Accent = Color.FromArgb(63, 140, 255);
        public static readonly Color Danger = Color.FromArgb(224, 90, 90);
        public static readonly Color Ok = Color.FromArgb(63, 185, 138);
        public static readonly Color Warn = Color.FromArgb(240, 176, 80);
        public static readonly Color Sel = Color.FromArgb(38, 68, 110);
        public static Font F;
        public static Font FB;
        static T()
        {
            try { F = new Font("Microsoft YaHei UI", 9f); }
            catch { F = SystemFonts.DefaultFont; }
            try { FB = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold); }
            catch { FB = new Font(SystemFonts.DefaultFont, FontStyle.Bold); }
        }
    }

    class ProcInfo
    {
        public uint Pid;
        public string Name;
        public string FullPath;
        public long Mem;
        public bool Locked;
        public double Cpu;
        public bool HasWindow;
        public Judge J;
    }

    // ---------------- Win32 ----------------
    static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct PMC
        {
            public uint cb;
            public uint PageFaultCount;
            public UIntPtr PeakWorkingSetSize;
            public UIntPtr WorkingSetSize;
            public UIntPtr QuotaPeakPagedPoolUsage;
            public UIntPtr QuotaPagedPoolUsage;
            public UIntPtr QuotaPeakNonPagedPoolUsage;
            public UIntPtr QuotaNonPagedPoolUsage;
            public UIntPtr PagefileUsage;
            public UIntPtr PeakPagefileUsage;
        }

        [DllImport("psapi.dll", SetLastError = true)]
        static extern bool EnumProcesses(uint[] ids, uint cb, out uint needed);
        [DllImport("psapi.dll", SetLastError = true)]
        static extern bool GetProcessMemoryInfo(IntPtr h, out PMC pmc, uint cb);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder sb, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool TerminateProcess(IntPtr h, uint code);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int SHEmptyRecycleBin(IntPtr hwnd, string root, uint flags);
        [DllImport("ntdll.dll")]
        public static extern int RtlGetVersion(ref OSVERSIONINFO vi);

        [StructLayout(LayoutKind.Sequential)]
        public struct OSVERSIONINFO
        {
            public int dwOSVersionInfoSize;
            public int dwMajorVersion;
            public int dwMinorVersion;
            public int dwBuildNumber;
            public int dwPlatformId;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string szCSDVersion;
        }

        public static string WinName()
        {
            OSVERSIONINFO vi = new OSVERSIONINFO();
            vi.dwOSVersionInfoSize = Marshal.SizeOf(typeof(OSVERSIONINFO));
            try { RtlGetVersion(ref vi); } catch { }
            int maj = vi.dwMajorVersion, min = vi.dwMinorVersion, bld = vi.dwBuildNumber;
            string n;
            if (maj == 6 && min == 1) n = "Windows 7";
            else if (maj == 6 && min == 2) n = "Windows 8";
            else if (maj == 6 && min == 3) n = "Windows 8.1";
            else if (maj == 10 && bld >= 22000) n = "Windows 11";
            else if (maj == 10) n = "Windows 10";
            else n = "Windows " + maj + "." + min;
            return n + " (Build " + bld + ")";
        }

        public static bool IsWin7()
        {
            OSVERSIONINFO vi = new OSVERSIONINFO();
            vi.dwOSVersionInfoSize = Marshal.SizeOf(typeof(OSVERSIONINFO));
            try { RtlGetVersion(ref vi); } catch { }
            return vi.dwMajorVersion == 6 && vi.dwMinorVersion == 1;
        }

        public static List<ProcInfo> Collect()
        {
            List<ProcInfo> list = new List<ProcInfo>();
            uint[] ids = new uint[4096];
            uint needed;
            if (!EnumProcesses(ids, (uint)(ids.Length * 4), out needed)) return list;
            int n = (int)(needed / 4);
            if (n > ids.Length) n = ids.Length;
            for (int i = 0; i < n; i++)
            {
                uint pid = ids[i];
                if (pid == 0) continue;
                ProcInfo pi = new ProcInfo();
                pi.Pid = pid;
                pi.Name = "";
                pi.FullPath = "";
                pi.Mem = 0;

                IntPtr h = OpenProcess(0x0410, false, pid);      // QUERY_INFORMATION | VM_READ
                if (h == IntPtr.Zero) h = OpenProcess(0x1000, false, pid);  // LIMITED
                if (h != IntPtr.Zero)
                {
                    StringBuilder sb = new StringBuilder(1024);
                    uint size = 1024;
                    if (QueryFullProcessImageName(h, 0, sb, ref size))
                        pi.FullPath = sb.ToString();
                    if (pi.FullPath.Length > 0)
                    {
                        int cut = pi.FullPath.LastIndexOf('\\');
                        pi.Name = cut >= 0 ? pi.FullPath.Substring(cut + 1) : pi.FullPath;
                    }
                    PMC pmc;
                    if (GetProcessMemoryInfo(h, out pmc, (uint)Marshal.SizeOf(typeof(PMC))))
                        pi.Mem = (long)pmc.WorkingSetSize.ToUInt64();
                    CloseHandle(h);
                }
                else
                {
                    pi.Locked = true;
                }
                if (pi.Name.Length == 0)
                {
                    try { pi.Name = Process.GetProcessById((int)pid).ProcessName + ".exe"; }
                    catch { pi.Name = "pid " + pid; }
                }
                list.Add(pi);
            }
            return list;
        }

        public static bool Kill(uint pid)
        {
            IntPtr h = OpenProcess(0x0001, false, pid);   // PROCESS_TERMINATE
            if (h == IntPtr.Zero) return false;
            bool ok = TerminateProcess(h, 1);
            CloseHandle(h);
            return ok;
        }

        [DllImport("ntdll.dll")]
        static extern int NtSuspendProcess(IntPtr h);
        [DllImport("ntdll.dll")]
        static extern int NtResumeProcess(IntPtr h);

        public static bool Suspend(uint pid)
        {
            IntPtr h = OpenProcess(0x0800, false, pid);   // PROCESS_SUSPEND_RESUME
            if (h == IntPtr.Zero) return false;
            int r = NtSuspendProcess(h);
            CloseHandle(h);
            return r == 0;
        }

        public static bool Resume(uint pid)
        {
            IntPtr h = OpenProcess(0x0800, false, pid);
            if (h == IntPtr.Zero) return false;
            int r = NtResumeProcess(h);
            CloseHandle(h);
            return r == 0;
        }

        public static List<uint> Children(uint pid)
        {
            List<uint> r = new List<uint>();
            try
            {
                System.Management.ManagementObjectSearcher s =
                    new System.Management.ManagementObjectSearcher(
                        "SELECT ProcessId, ParentProcessId FROM Win32_Process");
                List<uint[]> pairs = new List<uint[]>();
                foreach (System.Management.ManagementObject mo in s.Get())
                {
                    try
                    {
                        uint c = Convert.ToUInt32(mo["ProcessId"]);
                        uint pp = Convert.ToUInt32(mo["ParentProcessId"]);
                        pairs.Add(new uint[] { c, pp });
                    }
                    catch { }
                }
                CollectTree(pid, pairs, r, 0);
            }
            catch { }
            return r;
        }

        static void CollectTree(uint pid, List<uint[]> pairs, List<uint> outList, int depth)
        {
            if (depth > 4) return;
            for (int i = 0; i < pairs.Count; i++)
            {
                if (pairs[i][1] != pid) continue;
                uint c = pairs[i][0];
                if (outList.Contains(c)) continue;
                outList.Add(c);
                CollectTree(c, pairs, outList, depth + 1);
            }
        }

        public static int SetPriority(uint pid, int level)
        {
            // level: 0 正常, 1 低于正常, 2 最低
            try
            {
                Process p = Process.GetProcessById((int)pid);
                if (level == 0) p.PriorityClass = ProcessPriorityClass.Normal;
                else if (level == 1) p.PriorityClass = ProcessPriorityClass.BelowNormal;
                else p.PriorityClass = ProcessPriorityClass.Idle;
                p.Dispose();
                return 0;
            }
            catch { return 1; }
        }
    }

    // ---------------- 系统关键进程 ----------------
    static class Guard
    {
        static readonly HashSet<string> Protect = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system","idle","registry","memory compression","secure system",
            "smss.exe","csrss.exe","wininit.exe","winlogon.exe","services.exe",
            "lsass.exe","lsaiso.exe","svchost.exe","fontdrvhost.exe","dwm.exe",
            "explorer.exe","ctfmon.exe","audiodg.exe","spoolsv.exe","sihost.exe",
            "taskhostw.exe","searchindexer.exe","wmiprvse.exe","msmpeng.exe",
            "nissrv.exe","securityhealthservice.exe","mpdefendercoreservice.exe",
            "后台进程处理器.exe","后台进程处理器_兼容版.exe","后台进程处理器_c#.exe"
        };

        public static bool IsProtected(ProcInfo p)
        {
            if (Protect.Contains(p.Name)) return true;
            if (p.Pid < 8) return true;
            if (p.Pid == (uint)Process.GetCurrentProcess().Id) return true;
            return false;
        }
    }

    // ---------------- 控件 ----------------
    class FlatBtn : Button
    {
        public Color Base = T.PanelAlt;
        public Color Hover = Color.FromArgb(40, 54, 72);
        public Color Border = T.Line;
        bool _hot;

        public FlatBtn(string text)
        {
            Text = text;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 1;
            FlatAppearance.BorderColor = Border;
            BackColor = Base;
            ForeColor = T.Text;
            Font = T.F;
            Cursor = Cursors.Hand;
            SetStyle(ControlStyles.OptimizedDoubleBuffer, true);
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hot = true; BackColor = Hover; base.OnMouseEnter(e);
        }
        protected override void OnMouseLeave(EventArgs e)
        {
            _hot = false; BackColor = Base; base.OnMouseLeave(e);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Color bg = Enabled ? (_hot ? Hover : Base) : Color.FromArgb(30, 36, 46);
            using (SolidBrush b = new SolidBrush(bg))
                e.Graphics.FillRectangle(b, ClientRectangle);
            using (Pen p = new Pen(Border))
                e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
            TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle,
                Enabled ? ForeColor : T.Sub,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    class TabBtn : Button
    {
        public bool Active { get; set; }
        public TabBtn(string text)
        {
            Text = text;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            BackColor = T.Panel;
            ForeColor = T.Sub;
            Font = T.F;
            Cursor = Cursors.Hand;
            SetStyle(ControlStyles.OptimizedDoubleBuffer, true);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Color bg = Active ? T.PanelAlt : T.Panel;
            using (SolidBrush b = new SolidBrush(bg))
                e.Graphics.FillRectangle(b, ClientRectangle);
            if (Active)
            {
                using (SolidBrush b = new SolidBrush(T.Accent))
                    e.Graphics.FillRectangle(b, 14, Height - 3, Width - 28, 3);
            }
            TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle,
                Active ? T.Text : T.Sub,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
        protected override void OnMouseEnter(EventArgs e)
        {
            if (!Active) ForeColor = T.Text;
            base.OnMouseEnter(e);
        }
    }

    class DarkList : ListView
    {
        public DarkList()
        {
            OwnerDraw = true;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            BorderStyle = BorderStyle.None;
            BackColor = T.Panel;
            ForeColor = T.Text;
            Font = T.F;
            HeaderStyle = ColumnHeaderStyle.Nonclickable;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
            ImageList il = new ImageList();
            il.ImageSize = new Size(1, 26);
            SmallImageList = il;
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x02000000;   // WS_EX_COMPOSITED：整窗双缓冲，压掉自绘残影
                return cp;
            }
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            using (SolidBrush b = new SolidBrush(T.Head))
                e.Graphics.FillRectangle(b, e.Bounds);
            using (Pen p = new Pen(T.Line))
                e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            Rectangle r = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, T.F, r, T.Sub,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }

        protected override void OnDrawItem(DrawListViewItemEventArgs e)
        {
            if (e.ItemIndex < 0) return;
            bool sel = (e.State & ListViewItemStates.Selected) != 0;
            Color bg = sel ? T.Sel : (e.ItemIndex % 2 == 0 ? T.Panel : T.PanelAlt);
            using (SolidBrush b = new SolidBrush(bg))
                e.Graphics.FillRectangle(b, e.Bounds);
        }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            if (e.ItemIndex < 0 || e.SubItem == null) return;
            bool sel = e.Item.Selected;
            bool locked = e.Item.Tag is bool && (bool)e.Item.Tag;
            Color baseFg = e.Item.ForeColor;
            if (baseFg.ToArgb() == SystemColors.ControlText.ToArgb() || baseFg == Color.Black)
                baseFg = T.Text;
            Color fg = sel ? Color.White : (locked ? T.Sub : baseFg);
            Rectangle r = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.SubItem.Text, T.F, r, fg,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }

    class Avatar : Control
    {
        Image _img;
        public Avatar(Image img)
        {
            _img = img;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint, true);
            BackColor = Color.FromArgb(22, 29, 39);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.HighQuality;
            if (_img == null) return;
            Rectangle r = new Rectangle(0, 0, Width, Height);
            using (GraphicsPath gp = new GraphicsPath())
            {
                gp.AddEllipse(r);
                using (Region reg = new Region(gp))
                {
                    GraphicsState st = e.Graphics.Save();
                    e.Graphics.SetClip(reg, CombineMode.Replace);
                    e.Graphics.DrawImage(_img, r);
                    e.Graphics.Restore(st);
                }
            }
            using (Pen p = new Pen(Color.FromArgb(70, T.Accent)))
                e.Graphics.DrawEllipse(p, 0, 0, Width - 1, Height - 1);
        }
    }

    // ---------------- 主窗体 ----------------
    public partial class MainForm : Form
    {
        // 数据
        List<ProcInfo> _all = new List<ProcInfo>();
        List<ProcInfo> _view = new List<ProcInfo>();
        List<string> _shred = new List<string>();
        string _mode = "全部";
        bool _onlyRisk;

        // 骨架
        Panel _header, _tabsBar, _body, _footer;
        TabBtn[] _tabs = new TabBtn[8];
        Panel[] _pages = new Panel[8];
        int _page = 0;
        RainbowForm _rainbow;
        DateTime _lastCpuAt = DateTime.MinValue;
        Dictionary<uint, TimeSpan> _lastCpu = new Dictionary<uint, TimeSpan>();

        // 进程页
        TextBox _search;
        ComboBox _modeBox;
        DarkList _list;
        Label _procStat;
        Label _procHint;

        // 垃圾页
        Label _junkInfo;
        TextBox _junkLog;

        // 粉碎页
        Panel _drop;
        DarkList _shredList;
        Label _shredHint;
        ComboBox _shredPasses;

        // 驱动页
        Label _drvState;
        TextBox _drvLog;
        FlatBtn _btnInstall, _btnRemove;

        public MainForm()
        {
            Text = "后台进程处理器 — " + Native.WinName();
            ClientSize = new Size(1080, 700);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            BackColor = T.Bg;
            ForeColor = T.Text;
            Font = T.F;
            DoubleBuffered = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            // Dock 的布局顺序取决于控件加入的顺序：后加的先占边。
            // 想让标题在最上、页签在其下，就必须最后加标题。
            BuildBody();
            BuildFooter();
            BuildTabs();
            BuildHeader();

            SelectPage(0);
            _procStat.Text = "正在读取…";   // 不在这里同步扫进程，窗口先出来
            Shown += delegate
            {
                SelectPage(0);
                CheckDriver(false);
                // 彩虹光带已按用户要求移除：分层窗口每帧上传整窗位图，
                // 在低配机器上会拖死 UI 线程，这里不再创建。
                // 隔一会儿再采一次，CPU 占用才有差值可算
                ThreadPool.QueueUserWorkItem(delegate
                {
                    Thread.Sleep(150);
                    try { BeginInvoke(new MethodInvoker(RefreshProcs)); }
                    catch { }
                });
                ThreadPool.QueueUserWorkItem(delegate
                {
                    Thread.Sleep(1500);
                    try { BeginInvoke(new MethodInvoker(RefreshProcs)); }
                    catch { }
                });
            };
            Activated += delegate { try { if (_rainbow != null) _rainbow.Follow(); } catch { } };
            Deactivate += delegate { try { if (_rainbow != null) _rainbow.Hide(); } catch { } };
            LocationChanged += delegate { try { if (_rainbow != null) _rainbow.Follow(); } catch { } };
            Resize += delegate { try { if (_rainbow != null) _rainbow.Follow(); } catch { } };
            FormClosing += delegate { try { if (_rainbow != null) _rainbow.Detach(); } catch { } };
        }

        // ---------- 顶部 ----------
        void BuildHeader()
        {
            _header = new Panel();
            _header.Dock = DockStyle.Top;
            _header.Height = 74;
            _header.BackColor = T.Panel;
            _header.Paint += delegate(object s, PaintEventArgs e)
            {
                using (SolidBrush b = new SolidBrush(T.Panel))
                    e.Graphics.FillRectangle(b, _header.ClientRectangle);
                using (Font fb = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold))
                    e.Graphics.DrawString("后台进程处理器", fb, Brushes.White, 24, 12);
                using (SolidBrush sb = new SolidBrush(T.Sub))
                    e.Graphics.DrawString("进程 · 垃圾 · 卸载 · 粉碎 · 巡检 · 下载防护 · 驱动 · 提权审计", T.F, sb, 250, 22);
                using (SolidBrush sb2 = new SolidBrush(Color.FromArgb(120, 168, 235)))
                    e.Graphics.DrawString("系统  " + Native.WinName(), T.F, sb2, 24, 44);
                using (Pen p = new Pen(T.Line))
                    e.Graphics.DrawLine(p, 0, _header.Height - 1, _header.Width, _header.Height - 1);

                // 右上角小标
                using (SolidBrush b = new SolidBrush(T.Accent))
                    e.Graphics.FillEllipse(b, _header.Width - 132, 28, 8, 8);
                using (SolidBrush b = new SolidBrush(T.Sub))
                    e.Graphics.DrawString("全功能 · 零运行时", T.F, b, _header.Width - 118, 23);
            };
            Controls.Add(_header);
        }

        // ---------- 页签 ----------
        void BuildTabs()
        {
            _tabsBar = new Panel();
            _tabsBar.Dock = DockStyle.Top;
            _tabsBar.Height = 46;
            _tabsBar.BackColor = T.Panel;
            _tabsBar.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(T.Line))
                    e.Graphics.DrawLine(p, 0, _tabsBar.Height - 1, _tabsBar.Width, _tabsBar.Height - 1);
            };

            string[] names = new string[] { "后台进程", "垃圾清理", "软件卸载", "文件粉碎",
                                             "防护巡检", "下载防护", "内核驱动", "提权审计" };
            for (int i = 0; i < names.Length; i++)
            {
                TabBtn b = new TabBtn(names[i]);
                b.SetBounds(12 + i * 118, 0, 118, 42);
                int idx = i;
                b.Click += delegate { SelectPage(idx); };
                _tabs[i] = b;
                _tabsBar.Controls.Add(b);
            }
            Controls.Add(_tabsBar);
        }

        // ---------- 主体 ----------
        void BuildBody()
        {
            _body = new Panel();
            _body.Dock = DockStyle.Fill;
            _body.BackColor = T.Bg;

            for (int i = 0; i < 8; i++)
            {
                Panel p = new Panel();
                p.Dock = DockStyle.Fill;
                p.BackColor = T.Bg;
                p.Visible = false;
                _pages[i] = p;
                _body.Controls.Add(p);
            }

            BuildProcPage();      // 0
            BuildJunkPage();      // 1
            BuildUninstallPage(); // 2
            BuildShredPage();     // 3
            BuildPatrolPage();    // 4
            BuildNetGuardPage();  // 5
            BuildDrvPage();       // 6
            BuildAuditPage();     // 7

            Controls.Add(_body);
        }

        // 进程页
        void BuildProcPage()
        {
            Panel pg = _pages[0];

            _search = new TextBox();
            _search.SetBounds(16, 16, 240, 28);
            _search.BorderStyle = BorderStyle.FixedSingle;
            _search.BackColor = T.PanelAlt;
            _search.ForeColor = T.Text;
            _search.Font = T.F;
            _search.TextChanged += delegate { ApplyFilter(); };
            pg.Controls.Add(_search);

            Label l = new Label();
            l.Text = "搜进程名 / PID / 路径";
            l.ForeColor = T.Sub;
            l.SetBounds(264, 20, 140, 20);
            pg.Controls.Add(l);

            _modeBox = new ComboBox();
            _modeBox.DropDownStyle = ComboBoxStyle.DropDownList;
            _modeBox.SetBounds(410, 16, 120, 28);
            _modeBox.BackColor = T.PanelAlt;
            _modeBox.ForeColor = T.Text;
            _modeBox.FlatStyle = FlatStyle.Flat;
            _modeBox.Items.AddRange(new object[] { "全部", "只看占用大", "只看可疑", "只看捆绑/广告", "只看系统进程" });
            _modeBox.SelectedIndex = 0;
            _modeBox.SelectedIndexChanged += delegate
            {
                _mode = _modeBox.SelectedItem.ToString();
                        ApplyFilter();
            };
            pg.Controls.Add(_modeBox);

            FlatBtn refresh = new FlatBtn("刷新列表");
            refresh.SetBounds(548, 14, 92, 32);
            refresh.Click += delegate { RefreshProcs(); };
            pg.Controls.Add(refresh);

            FlatBtn kill = new FlatBtn("结束选中");
            kill.SetBounds(648, 14, 92, 32);
            kill.Base = Color.FromArgb(96, 38, 40);
            kill.Hover = Color.FromArgb(126, 48, 50);
            kill.Border = Color.FromArgb(140, 62, 62);
            kill.Click += delegate { KillSelected(); };
            pg.Controls.Add(kill);

            FlatBtn killTop = new FlatBtn("结束内存前 5");
            killTop.SetBounds(748, 14, 112, 32);
            killTop.Base = Color.FromArgb(96, 38, 40);
            killTop.Hover = Color.FromArgb(126, 48, 50);
            killTop.Border = Color.FromArgb(140, 62, 62);
            killTop.Click += delegate { KillTop5(); };
            pg.Controls.Add(killTop);

            _procStat = new Label();
            _procStat.SetBounds(700, 490, 364, 22);
            _procStat.ForeColor = T.Sub;
            _procStat.TextAlign = ContentAlignment.MiddleRight;
            pg.Controls.Add(_procStat);

            _list = new DarkList();
            _list.SetBounds(16, 56, 1048, 428);
            _list.Columns.Add("PID", 62);
            _list.Columns.Add("名称", 168);
            _list.Columns.Add("内存", 82);
            _list.Columns.Add("CPU", 54);
            _list.Columns.Add("风险", 84);
            _list.Columns.Add("类型", 88);
            _list.Columns.Add("路径（双击打开所在文件夹）", 508);
            _list.DoubleClick += delegate { OpenLocation(); };
            _list.MouseUp += ProcMenu;
            pg.Controls.Add(_list);

            _procHint = new Label();
            _procHint.SetBounds(16, 490, 660, 22);
            _procHint.ForeColor = T.Sub;
            _procHint.Text = "双击一行打开所在文件夹 · 右键有更多操作";
            pg.Controls.Add(_procHint);
        }

        // 垃圾清理页
        List<JunkTarget> _junkTargets = new List<JunkTarget>();
        DarkList _junkList;
        bool _junkDeep;

        void BuildJunkPage()
        {
            Panel pg = _pages[1];

            Label t = new Label();
            t.Text = "垃圾清理 · 19 类目标";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 400, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "只删缓存和临时文件，不动个人文档。列表里选中的项会被清理，默认全选。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 960, 22);
            pg.Controls.Add(d);

            FlatBtn s = new FlatBtn("扫描可清理空间");
            s.SetBounds(20, 84, 158, 34);
            s.Click += delegate { ScanJunk(); };
            pg.Controls.Add(s);

            FlatBtn c = new FlatBtn("清理选中项");
            c.SetBounds(190, 84, 136, 34);
            c.Base = Color.FromArgb(28, 62, 52);
            c.Hover = Color.FromArgb(36, 84, 68);
            c.Border = Color.FromArgb(50, 110, 88);
            c.Click += delegate { CleanJunk(); };
            pg.Controls.Add(c);

            FlatBtn b = new FlatBtn("清空回收站");
            b.SetBounds(338, 84, 118, 34);
            b.Base = Color.FromArgb(64, 48, 28);
            b.Hover = Color.FromArgb(86, 64, 36);
            b.Border = Color.FromArgb(120, 90, 46);
            b.Click += delegate { EmptyBin(); };
            pg.Controls.Add(b);

            FlatBtn dm = new FlatBtn("标准扫描");
            dm.SetBounds(468, 84, 108, 34);
            dm.Click += delegate(object o, EventArgs e)
            {
                _junkDeep = !_junkDeep;
                ((FlatBtn)o).Text = _junkDeep ? "深度扫描" : "标准扫描";
                ScanJunk();
            };
            pg.Controls.Add(dm);

            FlatBtn all = new FlatBtn("全选 / 反选");
            all.SetBounds(588, 84, 104, 34);
            all.Click += delegate { SelectAllJunk(); };
            pg.Controls.Add(all);

            _junkInfo = new Label();
            _junkInfo.SetBounds(704, 92, 360, 20);
            _junkInfo.ForeColor = Color.FromArgb(150, 200, 255);
            _junkInfo.TextAlign = ContentAlignment.MiddleRight;
            _junkInfo.Text = "还没扫描";
            pg.Controls.Add(_junkInfo);

            _junkList = new DarkList();
            _junkList.SetBounds(20, 130, 1044, 338);
            _junkList.Columns.Add("项目", 250);
            _junkList.Columns.Add("大小", 105);
            _junkList.Columns.Add("文件数", 85);
            _junkList.Columns.Add("说明", 580);
            _junkList.DoubleClick += delegate { ToggleJunkRow(); };
            pg.Controls.Add(_junkList);

            Label hint = new Label();
            hint.SetBounds(20, 474, 1044, 20);
            hint.ForeColor = T.Sub;
            hint.Text = "提示：双击一行可以单独排除 / 恢复该项；标黄的清理前会再问一次。";
            pg.Controls.Add(hint);
        }

        void ScanJunk()
        {
            _junkInfo.Text = "正在扫描…";
            _junkList.Items.Clear();
            Application.DoEvents();
            bool deep = _junkDeep;
            List<JunkTarget> got = null;
            RunAsync(delegate
            {
                List<JunkTarget> list = Junk.BuildTargets(deep);
                for (int i = 0; i < list.Count; i++) Junk.Measure(list[i], 200000);
                got = list;
            }, delegate
            {
                _junkTargets = got == null ? new List<JunkTarget>() : got;
                RenderJunk();
                long total = 0;
                int files = 0;
                for (int i = 0; i < _junkTargets.Count; i++)
                {
                    total += _junkTargets[i].Size;
                    files += _junkTargets[i].Files;
                }
                _junkInfo.Text = string.Format("可清理约 {0} MB · {1} 个文件", total / 1048576, files);
            });
        }

        void RenderJunk()
        {
            _junkList.BeginUpdate();
            _junkList.Items.Clear();
            for (int i = 0; i < _junkTargets.Count; i++)
            {
                JunkTarget jt = _junkTargets[i];
                ListViewItem it = new ListViewItem(jt.Name);
                it.SubItems.Add(jt.Recycle ? "—" : (jt.Size / 1048576.0).ToString("0.0") + " MB");
                it.SubItems.Add(jt.Recycle ? "—" : jt.Files.ToString());
                it.SubItems.Add(jt.Note);
                if (jt.Risky) it.ForeColor = Color.FromArgb(235, 190, 120);
                else it.ForeColor = T.Text;
                _junkList.Items.Add(it);
            }
            _junkList.EndUpdate();
            for (int i = 0; i < _junkList.Items.Count; i++) _junkList.Items[i].Selected = true;
        }

        void ToggleJunkRow()
        {
            if (_junkList.SelectedIndices.Count == 0) return;
            int i = _junkList.SelectedIndices[0];
            if (i >= 0 && i < _junkList.Items.Count)
                _junkList.Items[i].Selected = !_junkList.Items[i].Selected;
        }

        void SelectAllJunk()
        {
            bool anyUnsel = false;
            for (int i = 0; i < _junkList.Items.Count; i++)
                if (!_junkList.Items[i].Selected) { anyUnsel = true; break; }
            for (int i = 0; i < _junkList.Items.Count; i++)
                _junkList.Items[i].Selected = anyUnsel;
        }

        void CleanJunk()
        {
            if (_junkTargets.Count == 0) { ScanJunk(); return; }
            List<JunkTarget> chosen = new List<JunkTarget>();
            bool risky = false;
            for (int i = 0; i < _junkTargets.Count && i < _junkList.Items.Count; i++)
            {
                _junkTargets[i].Selected = _junkList.Items[i].Selected;
                if (_junkTargets[i].Selected)
                {
                    chosen.Add(_junkTargets[i]);
                    if (_junkTargets[i].Risky) risky = true;
                }
            }
            if (chosen.Count == 0)
            {
                MessageBox.Show("一项都没选。列表里高亮的就是会清理的项。", "提示",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string tip = "清理选中的 " + chosen.Count + " 项？正在运行的程序占用的文件会自动跳过。";
            if (risky) tip += "\r\n\r\n注意：里面有标黄的深度项（比如旧系统备份），删了就找不回来了。";
            if (MessageBox.Show(tip, "确认清理", MessageBoxButtons.YesNo,
                risky ? MessageBoxIcon.Warning : MessageBoxIcon.Question) != DialogResult.Yes) return;

            _junkInfo.Text = "正在清理…";
            Junk.CleanResult res = null;
            RunAsync(delegate { res = Junk.Clean(chosen); }, delegate
            {
                if (res == null) { _junkInfo.Text = "清理失败"; return; }
                _junkInfo.Text = string.Format("释放 {0} MB · 删除 {1} 个 · 跳过 {2} 个",
                    res.Freed / 1048576, res.Deleted, res.Skipped);
                ScanJunk();
            });
        }

        // 文件粉碎页
        void BuildShredPage()
        {
            Panel pg = _pages[3];

            Label t = new Label();
            t.Text = "文件粉碎 · 黑洞";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 300, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "拖文件或文件夹到这里：先随机覆写，再夺权强删；删不掉会结束占用进程，仍不行就登记重启后自动删除。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 900, 22);
            pg.Controls.Add(d);

            _drop = new Panel();
            _drop.SetBounds(20, 84, 1044, 150);
            _drop.BackColor = T.Panel;
            _drop.AllowDrop = true;
            _drop.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(T.Line, 1))
                {
                    p.DashStyle = DashStyle.Dash;
                    p.DashPattern = new float[] { 6f, 4f };
                    e.Graphics.DrawRectangle(p, 1, 1, _drop.Width - 3, _drop.Height - 3);
                }
                using (SolidBrush b = new SolidBrush(T.Sub))
                    e.Graphics.DrawString("拖到这里，准备粉碎", T.FB, b, 380, 56);
                using (SolidBrush b = new SolidBrush(Color.FromArgb(110, 124, 142)))
                    e.Graphics.DrawString("文件、整个文件夹、快捷方式都行；只读/隐藏/被占用/超长路径都能处理", T.F, b, 300, 88);
            };
            _drop.DragEnter += delegate(object s, DragEventArgs e)
            {
                if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy;
            };
            _drop.DragDrop += delegate(object s, DragEventArgs e)
            {
                string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (files == null) return;
                foreach (string f in files) AddShred(f);
            };
            _drop.Click += delegate { PickFiles(); };
            pg.Controls.Add(_drop);

            FlatBtn add = new FlatBtn("选择文件…");
            add.SetBounds(20, 246, 110, 32);
            add.Click += delegate { PickFiles(); };
            pg.Controls.Add(add);

            FlatBtn run = new FlatBtn("开始粉碎");
            run.SetBounds(140, 246, 110, 32);
            run.Base = Color.FromArgb(96, 38, 40);
            run.Hover = Color.FromArgb(126, 48, 50);
            run.Border = Color.FromArgb(140, 62, 62);
            run.Click += delegate { RunShred(); };
            pg.Controls.Add(run);

            FlatBtn clear = new FlatBtn("清空列表");
            clear.SetBounds(260, 246, 100, 32);
            clear.Click += delegate { _shred.Clear(); RenderShred(); };
            pg.Controls.Add(clear);

            _shredPasses = new ComboBox();
            _shredPasses.DropDownStyle = ComboBoxStyle.DropDownList;
            _shredPasses.SetBounds(372, 248, 122, 28);
            _shredPasses.BackColor = T.PanelAlt;
            _shredPasses.ForeColor = T.Text;
            _shredPasses.SetBounds(372, 246, 200, 28);
            _shredPasses.Items.AddRange(new object[] { "覆写 3 遍", "覆写 7 遍（更彻底）", "Gutmann 35 遍（深度）" });
            _shredPasses.SelectedIndex = 0;
            pg.Controls.Add(_shredPasses);

            _shredHint = new Label();
            _shredHint.SetBounds(584, 254, 480, 20);
            _shredHint.ForeColor = T.Sub;
            _shredHint.Text = "待处理 0 项";
            pg.Controls.Add(_shredHint);

            _shredList = new DarkList();
            _shredList.SetBounds(20, 288, 1044, 190);
            _shredList.Columns.Add("文件", 900);
            _shredList.Columns.Add("大小", 120);
            pg.Controls.Add(_shredList);
        }

        // 内核驱动页
        void BuildDrvPage()
        {
            Panel pg = _pages[6];

            Label t = new Label();
            t.Text = "内核驱动 · PCKiller";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 320, 26);
            pg.Controls.Add(t);

            _drvState = new Label();
            _drvState.SetBounds(20, 50, 1040, 90);
            _drvState.ForeColor = T.Sub;
            _drvState.Text = "正在检测…";
            pg.Controls.Add(_drvState);

            _btnInstall = new FlatBtn("安装并启动驱动");
            _btnInstall.SetBounds(20, 150, 160, 38);
            _btnInstall.Click += delegate { InstallDriver(); };
            pg.Controls.Add(_btnInstall);

            _btnRemove = new FlatBtn("停止并卸载驱动");
            _btnRemove.SetBounds(192, 150, 160, 38);
            _btnRemove.Base = Color.FromArgb(60, 44, 46);
            _btnRemove.Hover = Color.FromArgb(86, 56, 58);
            _btnRemove.Border = Color.FromArgb(110, 70, 72);
            _btnRemove.Click += delegate { RemoveDriver(); };
            pg.Controls.Add(_btnRemove);

            FlatBtn recheck = new FlatBtn("重新检测");
            recheck.SetBounds(364, 150, 110, 38);
            recheck.Click += delegate { CheckDriver(false); };
            pg.Controls.Add(recheck);

            Label asmLine = new Label();
            asmLine.SetBounds(20, 274, 1044, 58);
            asmLine.ForeColor = Color.FromArgb(120, 200, 170);
            asmLine.Text = AsmCore.Describe() + "\r\n" + DirectKill.Describe() + "\r\n内嵌机器码直调：rep stosb 批量填充、rdtscp 读硬件周期、cpuid 探测指令集";
            pg.Controls.Add(asmLine);

            Label tip = new Label();
            tip.Text = "装驱动要两步前提：BIOS 里关掉 Secure Boot，然后管理员执行 bcdedit /set testsigning on 并重启。\r\n" +
                       "全程不需要联网：签名校验和证书都是本机的事，断网照样能装。\r\n" +
                       "报错 577（ERROR_INVALID_IMAGE_HASH）= 签名没被内核信任，基本都是 Secure Boot 还开着。";
            tip.SetBounds(20, 202, 1040, 66);
            tip.ForeColor = Color.FromArgb(190, 165, 120);
            pg.Controls.Add(tip);

            _drvLog = new TextBox();
            _drvLog.Multiline = true;
            _drvLog.ScrollBars = ScrollBars.Vertical;
            _drvLog.ReadOnly = true;
            _drvLog.BackColor = T.Panel;
            _drvLog.ForeColor = T.Sub;
            _drvLog.BorderStyle = BorderStyle.None;
            _drvLog.Font = new Font("Consolas", 9f);
            _drvLog.SetBounds(20, 316, 1044, 160);
            pg.Controls.Add(_drvLog);
        }

        // 底部
        void BuildFooter()
        {
            _footer = new Panel();
            _footer.Dock = DockStyle.Bottom;
            _footer.Height = 64;
            _footer.BackColor = T.Panel;
            _footer.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen p = new Pen(T.Line))
                    e.Graphics.DrawLine(p, 0, 0, _footer.Width, 0);
                using (SolidBrush b = new SolidBrush(T.Sub))
                    e.Graphics.DrawString("双击一行 → 打开文件所在位置　|　系统进程标灰不可结束　|　所有操作都在本机完成",
                        T.F, b, 20, 22);
            };

            Image db = LoadPng("DoubaoPng");
            Avatar av = new Avatar(db);
            av.SetBounds(986, 8, 44, 44);
            _footer.Controls.Add(av);

            Label who = new Label();
            who.Text = "豆包";
            who.ForeColor = T.Sub;
            who.SetBounds(948, 20, 40, 20);
            who.TextAlign = ContentAlignment.MiddleRight;
            _footer.Controls.Add(who);

            Controls.Add(_footer);
        }

        static Image LoadPng(string res)
        {
            try
            {
                Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(res);
                if (s == null) return null;
                return Image.FromStream(s);
            }
            catch { return null; }
        }

        // ---------- 页切换 ----------
        void SelectPage(int idx)
        {
            _page = idx;
            for (int i = 0; i < 8; i++)
            {
                _tabs[i].Active = (i == idx);
                _tabs[i].Invalidate();
                _pages[i].Visible = (i == idx);
            }
            if (idx == 0) _list.Focus();
        }

        // ---------- 进程 ----------
        bool _refreshing;

        void RefreshProcs()
        {
            if (_refreshing) return;
            _refreshing = true;
            _procStat.Text = "正在读取…";

            DateTime now = DateTime.Now;
            double spanMs = _lastCpuAt == DateTime.MinValue ? 0 : (now - _lastCpuAt).TotalMilliseconds;
            int cores = Environment.ProcessorCount;
            Dictionary<uint, TimeSpan> lastCpu = _lastCpu;
            uint self = (uint)Process.GetCurrentProcess().Id;

            // 全部放到后台线程：窗口先出来，数据后填，避免启动卡十秒
            ThreadPool.QueueUserWorkItem(delegate
            {
                List<ProcInfo> all = new List<ProcInfo>();
                Dictionary<uint, TimeSpan> cur = new Dictionary<uint, TimeSpan>();
                try { all = Native.Collect(); } catch { }

                for (int i = 0; i < all.Count; i++)
                {
                    ProcInfo p = all[i];
                    double cpu = 0;
                    bool hasWin = false;
                    try
                    {
                        Process pr = Process.GetProcessById((int)p.Pid);
                        try { hasWin = pr.MainWindowHandle != IntPtr.Zero; } catch { }
                        TimeSpan ts = pr.TotalProcessorTime;
                        cur[p.Pid] = ts;
                        if (spanMs > 200)
                        {
                            TimeSpan old;
                            if (lastCpu.TryGetValue(p.Pid, out old))
                                cpu = (ts - old).TotalMilliseconds / spanMs / cores * 100.0;
                        }
                        pr.Dispose();
                    }
                    catch { }
                    if (cpu < 0) cpu = 0;
                    if (cpu > 100) cpu = 100;
                    p.Cpu = cpu;
                    p.HasWindow = hasWin;

                    try { p.J = RiskEngine.Evaluate(p, self, p.HasWindow, p.Cpu); } catch { }
                    p.Locked = p.Locked || (p.J != null && (p.J.Protected || p.J.Restricted));
                }

                try
                {
                    BeginInvoke(new MethodInvoker(delegate
                    {
                        _all = all;
                        _lastCpu = cur;
                        _lastCpuAt = now;
                        _refreshing = false;
                        ApplyFilter();
                    }));
                }
                catch { _refreshing = false; }
            });
        }

        void ApplyFilter()
        {
            string kw = (_search.Text == null ? "" : _search.Text.Trim().ToLower());
            _view = new List<ProcInfo>();
            foreach (ProcInfo p in _all)
            {
                if (kw.Length > 0)
                {
                    string hay = (p.Name + " " + p.Pid + " " + p.FullPath).ToLower();
                    if (hay.IndexOf(kw) < 0) continue;
                }
                if (_mode == "只看占用大" && p.Mem < 200L * 1024 * 1024) continue;
                if (_mode == "只看可疑" && (p.J == null || p.J.Score < 30)) continue;
                if (_mode == "只看捆绑/广告" && (p.J == null || p.J.Risk.IndexOf("捆绑", StringComparison.Ordinal) < 0)) continue;
                if (_mode == "只看系统进程" && (p.J == null || !p.J.Protected)) continue;
                _view.Add(p);
            }
            _view.Sort(delegate(ProcInfo a, ProcInfo b) { return b.Mem.CompareTo(a.Mem); });

            _list.BeginUpdate();
            ImageList keepRows = _list.SmallImageList;
            _list.SmallImageList = null;
            _list.Items.Clear();
            foreach (ProcInfo p in _view)
            {
                ListViewItem it = new ListViewItem(p.Pid.ToString());
                it.SubItems.Add(p.Name);
                it.SubItems.Add((p.Mem / 1048576.0).ToString("0.0") + " MB");
                it.SubItems.Add(p.Cpu > 0.05 ? p.Cpu.ToString("0.0") + "%" : "-");
                it.SubItems.Add(p.J == null ? "" : p.J.Risk);
                it.SubItems.Add(p.J == null ? "" : p.J.Category);
                it.SubItems.Add(p.FullPath);
                it.Tag = p.Locked;

                if (p.J != null && p.J.Score >= 55) it.ForeColor = Color.FromArgb(245, 135, 135);
                else if (p.J != null && p.J.Score >= 30) it.ForeColor = Color.FromArgb(238, 192, 120);
                else if (p.J != null && p.J.Protected) it.ForeColor = Color.FromArgb(125, 140, 160);
                else it.ForeColor = T.Text;

                _list.Items.Add(it);
            }
            _list.SmallImageList = keepRows;
            _list.EndUpdate();
            if (_list.Items.Count > 0)
            {
                try { _list.Items[0].EnsureVisible(); } catch { }
                try { _list.TopItem = _list.Items[0]; } catch { }
            }
            try { _list.Refresh(); } catch { }

            long total = 0;
            int risk = 0, prot = 0;
            foreach (ProcInfo p in _all)
            {
                total += p.Mem;
                if (p.J != null && p.J.Score >= 30) risk++;
                if (p.J != null && p.J.Protected) prot++;
            }
            _procStat.Text = string.Format("共 {0} 个 · {1} MB · 可疑 {2} · 受保护 {3}",
                _all.Count, total / 1048576, risk, prot);
        }

        ProcInfo PickedProc()
        {
            if (_list.SelectedIndices.Count == 0) return null;
            int i = _list.SelectedIndices[0];
            if (i < 0 || i >= _view.Count) return null;
            return _view[i];
        }

        void ProcMenu(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Right) return;
            ProcInfo p = PickedProc();
            if (p == null) return;

            ContextMenuStrip m = new ContextMenuStrip();
            m.BackColor = T.PanelAlt;
            m.ForeColor = T.Text;
            m.Font = T.F;
            m.Renderer = new ToolStripProfessionalRenderer(new DarkMenuColor());
            m.ShowImageMargin = false;

            m.Items.Add("打开文件位置", null, delegate { OpenLocation(); });
            m.Items.Add("复制完整路径", null, delegate
            {
                try { Clipboard.SetText(p.FullPath == null ? "" : p.FullPath); } catch { }
            });
            m.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem kill = new ToolStripMenuItem(p.Locked ? "结束进程（受保护，不可用）" : "结束进程");
            kill.Enabled = !p.Locked;
            kill.Click += delegate { KillOne(p); };
            m.Items.Add(kill);

            ToolStripMenuItem tree = new ToolStripMenuItem("结束整个进程树");
            tree.Enabled = !p.Locked;
            tree.Click += delegate { KillTree(p); };
            m.Items.Add(tree);


            ToolStripMenuItem dk = new ToolStripMenuItem(DirectKill.Available ? "强力结束（Direct Syscall 绕过挂钩）" : "强力结束（不可用：" + DirectKill.Why + "）");
            dk.Enabled = DirectKill.Available;
            dk.Click += delegate { DirectKillProc(p); };
            m.Items.Add(dk);
            m.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem sus = new ToolStripMenuItem("挂起进程（冻结，不杀）");
            sus.Click += delegate
            {
                bool ok = Native.Suspend(p.Pid);
                MessageBox.Show(ok ? "已挂起：" + p.Name + "\r\n它不再占用 CPU，随时可以恢复。"
                                   : "挂起失败，可能权限不够。",
                    "挂起", MessageBoxButtons.OK, MessageBoxIcon.Information);
                RefreshProcs();
            };
            m.Items.Add(sus);

            ToolStripMenuItem res = new ToolStripMenuItem("恢复进程");
            res.Click += delegate
            {
                bool ok = Native.Resume(p.Pid);
                MessageBox.Show(ok ? "已恢复：" + p.Name : "恢复失败。", "恢复",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                RefreshProcs();
            };
            m.Items.Add(res);

            m.Items.Add(new ToolStripSeparator());

            m.Items.Add("优先级降到最低", null, delegate
            {
                if (Native.SetPriority(p.Pid, 2) == 0) RefreshProcs();
                else MessageBox.Show("改不了，权限不够。", "优先级", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
            m.Items.Add("优先级恢复普通", null, delegate
            {
                if (Native.SetPriority(p.Pid, 0) == 0) RefreshProcs();
                else MessageBox.Show("改不了，权限不够。", "优先级", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });

            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("看判定依据", null, delegate { ShowJudge(p); });

            m.Show(_list, e.Location);
        }

        void DirectKillProc(ProcInfo p)
        {
            if (MessageBox.Show("用 Direct Syscall 直接结束 " + p.Name + "（PID " + p.Pid + "）？\r\n\r\n这条路从磁盘 ntdll 取系统调用号，绕开杀软在内存里的挂钩。",
                "强力结束", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            string msg;
            bool ok = DirectKill.Kill((uint)p.Pid, out msg);
            MessageBox.Show(msg, "强力结束", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            if (ok) RefreshProcs();
        }


        void KillOne(ProcInfo p)
        {
            if (MessageBox.Show("结束 " + p.Name + "（PID " + p.Pid + "）？", "确认",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            bool ok = Native.Kill(p.Pid);
            MessageBox.Show(ok ? "已结束。" : "结束失败，权限不够或进程已被保护。", "结果",
                MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            RefreshProcs();
        }

        void KillTree(ProcInfo p)
        {
            List<uint> kids = Native.Children(p.Pid);
            string tip = "结束 " + p.Name + " 以及它的 " + kids.Count + " 个子进程？\r\n\r\n子进程会先被结束，避免自动重生。";
            if (MessageBox.Show(tip, "确认结束进程树", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;

            int ok = 0;
            for (int i = 0; i < kids.Count; i++) if (Native.Kill(kids[i])) ok++;
            if (Native.Kill(p.Pid)) ok++;
            MessageBox.Show(string.Format("共结束 {0} 个进程。", ok), "结果", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RefreshProcs();
        }

        void ShowJudge(ProcInfo p)
        {
            if (p.J == null) return;
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("名称：" + p.Name);
            sb.AppendLine("PID：" + p.Pid);
            sb.AppendLine("路径：" + (p.FullPath.Length == 0 ? "（读不到）" : p.FullPath));
            sb.AppendLine("内存：" + (p.Mem / 1048576.0).ToString("0.0") + " MB   CPU：" + p.Cpu.ToString("0.0") + "%");
            sb.AppendLine();
            sb.AppendLine("风险分：" + p.J.Score + " / 100");
            sb.AppendLine("风险：" + p.J.Risk);
            sb.AppendLine("结论：" + p.J.Verdict);
            sb.AppendLine("类型：" + p.J.Category);
            sb.AppendLine("标签：" + (p.J.Tags.Length == 0 ? "（无）" : p.J.Tags));
            if (p.J.Protected) sb.AppendLine("保护原因：" + p.J.ProtectReason);
            sb.AppendLine();
            sb.AppendLine(p.J.Advice);
            MessageBox.Show(sb.ToString(), "判定依据", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        class DarkMenuColor : ProfessionalColorTable
        {
            public override Color MenuItemSelected { get { return T.Sel; } }
            public override Color MenuItemBorder { get { return T.Accent; } }
            public override Color ToolStripDropDownBackground { get { return T.PanelAlt; } }
            public override Color MenuBorder { get { return T.Line; } }
            public override Color SeparatorDark { get { return T.Line; } }
            public override Color SeparatorLight { get { return T.Line; } }
        }

        void OpenLocation()
        {
            if (_list.SelectedIndices.Count == 0) return;
            int i = _list.SelectedIndices[0];
            if (i >= _view.Count) return;
            ProcInfo p = _view[i];
            if (p.FullPath == null || p.FullPath.Length == 0)
            {
                MessageBox.Show("这个进程读不到文件路径（系统进程或被保护）。", "打不开",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try
            {
                Process.Start("explorer.exe", "/select,\"" + p.FullPath + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show("打开失败：" + ex.Message, "打不开", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        void KillSelected()
        {
            List<ProcInfo> chosen = new List<ProcInfo>();
            foreach (int i in _list.SelectedIndices)
            {
                if (i < 0 || i >= _view.Count) continue;
                ProcInfo p = _view[i];
                if (p.Locked) continue;
                chosen.Add(p);
            }
            if (chosen.Count == 0)
            {
                MessageBox.Show("没选中可结束的进程。系统进程和正在使用的程序是标灰的，不能结束。", "提示",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!Confirm(chosen)) return;

            int ok = 0, fail = 0;
            StringBuilder bad = new StringBuilder();
            foreach (ProcInfo p in chosen)
            {
                if (Native.Kill(p.Pid)) ok++;
                else
                {
                    fail++;
                    if (bad.Length < 200) bad.Append(p.Name + " ");
                }
            }
            RefreshProcs();
            string msg = string.Format("成功结束 {0} 个。", ok);
            if (fail > 0) msg += string.Format("\r\n{0} 个结束失败（权限不够或被保护）：{1}", fail, bad.ToString());
            MessageBox.Show(msg, "处理结果", MessageBoxButtons.OK,
                fail > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        void KillTop5()
        {
            List<ProcInfo> cand = new List<ProcInfo>();
            foreach (ProcInfo p in _view)
            {
                if (!p.Locked) cand.Add(p);
                if (cand.Count >= 5) break;
            }
            if (cand.Count == 0)
            {
                MessageBox.Show("没有可以结束的后台进程。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!Confirm(cand)) return;
            int ok = 0;
            foreach (ProcInfo p in cand) if (Native.Kill(p.Pid)) ok++;
            RefreshProcs();
            MessageBox.Show(string.Format("结束 {0} / {1} 个。", ok, cand.Count), "处理结果",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        bool Confirm(List<ProcInfo> list)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("即将结束下面这些进程：");
            int n = 0;
            foreach (ProcInfo p in list)
            {
                if (n >= 8) { sb.AppendLine("… 共 " + list.Count + " 个"); break; }
                sb.AppendLine("  " + p.Name + "  (PID " + p.Pid + ")");
                n++;
            }
            sb.AppendLine();
            sb.AppendLine("确认这些不是你在用的程序？");
            return MessageBox.Show(sb.ToString(), "确认结束", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) == DialogResult.Yes;
        }

        // ---------- 垃圾 ----------
        long DirSize(string dir)
        {
            long sum = 0;
            try
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    try { sum += new FileInfo(f).Length; } catch { }
                }
                foreach (string d in Directory.GetDirectories(dir))
                {
                    try { sum += DirSize(d); } catch { }
                }
            }
            catch { }
            return sum;
        }


        void EmptyBin()
        {
            if (MessageBox.Show("清空回收站？删掉的东西就找不回来了。", "确认",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Native.SHEmptyRecycleBin(IntPtr.Zero, null, 0);
            _junkInfo.Text = "回收站已清空。";
            _junkLog.AppendText("\r\n回收站已清空 " + DateTime.Now.ToString("HH:mm:ss"));
        }

        // ---------- 粉碎 ----------
        void PickFiles()
        {
            OpenFileDialog fd = new OpenFileDialog();
            fd.Multiselect = true;
            fd.Title = "选择要粉碎的文件";
            if (fd.ShowDialog() == DialogResult.OK)
                foreach (string f in fd.FileNames) AddShred(f);
        }

        void AddShred(string path)
        {
            if (!_shred.Contains(path)) _shred.Add(path);
            RenderShred();
        }

        void RenderShred()
        {
            _shredList.BeginUpdate();
            _shredList.Items.Clear();
            foreach (string f in _shred)
            {
                long len = 0;
                try
                {
                    if (File.Exists(f)) len = new FileInfo(f).Length;
                    else if (Directory.Exists(f)) len = DirSize(f);
                }
                catch { }
                ListViewItem it = new ListViewItem(f);
                it.SubItems.Add((len / 1048576.0).ToString("0.00") + " MB");
                _shredList.Items.Add(it);
            }
            _shredList.EndUpdate();
            _shredHint.Text = "待处理 " + _shred.Count + " 项";
        }

        void RunShred()
        {
            if (_shred.Count == 0) return;
            int passes = 3;
            if (_shredPasses != null && _shredPasses.SelectedIndex == 1) passes = 7;
            if (_shredPasses != null && _shredPasses.SelectedIndex == 2) passes = 35;
            string modeTxt = passes >= 35 ? "Gutmann 35 遍（27 种固定模式 + 8 遍随机，军规级）" : passes + " 遍覆写（随机 + 补零交替）";
            string tip = "开始粉碎 " + _shred.Count + " 项？\r\n\r\n用 " + modeTxt + " 后再删除。";
            if (passes >= 35) tip += "\r\n\r\n注意：35 遍意味着每个文件写 35 次，大文件会很慢，硬盘也有磨损，平时选 3 遍就够。";
            if (MessageBox.Show(tip, "确认粉碎", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            List<string> items = new List<string>(_shred);
            StringBuilder log = new StringBuilder();
            Shredder.Cancel = false;
            _shredHint.Text = "正在粉碎 " + items.Count + " 项…";
            int ok = 0, fail = 0;

            RunAsync(delegate
            {
                for (int i = 0; i < items.Count; i++)
                {
                    try
                    {
                        if (Directory.Exists(items[i])) Shredder.RunDir(items[i], passes, log);
                        else Shredder.RunFile(items[i], passes, log);
                        ok++;
                    }
                    catch (Exception ex)
                    {
                        fail++;
                        log.AppendLine("失败 " + items[i] + " : " + ex.Message);
                    }
                }
            }, delegate
            {
                _shred.Clear();
                RenderShred();
                _shredHint.Text = "待处理 0 项 · 上次 " + ok + " 成功 / " + fail + " 失败";
                MessageBox.Show(string.Format("处理完 {0} 项，失败 {1} 项。", ok, fail), "粉碎结果",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }

        void ShredDir(string dir, StringBuilder log)
        {
            foreach (string f in Directory.GetFiles(dir))
            {
                try { ShredFile(f, log); } catch { }
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                ShredDir(d, log);
            }
            try { Directory.Delete(dir, true); } catch { }
        }

        void ShredFile(string path, StringBuilder log)
        {
            if (!File.Exists(path)) return;
            long len = new FileInfo(path).Length;
            File.SetAttributes(path, FileAttributes.Normal);
            if (len > 0 && len <= 512L * 1024 * 1024)
            {
                byte[] buf = new byte[64 * 1024];
                Random rnd = new Random();
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    for (int pass = 0; pass < 3; pass++)
                    {
                        fs.Seek(0, SeekOrigin.Begin);
                        long left = len;
                        while (left > 0)
                        {
                            int n = left > buf.Length ? buf.Length : (int)left;
                            rnd.NextBytes(buf);
                            fs.Write(buf, 0, n);
                            left -= n;
                        }
                        fs.Flush();
                    }
                }
            }
            File.Delete(path);
            log.AppendLine("已粉碎 " + path);
        }

        // ---------- 驱动 ----------
        bool DriverFileExists()
        {
            return File.Exists(@"C:\Windows\System32\drivers\PCKiller.sys");
        }

        string RunCmd(string exe, string args)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, args);
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                psi.StandardOutputEncoding = Encoding.Default;
                psi.StandardErrorEncoding = Encoding.Default;
                using (Process p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd();
                    string e = p.StandardError.ReadToEnd();
                    p.WaitForExit(15000);
                    return (o + e).Trim();
                }
            }
            catch (Exception ex)
            {
                return "调用失败：" + ex.Message;
            }
        }

        bool TestSigning()
        {
            string s = RunCmd("bcdedit.exe", "/enum {current}");
            return s.IndexOf("testsigning", StringComparison.OrdinalIgnoreCase) >= 0
                && s.IndexOf("Yes", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        bool SecureBoot()
        {
            try
            {
                object v = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                    "UEFISecureBootEnabled", null);
                if (v is int) return (int)v == 1;
            }
            catch { }
            return false;
        }

        void CheckDriver(bool verbose)
        {
            StringBuilder sb = new StringBuilder();
            bool hasFile = DriverFileExists();
            string q = RunCmd("sc.exe", "query PCKiller");
            bool installed = q.IndexOf("SERVICE_NAME", StringComparison.OrdinalIgnoreCase) >= 0;
            bool running = q.IndexOf("RUNNING", StringComparison.OrdinalIgnoreCase) >= 0;
            string state = installed ? (running ? "运行中" : "已安装未启动") : "未安装";

            bool ts = TestSigning();
            bool sbOn = SecureBoot();

            sb.AppendLine("驱动文件：" + (hasFile ? "已释放到 System32\\drivers" : "还没释放"));
            sb.AppendLine("服务状态：" + state);
            sb.AppendLine("测试签名（testsigning）：" + (ts ? "已开启" : "未开启"));
            sb.AppendLine("Secure Boot：" + (sbOn ? "开启（会拦自签名驱动，必须去 BIOS 关）" : "关闭或未启用"));

            if (!ts || sbOn)
                sb.AppendLine("→ 结论：现在还装不上。先把 Secure Boot 关掉，再 bcdedit /set testsigning on，重启后点安装。");
            else if (!installed)
                sb.AppendLine("→ 结论：前提都满足了，点「安装并启动驱动」。");
            else if (installed && !running)
                sb.AppendLine("→ 结论：服务装好了但没跑起来，点安装按钮会尝试启动。");
            else
                sb.AppendLine("→ 结论：驱动在跑，内核功能可用。");

            _drvState.Text = sb.ToString();
            if (verbose) _drvLog.AppendText("\r\n" + q);
        }

        void InstallDriver()
        {
            if (!TestSigning() || SecureBoot())
            {
                MessageBox.Show(
                    "现在装不上，原因在前提没满足：\r\n\r\n" +
                    "1) BIOS 里把 Secure Boot 关掉\r\n" +
                    "2) 管理员 CMD 执行：bcdedit /set testsigning on\r\n" +
                    "3) 重启电脑\r\n\r\n" +
                    "这些都不需要联网，断网也能做。",
                    "还差两步", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                CheckDriver(true);
                return;
            }

            _drvLog.Text = "开始安装…\r\n";
            try
            {
                string dir = @"C:\Windows\System32\drivers";
                string sys = Path.Combine(dir, "PCKiller.sys");
                string tmpCa = Path.Combine(Path.GetTempPath(), "pck_ca.crt");
                string tmpPub = Path.Combine(Path.GetTempPath(), "pck_pub.crt");
                ExtractRes("SysBin", sys);
                ExtractRes("CaCrt", tmpCa);
                ExtractRes("PubCrt", tmpPub);
                Log("驱动文件已释放");

                Log(RunCmd("certutil.exe", "-addstore -f Root \"" + tmpCa + "\""));
                Log(RunCmd("certutil.exe", "-addstore -f TrustedPublisher \"" + tmpPub + "\""));

                RunCmd("sc.exe", "stop PCKiller");
                RunCmd("sc.exe", "delete PCKiller");
                Log(RunCmd("sc.exe", "create PCKiller type= kernel start= demand binPath= System32\\drivers\\PCKiller.sys"));
                Log(RunCmd("sc.exe", "start PCKiller"));

                try { File.Delete(tmpCa); File.Delete(tmpPub); } catch { }
            }
            catch (Exception ex)
            {
                Log("出错：" + ex.Message);
            }
            CheckDriver(true);
        }

        void RemoveDriver()
        {
            Log(RunCmd("sc.exe", "stop PCKiller"));
            Log(RunCmd("sc.exe", "delete PCKiller"));
            try
            {
                if (DriverFileExists()) File.Delete(@"C:\Windows\System32\drivers\PCKiller.sys");
                Log("驱动文件已删除");
            }
            catch (Exception ex) { Log("删文件失败：" + ex.Message); }
            CheckDriver(true);
        }

        void Log(string s)
        {
            if (s == null || s.Length == 0) return;
            _drvLog.AppendText(s + "\r\n");
        }

        void ExtractRes(string name, string dest)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) throw new Exception("资源缺失：" + name);
                using (FileStream fs = new FileStream(dest, FileMode.Create, FileAccess.Write))
                {
                    byte[] buf = new byte[81920];
                    int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0) fs.Write(buf, 0, n);
                }
            }
        }
    }
}
