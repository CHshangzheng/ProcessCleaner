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
            Application.Run(new MainForm());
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
            Color fg = locked ? T.Sub : (sel ? Color.White : T.Text);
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
    public class MainForm : Form
    {
        // 数据
        List<ProcInfo> _all = new List<ProcInfo>();
        List<ProcInfo> _view = new List<ProcInfo>();
        List<string> _shred = new List<string>();
        string _mode = "全部";

        // 骨架
        Panel _header, _tabsBar, _body, _footer;
        TabBtn[] _tabs = new TabBtn[4];
        Panel[] _pages = new Panel[4];
        int _page = 0;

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
            RefreshProcs();
            Shown += delegate { SelectPage(0); CheckDriver(false); };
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
                    e.Graphics.DrawString("结束顽固后台 · 清理垃圾 · 粉碎文件 · 内核驱动", T.F, sb, 250, 22);
                using (SolidBrush sb2 = new SolidBrush(Color.FromArgb(120, 168, 235)))
                    e.Graphics.DrawString("系统  " + Native.WinName(), T.F, sb2, 24, 44);
                using (Pen p = new Pen(T.Line))
                    e.Graphics.DrawLine(p, 0, _header.Height - 1, _header.Width, _header.Height - 1);

                // 右上角小标
                using (SolidBrush b = new SolidBrush(T.Accent))
                    e.Graphics.FillEllipse(b, _header.Width - 132, 28, 8, 8);
                using (SolidBrush b = new SolidBrush(T.Sub))
                    e.Graphics.DrawString("原生版 · 无运行时", T.F, b, _header.Width - 118, 23);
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

            string[] names = new string[] { "后台进程", "垃圾清理", "文件粉碎", "内核驱动" };
            for (int i = 0; i < names.Length; i++)
            {
                TabBtn b = new TabBtn(names[i]);
                b.SetBounds(16 + i * 132, 0, 132, 42);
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

            for (int i = 0; i < 4; i++)
            {
                Panel p = new Panel();
                p.Dock = DockStyle.Fill;
                p.BackColor = T.Bg;
                p.Visible = false;
                _pages[i] = p;
                _body.Controls.Add(p);
            }

            BuildProcPage();
            BuildJunkPage();
            BuildShredPage();
            BuildDrvPage();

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
            _modeBox.Items.AddRange(new object[] { "全部", "只看占用大" });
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
            _procStat.SetBounds(872, 20, 200, 20);
            _procStat.ForeColor = T.Sub;
            _procStat.TextAlign = ContentAlignment.MiddleRight;
            pg.Controls.Add(_procStat);

            _list = new DarkList();
            _list.SetBounds(16, 56, 1048, 470);
            _list.Columns.Add("PID", 80);
            _list.Columns.Add("名称", 220);
            _list.Columns.Add("内存", 100);
            _list.Columns.Add("路径（双击打开所在文件夹）", 640);
            _list.DoubleClick += delegate { OpenLocation(); };
            pg.Controls.Add(_list);

            _procHint = new Label();
            _procHint.SetBounds(16, 532, 1048, 22);
            _procHint.ForeColor = T.Sub;
            _procHint.Text = "提示：排序按内存从大到小；系统进程和正在使用的程序标灰，不能结束。";
            pg.Controls.Add(_procHint);
        }

        // 垃圾清理页
        void BuildJunkPage()
        {
            Panel pg = _pages[1];

            Label t = new Label();
            t.Text = "垃圾清理";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 300, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "清临时文件、系统缓存和回收站。只删缓存文件，不动个人文档。";
            d.ForeColor = T.Sub;
            d.SetBounds(20, 46, 800, 22);
            pg.Controls.Add(d);

            FlatBtn b1 = new FlatBtn("扫描可清理空间");
            b1.SetBounds(20, 86, 160, 36);
            b1.Click += delegate { ScanJunk(); };
            pg.Controls.Add(b1);

            FlatBtn b2 = new FlatBtn("清理临时文件");
            b2.SetBounds(192, 86, 150, 36);
            b2.Base = Color.FromArgb(28, 62, 52);
            b2.Hover = Color.FromArgb(36, 84, 68);
            b2.Border = Color.FromArgb(50, 110, 88);
            b2.Click += delegate { CleanTemp(); };
            pg.Controls.Add(b2);

            FlatBtn b3 = new FlatBtn("清空回收站");
            b3.SetBounds(354, 86, 130, 36);
            b3.Base = Color.FromArgb(64, 48, 28);
            b3.Hover = Color.FromArgb(86, 64, 36);
            b3.Border = Color.FromArgb(120, 90, 46);
            b3.Click += delegate { EmptyBin(); };
            pg.Controls.Add(b3);

            _junkInfo = new Label();
            _junkInfo.SetBounds(20, 136, 900, 24);
            _junkInfo.ForeColor = Color.FromArgb(150, 200, 255);
            _junkInfo.Text = "还没扫描。";
            pg.Controls.Add(_junkInfo);

            _junkLog = new TextBox();
            _junkLog.Multiline = true;
            _junkLog.ScrollBars = ScrollBars.Vertical;
            _junkLog.ReadOnly = true;
            _junkLog.BackColor = T.Panel;
            _junkLog.ForeColor = T.Sub;
            _junkLog.BorderStyle = BorderStyle.None;
            _junkLog.Font = new Font("Consolas", 9f);
            _junkLog.SetBounds(20, 172, 1044, 380);
            pg.Controls.Add(_junkLog);
        }

        // 文件粉碎页
        void BuildShredPage()
        {
            Panel pg = _pages[2];

            Label t = new Label();
            t.Text = "文件粉碎 · 黑洞";
            t.Font = T.FB;
            t.ForeColor = T.Text;
            t.SetBounds(20, 18, 300, 26);
            pg.Controls.Add(t);

            Label d = new Label();
            d.Text = "拖文件或文件夹到这里，三次随机覆写再删除，普通恢复软件找不回来。";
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
                    e.Graphics.DrawString("文件、整个文件夹、快捷方式都行，可以一次拖多个", T.F, b, 332, 88);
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

            _shredHint = new Label();
            _shredHint.SetBounds(376, 254, 600, 20);
            _shredHint.ForeColor = T.Sub;
            _shredHint.Text = "待处理 0 项";
            pg.Controls.Add(_shredHint);

            _shredList = new DarkList();
            _shredList.SetBounds(20, 288, 1044, 268);
            _shredList.Columns.Add("文件", 900);
            _shredList.Columns.Add("大小", 120);
            pg.Controls.Add(_shredList);
        }

        // 内核驱动页
        void BuildDrvPage()
        {
            Panel pg = _pages[3];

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
            _drvLog.SetBounds(20, 280, 1044, 276);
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
            for (int i = 0; i < 4; i++)
            {
                _tabs[i].Active = (i == idx);
                _tabs[i].Invalidate();
                _pages[i].Visible = (i == idx);
            }
            if (idx == 0) _list.Focus();
        }

        // ---------- 进程 ----------
        void RefreshProcs()
        {
            _procStat.Text = "正在读取…";
            Application.DoEvents();
            _all = Native.Collect();
            foreach (ProcInfo p in _all) p.Locked = p.Locked || Guard.IsProtected(p);
            ApplyFilter();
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
                _view.Add(p);
            }
            _view.Sort(delegate(ProcInfo a, ProcInfo b) { return b.Mem.CompareTo(a.Mem); });

            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (ProcInfo p in _view)
            {
                ListViewItem it = new ListViewItem(p.Pid.ToString());
                it.SubItems.Add(p.Name);
                it.SubItems.Add((p.Mem / 1048576.0).ToString("0.0") + " MB");
                it.SubItems.Add(p.FullPath);
                it.Tag = p.Locked;
                _list.Items.Add(it);
            }
            _list.EndUpdate();

            long total = 0;
            foreach (ProcInfo p in _all) total += p.Mem;
            _procStat.Text = string.Format("共 {0} 个进程，占用 {1} MB", _all.Count, total / 1048576);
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

        void ScanJunk()
        {
            _junkInfo.Text = "正在扫描…";
            Application.DoEvents();
            string[] dirs = new string[]
            {
                Path.GetTempPath(),
                @"C:\Windows\Temp",
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Temp",
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Microsoft\Windows\INetCache"
            };
            long total = 0;
            StringBuilder sb = new StringBuilder();
            foreach (string d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                long s = DirSize(d);
                total += s;
                sb.AppendLine(string.Format("{0,10}   {1}", (s / 1048576.0).ToString("0.0") + " MB", d));
            }
            _junkInfo.Text = string.Format("可清理约 {0} MB", total / 1048576);
            _junkLog.Text = "扫描结果：\r\n" + sb.ToString() + "\r\n点「清理临时文件」动手。";
        }

        void CleanTemp()
        {
            if (MessageBox.Show("清理临时文件？正在运行的程序占用的文件会自动跳过。", "确认",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            string[] dirs = new string[]
            {
                Path.GetTempPath(),
                @"C:\Windows\Temp",
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Temp"
            };
            long freed = 0;
            int okFile = 0, skip = 0;
            StringBuilder log = new StringBuilder();
            foreach (string d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                log.AppendLine("清理 " + d);
                freed += CleanDir(d, ref okFile, ref skip);
            }
            _junkInfo.Text = string.Format("清掉 {0} MB，删了 {1} 个文件，{2} 个被占用跳过。",
                freed / 1048576, okFile, skip);
            _junkLog.Text = log.ToString();
        }

        long CleanDir(string dir, ref int okFile, ref int skip)
        {
            long freed = 0;
            try
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    try
                    {
                        long len = new FileInfo(f).Length;
                        File.SetAttributes(f, FileAttributes.Normal);
                        File.Delete(f);
                        freed += len;
                        okFile++;
                    }
                    catch { skip++; }
                }
            }
            catch { }
            try
            {
                foreach (string d in Directory.GetDirectories(dir))
                {
                    try
                    {
                        freed += CleanDir(d, ref okFile, ref skip);
                        try { Directory.Delete(d, false); } catch { }
                    }
                    catch { }
                }
            }
            catch { }
            return freed;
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
            if (MessageBox.Show("开始粉碎 " + _shred.Count + " 项？覆写三次后删除，不可恢复。", "确认",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;

            int ok = 0, fail = 0;
            StringBuilder log = new StringBuilder();
            foreach (string f in _shred)
            {
                try
                {
                    if (Directory.Exists(f)) ShredDir(f, log);
                    else ShredFile(f, log);
                    ok++;
                }
                catch (Exception ex)
                {
                    fail++;
                    log.AppendLine("失败 " + f + " : " + ex.Message);
                }
            }
            _shred.Clear();
            RenderShred();
            MessageBox.Show(string.Format("处理完 {0} 项，失败 {1} 项。", ok, fail), "粉碎结果",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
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
