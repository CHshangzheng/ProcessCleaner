// Rainbow.cs — 彩虹掠影（DIBSection 真 alpha + 鼠标穿透分层窗口）
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace BackendProcessor
{
    public class RainbowForm : Form
    {
        [StructLayout(LayoutKind.Sequential)]
        struct POINT { public int X; public int Y; }
        [StructLayout(LayoutKind.Sequential)]
        struct SIZE2 { public int cx; public int cy; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct BLENDFUNCTION { public byte BlendOp; public byte BlendFlags; public byte SourceConstantAlpha; public byte AlphaFormat; }
        [StructLayout(LayoutKind.Sequential)]
        struct BMIH
        {
            public uint biSize;
            public int biWidth;
            public int biHeight;
            public ushort biPlanes;
            public ushort biBitCount;
            public uint biCompression;
            public uint biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public uint biClrUsed;
            public uint biClrImportant;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct BMI { public BMIH h; public uint color; }

        [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr hWnd);
        [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
        [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr hdc);
        [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr hdc);
        [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);
        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr obj);
        [DllImport("gdi32.dll")]
        static extern IntPtr CreateDIBSection(IntPtr hdc, ref BMI pbmi, uint usage, out IntPtr bits, IntPtr section, uint offset);
        [DllImport("user32.dll")]
        static extern bool UpdateLayeredWindow(IntPtr hwnd, IntPtr hdcDst, ref POINT pptDst,
            ref SIZE2 psize, IntPtr hdcSrc, ref POINT pptSrc, int crKey, ref BLENDFUNCTION pblend, int dwFlags);

        const int GWL_EXSTYLE = -20;
        const int WS_EX_LAYERED = 0x00080000;
        const int WS_EX_TRANSPARENT = 0x00000020;
        const int WS_EX_TOOLWINDOW = 0x00000080;
        const int WS_EX_NOACTIVATE = 0x08000000;

        Form _owner;
        Timer _timer;
        double _u;
        int _phase;
        DateTime _pauseUntil = DateTime.MinValue;
        DateTime _start = DateTime.Now;
        int _w, _h;

        IntPtr _dib = IntPtr.Zero;
        IntPtr _bits = IntPtr.Zero;
        int _dibW, _dibH;

        const int SweepMs = 3800;
        const int GapMs = 2400;
        const int FrameMs = 60;

        public RainbowForm(Form owner)
        {
            _owner = owner;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            TopMost = true;
            Enabled = false;
            BackColor = Color.Black;
            _timer = new Timer();
            _timer.Interval = FrameMs;
            _timer.Tick += delegate { Step(); };
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
                return cp;
            }
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        public void Attach()
        {
            if (_owner == null || _owner.IsDisposed) return;
            SyncBounds();
            if (!Visible) Show();
            _start = DateTime.Now;
            _phase = 0;
            _pauseUntil = DateTime.MinValue;
            _timer.Start();
        }

        public void Detach()
        {
            _timer.Stop();
            if (Visible) Hide();
        }

        public void Follow()
        {
            if (_owner == null || _owner.IsDisposed) { Detach(); return; }
            SyncBounds();
            if (!Visible) Show();
        }

        void SyncBounds()
        {
            if (_owner == null) return;
            int w = _owner.ClientSize.Width;
            int h = _owner.ClientSize.Height;
            if (w <= 0 || h <= 0) return;
            _w = w; _h = h;
            Point p = _owner.PointToScreen(new Point(0, 0));
            Bounds = new Rectangle(p.X, p.Y, w, h);
        }

        void Step()
        {
            if (_owner == null || _owner.IsDisposed || !_owner.Visible) { Detach(); return; }
            if (!Visible) return;
            SyncBounds();

            if (_phase == 1)
            {
                if (DateTime.Now < _pauseUntil) return;
                _phase = 0;
                _start = DateTime.Now;
            }

            double el = (DateTime.Now - _start).TotalMilliseconds;
            if (el >= SweepMs)
            {
                _phase = 1;
                _pauseUntil = DateTime.Now.AddMilliseconds(GapMs);
                _u = 1.0;
                Push();
                return;
            }
            _u = el / SweepMs;
            Push();
        }

        void EnsureDib(IntPtr memDc, int w, int h)
        {
            if (_dib != IntPtr.Zero && _dibW == w && _dibH == h) return;
            if (_dib != IntPtr.Zero) { DeleteObject(_dib); _dib = IntPtr.Zero; }
            BMI bi = new BMI();
            bi.h.biSize = 40;
            bi.h.biWidth = w;
            bi.h.biHeight = -h;
            bi.h.biPlanes = 1;
            bi.h.biBitCount = 32;
            bi.h.biCompression = 0;
            _dib = CreateDIBSection(memDc, ref bi, 0, out _bits, IntPtr.Zero, 0);
            _dibW = w; _dibH = h;
        }

        void Push()
        {
            if (_w <= 0 || _h <= 0) return;
            if (!IsHandleCreated) return;
            IntPtr screenDc = GetDC(IntPtr.Zero);
            IntPtr memDc = CreateCompatibleDC(screenDc);
            IntPtr old = IntPtr.Zero;
            try
            {
                EnsureDib(memDc, _w, _h);
                if (_dib == IntPtr.Zero) return;
                old = SelectObject(memDc, _dib);
                using (Graphics g = Graphics.FromHdc(memDc))
                {
                    g.CompositingMode = CompositingMode.SourceCopy;
                    g.SmoothingMode = SmoothingMode.None;
                    g.PixelOffsetMode = PixelOffsetMode.Half;
                    g.Clear(Color.Transparent);
                    DrawBand(g, _w, _h, _u);
                }

                POINT src = new POINT();
                src.X = 0; src.Y = 0;
                POINT dst = new POINT();
                dst.X = Left; dst.Y = Top;
                SIZE2 size = new SIZE2();
                size.cx = _w; size.cy = _h;
                BLENDFUNCTION bf = new BLENDFUNCTION();
                bf.BlendOp = 0; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 1;
                UpdateLayeredWindow(Handle, screenDc, ref dst, ref size, memDc, ref src, 0, ref bf, 2);
            }
            catch { }
            finally
            {
                if (old != IntPtr.Zero) SelectObject(memDc, old);
                DeleteDC(memDc);
                ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        // 单条柔光带：沿法线方向 透明→色→透明，色相随时间流转
        void DrawBand(Graphics g, int w, int h, double u)
        {
            double diag = Math.Sqrt((double)w * w + (double)h * h);
            double half = diag * 0.145;
            double center = (-0.24 + u * 1.48) * diag;
            double nx = 0.70710678, ny = 0.70710678;
            double tx = -0.70710678, ty = 0.70710678;
            double len = diag * 1.7;

            double d0 = center - half;
            double d1 = center + half;

            PointF[] pts = new PointF[4];
            pts[0] = new PointF((float)(nx * d0 - tx * len), (float)(ny * d0 - ty * len));
            pts[1] = new PointF((float)(nx * d0 + tx * len), (float)(ny * d0 + ty * len));
            pts[2] = new PointF((float)(nx * d1 + tx * len), (float)(ny * d1 + ty * len));
            pts[3] = new PointF((float)(nx * d1 - tx * len), (float)(ny * d1 - ty * len));

            Color edge = Color.FromArgb(0, 0, 0, 0);
            Color mid = FromHue(u * 0.85, 76);

            using (LinearGradientBrush br = new LinearGradientBrush(pts[0], pts[3], edge, edge))
            {
                ColorBlend cb = new ColorBlend();
                cb.Positions = new float[] { 0f, 0.30f, 0.50f, 0.70f, 1f };
                cb.Colors = new Color[]
                {
                    edge,
                    Color.FromArgb(20, mid.R, mid.G, mid.B),
                    mid,
                    Color.FromArgb(20, mid.R, mid.G, mid.B),
                    edge
                };
                br.InterpolationColors = cb;
                g.FillPolygon(br, pts);
            }
        }

        static Color FromHue(double hue, int alpha)
        {
            hue = hue - Math.Floor(hue);
            double hh = hue * 6.0;
            int i = (int)Math.Floor(hh);
            double f = hh - i;
            double v = 1.0, s = 0.72;
            double p = v * (1 - s);
            double q = v * (1 - s * f);
            double t = v * (1 - s * (1 - f));
            double r = 1, gg = 0, b = 0;
            switch (i % 6)
            {
                case 0: r = v; gg = t; b = p; break;
                case 1: r = q; gg = v; b = p; break;
                case 2: r = p; gg = v; b = t; break;
                case 3: r = p; gg = q; b = v; break;
                case 4: r = t; gg = p; b = v; break;
                default: r = v; gg = p; b = q; break;
            }
            return Color.FromArgb(alpha, (int)(r * 255), (int)(gg * 255), (int)(b * 255));
        }
    }
}
