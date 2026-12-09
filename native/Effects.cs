// Effects.cs — 彩虹掠影（真半透明、鼠标穿透）、启动动画、按钮回弹
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace BackendProcessor
{
    // ============ 启动动画 ============
    public class SplashForm : Form
    {
        Image _icon;
        int _tick;
        Timer _timer;
        Label _tip;

        public SplashForm(Image icon)
        {
            _icon = icon;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(430, 230);
            BackColor = Color.FromArgb(15, 20, 27);
            ShowInTaskbar = false;
            TopMost = true;
            DoubleBuffered = true;

            _tip = new Label();
            _tip.Text = "正在加载规则库与进程表…";
            _tip.ForeColor = Color.FromArgb(120, 150, 185);
            _tip.Font = new Font("Microsoft YaHei UI", 9f);
            _tip.SetBounds(34, 186, 380, 20);
            Controls.Add(_tip);

            _timer = new Timer();
            _timer.Interval = 32;
            _timer.Tick += delegate
            {
                _tick++;
                Invalidate();
                if (_tick == 40) _tip.Text = "正在挂载内核驱动状态…";
                if (_tick == 70) _tip.Text = "准备就绪";
                if (_tick >= 52) { _timer.Stop(); Close(); }
            };
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            _timer.Start();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.Clear(Color.FromArgb(15, 20, 27));

            // 外框
            using (Pen p = new Pen(Color.FromArgb(40, 52, 68)))
                g.DrawRectangle(p, 0, 0, Width - 1, Height - 1);

            // 顶部一条流动光带
            int maxW = Width;
            int barW = (int)(_tick * 9.2);
            if (barW > maxW) barW = maxW;
            using (LinearGradientBrush br = new LinearGradientBrush(
                new Rectangle(0, 0, Math.Max(2, barW), 3),
                Color.FromArgb(63, 140, 255), Color.FromArgb(150, 110, 255), 0f))
            {
                g.FillRectangle(br, 0, 0, barW, 3);
            }

            if (_icon != null)
                g.DrawImage(_icon, 34, 46, 56, 56);

            using (Font f1 = new Font("Microsoft YaHei UI", 20f, FontStyle.Bold))
                g.DrawString("后台进程处理器", f1, Brushes.White, 104, 48);
            using (SolidBrush sb = new SolidBrush(Color.FromArgb(140, 165, 195)))
                g.DrawString("原生版 · 全功能 · 规则库已内置", new Font("Microsoft YaHei UI", 9.5f), sb, 106, 86);

            // 进度条
            Rectangle track = new Rectangle(34, 150, 362, 6);
            using (SolidBrush b = new SolidBrush(Color.FromArgb(30, 40, 54)))
                g.FillRectangle(b, track);
            int pw = (int)(track.Width * Math.Min(1.0, _tick / 52.0));
            if (pw > 0)
            {
                using (LinearGradientBrush br = new LinearGradientBrush(
                    new Rectangle(track.X, track.Y, Math.Max(2, pw), track.Height),
                    Color.FromArgb(63, 140, 255), Color.FromArgb(120, 220, 200), 0f))
                {
                    g.FillRectangle(br, track.X, track.Y, pw, track.Height);
                }
            }
            using (SolidBrush b = new SolidBrush(Color.FromArgb(95, 115, 140)))
                g.DrawString("CH Studio", new Font("Microsoft YaHei UI", 8f), b, 34, 200);
        }
    }
}
