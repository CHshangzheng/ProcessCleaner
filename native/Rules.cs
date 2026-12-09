// Rules.cs — 名单库、家族识别、风险分级、类型分类
// 全部纯 C#，不依赖外部数据文件。
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace BackendProcessor
{
    // 一个"家族"：精确名 / 前缀 / 子串 三档命中
    public class Family
    {
        public string Name;
        public string[] Stems;
        public string[] Prefixes;
        public string[] Contains;

        public Family(string name, string[] stems, string[] prefixes, string[] contains)
        {
            Name = name;
            Stems = stems == null ? new string[0] : stems;
            Prefixes = prefixes == null ? new string[0] : prefixes;
            Contains = contains == null ? new string[0] : contains;
        }
    }

    // 单个进程的判定结果
    public class Judge
    {
        public bool Protected;
        public bool Restricted;
        public string ProtectReason = "";
        public string Risk = "正常";
        public string Verdict = "正常后台";
        public string Advice = "";
        public string Category = "后台服务";
        public string Tags = "";
        public int Score;
        public bool HasWindow;
    }

    static class Rulebook
    {
        // ---------- 系统关键进程（去扩展名、小写） ----------
        public static readonly HashSet<string> SystemStems = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "system idle process", "registry", "memory compression", "memorycompression",
            "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsm", "lsaiso",
            "svchost", "fontdrvhost", "dwm", "explorer", "ctfmon", "sihost", "shost",
            "taskhostw", "searchhost", "searchindexer", "searchapp",
            "startmenu", "startmenuexperiencehost", "shellexperiencehost",
            "applicationframehost", "systemsettings", "lockapp", "logonui",
            "userinit", "runtimebroker", "dcomlaunch", "consent", "textinputhost",
            "spoolsv", "audiodg", "dllhost", "wudfhost", "wmiprvse", "msdtc",
            "securityhealthservice", "securityhealthsystray", "smartscreen",
            "msmpeng", "nissrv", "backgroundtaskhost", "useroobebroker",
            "winlogon.exe", "lsass.exe", "wininit.exe", "services.exe"
        };

        // ---------- 安全软件 / 反作弊 ----------
        public static readonly string[] SecuritySubstr = new string[]
        {
            "msmpeng", "nissrv", "securityhealth", "sechealth", "windefender", "windowsdefender",
            "huorong", "hipsdaemon", "hrsword", "hrapp", "sysdiag",
            "360safe", "360rps", "360sd", "360tray", "zhudongfangyu", "qhsafe", "qhuninstall",
            "kxetray", "kxecommon", "kwservice", "kwsprotect", "kingsoft",
            "beservice", "bedaisy", "battleye", "easyanticheat", "anticheat", "anti-cheat",
            "ace-base", "ace-game", "aceservice", "vgc", "vgk", "vanguard",
            "avast", "avgsvc", "avgnt", "avp", "kaspersky", "mcshield", "symantec",
            "nortonsecurity", "sophos", "eset", "nod32", "bitdefender", "trendmicro",
            "comodo", "zonealarm", "360tray", "wscsvc"
        };

        public static readonly string[] SecurityPathKeys = new string[]
        {
            "/huorong/", "/360/", "/qihoo/", "/kingsoft/", "/kxe/", "/avast/", "/avg/",
            "/kaspersky/", "/mcafee/", "/symantec/", "/eset/", "/bitdefender/",
            "/windows defender/", "/windowsdefender/", "/zhudongfangyu/"
        };

        // ---------- 输入法（关了就打不了字） ----------
        // 注意：不使用裸 "ime"，否则 time/timer/image 全被误判。
        public static readonly string[] ImeNameKeys = new string[]
        {
            "sgtool", "sogou", "baiduime", "qqpinyin", "ctfmon", "imebroker",
            "chsiser", "msctf", "tabletextservice"
        };
        public static readonly string[] ImePathKeys = new string[]
        {
            "/sogouinput/", "/qqpinyin/", "/baiduime/", "/system32/inputmethod/"
        };

        // ---------- 可疑落地位置 ----------
        public static readonly string[] SuspiciousPathKeys = new string[]
        {
            "/temp/", "/appdata/roaming/", "/appdata/local/temp/", "/users/public/",
            "/downloads/", "/desktop/", "/$recycle.bin/", "/programdata/"
        };
        // 这些是"正常软件也可能装"的位置，只降权不直接判定
        public static readonly string[] SoftPathKeys = new string[]
        {
            "/program files/", "/program files (x86)/", "/windows/system32/", "/windows/syswow64/"
        };

        // ---------- 捆绑 / 广告 / 流氓家族 ----------
        public static readonly List<Family> Junk = new List<Family>
        {
            new Family("360附属",
                new string[] { "360se", "360chrome", "360zip", "360huabao", "360pic", "360browser", "360wallpaper", "360compressor" },
                new string[] { "360" },
                new string[] { "360se", "360chrome", "360zip", "360huabao", "360pic", "360browser", "360看图", "360壁纸", "360压缩", "360安全浏览器" }),

            new Family("2345全家桶",
                new string[] { "2345explorer", "2345mp", "2345pic", "2345browser" },
                new string[] { "2345" },
                new string[] { "2345explorer", "2345mp", "2345pic", "2345好压", "2345browser", "2345网址", "2345王牌", "2345看图" }),

            new Family("鲁大师",
                new string[] { "ludashi", "masterlu" },
                null,
                new string[] { "ludashi", "masterlu", "鲁大师", "ludashisvc" }),

            new Family("驱动精灵/驱动人生",
                new string[] { "drivergenius", "drivergeniusmini", "160driver" },
                null,
                new string[] { "drivergenius", "160driver", "驱动精灵", "驱动人生", "drivermax" }),

            new Family("迅雷后台",
                new string[] { "thunderplatform", "xlservice", "thunder" },
                new string[] { "xunlei", "thunder" },
                new string[] { "thunderplatform", "xlservice", "xunlei", "迅雷" }),

            new Family("爱奇艺后台",
                new string[] { "qisvcs", "iqiyi" },
                null,
                new string[] { "iqiyi", "qisvcs", "爱奇艺", "qiyi" }),

            new Family("弹窗广告/导航",
                null,
                null,
                new string[] { "popup", "adware", "adpush", "adplugin", "adpushup", "infoflow",
                               "弹窗", "推广插件", "热点资讯", "网址导航", "导航之家", "广告推送",
                               "newtab", "homesite", "searcher" }),

            new Family("捆绑下载器",
                null,
                null,
                new string[] { "bundle", "bundler", "捆绑安装", "静默安装", "一键安装", "高速下载器",
                               "捆绑器", "推广下载", "softmgr", "softupdate" }),

            new Family("装机/下载助手",
                null,
                null,
                new string[] { "高速下载", "极速下载", "下载助手", "下载专家", "下载宝", "下载通",
                               "下载王", "p2p下载", "p2p高速", "游戏盒子", "软件管家", "软件助手",
                               "装机助手", "装机必备", "一键装机", "装机大师", "软件管理",
                               "快快游戏", "快玩游戏", "快吧游戏", "逗游", "游迅", "游侠",
                               "多特软件", "华军软件", "太平洋下载", "zol下载", "绿色资源",
                               "系统之家", "win10之家", "小白一键" })
        };

        // ---------- 后台挖矿 ----------
        public static readonly List<Family> Miner = new List<Family>
        {
            new Family("后台挖矿程序",
                new string[] { "xmrig", "minerd", "cpuminer", "cpuminer-opt", "ethminer", "nheqminer",
                               "nbminer", "lolminer", "gminer", "bfgminer", "cgminer", "srbminer",
                               "teamredminer", "phoenixminer", "nicehashminer", "sgminer", "ccminer",
                               "cudaminer", "zecminer64", "t-rex", "xmr-stak", "xmrig-notls",
                               "xmrig-cuda", "xmrig-amd", "coinminer", "silentcryptominer",
                               "kworkerx", "nanominer", "castxmr", "wolfminer", "monerod", "minerxmr",
                               "xmrig-win64", "xmrig-mo", "randomx" },
                new string[] { "xmrig-", "cpuminer-", "ethminer-", "nbminer", "lolminer", "phoenixminer", "teamredminer" },
                new string[] { "cryptonight", "randomx", "stratum+tcp", "stratum+ssl" })
        };

        // ---------- 木马 / 盗号 / 远控 ----------
        public static readonly List<Family> Malware = new List<Family>
        {
            new Family("木马/盗号嫌疑",
                new string[] { "njrat", "bladabindi", "darkcomet", "quasar", "remcos", "dcrat",
                               "asyncrat", "nanocore", "adwind", "jrat", "orcus", "xtremerat",
                               "gh0st", "poisonivy", "lumma", "lummac2", "redline", "raccoon",
                               "vidar", "stealc", "agenttesla", "formbook", "lokibot", "hawkeye",
                               "azorult", "keylogger", "kidlogger", "snakekeylogger",
                               "trojan", "backdoor", "spyware", "sniffer", "mimikatz" },
                new string[] { "redline", "lumma", "raccoon", "vidar", "stealc", "asyncrat", "remcos" },
                new string[] { "infostealer", "credentialstealer", "passwordstealer", "ransomware",
                               "keylog", "token grab", "clipboard hijack", "hijackthis" })
        };

        // ---------- 类型分类词 ----------
        static readonly string[] BrowserHints = { "msedge", "chrome", "firefox", "opera", "360se", "360chrome",
            "2345explorer", "qqbrowser", "sogouexplorer", "brave", "vivaldi", "maxthon", "ucbrowser",
            "edgewebview", "iexplore", "waterfox", "palemoon" };
        static readonly string[] ChatHints = { "wechat", "weixin", "dingtalk", "telegram", "feishu", "lark",
            "skype", "discord", "wecom", "wxwork", "qq", "tim", "whatsapp", "line", "signal" };
        static readonly string[] MediaHints = { "iqiyi", "qqlive", "qmusic", "qqmusic", "netease", "cloudmusic",
            "potplayer", "mpv", "kodi", "bilibili", "douyin", "media.player", "player", "music",
            "video", "vlc", "spotify", "neteasecloud", "kugou", "kuwo", "thunder" };
        static readonly string[] OfficeHints = { "winword", "excel", "powerpnt", "onenote", "acrobat", "wps",
            "wpp", "obsidian", "notepad", "office", "pdf", "note", "typora", "sumatrapdf" };
        static readonly string[] DownloadHints = { "thunder", "xunlei", "updater", "setup", "installer",
            "update", "downloader", "aria2", "idm" };
        static readonly string[] CloudHints = { "onedrive", "baidunetdisk", "aliyundrive", "quark", "115",
            "dropbox", "googledrive", "nutstore", "weiyun", "cloud" };
        static readonly string[] DriverHints = { "nvcontainer", "nvsvc", "amd", "intel", "realtek", "audio",
            "hid", "keyboard", "mouse", "printer", "gpu", "display", "me_service", "renesas",
            "synaptics", "rtk", "nvidia" };

        // ---------- 工具方法 ----------
        public static string Stem(string name)
        {
            if (name == null || name.Length == 0) return "";
            string s = name;
            int slash = s.LastIndexOf('\\');
            if (slash >= 0) s = s.Substring(slash + 1);
            int dot = s.LastIndexOf('.');
            if (dot > 0) s = s.Substring(0, dot);
            return s.ToLowerInvariant();
        }

        public static string NormPath(string p)
        {
            if (p == null) return "";
            return p.Replace('\\', '/').ToLowerInvariant();
        }

        public static bool Glob(string pattern, string text)
        {
            if (pattern == null) return false;
            string p = pattern.ToLowerInvariant();
            string t = (text == null ? "" : text.ToLowerInvariant());
            int pi = 0, ti = 0, star = -1, mark = 0;
            while (ti < t.Length)
            {
                if (pi < p.Length && (p[pi] == '?' || p[pi] == t[ti])) { pi++; ti++; }
                else if (pi < p.Length && p[pi] == '*') { star = pi; mark = ti; pi++; }
                else if (star != -1) { pi = star + 1; mark++; ti = mark; }
                else return false;
            }
            while (pi < p.Length && p[pi] == '*') pi++;
            return pi == p.Length;
        }

        static bool Hit(Family f, string name)
        {
            string low = (name == null ? "" : name.ToLowerInvariant());
            if (low.Length == 0) return false;
            string stem = Stem(name);
            for (int i = 0; i < f.Stems.Length; i++)
                if (stem == f.Stems[i].ToLowerInvariant()) return true;
            for (int i = 0; i < f.Prefixes.Length; i++)
                if (stem.StartsWith(f.Prefixes[i].ToLowerInvariant(), StringComparison.Ordinal)) return true;
            for (int i = 0; i < f.Contains.Length; i++)
                if (low.IndexOf(f.Contains[i].ToLowerInvariant(), StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        public static string Match(List<Family> fams, string name, string path)
        {
            for (int i = 0; i < fams.Count; i++)
                if (Hit(fams[i], name)) return fams[i].Name;
            if (path != null && path.Length > 0)
            {
                string baseName = path;
                int slash = baseName.LastIndexOf('\\');
                if (slash >= 0) baseName = baseName.Substring(slash + 1);
                if (baseName.Length > 0 && baseName.ToLowerInvariant() != (name == null ? "" : name.ToLowerInvariant()))
                    for (int i = 0; i < fams.Count; i++)
                        if (Hit(fams[i], baseName)) return fams[i].Name;
            }
            return null;
        }

        static bool AnyIn(string hay, string[] keys)
        {
            if (hay == null) return false;
            for (int i = 0; i < keys.Length; i++)
                if (hay.IndexOf(keys[i], StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        public static string CategoryOf(string name, string path, bool hasWindow, bool isProtected, string reason, string family)
        {
            string low = (name == null ? "" : name.ToLowerInvariant());
            string norm = NormPath(path);

            if (isProtected)
            {
                if (reason == "安全软件/反作弊" || reason == "安全软件目录")
                {
                    if (low.IndexOf("anticheat") >= 0 || low.IndexOf("battleye") >= 0 ||
                        low.IndexOf("easyanticheat") >= 0 || low.IndexOf("vgc") >= 0 ||
                        low.IndexOf("ace-") >= 0) return "游戏反作弊";
                    return "安全防护";
                }
                if (reason == "输入法") return "输入法";
                return "系统服务";
            }
            if (family != null) return "捆绑广告";
            if (AnyIn(low, BrowserHints)) return "浏览器";
            if (AnyIn(low, MediaHints)) return "音乐视频";
            if (AnyIn(low, ChatHints)) return "聊天通讯";
            if (AnyIn(low, OfficeHints)) return "办公文档";
            if (AnyIn(low, CloudHints)) return "云盘同步";
            if (AnyIn(low, DownloadHints)) return "下载/更新";
            if (AnyIn(low, DriverHints)) return "驱动/硬件";
            if (hasWindow) return "桌面程序";
            return "后台服务";
        }
    }

    // ---------- 风险判定 ----------
    static class RiskEngine
    {
        public const string V_CLOSE = "可考虑关";
        public const string V_CHECK = "先核对";
        public const string V_NORMAL = "正常后台";
        public const string V_KEEP = "别关";

        public static Judge Evaluate(ProcInfo p, uint selfPid, bool hasWindow, double cpu)
        {
            Judge j = new Judge();
            j.HasWindow = hasWindow;
            string norm = Rulebook.NormPath(p.FullPath);
            string stem = Rulebook.Stem(p.Name);
            string low = (p.Name == null ? "" : p.Name.ToLowerInvariant());

            // 1) 保护判定
            if (p.Pid == selfPid) { j.Protected = true; j.ProtectReason = "本工具自身"; }
            else if (Rulebook.SystemStems.Contains(stem)) { j.Protected = true; j.ProtectReason = "系统关键进程"; }
            else if (p.Pid < 8) { j.Protected = true; j.ProtectReason = "系统关键进程"; }
            else if (norm.StartsWith("c:/windows/system32/") || norm.StartsWith("c:/windows/syswow64/"))
            { j.Protected = true; j.ProtectReason = "系统目录进程"; }
            else
            {
                for (int i = 0; i < Rulebook.SecuritySubstr.Length; i++)
                    if (low.IndexOf(Rulebook.SecuritySubstr[i], StringComparison.Ordinal) >= 0)
                    { j.Protected = true; j.ProtectReason = "安全软件/反作弊"; break; }
                if (!j.Protected)
                {
                    for (int i = 0; i < Rulebook.SecurityPathKeys.Length; i++)
                        if (norm.IndexOf(Rulebook.SecurityPathKeys[i], StringComparison.Ordinal) >= 0)
                        { j.Protected = true; j.ProtectReason = "安全软件目录"; break; }
                }
                if (!j.Protected)
                {
                    for (int i = 0; i < Rulebook.ImeNameKeys.Length; i++)
                        if (low.IndexOf(Rulebook.ImeNameKeys[i], StringComparison.Ordinal) >= 0)
                        { j.Protected = true; j.ProtectReason = "输入法"; break; }
                }
                if (!j.Protected)
                {
                    for (int i = 0; i < Rulebook.ImePathKeys.Length; i++)
                        if (norm.IndexOf(Rulebook.ImePathKeys[i], StringComparison.Ordinal) >= 0)
                        { j.Protected = true; j.ProtectReason = "输入法"; break; }
                }
            }

            // 2) 家族命中
            string family = Rulebook.Match(Rulebook.Junk, p.Name, p.FullPath);
            string miner = Rulebook.Match(Rulebook.Miner, p.Name, p.FullPath);
            string malware = Rulebook.Match(Rulebook.Malware, p.Name, p.FullPath);

            List<string> tags = new List<string>();
            if (family != null) tags.Add(family);
            if (miner != null) tags.Add(miner);
            if (malware != null) tags.Add(malware);

            // 3) 路径风险
            bool inSoft = false;
            for (int i = 0; i < Rulebook.SoftPathKeys.Length; i++)
                if (norm.IndexOf(Rulebook.SoftPathKeys[i], StringComparison.Ordinal) >= 0) { inSoft = true; break; }
            bool badPath = false;
            if (norm.Length > 0 && !inSoft)
            {
                for (int i = 0; i < Rulebook.SuspiciousPathKeys.Length; i++)
                    if (norm.IndexOf(Rulebook.SuspiciousPathKeys[i], StringComparison.Ordinal) >= 0) { badPath = true; break; }
            }
            if (badPath) tags.Add("落地可疑目录");
            if (cpu >= 25.0) tags.Add("CPU " + cpu.ToString("0") + "%");

            j.Restricted = (p.FullPath == null || p.FullPath.Length == 0);

            // 4) 打分（0-100，越高越可疑）
            int score = 0;
            if (malware != null) score += 65;
            if (miner != null) score += 55;
            if (family != null) score += 32;
            if (badPath) score += 22;
            if (j.Restricted) score += 12;
            if (cpu >= 50.0) score += 15;
            else if (cpu >= 25.0) score += 8;
            if (j.Protected) score = 0;
            j.Score = score > 100 ? 100 : score;

            // 5) 结论
            if (j.Protected)
            {
                j.Verdict = V_KEEP;
                j.Risk = "受保护";
                if (j.ProtectReason == "本工具自身") j.Advice = "这是清理器自己，不能关。";
                else if (j.ProtectReason == "系统关键进程") j.Advice = "Windows 系统进程，关了可能蓝屏、掉线或无法开机，别动。";
                else if (j.ProtectReason == "系统目录进程") j.Advice = "系统目录里的程序，别动。";
                else if (j.ProtectReason == "安全软件/反作弊") j.Advice = "安全防护或游戏反作弊程序，关了会失去保护或导致封号。";
                else if (j.ProtectReason == "安全软件目录") j.Advice = "安全软件目录下的程序，别动。";
                else j.Advice = "输入法程序，关了可能打不了字。";
            }
            else if (j.Restricted)
            {
                j.Verdict = V_KEEP; j.Risk = "信息受限";
                j.Advice = "取不到程序路径，为安全起见不允许结束。";
            }
            else if (malware != null)
            {
                j.Verdict = V_CHECK; j.Risk = "可疑·木马盗号";
                j.Advice = "命中" + malware + "特征，可能是盗号/远控/按键记录程序；先核对来源，建议用 Defender 全盘扫描。";
            }
            else if (miner != null)
            {
                j.Verdict = V_CLOSE; j.Risk = "可疑·后台挖矿";
                j.Advice = "命中" + miner + "特征，疑似后台挖矿；确认不是你自己跑的矿机后可关闭。";
            }
            else if (hasWindow)
            {
                j.Verdict = V_KEEP; j.Risk = "正在使用";
                j.Advice = "这个程序正开着窗口在用，先别关，以免影响手头操作。";
            }
            else if (family != null)
            {
                j.Verdict = V_CLOSE; j.Risk = "可疑·捆绑家族";
                j.Advice = "疑似" + family + "后台/捆绑程序，可考虑关闭。";
            }
            else if (badPath)
            {
                j.Verdict = V_CHECK; j.Risk = "需核对";
                j.Advice = "装在临时/下载/公共目录，身份不明，建议核对后再决定。";
            }
            else if (cpu >= 50.0)
            {
                j.Verdict = V_CHECK; j.Risk = "占用偏高";
                j.Advice = "CPU 占用偏高，建议先确认它是什么程序。";
            }
            else
            {
                j.Verdict = V_NORMAL; j.Risk = "正常";
                j.Advice = "普通后台程序，拿不准就先别关。";
            }

            j.Category = Rulebook.CategoryOf(p.Name, p.FullPath, hasWindow, j.Protected, j.ProtectReason, family);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < tags.Count; i++)
            {
                if (sb.Length > 0) sb.Append(" / ");
                sb.Append(tags[i]);
            }
            j.Tags = sb.ToString();
            return j;
        }
    }
}
