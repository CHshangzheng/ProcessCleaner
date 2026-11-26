# -*- coding: utf-8 -*-
"""config.py — 保护名单、家族标签与路径口径。

设计原则（保守，宁可漏报不可误杀）：
    - 系统会话/内核/服务宿主、安全软件主防护进程、反作弊进程一律列入保护，
      界面上不可勾选结束；
    - 流氓/捆绑家族只打标签提示，是否结束由用户在界面勾选并二次确认；
    - 路径启发式只标“需核对”，不直接判定为病毒；疑似病毒请用 Windows Defender 扫描。

名单中的映像名均按小写、不带扩展名匹配。
"""

import os
import sys

# ---------------------------------------------------------------------------
# 1. 系统关键进程（映像名 stem，小写）。结束这些可能导致蓝屏/注销/无法开机。
# ---------------------------------------------------------------------------
SYSTEM_EXACT_STEMS = {
    "explorer", "svchost", "csrss", "lsass", "winlogon", "services",
    "smss", "dwm", "wininit", "fontdrvhost", "logonui", "ctfmon",
    "userinit", "spoolsv", "consent", "taskhostw", "runtimebroker",
    "sihost", "shost", "searchhost", "startmenu", "textinputhost",
    "dcomlaunch", "lsm", "wininit", "memorycompression", "registry",
    "system", "system idle process", "pid 4",
}

# ---------------------------------------------------------------------------
# 2. 强制保护的安装目录前缀（小写，路径前向斜杠归一）。
#    系统目录内的进程不允许被本工具结束。
# ---------------------------------------------------------------------------
PROTECTED_PATH_PREFIXES = (
    r"c:\windows\\",
    r"c:\program files\windowsapps\\",
)

# ---------------------------------------------------------------------------
# 3. 安全软件主防护 / 反作弊（映像名小写子串命中即保护）。
#    结束反作弊可能导致游戏封禁；结束防护进程会让机器失去保护。
# ---------------------------------------------------------------------------
SECURITY_ANTICHEAT_SUBSTR = (
    # Windows Defender
    "msmpeng", "nissrv", "securityhealthservice", "sechealthservice",
    "windefender",
    # 火绒
    "huorong", "hipsda", "hrsword", "hrapp",
    # 360 防护主进程（不含 360 浏览器/壁纸等附属）
    "360safe", "360rps", "zhudongfangyu", "qhsafe", "360sd", "360hip",
    "360anti",
    # 金山防护主进程
    "kxetray", "kxecommon", "kwservice", "ksecore",
    # 腾讯电脑管家主防护
    "qqpcmgr", "qqpctray", "qmsafe", "qmpersonal",
    # BattlEye / EasyAntiCheat / ACE / Vanguard / 其它反作弊
    "beservice", "bedaisy", "battleye", "easyanticheat", "eac",
    "ace-base", "ace-game", "aceservice", "anti-cheat", "anticheat",
    "vgc", "vgk", "vanguard", "nprotect", "npgg", "xigncode", "eos",
    # 其它常见安全套件
    "avast", "avgnt", "avp", "kav", "mcshield", "symantec",
)

# ---------------------------------------------------------------------------
# 4. 已知捆绑 / 广告 / 残留家族（只打标签，不强制保护）。
#    每项含 name 展示名，以及 prefixes（前缀）/ contains（子串）。
# ---------------------------------------------------------------------------
JUNK_FAMILIES = [
    {"name": "360附属", "prefixes": ["360"],
     "contains": ["360se", "360chrome", "360zip", "360huabao", "360pic",
                  "360browser", "360看图", "360壁纸", "360压缩",
                  "360软件管家", "softmgr", "softmanager", "360downloads",
                  "360desktop", "360画报", "360游戏"]},
    {"name": "2345全家桶", "prefixes": ["2345"],
     "contains": ["2345explorer", "2345mp", "2345pic", "2345好压",
                  "2345browser", "2345网址", "2345王牌", "2345安全卫士",
                  "2345输入法", "2345手机助手", "2345游戏大厅", "2345加速"]},
    {"name": "鲁大师", "prefixes": [], "contains": ["ludashi", "masterlu", "鲁大师"]},
    {"name": "驱动精灵/人生", "prefixes": [],
     "contains": ["drivergenius", "160driver", "驱动精灵", "驱动人生",
                  "dgservice", "drivergem", "dgdriver"]},
    {"name": "迅雷后台", "prefixes": ["xunlei"],
     "contains": ["thunderplatform", "xlservice", "xlgame", "xllive", "thunder"]},
    {"name": "爱奇艺后台", "prefixes": [], "contains": ["iqiyi", "qisvcs", "爱奇艺"]},
    {"name": "视频/音乐后台", "prefixes": [],
     "contains": ["qqlive", "youku", "kugou", "kugoumusic", "qqmusic",
                  "cloudmusic", "tencentvideo", "优酷", "酷狗", "腾讯视频"]},
    {"name": "金山毒霸附属", "prefixes": [],
     "contains": ["ksafe", "ksmain", "duba", "kxo", "duba_an", "金山毒霸"]},
    {"name": "推广压缩软件", "prefixes": [],
     "contains": ["haozip", "kuaizip", "好压", "快压", "7zsetup"]},
    {"name": "壁纸/屏保推广", "prefixes": [],
     "contains": ["birdpaper", "go壁纸", "小鸟壁纸", "壁纸大师", "屏保",
                  "huabao", "dhpingbao", "duohuipingbao", "动态壁纸"]},
    {"name": "游戏盒子/模拟器", "prefixes": [],
     "contains": ["gamebox", "gamecenter", "游戏盒子", "手游助手",
                  "appplayer", "dnplayer", "雷电模拟器", "mumu"]},
    {"name": "弹窗广告/导航", "prefixes": [],
     "contains": ["popup", "adware", "adpush", "adplugin", "adpushup",
                  "弹窗", "推广插件", "热点资讯", "网址导航", "导航之家", "广告推送"]},
    {"name": "捆绑下载器", "prefixes": [],
     "contains": ["bundle", "bundler", "捆绑安装", "静默安装", "一键安装",
                  "高速下载器", "捆绑器", "推广下载"]},
]

# 安全软件安装目录片段（路径命中即保护，按目录而非映像名）。
SECURITY_PATH_KEYWORDS = (
    "/huorong/", "/360/", "/qihoo/", "/kingsoft/", "/kxe/",
    "/avast/", "/avg/", "/kaspersky/", "/mcafee/",
)

# 输入法：映像名子串与安装目录片段。结束输入法可能导致输入框失灵。
IME_NAME_SUBSTR = ("sgtool", "ime", "ctfmon", "sogou", "baiduime")
IME_PATH_KEYWORDS = ("/sogouinput/", "/ime/", "/method/")

# ---------------------------------------------------------------------------
# 5. 路径启发式：出现在这些位置的普通程序标“需核对”，不直接判恶意。
#    片段为正斜杠小写，与 normalize_path 后的路径一致。
# ---------------------------------------------------------------------------
SUSPICIOUS_PATH_KEYWORDS = (
    "/temp/", "/appdata/roaming/", "/appdata/local/temp/",
    "/public/", "/downloads/", "/desktop/",
)

# ---------------------------------------------------------------------------
# 6. 中文类型归类（面向新手，说明“这是哪一类程序”）。
#    均按小写名称子串命中，判定顺序见 risk.categorize。
# ---------------------------------------------------------------------------
CATEGORY_BROWSER = "浏览器"
CATEGORY_CHAT = "聊天通讯"
CATEGORY_MEDIA = "音乐视频"
CATEGORY_OFFICE = "办公文档"
CATEGORY_DOWNLOAD = "下载/更新"
CATEGORY_CLOUD = "云盘同步"
CATEGORY_DRIVER = "驱动/硬件"
CATEGORY_ADWARE = "捆绑广告"
CATEGORY_DESKTOP = "桌面程序"
CATEGORY_BACKGROUND = "后台服务"
CATEGORY_UNKNOWN = "待核对"
CATEGORY_SECURITY = "安全防护"
CATEGORY_ANTICHEAT = "游戏反作弊"
CATEGORY_IME = "输入法"
CATEGORY_SYSTEM = "系统服务"

BROWSER_HINTS = (
    "msedge", "chrome", "firefox", "opera", "360se", "360chrome",
    "2345explorer", "qqbrowser", "sogouexplorer", "brave", "vivaldi",
    "maxthon", "ucbrowser", "edgewebview", "opera_gx", "yandex",
)
CHAT_HINTS = (
    "wechat", "weixin", "dingtalk", "telegram", "feishu", "lark",
    "skype", "discord", "wecom", "wxwork", "qq", "tim", "qqnt",
)
MEDIA_HINTS = (
    "iqiyi", "qqlive", "qmusic", "qqmusic", "netease", "cloudmusic",
    "potplayer", "mpv", "kodi", "bilibili", "douyin", "media.player",
    "player", "music", "video", "vlc", "spotify", "neteasecloud",
    "youku", "kugou", "kugoumusic", "tencentvideo",
)
OFFICE_HINTS = (
    "winword", "excel", "powerpnt", "onenote", "acrobat", "wps",
    "wpp", "obsidian", "notepad", "office", "word", "pdf", "note",
    "et", "wpscloud",
)
DOWNLOAD_HINTS = (
    "thunder", "xunlei", "updater", "setup", "installer", "update",
    "downloader", "mini thunder", "xllive",
)
CLOUD_HINTS = (
    "onedrive", "baidunetdisk", "aliyundrive", "quark", "115",
    "dropbox", "googledrive", "nutstore", "heicconverter", "wpscloudsvr",
)
DRIVER_HINTS = (
    "nvcontainer", "nvsvc", "amd", "intel", "realtek", "audio", "hid",
    "keyboard", "mouse", "printer", "gpu", "display", "me_service",
    "renesas", "synaptics", "amdkmdap", "rtk",
)

# 高 CPU 阈值（单次采样百分比），仅用于标注“占用偏高”，不等于可疑。
HIGH_CPU_PERCENT = 50.0

# 结束进程时 terminate 后等待秒数，超时再 kill。
TERMINATE_TIMEOUT_SEC = 3.0


def normalize_path(path):
    """路径归一为小写、反斜杠转正斜杠，便于前缀/子串比较。"""
    if not path:
        return ""
    return os.path.normcase(os.path.normpath(path)).replace("\\", "/")


def self_process_markers():
    """返回本工具自身的映像名 stem 集合（运行时动态排除，避免关掉自己）。"""
    markers = set()
    try:
        markers.add(os.path.splitext(os.path.basename(sys.executable))[0].lower())
        markers.add(os.path.splitext(os.path.basename(__file__))[0].lower())
        # Nuitka onefile：original_argv0 才是工具自身 exe。
        compiled = getattr(sys.modules.get("__main__"), "__compiled__", None)
        argv0 = getattr(compiled, "original_argv0", None) if compiled else None
        if argv0:
            markers.add(os.path.splitext(os.path.basename(argv0))[0].lower())
    except Exception:
        pass
    return markers
