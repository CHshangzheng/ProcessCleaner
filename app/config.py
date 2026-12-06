# Source Generated with Decompyle++
# File: config.pyc (Python 3.10)

'''config.py — 保护名单、家族标签与路径口径。

设计原则（保守，宁可漏报不可误杀）：
    - 系统会话/内核/服务宿主、安全软件主防护进程、反作弊进程一律列入保护，
      界面上不可勾选结束；
    - 流氓/捆绑家族只打标签提示，是否结束由用户在界面勾选并二次确认；
    - 路径启发式只标“需核对”，不直接判定为病毒；疑似病毒请用 Windows Defender 扫描。

名单中的映像名均按小写、不带扩展名匹配。
'''
import os
import sys
SYSTEM_EXACT_STEMS = {
    'dwm',
    'smss',
    'startmenu',
    'pid 4',
    'runtimebroker',
    'logonui',
    'dcomlaunch',
    'system',
    'taskhostw',
    'lsm',
    'sihost',
    'registry',
    'system idle process',
    'explorer',
    'wininit',
    'spoolsv',
    'shost',
    'textinputhost',
    'svchost',
    'csrss',
    'consent',
    'memorycompression',
    'fontdrvhost',
    'lsass',
    'userinit',
    'ctfmon',
    'winlogon',
    'services',
    'searchhost'}
PROTECTED_PATH_PREFIXES = ('c:\\windows\\\\', 'c:\\program files\\windowsapps\\\\')
SECURITY_ANTICHEAT_SUBSTR = ('msmpeng', 'nissrv', 'securityhealthservice', 'sechealthservice', 'windefender', 'huorong', 'hipsda', 'hrsword', 'hrapp', '360safe', '360rps', 'zhudongfangyu', 'qhsafe', '360sd', 'kxetray', 'kxecommon', 'kwservice', 'ksecore', 'beservice', 'bedaisy', 'battleye', 'easyanticheat', 'eac', 'ace-base', 'ace-game', 'aceservice', 'anti-cheat', 'anticheat', 'vgc', 'vgk', 'vanguard', 'avast', 'avgnt', 'avp', 'kav', 'mcshield', 'symantec')
JUNK_FAMILIES = [
    {
        'name': '360附属',
        'prefixes': [
            '360'],
        'contains': [
            '360se',
            '360chrome',
            '360zip',
            '360huabao',
            '360pic',
            '360browser',
            '360看图',
            '360壁纸',
            '360压缩'] },
    {
        'name': '2345全家桶',
        'prefixes': [
            '2345'],
        'contains': [
            '2345explorer',
            '2345mp',
            '2345pic',
            '2345好压',
            '2345browser',
            '2345网址',
            '2345王牌'] },
    {
        'name': '鲁大师',
        'prefixes': [],
        'contains': [
            'ludashi',
            'masterlu',
            '鲁大师'] },
    {
        'name': '驱动精灵/人生',
        'prefixes': [],
        'contains': [
            'drivergenius',
            '160driver',
            '驱动精灵',
            '驱动人生'] },
    {
        'name': '迅雷后台',
        'prefixes': [
            'xunlei'],
        'contains': [
            'thunderplatform',
            'xlservice'] },
    {
        'name': '爱奇艺后台',
        'prefixes': [],
        'contains': [
            'iqiyi',
            'qisvcs',
            '爱奇艺'] },
    {
        'name': '弹窗广告/导航',
        'prefixes': [],
        'contains': [
            'popup',
            'adware',
            'adpush',
            'adplugin',
            'adpushup',
            '弹窗',
            '推广插件',
            '热点资讯',
            '网址导航',
            '导航之家',
            '广告推送'] },
    {
        'name': '捆绑下载器',
        'prefixes': [],
        'contains': [
            'bundle',
            'bundler',
            '捆绑安装',
            '静默安装',
            '一键安装',
            '高速下载器',
            '捆绑器',
            '推广下载'] },
    {
        'name': '高速下载器/装机助手',
        'prefixes': [],
        'contains': [
            '高速下载',
            '极速下载',
            '下载助手',
            '下载专家',
            '下载宝',
            '下载通',
            '下载王',
            'p2p下载',
            'p2p高速',
            '游戏盒子',
            '软件管家',
            '软件助手',
            '装机助手',
            '装机必备',
            '一键装机',
            '装机大师',
            '软件管理',
            '快快游戏',
            '快玩游戏',
            '快吧游戏',
            '逗游',
            '游迅',
            '游侠',
            '多特软件',
            '华军软件',
            '太平洋下载',
            'zol下载'] }]

# 后台挖矿程序：高置信完整名/前缀优先，子串仅保留协议/算法特征，避免误报合法矿工与硬件工具。
MINER_FAMILIES = [
    {
        'name': '后台挖矿程序',
        # 精确 stem（去扩展名后完全相等才命中）
        'exact_stems': [
            'xmrig', 'minerd', 'cpuminer', 'cpuminer-opt', 'ethminer',
            'nheqminer', 'nbminer', 'lolminer', 'gminer', 'bfgminer',
            'cgminer', 'srbminer', 'teamredminer', 'phoenixminer',
            'nicehashminer', 'sgminer', 'ccminer', 'cudaminer',
            'zecminer64', 't-rex', 'xmr-stak', 'xmrig-notls',
            'xmrig-cuda', 'xmrig-amd', 'coinminer', 'silentcryptominer',
            'kworkerx', 'nanominer', 'castxmr', 'wolfminer', 'monerod', 'minerxmr'],
        'prefixes': [
            'xmrig-', 'cpuminer-', 'ethminer-', 'nbminer',
            'lolminer', 'phoenixminer', 'teamredminer'],
        # 仅保留高置信协议/算法子串；去掉过宽的 miner、cryptominer、monero、xmr-
        'contains': [
            'cryptonight', 'randomx', 'stratum+tcp'] }]

# 木马/盗号/远控/按键记录嫌疑：只打“嫌疑”标签，是否处置由用户确认。
# 已剔除会命中合法远程管理工具（AnyDesk/TeamViewer/RustDesk 等）与开发/破解工具的过宽词。
MALWARE_FAMILIES = [
    {
        'name': '木马/盗号嫌疑',
        'exact_stems': [
            'njrat', 'bladabindi', 'darkcomet', 'quasar', 'remcos',
            'dcrat', 'asyncrat', 'nanocore', 'adwind', 'jrat',
            'orcus', 'xtremerat', 'gh0st', 'poisonivy',
            'lumma', 'lummac2', 'redline', 'raccoon', 'vidar',
            'stealc', 'agenttesla', 'formbook', 'lokibot',
            'hawkeye', 'azorult', 'keylogger', 'kidlogger',
            'snakekeylogger', 'trojan', 'backdoor', 'spyware', 'sniffer'],
        'prefixes': [
            'redline', 'lumma', 'raccoon', 'vidar', 'stealc',
            'asyncrat', 'remcos'],
        # 只保留高置信子串；移除 crack/keygen/hacktool/inject/payload/hookdll/remoteaccess/remoteadmin/ratclient/裸 stealer
        'contains': [
            'infostealer', 'credentialstealer', 'passwordstealer',
            'ransomware', 'keylog', 'token grab', 'clipboard hijack'] }]
SECURITY_PATH_KEYWORDS = ('/huorong/', '/360/', '/qihoo/', '/kingsoft/', '/kxe/', '/avast/', '/avg/', '/kaspersky/', '/mcafee/')
IME_NAME_SUBSTR = ('sgtool', 'ime', 'ctfmon', 'sogou', 'baiduime')
IME_PATH_KEYWORDS = ('/sogouinput/', '/ime/', '/method/')
SUSPICIOUS_PATH_KEYWORDS = ('/temp/', '/appdata/roaming/', '/appdata/local/temp/', '/public/', '/downloads/', '/desktop/')
CATEGORY_BROWSER = '浏览器'
CATEGORY_CHAT = '聊天通讯'
CATEGORY_MEDIA = '音乐视频'
CATEGORY_OFFICE = '办公文档'
CATEGORY_DOWNLOAD = '下载/更新'
CATEGORY_CLOUD = '云盘同步'
CATEGORY_DRIVER = '驱动/硬件'
CATEGORY_ADWARE = '捆绑广告'
CATEGORY_MINER = '挖矿嫌疑'
CATEGORY_MALWARE = '木马/盗号嫌疑'
CATEGORY_DESKTOP = '桌面程序'
CATEGORY_BACKGROUND = '后台服务'
CATEGORY_UNKNOWN = '待核对'
CATEGORY_SECURITY = '安全防护'
CATEGORY_ANTICHEAT = '游戏反作弊'
CATEGORY_IME = '输入法'
CATEGORY_SYSTEM = '系统服务'
BROWSER_HINTS = ('msedge', 'chrome', 'firefox', 'opera', '360se', '360chrome', '2345explorer', 'qqbrowser', 'sogouexplorer', 'brave', 'vivaldi', 'maxthon', 'ucbrowser', 'edgewebview')
CHAT_HINTS = ('wechat', 'weixin', 'dingtalk', 'telegram', 'feishu', 'lark', 'skype', 'discord', 'wecom', 'wxwork', 'qq', 'tim')
MEDIA_HINTS = ('iqiyi', 'qqlive', 'qmusic', 'qqmusic', 'netease', 'cloudmusic', 'potplayer', 'mpv', 'kodi', 'bilibili', 'douyin', 'media.player', 'player', 'music', 'video', 'vlc', 'spotify', 'neteasecloud')
OFFICE_HINTS = ('winword', 'excel', 'powerpnt', 'onenote', 'acrobat', 'wps', 'wpp', 'obsidian', 'notepad', 'office', 'word', 'pdf', 'note')
DOWNLOAD_HINTS = ('thunder', 'xunlei', 'updater', 'setup', 'installer', 'update', 'downloader', 'mini thunder')
CLOUD_HINTS = ('onedrive', 'baidunetdisk', 'aliyundrive', 'quark', '115', 'dropbox', 'googledrive', 'nutstore', 'heicconverter')
DRIVER_HINTS = ('nvcontainer', 'nvsvc', 'amd', 'intel', 'realtek', 'audio', 'hid', 'keyboard', 'mouse', 'printer', 'gpu', 'display', 'me_service', 'renesas', 'synaptics')
HIGH_CPU_PERCENT = 50.0
TERMINATE_TIMEOUT_SEC = 3.0

def normalize_path(path):
    '''路径归一为小写、反斜杠转正斜杠，便于前缀/子串比较。'''
    if not path:
        return ''
    return os.path.normcase(os.path.normpath(path)).replace('\\', '/')


def self_process_markers():
    '''返回本工具自身的映像名 stem 集合（运行时动态排除，避免关掉自己）。'''
    markers = set()
    
    try:
        markers.add(os.path.splitext(os.path.basename(sys.executable))[0].lower())
        markers.add(os.path.splitext(os.path.basename(__file__))[0].lower())
    except Exception:
        pass

    return markers

