# Source Generated with Decompyle++
# File: drop_cards.pyc (Python 3.10)

'''drop_cards.py — 拖拽卡片：图标 + 文件名 + 路径 + 状态 + 移除按钮。

支持两套配色：浅色（默认）与深空（黑洞页），深空配色刻意压低亮度避免刺眼。
'''
import os
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFileIconProvider, QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout

_STATUS_TEXT = {
    'pending': ('待处理', '#5a6675'),
    'deleted': ('已删除', '#1f8a4c'),
    'protected': ('受保护', '#b45309'),
    'missing': ('已不存在', '#8a8f98'),
    'bad_type': ('类型不支持', '#b45309'),
    'partial': ('部分删除·待重启', '#b45309'),
    'processing': ('处理中…', '#2563eb') }

# 深空主题下把状态色提亮、降低饱和，黑底上才看得清又不扎眼
_STATUS_TEXT_DARK = {
    'pending': ('待处理', '#8496ab'),
    'deleted': ('已删除', '#4ade80'),
    'protected': ('受保护', '#e0b058'),
    'missing': ('已不存在', '#8b98ab'),
    'bad_type': ('类型不支持', '#e0b058'),
    'partial': ('部分删除·待重启', '#e0b058'),
    'processing': ('处理中…', '#6ea8ff') }

_CARD_QSS = (
    'QFrame#DropCard{background:#ffffff; border:1px solid #e3e8ef; border-radius:10px;}')
_CARD_QSS_DARK = (
    'QFrame#DropCard{background:rgba(16,22,32,235); border:1px solid #1e2a3a;'
    ' border-radius:10px;}'
    'QFrame#DropCard:hover{border-color:#2f4a68;}')


def human_size(num: float) -> str:
    '''字节数转人类可读（中文单位）。'''
    try:
        n = float(num)
    except (TypeError, ValueError):
        return ''
    if n <= 0:
        return ''
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            if unit == 'B':
                return f'{int(n)} B'
            return f'{n:.1f} {unit}'
        n /= 1024.0
    return ''


def dir_size(path: str, max_entries: int = 3000) -> int:
    '''快速估算文件/文件夹体积：限制遍历条目数，避免超大目录卡住界面。'''
    try:
        if os.path.isfile(path):
            return os.path.getsize(path)
        total = 0
        seen = 0
        for root, _dirs, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
                seen += 1
                if seen >= max_entries:
                    return total
        return total
    except OSError:
        return 0


def _ext_label(path):
    if os.path.isdir(path):
        return '文件夹'
    ext = os.path.splitext(path)[1].lower()
    return {
        '.lnk': '快捷方式',
        '.exe': '程序',
        '.bat': '批处理',
        '.cmd': '批处理',
        '.com': '程序',
        '.scr': '屏保',
        '.msi': '安装包' }.get(ext, '文件')


class DropCard(QFrame):
    removeRequested = Signal(str)

    def __init__(self, path, parent = None, dark = False):
        super().__init__(parent)
        self.path = path
        self.dark = dark
        self.size_bytes = 0
        self.setObjectName('DropCard')
        self.setStyleSheet(_CARD_QSS_DARK if dark else _CARD_QSS)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.setMinimumWidth(300)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(6)
        top = QHBoxLayout()
        icon_label = QLabel()
        provider = QFileIconProvider()
        icon = provider.icon(provider.IconType.File)
        icon_label.setPixmap(icon.pixmap(28, 28))
        icon_label.setFixedSize(30, 30)
        top.addWidget(icon_label)
        name = os.path.basename(path.rstrip('\\/')) or path
        self.name_label = QLabel(name)
        self.name_label.setStyleSheet(
            'font-weight:600; font-size:13px; color:#e6eefb;' if dark
            else 'font-weight:600; font-size:13px; color:#1f2a37;')
        self.name_label.setToolTip(path)
        top.addWidget(self.name_label, 1)
        btn_remove = QPushButton('×')
        btn_remove.setFixedSize(24, 24)
        btn_remove.setCursor(Qt.PointingHandCursor)
        btn_remove.setToolTip('从列表移除（不删除文件）')
        if dark:
            btn_remove.setStyleSheet(
                'QPushButton{border:none; color:#6f8199; font-size:18px; background:transparent;}'
                'QPushButton:hover{color:#ff7a90; background:#1a2432; border-radius:12px;}')
        else:
            btn_remove.setStyleSheet(
                'QPushButton{border:none; color:#98a2b3; font-size:18px;}'
                'QPushButton:hover{color:#e11d48; background:#f1f5f9; border-radius:12px;}')
        btn_remove.clicked.connect((lambda : self.removeRequested.emit(self.path)))
        top.addWidget(btn_remove)
        root.addLayout(top)
        self.path_label = QLabel(path)
        self.path_label.setStyleSheet(
            'color:#67788e; font-size:11px;' if dark else 'color:#8a94a6; font-size:11px;')
        self.path_label.setWordWrap(True)
        root.addWidget(self.path_label)
        bottom = QHBoxLayout()
        badge = QLabel(_ext_label(path))
        badge.setStyleSheet(
            'background:#16233a; color:#8fb8f0; padding:2px 8px; border-radius:10px; font-size:11px;'
            if dark else
            'background:#eef2ff; color:#4f46e5; padding:2px 8px;border-radius:10px; font-size:11px;')
        bottom.addWidget(badge)
        self.size_label = QLabel('')
        self.size_label.setStyleSheet(
            'color:#5f7086; font-size:11px;' if dark else 'color:#8a94a6; font-size:11px;')
        bottom.addWidget(self.size_label)
        bottom.addStretch(1)
        (text, color) = (_STATUS_TEXT_DARK if dark else _STATUS_TEXT)['pending']
        self.status_label = QLabel(text)
        self.status_label.setStyleSheet(f'''color:{color}; font-size:12px; font-weight:600;''')
        bottom.addWidget(self.status_label)
        root.addLayout(bottom)
        self.detail = QLabel('')
        self.detail.setStyleSheet(
            'color:#67788e; font-size:11px;' if dark else 'color:#8a94a6; font-size:11px;')
        self.detail.setWordWrap(True)
        self.detail.setVisible(False)
        root.addWidget(self.detail)

    def set_size(self, num_bytes: int):
        self.size_bytes = int(num_bytes or 0)
        self.size_label.setText(human_size(self.size_bytes))

    def set_status(self, status, detail = ''):
        table = _STATUS_TEXT_DARK if self.dark else _STATUS_TEXT
        (text, color) = table.get(status, (status, '#8496ab' if self.dark else '#5a6675'))
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f'''color:{color}; font-size:12px; font-weight:600;''')
        if detail:
            self.detail.setText(detail)
            self.detail.setVisible(True)
            return None
