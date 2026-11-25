# -*- coding: utf-8 -*-
"""drop_cards.py — 拖拽卡片：图标 + 文件名 + 路径 + 状态 + 移除按钮。"""

import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFileIconProvider, QFrame, QHBoxLayout, QLabel, QPushButton,
    QSizePolicy, QVBoxLayout,
)

_STATUS_TEXT = {
    "pending": ("待处理", "#5a6675"),
    "deleted": ("已删除", "#1f8a4c"),
    "protected": ("受保护", "#b45309"),
    "missing": ("已不存在", "#8a8f98"),
    "bad_type": ("类型不支持", "#b45309"),
    "delete_failed": ("删除失败", "#b91c1c"),
    "partial": ("部分删除·待重启", "#b45309"),
    "processing": ("处理中…", "#2563eb"),
}


def _ext_label(path):
    if os.path.isdir(path):
        return "文件夹"
    ext = os.path.splitext(path)[1].lower()
    return {
        ".lnk": "快捷方式", ".exe": "程序", ".bat": "批处理",
        ".cmd": "批处理", ".com": "程序", ".scr": "屏保", ".msi": "安装包",
    }.get(ext, "文件")


class DropCard(QFrame):
    removeRequested = Signal(str)

    def __init__(self, path, parent=None):
        super().__init__(parent)
        self.path = path
        self.setObjectName("DropCard")
        self.setStyleSheet(
            "QFrame#DropCard{background:#ffffff; border:1px solid #e3e8ef; border-radius:10px;}"
        )
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.setMinimumWidth(300)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(6)

        # 图标 + 名称 + 移除
        top = QHBoxLayout()
        icon_label = QLabel()
        provider = QFileIconProvider()
        icon = provider.icon(provider.IconType.File)
        icon_label.setPixmap(icon.pixmap(28, 28))
        icon_label.setFixedSize(30, 30)
        top.addWidget(icon_label)

        name = os.path.basename(path)
        self.name_label = QLabel(name)
        self.name_label.setStyleSheet("font-weight:600; font-size:13px; color:#1f2a37;")
        self.name_label.setToolTip(path)
        top.addWidget(self.name_label, 1)

        btn_remove = QPushButton("×")
        btn_remove.setFixedSize(24, 24)
        btn_remove.setCursor(Qt.PointingHandCursor)
        btn_remove.setToolTip("从列表移除（不删除文件）")
        btn_remove.setStyleSheet(
            "QPushButton{border:none; color:#98a2b3; font-size:18px;}"
            "QPushButton:hover{color:#e11d48; background:#f1f5f9; border-radius:12px;}"
        )
        btn_remove.clicked.connect(lambda: self.removeRequested.emit(self.path))
        top.addWidget(btn_remove)
        root.addLayout(top)

        self.path_label = QLabel(path)
        self.path_label.setStyleSheet("color:#8a94a6; font-size:11px;")
        self.path_label.setWordWrap(True)
        root.addWidget(self.path_label)

        # 类型徽标 + 状态
        bottom = QHBoxLayout()
        badge = QLabel(_ext_label(path))
        badge.setStyleSheet(
            "background:#eef2ff; color:#4f46e5; padding:2px 8px;"
            "border-radius:10px; font-size:11px;"
        )
        bottom.addWidget(badge)
        bottom.addStretch(1)
        text, color = _STATUS_TEXT["pending"]
        self.status_label = QLabel(text)
        self.status_label.setStyleSheet(f"color:{color}; font-size:12px; font-weight:600;")
        bottom.addWidget(self.status_label)
        root.addLayout(bottom)

        self.detail = QLabel("")
        self.detail.setStyleSheet("color:#8a94a6; font-size:11px;")
        self.detail.setWordWrap(True)
        self.detail.setVisible(False)
        root.addWidget(self.detail)

    def set_status(self, status, detail=""):
        text, color = _STATUS_TEXT.get(status, (status, "#5a6675"))
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color:{color}; font-size:12px; font-weight:600;")
        if detail:
            self.detail.setText(detail)
            self.detail.setVisible(True)
