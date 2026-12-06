# -*- coding: utf-8 -*-
"""settings_dialog.py — 设置：黑名单 / 白名单 / 守护开关。

名单支持直接把 exe、快捷方式（.lnk，自动解析目标）、文件夹拖进列表；
拖文件夹表示「这个目录下的程序都算」。
"""

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QDialog,
                               QFileDialog, QHBoxLayout, QLabel, QListWidget,
                               QListWidgetItem, QPushButton, QVBoxLayout)

from .. import guard


class _DropList(QListWidget):
    """接受拖拽的名单列表。"""

    def __init__(self, on_paths, parent=None):
        super(_DropList, self).__init__(parent)
        self._on_paths = on_paths
        self.setAcceptDrops(True)
        self.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.setMinimumHeight(190)
        self.setStyleSheet(
            'QListWidget{background:#fbfcfe; border:1px solid #d5dbe5;'
            'border-radius:8px; padding:4px;}'
            'QListWidget::item{padding:3px 4px;}')

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
        else:
            super(_DropList, self).dragEnterEvent(e)

    def dragMoveEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
        else:
            super(_DropList, self).dragMoveEvent(e)

    def dropEvent(self, e):
        if e.mimeData().hasUrls():
            paths = [u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()]
            if paths:
                self._on_paths(paths)
            e.acceptProposedAction()
        else:
            super(_DropList, self).dropEvent(e)


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super(SettingsDialog, self).__init__(parent)
        self.setWindowTitle('设置')
        self.setMinimumSize(720, 500)
        self.blacklist = list(guard.get_entries('blacklist'))
        self.whitelist = list(guard.get_entries('whitelist'))

        root = QVBoxLayout(self)
        root.setSpacing(10)

        tip = QLabel('黑名单：见到就结束，开着守护就持续盯着。白名单：永远不动它。\n'
                     '直接把程序、快捷方式或文件夹拖进下面的框里就行——拖文件夹表示这个目录下的程序都算。')
        tip.setWordWrap(True)
        tip.setStyleSheet('background:#f1f5fb; color:#33415c; padding:8px 10px; border-radius:8px;')
        root.addWidget(tip)

        cols = QHBoxLayout()
        cols.setSpacing(14)
        cols.addLayout(self._build_column('黑名单（要关停的）', 'blacklist'), 1)
        cols.addLayout(self._build_column('白名单（不动的）', 'whitelist'), 1)
        root.addLayout(cols, 1)

        btns = QHBoxLayout()
        b_file = QPushButton('添加程序…')
        b_dir = QPushButton('添加文件夹…')
        b_del = QPushButton('移除选中')
        b_file.clicked.connect(self._pick_files)
        b_dir.clicked.connect(self._pick_dir)
        b_del.clicked.connect(self._remove_selected)
        btns.addWidget(b_file)
        btns.addWidget(b_dir)
        btns.addWidget(b_del)
        btns.addStretch(1)
        root.addLayout(btns)

        self.chk_guard = QCheckBox('黑名单持续守护（后台每隔几秒检查一次，见到就关）')
        self.chk_guard.setChecked(guard.get_flag('auto_guard', True))
        self.chk_games = QCheckBox('保护游戏（游戏相关进程不参与一键关停）')
        self.chk_games.setChecked(guard.get_flag('protect_games', True))
        root.addWidget(self.chk_guard)
        root.addWidget(self.chk_games)

        foot = QHBoxLayout()
        foot.addStretch(1)
        b_cancel = QPushButton('取消')
        b_ok = QPushButton('保存')
        b_ok.setDefault(True)
        b_cancel.clicked.connect(self.reject)
        b_ok.clicked.connect(self._save)
        foot.addWidget(b_cancel)
        foot.addWidget(b_ok)
        root.addLayout(foot)

        self._refresh()

    # ------------------------------------------------------------ 构建

    def _build_column(self, title, key):
        col = QVBoxLayout()
        lab = QLabel(title)
        lab.setStyleSheet('font-weight:700; color:#1f2a37;')
        col.addWidget(lab)
        lst = _DropList(lambda paths, k=key: self._add_paths(k, paths))
        lst.setObjectName(key)
        lst.itemDoubleClicked.connect(lambda _it: self._remove_selected())
        col.addWidget(lst, 1)
        hint = QLabel('可直接拖入 .exe / 快捷方式 / 文件夹')
        hint.setStyleSheet('color:#7a8698; font-size:11px;')
        col.addWidget(hint)
        setattr(self, 'list_' + key, lst)
        return col

    def _entries(self, key):
        return self.blacklist if key == 'blacklist' else self.whitelist

    def _refresh(self):
        for key in ('blacklist', 'whitelist'):
            lst = getattr(self, 'list_' + key)
            lst.clear()
            for e in self._entries(key):
                item = QListWidgetItem(guard.entry_label(e))
                item.setData(Qt.UserRole, e)
                lst.addItem(item)

    # ------------------------------------------------------------ 操作

    def _add_paths(self, key, paths):
        target = self._entries(key)
        other = self.whitelist if key == 'blacklist' else self.blacklist
        added = 0
        blocked = []
        for p in paths[:40]:
            entry = guard.entry_from_path(p)
            if not entry:
                continue
            if key == 'blacklist':
                deny, why = guard.is_blocked_entry(entry)
                if deny:
                    blocked.append('%s（%s）' % (
                        os.path.basename(p.rstrip('\\')) or p, why))
                    continue
            if entry in target:
                continue
            target.append(entry)
            if entry in other:
                other.remove(entry)
            added += 1
        self._refresh()
        if added:
            getattr(self, 'list_' + key).scrollToBottom()
        if blocked:
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.information(
                self, '这些不能加入黑名单',
                '下面这些属于系统程序、安全软件或运行环境，按规则不允许关停，已跳过：\n\n'
                + '\n'.join(blocked[:10])
                + ('\n…' if len(blocked) > 10 else ''))

    def _pick_files(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, '选择程序', '', '程序 (*.exe *.lnk);;所有文件 (*.*)')
        if files:
            key = 'blacklist' if self.list_blacklist.hasFocus() else 'whitelist'
            self._add_paths(key, files)

    def _pick_dir(self):
        d = QFileDialog.getExistingDirectory(self, '选择文件夹')
        if d:
            key = 'blacklist' if self.list_blacklist.hasFocus() else 'whitelist'
            self._add_paths(key, [d])

    def _remove_selected(self):
        for key in ('blacklist', 'whitelist'):
            lst = getattr(self, 'list_' + key)
            if not lst.hasFocus() and not lst.selectedItems():
                continue
            rows = sorted({lst.row(i) for i in lst.selectedItems()}, reverse=True)
            target = self._entries(key)
            for r in rows:
                if 0 <= r < len(target):
                    target.pop(r)
        self._refresh()

    def _save(self):
        guard.set_entries('blacklist', self.blacklist)
        guard.set_entries('whitelist', self.whitelist)
        guard.set_flag('auto_guard', self.chk_guard.isChecked())
        guard.set_flag('protect_games', self.chk_games.isChecked())
        self.accept()
