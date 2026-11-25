# -*- coding: utf-8 -*-
"""watchlist_dialog.py — 防护巡检白/黑名单管理对话框。

白名单：信任过的程序/文件，巡检不再标红/黄打扰；
黑名单：内置捆绑家族（可逐项停用）+ 用户自定义名称/路径词项，命中强制标红。
所有改动即时写入 防护名单.json。
"""

import os

from PySide6.QtWidgets import (
    QCheckBox, QDialog, QGroupBox, QHBoxLayout, QInputDialog, QHeaderView, QLabel,
    QListWidget, QListWidgetItem, QMessageBox, QPushButton, QScrollArea,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from .. import watchlist


class WatchlistDialog(QDialog):
    """白/黑名单编辑对话框。

    findings: 当前巡检结论列表，用于「从选中项加入白名单」。
    """

    def __init__(self, findings=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("防护名单管理")
        self.resize(720, 560)
        self.data = watchlist.load()
        self.findings = findings or []

        root = QVBoxLayout(self)
        root.setSpacing(10)

        tip = QLabel(
            "白名单里的程序/文件，巡检时不再标红、标黄打扰（仍留在列表里作绿色参考）；"
            "黑名单命中的项会强制标红、重点盯防。名单只改提示等级，不会自动结束进程或删文件。"
        )
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "background-color:#eef4ff; color:#2f4a7a; padding:9px 12px; border-radius:8px;"
        )
        root.addWidget(tip)

        root.addWidget(self._build_whitelist_box())
        root.addWidget(self._build_blacklist_box(), 1)

        bar = QHBoxLayout()
        btn_reset_builtin = QPushButton("恢复全部内置黑名单")
        btn_reset_builtin.clicked.connect(self._reset_builtin)
        btn_close = QPushButton("关闭")
        btn_close.setObjectName("primary")
        btn_close.clicked.connect(self.accept)
        bar.addWidget(btn_reset_builtin)
        bar.addStretch(1)
        bar.addWidget(btn_close)
        root.addLayout(bar)

        self._reload_whitelist_table()
        self._reload_blacklist_lists()

    # ------------------------------------------------------------- 白名单
    def _build_whitelist_box(self):
        box = QGroupBox("白名单（信任，不再提醒）")
        lay = QVBoxLayout(box)

        self.wl_table = QTableWidget(0, 4)
        self.wl_table.setHorizontalHeaderLabels(["名称", "路径", "MD5", "添加时间"])
        self.wl_table.verticalHeader().setVisible(False)
        self.wl_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.wl_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.wl_table.setShowGrid(False)
        hdr = self.wl_table.horizontalHeader()
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        for c in (0, 2, 3):
            hdr.setSectionResizeMode(c, QHeaderView.ResizeToContents)
        lay.addWidget(self.wl_table)

        btn_bar = QHBoxLayout()
        self.wl_add_selected = QPushButton("从巡检选中项加入")
        self.wl_add_selected.clicked.connect(self._add_selected_findings)
        self.wl_add_manual = QPushButton("手动添加…")
        self.wl_add_manual.clicked.connect(self._add_manual)
        self.wl_remove = QPushButton("删除选中")
        self.wl_remove.setObjectName("danger")
        self.wl_remove.clicked.connect(self._remove_whitelist)
        btn_bar.addWidget(self.wl_add_selected)
        btn_bar.addWidget(self.wl_add_manual)
        btn_bar.addWidget(self.wl_remove)
        btn_bar.addStretch(1)
        lay.addLayout(btn_bar)
        return box

    def _reload_whitelist_table(self):
        self.wl_table.setRowCount(0)
        for item in self.data["whitelist"]:
            row = self.wl_table.rowCount()
            self.wl_table.insertRow(row)
            self.wl_table.setItem(row, 0, QTableWidgetItem(item.get("name", "")))
            self.wl_table.setItem(row, 1, QTableWidgetItem(item.get("path", "")))
            self.wl_table.setItem(row, 2, QTableWidgetItem(item.get("md5", "")))
            self.wl_table.setItem(row, 3, QTableWidgetItem(item.get("added", "")))

    def _add_selected_findings(self):
        rows = {idx.row() for idx in self.wl_table.selectedIndexes()}
        # 优先用界面选中的巡检项；没选就把当前巡检列表里的项交出来由用户挑。
        candidates = self.findings
        if not candidates:
            QMessageBox.information(self, "提示", "当前还没有巡检记录，先去巡检页查一遍。")
            return
        labels = [f"{f.get('name') or os.path.basename(f.get('path') or '')}"
                  for f in candidates]
        choice, ok = QInputDialog.getItem(
            self, "加入白名单", "选择要信任的程序/文件：", labels, 0, False,
        )
        if not ok:
            return
        idx = labels.index(choice)
        f = candidates[idx]
        md5 = ""
        if f.get("kind") in watchlist._MD5_KINDS:
            md5 = watchlist.md5_of_file(f.get("path") or "") or ""
        if watchlist.add_whitelist(self.data, name=f.get("name", ""),
                                   path=f.get("path", ""), md5=md5):
            watchlist.save(self.data)
            self._reload_whitelist_table()
        else:
            QMessageBox.information(self, "提示", "这项已经在白名单里了。")

    def _add_manual(self):
        name, ok = QInputDialog.getText(self, "手动添加白名单", "名称（映像名/文件名，可留空）：")
        if not ok:
            return
        path, ok = QInputDialog.getText(self, "手动添加白名单", "路径（可留空）：")
        if not ok:
            return
        if watchlist.add_whitelist(self.data, name=name, path=path):
            watchlist.save(self.data)
            self._reload_whitelist_table()
        else:
            QMessageBox.information(self, "提示", "名称和路径不能都为空，或这项已存在。")

    def _remove_whitelist(self):
        rows = sorted({idx.row() for idx in self.wl_table.selectedIndexes()}, reverse=True)
        if not rows:
            QMessageBox.information(self, "提示", "先在上面选中要删除的白名单项。")
            return
        for r in rows:
            watchlist.remove_whitelist(self.data, r)
        watchlist.save(self.data)
        self._reload_whitelist_table()

    # ------------------------------------------------------------- 黑名单
    def _build_blacklist_box(self):
        box = QGroupBox("黑名单（命中强制标红，重点盯防）")
        lay = QVBoxLayout(box)

        # 内置默认项：勾选启用。
        builtin_title = QLabel("内置默认捆绑家族（取消勾选即停用，可删可留）：")
        lay.addWidget(builtin_title)
        self.builtin_checks = {}
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        inner_lay = QVBoxLayout(inner)
        inner_lay.setSpacing(6)
        for bid, label, enabled, terms in watchlist.builtin_entries(self.data):
            cb = QCheckBox(f"{label}（{', '.join(terms)}）")
            cb.setChecked(enabled)
            cb.toggled.connect(lambda checked, b=bid: self._toggle_builtin(b, checked))
            self.builtin_checks[bid] = cb
            inner_lay.addWidget(cb)
        scroll.setWidget(inner)
        scroll.setMaximumHeight(150)
        lay.addWidget(scroll)

        # 自定义名称 / 路径词项，左右两栏。
        cols = QHBoxLayout()
        self.name_list = self._make_term_list("名称词项（映像名/文件名子串）", "name")
        self.path_list = self._make_term_list("路径词项（路径子串）", "path")
        cols.addWidget(self.name_list["box"])
        cols.addWidget(self.path_list["box"])
        lay.addLayout(cols)
        return box

    def _make_term_list(self, title, kind):
        box = QGroupBox(title)
        lay = QVBoxLayout(box)
        lst = QListWidget()
        lay.addWidget(lst)
        bar = QHBoxLayout()
        btn_add = QPushButton("添加")
        btn_add.clicked.connect(lambda: self._add_term(kind))
        btn_del = QPushButton("删除选中")
        btn_del.setObjectName("danger")
        btn_del.clicked.connect(lambda: self._remove_term(kind))
        bar.addWidget(btn_add)
        bar.addWidget(btn_del)
        lay.addLayout(bar)
        return {"box": box, "list": lst, "kind": kind}

    def _reload_blacklist_lists(self):
        self._fill_list(self.name_list, self.data["blacklist"]["name"])
        self._fill_list(self.path_list, self.data["blacklist"]["path"])

    @staticmethod
    def _fill_list(holder, terms):
        holder["list"].clear()
        for t in terms:
            QListWidgetItem(t, holder["list"])

    def _toggle_builtin(self, bid, enabled):
        watchlist.set_builtin_enabled(self.data, bid, enabled)
        watchlist.save(self.data)

    def _add_term(self, kind):
        holder = self.name_list if kind == "name" else self.path_list
        text, ok = QInputDialog.getText(self, "添加黑名单词项", "输入名称或路径子串：")
        if not ok:
            return
        if watchlist.add_blacklist_term(self.data, kind, text):
            watchlist.save(self.data)
            self._reload_blacklist_lists()
        else:
            QMessageBox.information(self, "提示", "词项为空或已存在。")

    def _remove_term(self, kind):
        holder = self.name_list if kind == "name" else self.path_list
        row = holder["list"].currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "先选中要删除的词项。")
            return
        watchlist.remove_blacklist_term(self.data, kind, row)
        watchlist.save(self.data)
        self._reload_blacklist_lists()

    def _reset_builtin(self):
        ans = QMessageBox.question(
            self, "恢复内置黑名单", "恢复全部内置捆绑家族为启用状态？（不影响自定义词项）",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return
        self.data["builtin_disabled"] = []
        watchlist.save(self.data)
        for bid, cb in self.builtin_checks.items():
            cb.setChecked(True)
