# -*- coding: utf-8 -*-
"""Qt GUI for Windows startup auditor."""

from __future__ import annotations

import csv
import os
import sys
import threading
import traceback
from datetime import datetime
from typing import Any

from PyQt6.QtCore import QObject, QPoint, QRect, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QBrush
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QToolBar,
    QVBoxLayout,
    QWidget,
    QWidgetAction,
)

try:
    from .startup_auditor_gui import (
        fetch_scheduled_task_items,
        fetch_startup_items_fast,
        fetch_startup_items_quick,
        run_startup_action,
        stop_service_action,
    )
except ImportError:
    from startup_auditor_gui import (
        fetch_scheduled_task_items,
        fetch_startup_items_fast,
        fetch_startup_items_quick,
        run_startup_action,
        stop_service_action,
    )


APP_TITLE = "Windows 开机启动审计"

COLUMNS: tuple[tuple[str, str, int], ...] = (
    ("Kind", "类型", 95),
    ("Name", "名称", 250),
    ("Owner", "服务于/所属程序", 220),
    ("Risk", "风险", 70),
    ("StartupStatus", "启用状态", 95),
    ("State", "运行/任务状态", 110),
    ("Purpose", "用途", 300),
    ("Impact", "禁用影响", 460),
    ("Command", "命令/路径", 620),
)

CSV_FIELDS = (
    "Kind",
    "Name",
    "Owner",
    "Purpose",
    "Impact",
    "Recommendation",
    "Risk",
    "StartupStatus",
    "State",
    "ApprovalSource",
    "Source",
    "Location",
    "Trigger",
    "User",
    "ServiceName",
    "StartMode",
    "ExePath",
    "Command",
)


class HeaderView(QHeaderView):
    filter_requested = pyqtSignal(int, QPoint)
    sort_requested = pyqtSignal(int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(Qt.Orientation.Horizontal, parent)
        self.filtered_sections: set[int] = set()
        self.setSectionsClickable(True)
        self.setHighlightSections(False)
        self.setStretchLastSection(False)

    def set_filtered_sections(self, sections: set[int]) -> None:
        self.filtered_sections = sections
        self.viewport().update()

    def paintSection(self, painter: Any, rect: QRect, logicalIndex: int) -> None:
        super().paintSection(painter, rect, logicalIndex)
        if not rect.isValid():
            return
        marker = "●" if logicalIndex in self.filtered_sections else "▼"
        painter.save()
        painter.setPen(QColor("#0f62fe" if logicalIndex in self.filtered_sections else "#555555"))
        marker_rect = QRect(rect.right() - 26, rect.top(), 22, rect.height())
        painter.drawText(marker_rect, int(Qt.AlignmentFlag.AlignCenter), marker)
        painter.restore()

    def mousePressEvent(self, event: Any) -> None:
        logical_index = self.logicalIndexAt(event.position().toPoint())
        if logical_index < 0:
            super().mousePressEvent(event)
            return

        section_x = self.sectionViewportPosition(logical_index)
        section_width = self.sectionSize(logical_index)
        click_x = event.position().toPoint().x()
        if click_x >= section_x + max(section_width - 30, 0):
            global_pos = self.mapToGlobal(QPoint(section_x, self.height()))
            self.filter_requested.emit(logical_index, global_pos)
        else:
            self.sort_requested.emit(logical_index)
        event.accept()


class WorkerBridge(QObject):
    quick_scan_done = pyqtSignal(list, list, str)
    fast_scan_done = pyqtSignal(list, list, str)
    task_scan_done = pyqtSignal(list, list, str)
    scan_failed = pyqtSignal(str, str)
    action_done = pyqtSignal(str, list, list)


class StartupAuditorWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.resize(1400, 820)

        self.items: list[dict[str, Any]] = []
        self.filtered_items: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.fast_scan_errors: list[str] = []
        self.column_filters: dict[str, set[str]] = {}
        self.sort_column = "Kind"
        self.sort_reverse = False

        self.bridge = WorkerBridge()
        self.bridge.quick_scan_done.connect(self.on_quick_scan_done)
        self.bridge.fast_scan_done.connect(self.on_fast_scan_done)
        self.bridge.task_scan_done.connect(self.on_task_scan_done)
        self.bridge.scan_failed.connect(self.on_scan_failed)
        self.bridge.action_done.connect(self.on_action_done)

        self.search_box = QLineEdit()
        self.summary_label = QLabel("尚未扫描")
        self.status_label = QLabel("准备就绪")
        self.refresh_button = QPushButton("刷新扫描")
        self.export_button = QPushButton("导出 CSV")
        self.clear_filter_button = QPushButton("清除筛选")

        self.table = QTableWidget(0, len(COLUMNS))
        self.detail_text = QTextEdit()

        self.setup_ui()
        self.refresh()

    def setup_ui(self) -> None:
        toolbar = QToolBar()
        toolbar.setMovable(False)
        self.addToolBar(toolbar)

        self.refresh_button.clicked.connect(self.refresh)
        self.export_button.clicked.connect(self.export_csv)
        self.clear_filter_button.clicked.connect(self.reset_filters)

        toolbar.addWidget(self.refresh_button)
        toolbar.addWidget(self.export_button)
        toolbar.addWidget(self.clear_filter_button)
        toolbar.addSeparator()
        toolbar.addWidget(QLabel("搜索 "))
        self.search_box.setPlaceholderText("名称、路径、归属、用途...")
        self.search_box.textChanged.connect(self.apply_filters)
        toolbar.addWidget(self.search_box)

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(6)

        hint_row = QHBoxLayout()
        hint_row.addWidget(self.summary_label, 1)
        hint = QLabel("启用状态是下次启动策略；Running/Stopped 是当前状态。右键服务可停止当前运行。")
        hint.setStyleSheet("color: #666;")
        hint_row.addWidget(hint)
        layout.addLayout(hint_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail_text)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

        self.status_label.setStyleSheet("color: #444;")
        layout.addWidget(self.status_label)
        self.setCentralWidget(central)

        header = HeaderView(self.table)
        header.filter_requested.connect(self.open_filter_menu)
        header.sort_requested.connect(self.sort_by_section)
        self.table.setHorizontalHeader(header)
        self.table.setHorizontalHeaderLabels(self.header_labels())
        for index, (_field, _label, width) in enumerate(COLUMNS):
            self.table.setColumnWidth(index, width)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)

        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self.show_selected_detail)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_context_menu)

        self.detail_text.setReadOnly(True)
        self.detail_text.setMinimumHeight(150)

    def header_labels(self) -> list[str]:
        return [label for _field, label, _width in COLUMNS]

    def refresh_headers(self) -> None:
        self.table.setHorizontalHeaderLabels(self.header_labels())
        header = self.table.horizontalHeader()
        if isinstance(header, HeaderView):
            filtered_sections = {
                index for index, (field, _label, _width) in enumerate(COLUMNS) if field in self.column_filters
            }
            header.set_filtered_sections(filtered_sections)

    def set_busy(self, busy: bool, message: str) -> None:
        self.refresh_button.setDisabled(busy)
        self.export_button.setDisabled(busy)
        self.clear_filter_button.setDisabled(busy)
        self.status_label.setText(message)

    def refresh(self) -> None:
        self.set_busy(True, "正在扫描启动项、计划任务和服务...")
        self.summary_label.setText("扫描中...")

        def worker() -> None:
            try:
                quick_items, quick_errors, quick_generated_at = fetch_startup_items_quick()
                self.bridge.quick_scan_done.emit(quick_items, quick_errors, quick_generated_at)
            except Exception:
                pass

            try:
                fast_items, fast_errors, fast_generated_at = fetch_startup_items_fast()
                self.bridge.fast_scan_done.emit(fast_items, fast_errors, fast_generated_at)
            except Exception as exc:
                self.bridge.scan_failed.emit(str(exc), traceback.format_exc())
                return

            try:
                task_items, task_errors, task_generated_at = fetch_scheduled_task_items()
            except Exception as exc:
                task_items = []
                task_errors = [f"ScheduledTask: {exc}"]
                task_generated_at = datetime.now().isoformat(timespec="seconds")
            self.bridge.task_scan_done.emit(task_items, task_errors, task_generated_at)

        threading.Thread(target=worker, daemon=True).start()

    def on_quick_scan_done(self, items: list, errors: list, generated_at: str) -> None:
        if not items:
            return
        self.items = [dict(item) for item in items]
        self.fast_scan_errors = [str(error) for error in errors]
        self.errors = list(self.fast_scan_errors)
        self.prune_filters()
        self.apply_filters()
        warning = f"；查询警告 {len(errors)} 条" if errors else ""
        self.status_label.setText(f"快速预览完成：{generated_at}{warning}；正在读取准确状态...")

    def on_fast_scan_done(self, items: list, errors: list, generated_at: str) -> None:
        self.items = [dict(item) for item in items]
        self.fast_scan_errors = [str(error) for error in errors]
        self.errors = list(self.fast_scan_errors)
        self.prune_filters()
        self.apply_filters()
        warning = f"；查询警告 {len(errors)} 条" if errors else ""
        self.status_label.setText(f"快速扫描完成：{generated_at}{warning}；正在补充计划任务...")

    def on_task_scan_done(self, items: list, errors: list, generated_at: str) -> None:
        non_task_items = [item for item in self.items if str(item.get("Kind") or "") != "计划任务"]
        self.items = [*non_task_items, *[dict(item) for item in items]]
        self.errors = [*self.fast_scan_errors, *[str(error) for error in errors]]
        self.prune_filters()
        self.apply_filters()
        warning = f"；查询警告 {len(self.errors)} 条" if self.errors else ""
        self.set_busy(False, f"完整扫描完成：{generated_at}{warning}")

    def on_scan_failed(self, message: str, details: str) -> None:
        self.set_busy(False, f"扫描失败：{message}")
        QMessageBox.critical(self, "扫描失败", f"{message}\n\n{details}")

    def prune_filters(self) -> None:
        for field in list(self.column_filters):
            values = {self.cell_value(item, field) for item in self.items}
            self.column_filters[field].intersection_update(values)
            if self.column_filters[field] == values:
                self.column_filters.pop(field, None)
        self.refresh_headers()

    def cell_value(self, item: dict[str, Any], field: str) -> str:
        return str(item.get(field) or "")

    def item_matches_filters(self, item: dict[str, Any], skip_field: str | None = None) -> bool:
        for field, selected_values in self.column_filters.items():
            if field == skip_field:
                continue
            if self.cell_value(item, field) not in selected_values:
                return False
        return True

    def values_for_filter(self, field: str) -> list[str]:
        values = {
            self.cell_value(item, field)
            for item in self.items
            if self.item_matches_filters(item, skip_field=field)
        }
        return sorted(values, key=lambda value: (value == "", value.lower()))

    def apply_filters(self) -> None:
        query = self.search_box.text().strip().lower()

        def visible(item: dict[str, Any]) -> bool:
            if not self.item_matches_filters(item):
                return False
            if not query:
                return True
            text = " ".join(
                str(item.get(field) or "")
                for field in (
                    "Name",
                    "Owner",
                    "Purpose",
                    "Impact",
                    "Command",
                    "Location",
                    "ServiceName",
                )
            ).lower()
            return query in text

        self.filtered_items = [item for item in self.items if visible(item)]
        self.filtered_items.sort(
            key=lambda item: self.cell_value(item, self.sort_column).lower(),
            reverse=self.sort_reverse,
        )
        self.populate_table()
        self.update_summary()

    def populate_table(self) -> None:
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(self.filtered_items))
        for row, item in enumerate(self.filtered_items):
            for column, (field, _label, _width) in enumerate(COLUMNS):
                table_item = QTableWidgetItem(self.cell_value(item, field))
                table_item.setData(Qt.ItemDataRole.UserRole, row)
                if field == "Risk":
                    self.apply_risk_color(table_item, self.cell_value(item, field))
                self.table.setItem(row, column, table_item)
        self.table.setUpdatesEnabled(True)
        self.detail_text.setPlainText("选择上方一项查看详细归属、用途和禁用影响。")

    def apply_risk_color(self, table_item: QTableWidgetItem, risk: str) -> None:
        if risk == "高":
            table_item.setForeground(QBrush(QColor("#a40000")))
        elif risk == "中":
            table_item.setForeground(QBrush(QColor("#8a5a00")))
        elif risk == "低":
            table_item.setForeground(QBrush(QColor("#176d32")))
        elif risk == "需核实":
            table_item.setForeground(QBrush(QColor("#7a3db8")))

    def update_summary(self) -> None:
        kind_counts: dict[str, int] = {}
        risk_counts: dict[str, int] = {}
        for item in self.items:
            kind = self.cell_value(item, "Kind") or "未知"
            risk = self.cell_value(item, "Risk") or "未知"
            kind_counts[kind] = kind_counts.get(kind, 0) + 1
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
        self.summary_label.setText(
            f"共 {len(self.items)} 项，当前显示 {len(self.filtered_items)} 项"
            f" | 登录启动项 {kind_counts.get('登录启动项', 0)}"
            f" | 计划任务 {kind_counts.get('计划任务', 0)}"
            f" | 服务 {kind_counts.get('服务', 0)}"
            f" | 高风险 {risk_counts.get('高', 0)}"
            f" | 需核实 {risk_counts.get('需核实', 0)}"
        )

    def sort_by_section(self, section: int) -> None:
        field = COLUMNS[section][0]
        if self.sort_column == field:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = field
            self.sort_reverse = False
        self.apply_filters()

    def open_filter_menu(self, section: int, global_pos: QPoint) -> None:
        field, label, _width = COLUMNS[section]
        values = self.values_for_filter(field)
        if not values:
            QMessageBox.information(self, "筛选", "当前没有可筛选的值。")
            return

        selected = self.column_filters.get(field)
        menu = QMenu(self)
        menu.setSeparatorsCollapsible(False)

        container = QFrame(menu)
        container.setFrameShape(QFrame.Shape.NoFrame)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(6)

        title = QLabel(f"{label} 筛选")
        title.setStyleSheet("font-weight: 600;")
        layout.addWidget(title)

        value_search = QLineEdit()
        value_search.setPlaceholderText("搜索筛选值")
        layout.addWidget(value_search)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setMinimumWidth(340)
        scroll.setMaximumHeight(280)
        option_panel = QWidget()
        option_layout = QVBoxLayout(option_panel)
        option_layout.setContentsMargins(0, 0, 0, 0)
        option_layout.setSpacing(2)

        checks: dict[str, QCheckBox] = {}
        for value in values:
            checkbox = QCheckBox(value if value else "(空)")
            checkbox.setChecked(value in selected if selected is not None else True)
            checks[value] = checkbox
            option_layout.addWidget(checkbox)
        option_layout.addStretch(1)
        scroll.setWidget(option_panel)
        layout.addWidget(scroll)

        button_row = QHBoxLayout()
        all_button = QPushButton("全选")
        none_button = QPushButton("清空")
        clear_button = QPushButton("清除此列")
        apply_button = QPushButton("应用")
        button_row.addWidget(all_button)
        button_row.addWidget(none_button)
        button_row.addWidget(clear_button)
        button_row.addStretch(1)
        button_row.addWidget(apply_button)
        layout.addLayout(button_row)

        def filter_values(text: str) -> None:
            needle = text.strip().lower()
            for value, checkbox in checks.items():
                checkbox.setVisible(needle in value.lower())

        def set_all(checked: bool) -> None:
            for checkbox in checks.values():
                if checkbox.isVisible():
                    checkbox.setChecked(checked)

        def apply_filter() -> None:
            chosen = {value for value, checkbox in checks.items() if checkbox.isChecked()}
            if chosen == set(values):
                self.column_filters.pop(field, None)
            else:
                self.column_filters[field] = chosen
            self.refresh_headers()
            self.apply_filters()
            menu.close()

        def clear_filter() -> None:
            self.column_filters.pop(field, None)
            self.refresh_headers()
            self.apply_filters()
            menu.close()

        value_search.textChanged.connect(filter_values)
        all_button.clicked.connect(lambda: set_all(True))
        none_button.clicked.connect(lambda: set_all(False))
        clear_button.clicked.connect(clear_filter)
        apply_button.clicked.connect(apply_filter)

        action = QWidgetAction(menu)
        action.setDefaultWidget(container)
        menu.addAction(action)
        menu.exec(global_pos)

    def reset_filters(self) -> None:
        self.column_filters.clear()
        self.search_box.clear()
        self.refresh_headers()
        self.apply_filters()

    def selected_items(self) -> list[dict[str, Any]]:
        rows = sorted({index.row() for index in self.table.selectedIndexes()})
        return [self.filtered_items[row] for row in rows if 0 <= row < len(self.filtered_items)]

    def first_selected_item(self) -> dict[str, Any] | None:
        selected = self.selected_items()
        return selected[0] if selected else None

    def show_selected_detail(self) -> None:
        item = self.first_selected_item()
        if not item:
            self.detail_text.setPlainText("选择上方一项查看详细归属、用途和禁用影响。")
            return

        lines = [
            f"名称：{item.get('Name', '')}",
            f"类型：{item.get('Kind', '')}",
            f"所属程序：{item.get('Owner', '')}",
            f"用途：{item.get('Purpose', '')}",
            f"禁用影响：{item.get('Impact', '')}",
            f"建议：{item.get('Recommendation', '')}",
            f"风险：{item.get('Risk', '')}",
            f"启用状态：{item.get('StartupStatus', '')}",
            f"运行/任务状态：{item.get('State', '')}",
            f"启动来源：{item.get('Source', '')}",
            f"任务管理器状态来源：{item.get('ApprovalSource', '')}",
            f"位置：{item.get('Location', '')}",
            f"触发：{item.get('Trigger', '')}",
            f"运行账号：{item.get('User', '')}",
            f"服务名：{item.get('ServiceName', '')}",
            f"可执行文件：{item.get('ExePath', '')}",
            "",
            "命令/路径：",
            str(item.get("Command") or ""),
        ]
        if self.errors:
            lines.extend(["", "查询警告：", *self.errors])
        self.detail_text.setPlainText("\n".join(lines))

    def show_context_menu(self, pos: QPoint) -> None:
        item = self.table.itemAt(pos)
        if item is not None and item.row() not in {index.row() for index in self.table.selectedIndexes()}:
            self.table.selectRow(item.row())

        selected_count = len(self.selected_items())
        if selected_count == 0:
            return

        menu = QMenu(self)
        enable_action = QAction(f"启用选中 ({selected_count})", self)
        disable_action = QAction(f"禁用选中 ({selected_count})", self)
        copy_action = QAction("复制详情", self)
        enable_action.triggered.connect(lambda: self.perform_action(True))
        disable_action.triggered.connect(lambda: self.perform_action(False))
        copy_action.triggered.connect(self.copy_selected)
        menu.addAction(enable_action)
        menu.addAction(disable_action)
        service_items = [
            selected_item
            for selected_item in self.selected_items()
            if str(selected_item.get("Kind") or "") == "服务"
            and str(selected_item.get("State") or "").lower() == "running"
        ]
        if service_items:
            stop_action = QAction(f"停止运行中的服务 ({len(service_items)})", self)
            stop_action.triggered.connect(self.stop_selected_services)
            menu.addAction(stop_action)
        menu.addSeparator()
        menu.addAction(copy_action)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def perform_action(self, enable: bool) -> None:
        items = self.selected_items()
        if not items:
            QMessageBox.information(self, "启用/禁用", "请先选择一个或多个项目。")
            return

        action_text = "启用" if enable else "禁用"
        names = "\n".join(f"- {item.get('Name', '')} [{item.get('Kind', '')}]" for item in items[:8])
        if len(items) > 8:
            names += f"\n... 另有 {len(items) - 8} 项"

        service_note = "\n\n服务项只会修改启动类型；如果服务当前正在运行，本工具不会停止它。"
        if (
            QMessageBox.question(
                self,
                f"确认{action_text}",
                f"确定要{action_text}以下 {len(items)} 项吗？\n\n{names}{service_note}",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return

        risky = [
            item
            for item in items
            if str(item.get("Risk") or "") == "高" or str(item.get("Owner") or "") == "Windows 系统组件"
        ]
        if risky:
            result = QMessageBox.question(
                self,
                "高风险确认",
                f"选中项里有 {len(risky)} 个高风险或 Windows 系统组件。\n\n"
                f"修改这类项目可能影响系统启动、网络、输入法、安全、音频或设备功能。\n\n"
                f"仍然继续{action_text}吗？",
            )
            if result != QMessageBox.StandardButton.Yes:
                return

        self.set_busy(True, f"正在{action_text} {len(items)} 项...")

        def worker() -> None:
            successes: list[str] = []
            failures: list[str] = []
            for item in items:
                name = str(item.get("Name") or "")
                try:
                    successes.append(run_startup_action(item, enable))
                except Exception as exc:
                    failures.append(f"{name}: {exc}")
            self.bridge.action_done.emit(action_text, successes, failures)

        threading.Thread(target=worker, daemon=True).start()

    def on_action_done(self, action_text: str, successes: list, failures: list) -> None:
        summary = f"{action_text}完成：成功 {len(successes)} 项，失败 {len(failures)} 项。"
        self.set_busy(False, summary)
        if failures:
            details = "\n".join(str(failure) for failure in failures[:12])
            if len(failures) > 12:
                details += f"\n... 另有 {len(failures) - 12} 条失败"
            QMessageBox.warning(self, "部分操作失败", f"{summary}\n\n{details}")
        else:
            QMessageBox.information(self, "操作完成", summary)
        if successes:
            self.refresh()

    def stop_selected_services(self) -> None:
        items = [
            item
            for item in self.selected_items()
            if str(item.get("Kind") or "") == "服务"
            and str(item.get("State") or "").lower() == "running"
        ]
        if not items:
            QMessageBox.information(self, "停止服务", "当前选中项里没有正在运行的服务。")
            return

        names = "\n".join(f"- {item.get('Name', '')}" for item in items[:8])
        if len(items) > 8:
            names += f"\n... 另有 {len(items) - 8} 项"

        if (
            QMessageBox.question(
                self,
                "确认停止服务",
                f"停止服务会立即影响当前运行中的功能，但不会改变下次开机启动策略。\n\n"
                f"确定要停止以下 {len(items)} 个服务吗？\n\n{names}",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return

        risky = [
            item
            for item in items
            if str(item.get("Risk") or "") == "高" or str(item.get("Owner") or "") == "Windows 系统组件"
        ]
        if risky:
            result = QMessageBox.question(
                self,
                "高风险确认",
                f"选中服务里有 {len(risky)} 个高风险或 Windows 系统组件。\n\n"
                f"停止它们可能立刻影响网络、输入法、安全、音频、设备或系统稳定性。\n\n"
                f"仍然继续停止吗？",
            )
            if result != QMessageBox.StandardButton.Yes:
                return

        self.set_busy(True, f"正在停止 {len(items)} 个服务...")

        def worker() -> None:
            successes: list[str] = []
            failures: list[str] = []
            for item in items:
                name = str(item.get("Name") or "")
                try:
                    successes.append(stop_service_action(item))
                except Exception as exc:
                    failures.append(f"{name}: {exc}")
            self.bridge.action_done.emit("停止服务", successes, failures)

        threading.Thread(target=worker, daemon=True).start()

    def export_csv(self) -> None:
        if not self.filtered_items:
            QMessageBox.information(self, "导出 CSV", "当前没有可导出的项目。")
            return

        default_name = f"windows_startup_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        path, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "导出 CSV",
            default_name,
            "CSV 文件 (*.csv);;所有文件 (*.*)",
        )
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"

        with open(path, "w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS, extrasaction="ignore")
            writer.writeheader()
            for item in self.filtered_items:
                writer.writerow(item)

        self.status_label.setText(f"已导出：{path}")
        QMessageBox.information(self, "导出完成", f"已导出 {len(self.filtered_items)} 项到：\n{path}")

    def copy_selected(self) -> None:
        item = self.first_selected_item()
        if not item:
            QMessageBox.information(self, "复制详情", "请先选择一项。")
            return
        self.show_selected_detail()
        QApplication.clipboard().setText(self.detail_text.toPlainText())
        self.status_label.setText("已复制选中项详情。")


def main() -> int:
    if os.name != "nt":
        print("这个工具只支持 Windows。")
        return 1

    app = QApplication(sys.argv)
    app.setApplicationName(APP_TITLE)
    window = StartupAuditorWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
