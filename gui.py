from __future__ import annotations

import html
import os
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QPolygonF, QTextCursor
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QCompleter,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from adb_discovery import (
    DeviceInfo,
    UnityAppInfo,
    detect_unity_apps,
    ensure_adb,
    format_arch_badge,
    parse_apk_info,
    scan_devices,
)
from dump_il2cpp import data_root, execute_dump
from ui_theme import ACCENT_THEMES, LOG_TAG_COLORS, THEME_BY_KEY, AccentTheme, build_stylesheet


PACKAGE_FROM_LABEL = re.compile(r"\(([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\)\s*\[")
PLAIN_PACKAGE = re.compile(r"^([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\s*\[")


class WorkerSignals(QObject):
    log_tag = Signal(str, str, str)
    progress = Signal(int, str)
    state = Signal(str, str)
    scan_done = Signal(object, object)
    apps_done = Signal(object)
    dump_done = Signal(str)
    error = Signal(str)


class AccentSwatchButton(QPushButton):
    def __init__(self, theme: AccentTheme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.theme = theme
        self._active = False
        self.setFixedSize(22, 22)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip(f"Switch accent theme: {theme.name} ({theme.hex})")

    def set_active(self, active: bool) -> None:
        self._active = active
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect()
        center = rect.center()

        if self._active:
            ring_pen = QPen(QColor("#F8FAFC"), 1.8)
            painter.setPen(ring_pen)
            painter.setBrush(Qt.NoBrush)
            painter.drawEllipse(QRectF(2.0, 2.0, rect.width() - 4.0, rect.height() - 4.0))

        fill_radius = 6.5 if self._active else 7.5
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(self.theme.hex))
        painter.drawEllipse(center, fill_radius, fill_radius)


class StatusDot(QWidget):
    def __init__(self, color: str = "#64748B", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._color = QColor(color)
        self.setFixedSize(14, 14)

    def set_color(self, hex_color: str) -> None:
        self._color = QColor(hex_color)
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        glow = QColor(self._color)
        glow.setAlpha(75)
        painter.setPen(Qt.NoPen)
        painter.setBrush(glow)
        painter.drawEllipse(1, 1, 12, 12)
        painter.setBrush(self._color)
        painter.drawEllipse(3.5, 3.5, 7, 7)


class ChevronComboBox(QComboBox):
    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        cx = self.width() - 15.0
        cy = self.height() / 2.0
        pen = QPen(QColor("#94A3B8"), 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen)
        painter.drawPolyline(
            QPolygonF([QPointF(cx - 4.0, cy - 2.0), QPointF(cx, cy + 2.5), QPointF(cx + 4.0, cy - 2.0)])
        )


class DumpProgressBar(QWidget):
    def __init__(self, theme: AccentTheme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = theme
        self._value = 0
        self._text = "0% • INITIALIZING..."
        self.setMinimumHeight(44)

    def set_theme(self, theme: AccentTheme) -> None:
        self._theme = theme
        self.update()

    def set_progress(self, value: int, text: str) -> None:
        self._value = max(0, min(100, int(value)))
        self._text = text
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = QRectF(0.5, 0.5, self.width() - 1.0, self.height() - 1.0)

        painter.setPen(QPen(QColor(self._theme.hex), 1.0))
        painter.setBrush(QColor("#121A2B"))
        painter.drawRoundedRect(rect, 9, 9)

        fill_w = rect.width() * (self._value / 100.0)
        if fill_w > 1.0:
            painter.save()
            painter.setClipRect(QRectF(rect.x(), rect.y(), fill_w, rect.height()))
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(self._theme.hex))
            painter.drawRoundedRect(rect, 9, 9)
            painter.restore()

        font = QFont("Segoe UI", 10)
        font.setBold(True)
        font.setLetterSpacing(QFont.AbsoluteSpacing, 0.8)
        painter.setFont(font)

        # Draw light text on dark trough, then clipped high-contrast text on filled chunk.
        painter.setPen(QColor("#F8FAFC"))
        painter.drawText(rect, Qt.AlignCenter, self._text)
        if fill_w > 1.0:
            painter.save()
            painter.setClipRect(QRectF(rect.x(), rect.y(), fill_w, rect.height()))
            painter.setPen(QColor(self._theme.on_accent_text))
            painter.drawText(rect, Qt.AlignCenter, self._text)
            painter.restore()


class ToggleSwitch(QPushButton):
    toggled_changed = Signal(bool)

    def __init__(self, checked: bool = True, accent_hex: str = "#00E676", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self._accent = QColor(accent_hex)
        self.setFixedSize(36, 20)
        self.setCursor(Qt.PointingHandCursor)
        self.clicked.connect(lambda: self.toggled_changed.emit(self.isChecked()))

    def set_accent(self, hex_color: str) -> None:
        self._accent = QColor(hex_color)
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        track_color = self._accent if self.isChecked() else QColor("#27344E")
        painter.setPen(Qt.NoPen)
        painter.setBrush(track_color)
        painter.drawRoundedRect(0, 2, self.width(), self.height() - 4, 8, 8)

        knob_x = self.width() - 16 if self.isChecked() else 2
        painter.setBrush(QColor("#F8FAFC"))
        painter.drawEllipse(knob_x, 3, 14, 14)


class UnityAutoDumperWindow(QMainWindow):
    def __init__(self, *, auto_scan: bool = True) -> None:
        super().__init__()
        self.setWindowTitle("Unity Auto Dumper — Universal IL2CPP Runtime Dumper")
        self.resize(840, 720)
        self.setMinimumSize(700, 620)

        self.current_theme: AccentTheme = THEME_BY_KEY["emerald"]
        self.signals = WorkerSignals()
        self.devices: list[DeviceInfo] = []
        self.apps: list[UnityAppInfo] = []
        self.detected_packages: set[str] = set()
        self.last_output: Path | None = None
        self.is_dumping = False
        self.auto_scroll = True
        self._updating_combo = False

        self.swatch_buttons: dict[str, AccentSwatchButton] = {}
        self._build_ui()
        self._connect_signals()
        self._apply_theme(self.current_theme)
        self._set_console_state("STANDBY", self.current_theme.hex)
        self.append_log("INFO", "INFO", "Ready. Scanning for connected devices and running Unity processes...")

        if auto_scan:
            self.scan_devices_async()

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("RootWindow")
        self.setCentralWidget(root)

        outer = QVBoxLayout(root)
        outer.setContentsMargins(22, 18, 22, 18)
        outer.setSpacing(14)

        # 1. Top Header Bar
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        title_col = QVBoxLayout()
        title_col.setSpacing(3)

        title_line = QHBoxLayout()
        title_line.setSpacing(10)
        self.title_label = QLabel("UNITY AUTO DUMPER")
        self.title_label.setObjectName("AppTitle")
        self.header_badge = QLabel("UNIVERSAL IL2CPP")
        self.header_badge.setObjectName("HeaderBadge")
        title_line.addWidget(self.title_label)
        title_line.addWidget(self.header_badge)
        title_line.addStretch(1)

        self.subtitle_label = QLabel("Automated Runtime Dumper for Any Unity Game • v7a / v8a")
        self.subtitle_label.setObjectName("AppSubtitle")
        title_col.addLayout(title_line)
        title_col.addWidget(self.subtitle_label)

        swatch_row = QHBoxLayout()
        swatch_row.setSpacing(6)
        swatch_label = QLabel("THEME")
        swatch_label.setObjectName("SectionHeader")
        swatch_row.addWidget(swatch_label)
        for theme in ACCENT_THEMES:
            btn = AccentSwatchButton(theme)
            btn.clicked.connect(lambda _=False, t=theme: self._apply_theme(t))
            self.swatch_buttons[theme.key] = btn
            swatch_row.addWidget(btn)

        header_row.addLayout(title_col, 1)
        header_row.addLayout(swatch_row, 0)
        header_row.setAlignment(swatch_row, Qt.AlignTop)
        outer.addLayout(header_row)

        # 2. Target Unity Application Card
        target_card = QFrame()
        target_card.setObjectName("Card")
        target_layout = QVBoxLayout(target_card)
        target_layout.setContentsMargins(16, 14, 16, 14)
        target_layout.setSpacing(10)

        target_header = QHBoxLayout()
        target_title = QLabel("TARGET UNITY APPLICATION")
        target_title.setObjectName("SectionHeader")
        self.target_status_pill = QLabel("MANUAL")
        self.target_status_pill.setObjectName("StatusPillManual")
        target_header.addWidget(target_title)
        target_header.addStretch(1)
        target_header.addWidget(self.target_status_pill)
        target_layout.addLayout(target_header)

        pkg_row = QHBoxLayout()
        pkg_row.setSpacing(10)
        self.package_combo = ChevronComboBox()
        self.package_combo.setEditable(True)
        self.package_combo.setInsertPolicy(QComboBox.NoInsert)
        self.package_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.package_combo.setMinimumHeight(38)
        if self.package_combo.lineEdit():
            self.package_combo.lineEdit().setPlaceholderText("Auto-detected Unity package or type e.g. com.company.game")
        completer = QCompleter(self.package_combo.model(), self.package_combo)
        completer.setFilterMode(Qt.MatchContains)
        completer.setCaseSensitivity(Qt.CaseInsensitive)
        self.package_combo.setCompleter(completer)

        self.auto_detect_btn = QPushButton("↻ AUTO-DETECT")
        self.auto_detect_btn.setObjectName("UtilityBtn")
        self.auto_detect_btn.setMinimumHeight(38)
        self.auto_detect_btn.setCursor(Qt.PointingHandCursor)
        self.auto_detect_btn.setToolTip("Refresh running and installed Unity IL2CPP apps from the selected device")

        pkg_row.addWidget(self.package_combo, 1)
        pkg_row.addWidget(self.auto_detect_btn, 0)
        target_layout.addLayout(pkg_row)

        # Expandable optional local APK row
        self.apk_toggle_btn = QPushButton("▸ LOCAL APK (OPTIONAL)")
        self.apk_toggle_btn.setObjectName("LinkToggle")
        self.apk_toggle_btn.setCursor(Qt.PointingHandCursor)
        target_layout.addWidget(self.apk_toggle_btn)

        self.apk_drawer = QWidget()
        self.apk_drawer.setVisible(False)
        apk_row = QHBoxLayout(self.apk_drawer)
        apk_row.setContentsMargins(0, 2, 0, 0)
        apk_row.setSpacing(8)
        self.apk_edit = QLineEdit()
        self.apk_edit.setPlaceholderText("Optional: select a local .apk / .apks / .xapk file for hybrid static extraction")
        self.apk_edit.setMinimumHeight(36)
        self.apk_browse_btn = QPushButton("BROWSE")
        self.apk_browse_btn.setObjectName("SecondaryBtn")
        self.apk_browse_btn.setMinimumHeight(36)
        self.apk_clear_btn = QPushButton("CLEAR")
        self.apk_clear_btn.setObjectName("SecondaryBtn")
        self.apk_clear_btn.setMinimumHeight(36)
        apk_row.addWidget(self.apk_edit, 1)
        apk_row.addWidget(self.apk_browse_btn, 0)
        apk_row.addWidget(self.apk_clear_btn, 0)
        target_layout.addWidget(self.apk_drawer)

        outer.addWidget(target_card)

        # 3. Active Device / Emulator Card
        device_card = QFrame()
        device_card.setObjectName("Card")
        device_layout = QVBoxLayout(device_card)
        device_layout.setContentsMargins(16, 14, 16, 14)
        device_layout.setSpacing(10)

        device_header = QHBoxLayout()
        device_title = QLabel("ACTIVE DEVICE / EMULATOR")
        device_title.setObjectName("SectionHeader")
        self.arch_badge = QLabel("AWAITING SCAN")
        self.arch_badge.setObjectName("ArchBadgeMuted")
        device_header.addWidget(device_title)
        device_header.addStretch(1)
        device_header.addWidget(self.arch_badge)
        device_layout.addLayout(device_header)

        dev_row = QHBoxLayout()
        dev_row.setSpacing(10)
        self.device_combo = ChevronComboBox()
        self.device_combo.setMinimumHeight(38)
        self.device_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.device_combo.addItem("No device selected — click SCAN to discover ADB targets", None)

        self.scan_btn = QPushButton("SCAN")
        self.scan_btn.setObjectName("UtilityBtn")
        self.scan_btn.setMinimumHeight(38)
        self.scan_btn.setMinimumWidth(108)
        self.scan_btn.setCursor(Qt.PointingHandCursor)
        self.scan_btn.setToolTip("Scan USB ADB devices and emulator ports (5555, 5554, 5565, 7555, 62001, ...)")

        dev_row.addWidget(self.device_combo, 1)
        dev_row.addWidget(self.scan_btn, 0)
        device_layout.addLayout(dev_row)

        outer.addWidget(device_card)

        # 4. Primary & Secondary Action Controls
        action_col = QVBoxLayout()
        action_col.setSpacing(10)

        self.primary_stack = QStackedWidget()
        self.start_btn = QPushButton("START DUMP")
        self.start_btn.setObjectName("ActionPrimary")
        self.start_btn.setMinimumHeight(44)
        self.start_btn.setCursor(Qt.PointingHandCursor)

        self.progress_bar = DumpProgressBar(self.current_theme)

        self.primary_stack.addWidget(self.start_btn)
        self.primary_stack.addWidget(self.progress_bar)
        action_col.addWidget(self.primary_stack)

        sec_row = QHBoxLayout()
        sec_row.setSpacing(10)
        self.open_folder_btn = QPushButton("OPEN DUMP FOLDER")
        self.open_folder_btn.setObjectName("SecondaryBtn")
        self.open_folder_btn.setMinimumHeight(38)
        self.open_folder_btn.setCursor(Qt.PointingHandCursor)

        self.clear_log_btn = QPushButton("CLEAR LOG")
        self.clear_log_btn.setObjectName("SecondaryBtn")
        self.clear_log_btn.setMinimumHeight(38)
        self.clear_log_btn.setCursor(Qt.PointingHandCursor)

        sec_row.addWidget(self.open_folder_btn, 1)
        sec_row.addWidget(self.clear_log_btn, 1)
        action_col.addLayout(sec_row)

        outer.addLayout(action_col)

        # 5. Live Terminal Console
        console_card = QFrame()
        console_card.setObjectName("ConsoleCard")
        console_layout = QVBoxLayout(console_card)
        console_layout.setContentsMargins(14, 12, 14, 14)
        console_layout.setSpacing(10)

        console_top = QHBoxLayout()
        console_top.setSpacing(8)
        self.status_dot = StatusDot(self.current_theme.hex)
        self.console_state_label = QLabel("STANDBY")
        self.console_state_label.setObjectName("ConsoleStateLabel")

        self.autoscroll_label = QLabel("AUTO-SCROLL")
        self.autoscroll_label.setObjectName("ToggleLabel")
        self.autoscroll_switch = ToggleSwitch(True, self.current_theme.hex)

        self.copy_log_btn = QPushButton("COPY LOG")
        self.copy_log_btn.setObjectName("MiniBtn")
        self.copy_log_btn.setCursor(Qt.PointingHandCursor)

        console_top.addWidget(self.status_dot)
        console_top.addWidget(self.console_state_label)
        console_top.addStretch(1)
        console_top.addWidget(self.autoscroll_label)
        console_top.addWidget(self.autoscroll_switch)
        console_top.addSpacing(6)
        console_top.addWidget(self.copy_log_btn)
        console_layout.addLayout(console_top)

        self.terminal = QTextEdit()
        self.terminal.setObjectName("TerminalLog")
        self.terminal.setReadOnly(True)
        self.terminal.setMinimumHeight(180)
        console_layout.addWidget(self.terminal, 1)

        outer.addWidget(console_card, 1)

    def _connect_signals(self) -> None:
        self.apk_toggle_btn.clicked.connect(self._toggle_apk_drawer)
        self.apk_browse_btn.clicked.connect(self._browse_apk)
        self.apk_clear_btn.clicked.connect(lambda: self.apk_edit.clear())

        self.scan_btn.clicked.connect(self.scan_devices_async)
        self.auto_detect_btn.clicked.connect(self.detect_apps_async)
        self.device_combo.currentIndexChanged.connect(self._on_device_changed)
        self.package_combo.currentIndexChanged.connect(self._on_package_changed)
        self.package_combo.editTextChanged.connect(self._on_package_text_edited)

        self.start_btn.clicked.connect(self._start_dump)
        self.open_folder_btn.clicked.connect(self._open_dump_folder)
        self.clear_log_btn.clicked.connect(self._clear_log)
        self.copy_log_btn.clicked.connect(self._copy_log)
        self.autoscroll_switch.toggled_changed.connect(self._set_autoscroll)

        self.signals.log_tag.connect(self.append_log)
        self.signals.progress.connect(self._on_progress)
        self.signals.state.connect(self._set_console_state)
        self.signals.scan_done.connect(self._on_scan_done)
        self.signals.apps_done.connect(self._on_apps_done)
        self.signals.dump_done.connect(self._on_dump_done)
        self.signals.error.connect(self._on_worker_error)

    def _apply_theme(self, theme: AccentTheme) -> None:
        self.current_theme = theme
        for key, btn in self.swatch_buttons.items():
            btn.set_active(key == theme.key)
        self.setStyleSheet(build_stylesheet(theme))
        self.autoscroll_switch.set_accent(theme.hex)
        self.progress_bar.set_theme(theme)
        if not self.is_dumping and self.console_state_label.text() in ("STANDBY", "COMPLETED"):
            self.status_dot.set_color(theme.hex)

    def _set_console_state(self, label: str, color_hex: str) -> None:
        self.console_state_label.setText(label.upper())
        self.status_dot.set_color(color_hex)

    def _toggle_apk_drawer(self) -> None:
        visible = not self.apk_drawer.isVisible()
        self.apk_drawer.setVisible(visible)
        self.apk_toggle_btn.setText("▾ LOCAL APK (OPTIONAL)" if visible else "▸ LOCAL APK (OPTIONAL)")

    def _browse_apk(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Unity Android APK",
            "",
            "Android Packages (*.apk *.apks *.xapk *.zip);;All Files (*.*)",
        )
        if file_path:
            self.apk_edit.setText(file_path)
            self.append_log("INFO", "INFO", f"Selected optional local package: {Path(file_path).name}")
            try:
                apk_info = parse_apk_info(Path(file_path))
                if apk_info.package:
                    current_pkg = self._extract_package_name()
                    if not current_pkg:
                        self.package_combo.setEditText(apk_info.package)
                        self._update_target_pill(apk_info.package)
                    self.append_log("TARGET", "SUCCESS", f"APK manifest package detected: {apk_info.package}")
                if apk_info.available_abis:
                    abi_badges = ", ".join(format_arch_badge(a) for a in apk_info.available_abis)
                    self.append_log("ARCH", "INFO", f"APK native libraries found: {abi_badges}")
                    if not self.apps:
                        self._update_arch_badge(format_arch_badge(apk_info.available_abis[0]))
            except Exception as err:
                self.append_log("INFO", "INFO", f"Could not inspect APK manifest: {err}")

    def _set_autoscroll(self, enabled: bool) -> None:
        self.auto_scroll = enabled

    def append_log(self, tag: str, level: str, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        tag_upper = (tag or "INFO").upper()
        level_upper = (level or "INFO").upper()
        tag_color = LOG_TAG_COLORS.get(tag_upper, "#CBD5E1")
        if level_upper == "ERROR":
            tag_color = LOG_TAG_COLORS["ERROR"]

        msg_color = "#FCA5A5" if level_upper == "ERROR" else ("#E2E8F0" if level_upper != "SUCCESS" else "#DCFCE7")
        line_html = (
            f'<span style="color:#475569;">[{ts}]</span> '
            f'<span style="color:{tag_color};font-weight:700;">[{html.escape(tag_upper)}]</span> '
            f'<span style="color:{msg_color};">{html.escape(message)}</span>'
        )
        self.terminal.append(line_html)
        if self.auto_scroll:
            cursor = self.terminal.textCursor()
            cursor.movePosition(QTextCursor.End)
            self.terminal.setTextCursor(cursor)

    def _clear_log(self) -> None:
        self.terminal.clear()
        self.append_log("INFO", "INFO", "Terminal log cleared.")

    def _copy_log(self) -> None:
        text = self.terminal.toPlainText().strip()
        if text:
            QApplication.clipboard().setText(text)
            self.copy_log_btn.setText("COPIED")
            QTimer.singleShot(1200, lambda: self.copy_log_btn.setText("COPY LOG"))

    def _selected_device_serial(self) -> str | None:
        data = self.device_combo.currentData()
        return str(data) if data else None

    def _extract_package_name(self) -> str:
        idx = self.package_combo.currentIndex()
        text = self.package_combo.currentText().strip()
        if idx >= 0 and text == self.package_combo.itemText(idx):
            data = self.package_combo.itemData(idx)
            if isinstance(data, UnityAppInfo):
                return data.package
        m = PACKAGE_FROM_LABEL.search(text)
        if m:
            return m.group(1)
        m2 = PLAIN_PACKAGE.match(text)
        if m2:
            return m2.group(1)
        return text

    def _update_target_pill(self, package_name: str) -> None:
        if package_name and package_name in self.detected_packages:
            self.target_status_pill.setText("DETECTED")
            self.target_status_pill.setObjectName("StatusPillDetected")
        else:
            self.target_status_pill.setText("MANUAL")
            self.target_status_pill.setObjectName("StatusPillManual")
        self.target_status_pill.style().unpolish(self.target_status_pill)
        self.target_status_pill.style().polish(self.target_status_pill)

    def _update_arch_badge(self, badge_text: str | None) -> None:
        if badge_text:
            self.arch_badge.setText(badge_text)
            self.arch_badge.setObjectName("ArchBadge")
        else:
            self.arch_badge.setText("AWAITING SCAN")
            self.arch_badge.setObjectName("ArchBadgeMuted")
        self.arch_badge.style().unpolish(self.arch_badge)
        self.arch_badge.style().polish(self.arch_badge)

    def _on_device_changed(self, _index: int) -> None:
        serial = self._selected_device_serial()
        device = next((d for d in self.devices if d.serial == serial), None)
        self._update_arch_badge(device.arch_badge if device else None)

    def _on_package_changed(self, index: int) -> None:
        if self._updating_combo or index < 0:
            return
        data = self.package_combo.itemData(index)
        if isinstance(data, UnityAppInfo):
            self._update_target_pill(data.package)
            if data.arch_badge:
                self._update_arch_badge(data.arch_badge)

    def _on_package_text_edited(self, _text: str) -> None:
        if self._updating_combo:
            return
        pkg = self._extract_package_name()
        self._update_target_pill(pkg)

    def scan_devices_async(self) -> None:
        if self.is_dumping:
            return
        self.scan_btn.setEnabled(False)
        self.auto_detect_btn.setEnabled(False)
        self._set_console_state("SCANNING", "#38BDF8")
        self.append_log("ADB", "INFO", "Scanning USB ADB devices and common emulator ports...")

        def worker() -> None:
            try:
                adb_path = ensure_adb(data_root() / "tools")
                devs = scan_devices(adb_path)
                apps: list[UnityAppInfo] = []
                if devs:
                    apps = detect_unity_apps(adb_path, devs[0].serial, include_installed=True)
                self.signals.scan_done.emit(devs, apps)
            except Exception as err:
                self.signals.error.emit(str(err))

        threading.Thread(target=worker, daemon=True).start()

    def detect_apps_async(self) -> None:
        if self.is_dumping:
            return
        serial = self._selected_device_serial()
        if not serial:
            self.scan_devices_async()
            return
        self.auto_detect_btn.setEnabled(False)
        self._set_console_state("SCANNING", "#C084FC")
        self.append_log("TARGET", "INFO", f"Detecting Unity IL2CPP processes on {serial}...")

        def worker() -> None:
            try:
                adb_path = ensure_adb(data_root() / "tools")
                apps = detect_unity_apps(adb_path, serial, include_installed=True)
                self.signals.apps_done.emit(apps)
            except Exception as err:
                self.signals.error.emit(str(err))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_done(self, devs: list[DeviceInfo], apps: list[UnityAppInfo]) -> None:
        self.scan_btn.setEnabled(True)
        self.auto_detect_btn.setEnabled(True)
        self.devices = devs

        self.device_combo.blockSignals(True)
        self.device_combo.clear()
        if not devs:
            self.device_combo.addItem("No connected device or emulator found", None)
            self._update_arch_badge(None)
            self.append_log("ADB", "ERROR", "No active ADB device found. Start your emulator or enable USB debugging.")
            self._set_console_state("STANDBY", self.current_theme.hex)
        else:
            for dev in devs:
                self.device_combo.addItem(dev.dropdown_label, dev.serial)
            self.device_combo.setCurrentIndex(0)
            self._update_arch_badge(devs[0].arch_badge)
            self.append_log("ADB", "SUCCESS", f"Found {len(devs)} device(s): {devs[0].dropdown_label}")
            if not devs[0].is_rooted:
                self.append_log(
                    "ADB",
                    "INFO",
                    "Device reports No Root (su unavailable). Static APK dumping works; enable Root in BlueStacks/emulator for live Frida memory dumps.",
                )
            self._set_console_state("STANDBY", self.current_theme.hex)
        self.device_combo.blockSignals(False)

        self._populate_apps(apps)

    def _on_apps_done(self, apps: list[UnityAppInfo]) -> None:
        self.auto_detect_btn.setEnabled(True)
        self._set_console_state("STANDBY", self.current_theme.hex)
        self._populate_apps(apps)

    def _populate_apps(self, apps: list[UnityAppInfo]) -> None:
        self.apps = apps
        self.detected_packages = {a.package for a in apps}

        self._updating_combo = True
        self.package_combo.clear()
        for app in apps:
            self.package_combo.addItem(app.dropdown_label, app)
        self._updating_combo = False

        if apps:
            self.package_combo.setCurrentIndex(0)
            top = apps[0]
            self._update_target_pill(top.package)
            if top.arch_badge:
                self._update_arch_badge(top.arch_badge)
            self.append_log("TARGET", "SUCCESS", f"Detected {len(apps)} Unity IL2CPP app(s). Top match: {top.dropdown_label}")
        else:
            self._update_target_pill("")
            if self.devices:
                self.append_log("TARGET", "INFO", "No running Unity app detected. Launch a game or enter its package name manually.")

    def _on_progress(self, percent: int, stage: str) -> None:
        self.progress_bar.set_progress(percent, f"{percent}% • {stage}")
        if stage in ("SCANNING", "DUMPING MEMORY", "GENERATING DUMP.CS", "COMPLETED"):
            self._set_console_state(stage, self.current_theme.hex if stage == "COMPLETED" else "#FB923C")
        else:
            self._set_console_state(stage, "#38BDF8")

    def _start_dump(self) -> None:
        if self.is_dumping:
            return

        serial = self._selected_device_serial()
        package = self._extract_package_name()
        apk_text = self.apk_edit.text().strip()
        apk_path = Path(apk_text) if apk_text else None

        if apk_path and not apk_path.is_file():
            QMessageBox.warning(self, "Invalid APK Path", "The specified local APK file does not exist.")
            return

        self.is_dumping = True
        self.scan_btn.setEnabled(False)
        self.auto_detect_btn.setEnabled(False)
        self.progress_bar.set_progress(3, "3% • STARTING DUMP...")
        self.primary_stack.setCurrentIndex(1)
        self._set_console_state("SCANNING", "#38BDF8")
        self.append_log("DUMP", "INFO", "Starting Universal Unity IL2CPP runtime dump pipeline...")

        def event_cb(kind: str, payload: object) -> None:
            if kind == "tagged_log" and isinstance(payload, tuple):
                tag, level, msg = payload
                self.signals.log_tag.emit(str(tag), str(level), str(msg))
            elif kind == "progress" and isinstance(payload, tuple):
                pct, stg = payload
                self.signals.progress.emit(int(pct), str(stg))

        def worker() -> None:
            try:
                out_dir = execute_dump(
                    apk_path=apk_path,
                    package=package or None,
                    serial=serial,
                    auto_open=True,
                    log=lambda _msg: None,
                    event_cb=event_cb,
                )
                self.signals.dump_done.emit(str(out_dir))
            except Exception as err:
                self.signals.error.emit(str(err))

        threading.Thread(target=worker, daemon=True).start()

    def _on_dump_done(self, out_dir_str: str) -> None:
        self.is_dumping = False
        self.last_output = Path(out_dir_str)
        self.scan_btn.setEnabled(True)
        self.auto_detect_btn.setEnabled(True)
        self.primary_stack.setCurrentIndex(0)
        self._set_console_state("COMPLETED", self.current_theme.hex)

    def _on_worker_error(self, message: str) -> None:
        self.is_dumping = False
        self.scan_btn.setEnabled(True)
        self.auto_detect_btn.setEnabled(True)
        self.primary_stack.setCurrentIndex(0)
        self._set_console_state("ERROR", "#F87171")
        self.append_log("ERROR", "ERROR", message)

    def _open_dump_folder(self) -> None:
        target = self.last_output if (self.last_output and self.last_output.is_dir()) else (data_root() / "dumps")
        target.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(target)


def main() -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    window = UnityAutoDumperWindow(auto_scan=True)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
