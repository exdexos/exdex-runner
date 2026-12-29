"""Bottles-inspired PySide6 dependency installer & diagnostics dialog."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QPointF, QSize, QThread, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QKeySequence, QPainter, QPalette, QPen, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from exdex_runner.deps import (
    DEPENDENCY_CATALOG,
    PROFILE_DEFAULT_DEPS,
    DependencyInstallResult,
    DetectedDependency,
    analyze_app_log,
    build_catalog_dependencies,
    install_dependencies,
    merge_and_resolve_dependencies,
    profile_default_dependencies,
    scan_binary_dependencies,
)
from exdex_runner.i18n import t, translate_profile
from exdex_runner.models import AppEntry, GlobalSettings, SystemCapabilities
from exdex_runner.paths import ExdexPaths
from exdex_runner.registry import AppRegistry
from exdex_runner.runner import run_prefix_tool
from exdex_runner.sandbox import SandboxEnforcementError

_CATEGORY_FILTER_KEYS: tuple[str, ...] = (
    "essentials",
    "fonts",
    "vcredist",
    "directx",
    "dotnet",
    "audio",
    "media",
    "physics",
    "graphics_toggle",
)


def _make_vector_icon(kind: str, color: QColor, size: int = 16) -> QIcon:
    """Paint a crisp resolution-independent icon without relying on external icon themes."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(color, 1.75, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    if kind == "download":
        # Vertical arrow pointing down + bottom tray line
        painter.drawLine(QPointF(8.0, 2.5), QPointF(8.0, 10.5))
        painter.drawLine(QPointF(4.5, 7.5), QPointF(8.0, 11.0))
        painter.drawLine(QPointF(11.5, 7.5), QPointF(8.0, 11.0))
        painter.drawLine(QPointF(3.5, 13.5), QPointF(12.5, 13.5))
    elif kind == "check":
        painter.drawLine(QPointF(3.2, 8.5), QPointF(6.6, 11.8))
        painter.drawLine(QPointF(6.6, 11.8), QPointF(12.8, 4.4))
    elif kind == "search":
        painter.drawEllipse(QPointF(6.8, 6.8), 4.2, 4.2)
        painter.drawLine(QPointF(10.0, 10.0), QPointF(13.5, 13.5))
    elif kind == "more":
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        for cy in (3.5, 8.0, 12.5):
            painter.drawEllipse(QPointF(8.0, cy), 1.35, 1.35)

    painter.end()
    return QIcon(pm)


def _category_label(category: str) -> str:
    key = f"deps.cat_{category}"
    translated = t(key)
    return category.title() if translated == key else translated


def _dep_description(dep: DetectedDependency) -> str:
    spec = DEPENDENCY_CATALOG.get(dep.spec_id)
    if spec and spec.description:
        return spec.description
    return dep.name


class _DepInstallWorker(QThread):
    """Run blocking winetricks/bundled dependency installation off the Qt main thread."""

    progress = Signal(int, int, str)
    log_line = Signal(str)
    completed = Signal(object, object)  # (AppEntry, list[DependencyInstallResult])

    def __init__(
        self,
        deps: list[DetectedDependency],
        entry: AppEntry,
        paths: ExdexPaths,
        capabilities: SystemCapabilities,
        prefer_bundled: bool,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._deps = deps
        self._entry = entry
        self._paths = paths
        self._caps = capabilities
        self._prefer_bundled = prefer_bundled
        self._cancelled = False

    def request_cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        updated, results = install_dependencies(
            deps=self._deps,
            entry=self._entry,
            paths=self._paths,
            capabilities=self._caps,
            prefer_bundled=self._prefer_bundled,
            progress_callback=lambda idx, total, dep: self.progress.emit(idx, total, dep.spec_id),
            log_callback=lambda text: self.log_line.emit(text),
            cancel_check=lambda: self._cancelled,
        )
        self.completed.emit(updated, results)


class _DependencyRowWidget(QFrame):
    """Single Bottles-style dependency row with checkbox, title/description, category pill, and actions."""

    selection_toggled = Signal()
    install_requested = Signal(object)  # DetectedDependency
    details_requested = Signal(object)  # DetectedDependency

    def __init__(
        self,
        dep: DetectedDependency,
        can_install: bool,
        prechecked: bool,
        fg_color: QColor,
        is_profile_default: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.dep = dep
        self.can_install = can_install
        self.is_installed = dep.status in ("installed", "bundled_locally")
        self.is_detected = dep.source != "catalog"
        self.is_profile_default = is_profile_default
        self.setObjectName("depRow")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 12, 10)
        layout.setSpacing(12)

        self.checkbox = QCheckBox(self)
        self.checkbox.setEnabled(can_install and not self.is_installed)
        self.checkbox.setChecked(prechecked and can_install and not self.is_installed)
        self.checkbox.toggled.connect(lambda _checked: self.selection_toggled.emit())
        layout.addWidget(self.checkbox)

        # Center 2-line title + description stack
        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(8)

        self.title_label = QLabel(dep.spec_id, self)
        self.title_label.setObjectName("depTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_row.addWidget(self.title_label)

        self.status_pill: QLabel | None = None
        pill_info = self._status_pill_spec()
        if pill_info is not None:
            pill_text, pill_style = pill_info
            self.status_pill = QLabel(pill_text, self)
            self.status_pill.setStyleSheet(pill_style)
            title_row.addWidget(self.status_pill)

        title_row.addStretch()
        text_col.addLayout(title_row)

        desc_text = _dep_description(dep)
        self.desc_label = QLabel(desc_text, self)
        self.desc_label.setObjectName("depDesc")
        self.desc_label.setTextFormat(Qt.TextFormat.PlainText)
        self.desc_label.setWordWrap(True)
        text_col.addWidget(self.desc_label)

        layout.addLayout(text_col, 1)

        # Right side: category pill + quick install icon + divider + overflow menu
        self.category_pill = QLabel(_category_label(dep.category), self)
        self.category_pill.setObjectName("categoryPill")
        self.category_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.category_pill)

        self.install_btn = QToolButton(self)
        self.install_btn.setObjectName("rowIconBtn")
        self.install_btn.setIconSize(QSize(16, 16))
        self.install_btn.setFixedSize(30, 30)
        if self.is_installed:
            self.install_btn.setIcon(_make_vector_icon("check", QColor("#2ec27e")))
            self.install_btn.setEnabled(False)
            self.install_btn.setToolTip(t("deps.row_installed_tooltip"))
        else:
            self.install_btn.setIcon(_make_vector_icon("download", fg_color))
            self.install_btn.setEnabled(can_install)
            self.install_btn.setToolTip(t("deps.row_install_tooltip", id=dep.spec_id))
            self.install_btn.clicked.connect(lambda: self.install_requested.emit(self.dep))
        layout.addWidget(self.install_btn)

        divider = QFrame(self)
        divider.setObjectName("rowActionDivider")
        divider.setFrameShape(QFrame.Shape.VLine)
        divider.setFixedHeight(18)
        layout.addWidget(divider)

        self.menu_btn = QToolButton(self)
        self.menu_btn.setObjectName("rowIconBtn")
        self.menu_btn.setIcon(_make_vector_icon("more", fg_color))
        self.menu_btn.setIconSize(QSize(16, 16))
        self.menu_btn.setFixedSize(28, 30)
        self.menu_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.menu_btn.setToolTip(t("deps.menu_tooltip"))

        row_menu = QMenu(self.menu_btn)
        install_label = t("deps.row_menu_reinstall") if self.is_installed else t("deps.row_menu_install")
        self.menu_install_act = row_menu.addAction(install_label)
        self.menu_install_act.setEnabled(can_install)
        self.menu_install_act.triggered.connect(lambda: self.install_requested.emit(self.dep))

        self.menu_details_act = row_menu.addAction(t("deps.row_menu_details"))
        self.menu_details_act.triggered.connect(lambda: self.details_requested.emit(self.dep))
        self.menu_btn.setMenu(row_menu)
        layout.addWidget(self.menu_btn)

        # Helpful hover tooltip with evidence / notes
        tooltip_lines = [f"{dep.spec_id} - {desc_text}"]
        if self.is_detected and dep.evidence:
            tooltip_lines.append(f"{t(f'deps.source_{dep.source}')}: {dep.evidence}")
        spec = DEPENDENCY_CATALOG.get(dep.spec_id)
        if spec and spec.notes_key:
            tooltip_lines.append(t(spec.notes_key))
        self.setToolTip("\n".join(tooltip_lines))

    def _status_pill_spec(self) -> tuple[str, str] | None:
        base = "border-radius: 8px; padding: 1px 7px; font-size: 11px; font-weight: 600;"
        if self.dep.status == "installed":
            return (
                t("deps.status_installed"),
                f"{base} background-color: rgba(46, 194, 126, 0.20); color: #2ec27e;",
            )
        if self.dep.status == "bundled_locally":
            return (
                t("deps.status_bundled_locally"),
                f"{base} background-color: rgba(51, 209, 122, 0.18); color: #2ec27e;",
            )
        if self.dep.status == "handled_by_proton":
            return (
                t("deps.status_handled_by_proton"),
                f"{base} background-color: rgba(98, 160, 234, 0.20); color: #62a0ea;",
            )
        if self.is_detected and self.dep.status == "missing":
            return (
                t("deps.badge_detected"),
                f"{base} background-color: rgba(229, 165, 10, 0.22); color: #e5a50a;",
            )
        if self.is_profile_default:
            return (
                t("deps.badge_profile_default"),
                f"{base} background-color: rgba(145, 65, 172, 0.22); color: #c061cb;",
            )
        return None

    def set_busy(self, busy: bool) -> None:
        self.checkbox.setEnabled(not busy and self.can_install and not self.is_installed)
        self.install_btn.setEnabled(not busy and self.can_install and not self.is_installed)
        self.menu_install_act.setEnabled(not busy and self.can_install)

    def matches_filter(self, query: str, category_filter: str) -> bool:
        if category_filter == "detected" and not self.is_detected:
            return False
        if category_filter == "installed" and not self.is_installed:
            return False
        if category_filter not in ("all", "detected", "installed") and self.dep.category != category_filter:
            return False
        if not query:
            return True
        haystack = " ".join(
            [
                self.dep.spec_id,
                self.dep.name,
                _dep_description(self.dep),
                self.dep.category,
                _category_label(self.dep.category),
                self.dep.evidence,
            ]
        ).lower()
        return query in haystack


class DependenciesDialog(QDialog):
    """Bottles-style dependency installer & diagnostics dialog for a Windows app prefix."""

    def __init__(
        self,
        entry: AppEntry,
        detected_deps: list[DetectedDependency],
        paths: ExdexPaths,
        registry: AppRegistry,
        capabilities: SystemCapabilities,
        settings: GlobalSettings,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._entry = entry
        self._detected_deps: list[DetectedDependency] = list(detected_deps)
        self._paths = paths
        self._registry = registry
        self._caps = capabilities
        self._settings = settings
        self._worker: _DepInstallWorker | None = None
        self._rows: list[_DependencyRowWidget] = []
        self._detected_rows: list[_DependencyRowWidget] = []
        self._catalog_rows: list[_DependencyRowWidget] = []

        self.setWindowTitle(t("deps.title", name=entry.name))
        self.resize(780, 620)
        self.setMinimumSize(640, 460)
        self._apply_stylesheet()

        fg_color = self.palette().color(QPalette.ColorRole.WindowText)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # --- Top Header Bar (Bottles style) ---
        header_bar = QFrame(self)
        header_bar.setObjectName("depsHeader")
        header_lay = QHBoxLayout(header_bar)
        header_lay.setContentsMargins(18, 10, 14, 10)
        header_lay.setSpacing(8)

        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        self.header_label = QLabel(t("deps.page_title"), header_bar)
        self.header_label.setObjectName("depsPageTitle")
        self.app_subtitle_label = QLabel(entry.name, header_bar)
        self.app_subtitle_label.setObjectName("depsAppSubtitle")
        title_box.addWidget(self.header_label)
        title_box.addWidget(self.app_subtitle_label)
        header_lay.addLayout(title_box)
        header_lay.addStretch()

        self.select_all_btn = QPushButton(t("deps.select_all"), header_bar)
        self.select_all_btn.setObjectName("secondaryHeaderBtn")
        self.select_all_btn.clicked.connect(self._on_toggle_select_all)
        header_lay.addWidget(self.select_all_btn)

        self.install_btn = QPushButton(t("deps.install_selected"), header_bar)
        self.install_btn.setObjectName("primaryInstallBtn")
        self.install_btn.clicked.connect(self._on_install_clicked)
        header_lay.addWidget(self.install_btn)

        self.search_toggle_btn = QToolButton(header_bar)
        self.search_toggle_btn.setObjectName("headerIconBtn")
        self.search_toggle_btn.setCheckable(True)
        self.search_toggle_btn.setIcon(_make_vector_icon("search", fg_color))
        self.search_toggle_btn.setIconSize(QSize(16, 16))
        self.search_toggle_btn.setFixedSize(32, 32)
        self.search_toggle_btn.setToolTip(t("deps.search_tooltip"))
        self.search_toggle_btn.toggled.connect(self._on_search_toggled)
        header_lay.addWidget(self.search_toggle_btn)

        self.header_menu_btn = QToolButton(header_bar)
        self.header_menu_btn.setObjectName("headerIconBtn")
        self.header_menu_btn.setIcon(_make_vector_icon("more", fg_color))
        self.header_menu_btn.setIconSize(QSize(16, 16))
        self.header_menu_btn.setFixedSize(32, 32)
        self.header_menu_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.header_menu_btn.setToolTip(t("deps.menu_tooltip"))
        header_menu = QMenu(self.header_menu_btn)
        self.install_profile_defaults_action = header_menu.addAction("")
        self.install_profile_defaults_action.triggered.connect(self._on_install_profile_defaults)
        header_menu.addSeparator()
        self.rescan_action = header_menu.addAction(t("deps.rescan"))
        self.rescan_action.triggered.connect(self._on_rescan)
        self.winetricks_action = header_menu.addAction(t("deps.open_winetricks"))
        self.winetricks_action.setEnabled(bool(self._caps.winetricks and self._entry.prefix_path.strip()))
        self.winetricks_action.triggered.connect(self._on_open_winetricks)
        self.header_menu_btn.setMenu(header_menu)
        header_lay.addWidget(self.header_menu_btn)

        root.addWidget(header_bar)

        # --- Collapsible Search & Category Filter Bar ---
        self.filter_bar = QFrame(self)
        self.filter_bar.setObjectName("depsFilterBar")
        filter_lay = QHBoxLayout(self.filter_bar)
        filter_lay.setContentsMargins(18, 8, 18, 8)
        filter_lay.setSpacing(10)

        self.search_edit = QLineEdit(self.filter_bar)
        self.search_edit.setPlaceholderText(t("deps.search_placeholder"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)
        filter_lay.addWidget(self.search_edit, 1)

        self.category_combo = QComboBox(self.filter_bar)
        self.category_combo.addItem(t("deps.filter_all"), "all")
        self.category_combo.addItem(t("deps.filter_detected"), "detected")
        self.category_combo.addItem(t("deps.filter_installed"), "installed")
        for cat in _CATEGORY_FILTER_KEYS:
            self.category_combo.addItem(_category_label(cat), cat)
        self.category_combo.currentIndexChanged.connect(self._apply_filters)
        filter_lay.addWidget(self.category_combo)

        self.filter_bar.setVisible(False)
        root.addWidget(self.filter_bar)

        search_shortcut = QShortcut(QKeySequence.StandardKey.Find, self)
        search_shortcut.activated.connect(self._focus_search)

        # --- Main Scrollable Content ---
        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)

        self._scroll_content = QWidget(self.scroll_area)
        self._content_layout = QVBoxLayout(self._scroll_content)
        self._content_layout.setContentsMargins(24, 18, 24, 20)
        self._content_layout.setSpacing(12)

        # Bottles-style intro + third-party proprietary license notice
        self.intro_label = QLabel(t("deps.intro_summary"), self._scroll_content)
        self.intro_label.setObjectName("depsIntroText")
        self.intro_label.setWordWrap(True)
        self._content_layout.addWidget(self.intro_label)

        self.license_label = QLabel(t("deps.intro_license"), self._scroll_content)
        self.license_label.setObjectName("depsIntroText")
        self.license_label.setWordWrap(True)
        self._content_layout.addWidget(self.license_label)

        self.warning_label = QLabel("", self._scroll_content)
        self.warning_label.setObjectName("depsWarningBanner")
        self.warning_label.setWordWrap(True)
        self._update_warning_banner()
        self._content_layout.addWidget(self.warning_label)

        # Dynamic container holding detected & catalog card groups
        self._cards_host = QWidget(self._scroll_content)
        self._cards_layout = QVBoxLayout(self._cards_host)
        self._cards_layout.setContentsMargins(0, 4, 0, 0)
        self._cards_layout.setSpacing(12)
        self._content_layout.addWidget(self._cards_host)

        self.empty_filter_label = QLabel(t("deps.empty_filter"), self._scroll_content)
        self.empty_filter_label.setObjectName("depsIntroText")
        self.empty_filter_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_filter_label.setVisible(False)
        self._content_layout.addWidget(self.empty_filter_label)

        self._content_layout.addStretch()
        self.scroll_area.setWidget(self._scroll_content)
        root.addWidget(self.scroll_area, 1)

        # --- Bottom Progress, Live Log & Footer ---
        bottom_panel = QFrame(self)
        bottom_panel.setObjectName("depsFooter")
        bottom_lay = QVBoxLayout(bottom_panel)
        bottom_lay.setContentsMargins(18, 10, 18, 12)
        bottom_lay.setSpacing(8)

        self.status_label = QLabel("", bottom_panel)
        self.status_label.setWordWrap(True)
        self.status_label.setVisible(False)
        bottom_lay.addWidget(self.status_label)

        self.progress_bar = QProgressBar(bottom_panel)
        self.progress_bar.setVisible(False)
        bottom_lay.addWidget(self.progress_bar)

        self.log_view = QPlainTextEdit(bottom_panel)
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(130)
        self.log_view.setVisible(False)
        bottom_lay.addWidget(self.log_view)

        footer_row = QHBoxLayout()
        footer_row.setContentsMargins(0, 0, 0, 0)
        footer_row.addStretch()
        self.close_btn = QPushButton(t("deps.close"), bottom_panel)
        self.close_btn.clicked.connect(self.accept)
        footer_row.addWidget(self.close_btn)
        bottom_lay.addLayout(footer_row)

        root.addWidget(bottom_panel)

        self._rebuild_rows()

    def _apply_stylesheet(self) -> None:
        self.setStyleSheet(
            """
            QFrame#depsHeader {
                border-bottom: 1px solid rgba(128, 128, 128, 0.22);
            }
            QFrame#depsFilterBar {
                border-bottom: 1px solid rgba(128, 128, 128, 0.18);
                background-color: rgba(128, 128, 128, 0.05);
            }
            QFrame#depsFooter {
                border-top: 1px solid rgba(128, 128, 128, 0.22);
            }
            QLabel#depsPageTitle {
                font-size: 15px;
                font-weight: 700;
            }
            QLabel#depsAppSubtitle {
                font-size: 11px;
                color: rgba(150, 150, 150, 0.95);
            }
            QLabel#depsIntroText {
                font-size: 12px;
                color: rgba(165, 165, 165, 0.95);
            }
            QLabel#depsSectionHeader {
                font-size: 12px;
                font-weight: 700;
                padding-top: 4px;
            }
            QLabel#depsWarningBanner {
                color: #e5a50a;
                background-color: rgba(229, 165, 10, 0.14);
                border: 1px solid rgba(229, 165, 10, 0.32);
                border-radius: 8px;
                padding: 8px 12px;
                font-weight: 600;
            }
            QFrame#depsCard {
                border: 1px solid rgba(128, 128, 128, 0.24);
                border-radius: 10px;
                background-color: rgba(128, 128, 128, 0.07);
            }
            QFrame#depRow {
                border-bottom: 1px solid rgba(128, 128, 128, 0.16);
                background-color: transparent;
            }
            QFrame#depRow[isLast="true"] {
                border-bottom: none;
            }
            QFrame#depRow:hover {
                background-color: rgba(128, 128, 128, 0.08);
            }
            QLabel#depTitle {
                font-size: 13px;
                font-weight: 600;
            }
            QLabel#depDesc {
                font-size: 12px;
                color: rgba(155, 155, 155, 0.95);
            }
            QLabel#categoryPill {
                border-radius: 10px;
                padding: 3px 10px;
                font-size: 11px;
                font-weight: 600;
                background-color: rgba(128, 128, 128, 0.22);
            }
            QFrame#rowActionDivider {
                color: rgba(128, 128, 128, 0.28);
            }
            QPushButton#primaryInstallBtn {
                background-color: #3584e4;
                color: #ffffff;
                border: none;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: 600;
            }
            QPushButton#primaryInstallBtn:hover {
                background-color: #4a93eb;
            }
            QPushButton#primaryInstallBtn:disabled {
                background-color: rgba(53, 132, 228, 0.35);
                color: rgba(255, 255, 255, 0.55);
            }
            QPushButton#secondaryHeaderBtn {
                border: 1px solid rgba(128, 128, 128, 0.28);
                border-radius: 6px;
                padding: 5px 12px;
                font-weight: 600;
                background-color: rgba(128, 128, 128, 0.14);
            }
            QPushButton#secondaryHeaderBtn:hover {
                background-color: rgba(128, 128, 128, 0.24);
            }
            QToolButton#headerIconBtn, QToolButton#rowIconBtn {
                border: none;
                border-radius: 6px;
                background-color: transparent;
            }
            QToolButton#headerIconBtn:hover, QToolButton#rowIconBtn:hover {
                background-color: rgba(128, 128, 128, 0.18);
            }
            QToolButton#headerIconBtn:checked {
                background-color: rgba(53, 132, 228, 0.24);
            }
            QToolButton#headerIconBtn::menu-indicator, QToolButton#rowIconBtn::menu-indicator {
                image: none;
                width: 0px;
            }
            """
        )

    def _effective_runner(self) -> str:
        return "wine" if (self._entry.runner == "umu" and not self._caps.umu_run) else self._entry.runner

    def _update_warning_banner(self) -> None:
        if not self._caps.winetricks:
            self.warning_label.setText(t("deps.warn_no_winetricks"))
            self.warning_label.setVisible(True)
        elif not self._caps.cabextract:
            self.warning_label.setText(t("deps.warn_no_cabextract"))
            self.warning_label.setVisible(True)
        else:
            self.warning_label.setVisible(False)

    def _can_install_dep(self, dep: DetectedDependency) -> bool:
        if dep.recommended_toggle in ("dxvk", "vkd3d"):
            return True
        if dep.bundled_installer_path and Path(dep.bundled_installer_path).is_file():
            return True
        return bool(self._caps.winetricks and dep.winetricks_verb)

    def _clear_cards(self) -> None:
        self._rows.clear()
        self._detected_rows.clear()
        self._catalog_rows.clear()
        while self._cards_layout.count():
            item = self._cards_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _build_card_group(
        self,
        deps: list[DetectedDependency],
        fg_color: QColor,
        precheck_safe_missing: bool,
    ) -> tuple[QFrame, list[_DependencyRowWidget]]:
        card = QFrame(self._cards_host)
        card.setObjectName("depsCard")
        card_lay = QVBoxLayout(card)
        card_lay.setContentsMargins(0, 0, 0, 0)
        card_lay.setSpacing(0)

        profile_default_ids = set(PROFILE_DEFAULT_DEPS.get(self._entry.profile, ()))
        rows: list[_DependencyRowWidget] = []
        for idx, dep in enumerate(deps):
            can_install = self._can_install_dep(dep)
            prechecked = (
                precheck_safe_missing
                and dep.source != "catalog"
                and dep.status == "missing"
                and dep.tier == "safe"
            )
            row = _DependencyRowWidget(
                dep=dep,
                can_install=can_install,
                prechecked=prechecked,
                fg_color=fg_color,
                is_profile_default=dep.spec_id in profile_default_ids,
                parent=card,
            )
            row.setProperty("isLast", idx == len(deps) - 1)
            row.selection_toggled.connect(self._sync_header_buttons)
            row.install_requested.connect(self._on_single_install)
            row.details_requested.connect(self._on_show_details)
            card_lay.addWidget(row)
            rows.append(row)
        return card, rows

    def _rebuild_rows(self) -> None:
        self._clear_cards()
        fg_color = self.palette().color(QPalette.ColorRole.WindowText)

        all_deps = build_catalog_dependencies(
            self._detected_deps,
            self._entry,
            self._effective_runner(),
            state_dir=self._paths.app_state_dir(self._entry.id),
        )
        detected_items = [d for d in all_deps if d.source != "catalog"]
        catalog_items = [d for d in all_deps if d.source == "catalog"]

        self._detected_section_label: QLabel | None = None
        self._detected_card: QFrame | None = None
        self._catalog_section_label: QLabel | None = None
        self._catalog_card: QFrame | None = None

        if detected_items:
            self._detected_section_label = QLabel(
                t("deps.section_detected", name=self._entry.name), self._cards_host
            )
            self._detected_section_label.setObjectName("depsSectionHeader")
            self._cards_layout.addWidget(self._detected_section_label)

            self._detected_card, det_rows = self._build_card_group(
                detected_items, fg_color=fg_color, precheck_safe_missing=True
            )
            self._detected_rows = det_rows
            self._rows.extend(det_rows)
            self._cards_layout.addWidget(self._detected_card)

        if catalog_items:
            if detected_items:
                self._catalog_section_label = QLabel(t("deps.section_catalog"), self._cards_host)
                self._catalog_section_label.setObjectName("depsSectionHeader")
                self._cards_layout.addWidget(self._catalog_section_label)

            self._catalog_card, cat_rows = self._build_card_group(
                catalog_items, fg_color=fg_color, precheck_safe_missing=False
            )
            self._catalog_rows = cat_rows
            self._rows.extend(cat_rows)
            self._cards_layout.addWidget(self._catalog_card)

        self._sync_profile_defaults_action()
        self._apply_filters()

    def _missing_profile_defaults(self) -> list[DetectedDependency]:
        defaults = profile_default_dependencies(
            self._entry.profile,
            self._entry,
            self._effective_runner(),
            state_dir=self._paths.app_state_dir(self._entry.id),
        )
        return [d for d in defaults if d.status == "missing"]

    def _sync_profile_defaults_action(self) -> None:
        profile_spec_ids = PROFILE_DEFAULT_DEPS.get(self._entry.profile, ())
        if not profile_spec_ids:
            self.install_profile_defaults_action.setVisible(False)
            return
        self.install_profile_defaults_action.setVisible(True)
        prof_label = translate_profile(self._entry.profile)
        missing = self._missing_profile_defaults()
        running = self._worker is not None and self._worker.isRunning()
        if missing:
            self.install_profile_defaults_action.setText(
                t("deps.install_profile_defaults", profile=prof_label, count=len(missing))
            )
            self.install_profile_defaults_action.setEnabled(
                not running and bool(self._caps.winetricks)
            )
        else:
            self.install_profile_defaults_action.setText(
                t("deps.profile_defaults_installed", profile=prof_label)
            )
            self.install_profile_defaults_action.setEnabled(False)

    def _on_install_profile_defaults(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        missing = self._missing_profile_defaults()
        if missing:
            self._start_install(missing)

    def _update_group_visibility(
        self,
        rows: list[_DependencyRowWidget],
        card: QFrame | None,
        section_label: QLabel | None,
        query: str,
        category_filter: str,
    ) -> int:
        visible_rows: list[_DependencyRowWidget] = []
        for row in rows:
            matched = row.matches_filter(query, category_filter)
            row.setVisible(matched)
            if matched:
                visible_rows.append(row)

        for idx, row in enumerate(visible_rows):
            is_last = idx == len(visible_rows) - 1
            if row.property("isLast") != is_last:
                row.setProperty("isLast", is_last)
                row.style().unpolish(row)
                row.style().polish(row)

        has_visible = bool(visible_rows)
        if card is not None:
            card.setVisible(has_visible)
        if section_label is not None:
            section_label.setVisible(has_visible)
        return len(visible_rows)

    def _apply_filters(self) -> None:
        query = self.search_edit.text().strip().lower()
        cat_filter = self.category_combo.currentData() or "all"

        vis_det = self._update_group_visibility(
            self._detected_rows, self._detected_card, self._detected_section_label, query, cat_filter
        )
        vis_cat = self._update_group_visibility(
            self._catalog_rows, self._catalog_card, self._catalog_section_label, query, cat_filter
        )
        self.empty_filter_label.setVisible((vis_det + vis_cat) == 0)
        self._sync_header_buttons()

    def _visible_selectable_rows(self) -> list[_DependencyRowWidget]:
        return [r for r in self._rows if not r.isHidden() and r.checkbox.isEnabled()]

    def _sync_header_buttons(self) -> None:
        running = self._worker is not None and self._worker.isRunning()
        if running:
            self.select_all_btn.setEnabled(False)
            self.install_btn.setEnabled(True)
            self.install_btn.setText(t("deps.cancel_install"))
            return

        selected_count = len(self.selected_dependencies())
        if selected_count > 0:
            self.install_btn.setText(t("deps.install_selected_count", count=selected_count))
            self.install_btn.setEnabled(True)
        else:
            self.install_btn.setText(t("deps.install_selected"))
            self.install_btn.setEnabled(False)

        selectable = self._visible_selectable_rows()
        self.select_all_btn.setEnabled(bool(selectable))
        if selectable and all(r.checkbox.isChecked() for r in selectable):
            self.select_all_btn.setText(t("deps.clear_selection"))
        else:
            self.select_all_btn.setText(t("deps.select_all"))

    def _on_search_toggled(self, checked: bool) -> None:
        self.filter_bar.setVisible(checked)
        if checked:
            self.search_edit.setFocus()
            self.search_edit.selectAll()
        else:
            self.search_edit.clear()
            self.category_combo.setCurrentIndex(0)

    def _focus_search(self) -> None:
        if not self.search_toggle_btn.isChecked():
            self.search_toggle_btn.setChecked(True)
        else:
            self.search_edit.setFocus()
            self.search_edit.selectAll()

    def _on_toggle_select_all(self) -> None:
        selectable = self._visible_selectable_rows()
        if not selectable:
            return
        all_checked = all(r.checkbox.isChecked() for r in selectable)
        target_state = not all_checked
        for row in selectable:
            row.checkbox.blockSignals(True)
            row.checkbox.setChecked(target_state)
            row.checkbox.blockSignals(False)
        self._sync_header_buttons()

    def selected_dependencies(self) -> list[DetectedDependency]:
        """Return all currently checked dependencies across detected and catalog groups."""
        return [row.dep for row in self._rows if row.checkbox.isChecked()]

    def visible_row_ids(self) -> list[str]:
        """Return ``spec_id``s of all currently visible dependency rows."""
        return [row.dep.spec_id for row in self._rows if not row.isHidden()]

    def _on_rescan(self) -> None:
        effective_runner = self._effective_runner()
        arch = "x86" if self._entry.wine_arch == "win32" else "x64"
        static_deps = (
            scan_binary_dependencies(Path(self._entry.source_path), arch=arch)
            if self._entry.source_path and Path(self._entry.source_path).is_file()
            else []
        )
        log_deps = analyze_app_log(self._paths.logs_dir / f"{self._entry.id}.log")
        self._detected_deps = merge_and_resolve_dependencies(
            static_deps,
            log_deps,
            self._entry,
            effective_runner,
            state_dir=self._paths.app_state_dir(self._entry.id),
        )
        self._rebuild_rows()

    def _on_open_winetricks(self) -> None:
        try:
            run_prefix_tool(self._entry, "winetricks", self._caps)
        except (OSError, ValueError, SandboxEnforcementError) as exc:
            QMessageBox.warning(
                self,
                t("settings.launch_failed_title"),
                t("settings.launch_failed_text", tool="winetricks", error=exc),
            )

    def _on_show_details(self, dep: DetectedDependency) -> None:
        spec = DEPENDENCY_CATALOG.get(dep.spec_id)
        body = t(
            "deps.details_body",
            id=dep.spec_id,
            name=dep.name,
            desc=_dep_description(dep),
            category=_category_label(dep.category),
            status=t(f"deps.status_{dep.status}"),
            verb=dep.winetricks_verb or "-",
            source=t(f"deps.source_{dep.source}"),
            evidence=dep.evidence or "-",
        )
        if spec and spec.notes_key:
            body = f"{body}\n\n{t(spec.notes_key)}"
        QMessageBox.information(self, t("deps.details_title", id=dep.spec_id), body)

    def _on_single_install(self, dep: DetectedDependency) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self._start_install([dep])

    def _on_install_clicked(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.request_cancel()
            return

        chosen = self.selected_dependencies()
        if not chosen:
            self.status_label.setText(t("deps.none_selected"))
            self.status_label.setVisible(True)
            return
        self._start_install(chosen)

    def _start_install(self, chosen: list[DetectedDependency]) -> None:
        if not chosen:
            return
        self.status_label.setVisible(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, len(chosen))
        self.progress_bar.setValue(0)
        self.log_view.setVisible(True)
        self.log_view.clear()
        self.rescan_action.setEnabled(False)
        self.install_profile_defaults_action.setEnabled(False)
        self.close_btn.setEnabled(False)
        for row in self._rows:
            row.set_busy(True)

        worker = _DepInstallWorker(
            deps=chosen,
            entry=self._entry,
            paths=self._paths,
            capabilities=self._caps,
            prefer_bundled=self._settings.prefer_bundled_redists,
            parent=self,
        )
        self._worker = worker
        worker.progress.connect(self._on_worker_progress)
        worker.log_line.connect(self._on_worker_log)
        worker.completed.connect(self._on_worker_completed)
        self._sync_header_buttons()
        worker.start()

    def _on_worker_progress(self, idx: int, total: int, name: str) -> None:
        self.progress_bar.setValue(idx - 1)
        self.status_label.setText(t("deps.installing_item", name=name, idx=idx, total=total))

    def _on_worker_log(self, text: str) -> None:
        self.log_view.appendPlainText(text.rstrip("\n"))

    def _on_worker_completed(
        self,
        updated_entry: AppEntry,
        results: list[DependencyInstallResult],
    ) -> None:
        self._worker = None
        self._entry = updated_entry
        self._registry.upsert_app(updated_entry)
        self.progress_bar.setValue(self.progress_bar.maximum())
        ok_count = sum(1 for r in results if r.success)
        fail_count = sum(1 for r in results if not r.success)
        self.rescan_action.setEnabled(True)
        self.close_btn.setEnabled(True)
        self._on_rescan()
        self.status_label.setText(t("deps.done_summary", ok=ok_count, failed=fail_count))
        self.status_label.setVisible(True)
