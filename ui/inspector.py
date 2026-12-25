"""IPA analysis layout shared by the standalone app and JCTools."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from analyzer.utils import format_bytes
from models import IPAAnalysisResult

from .localization import tr
from .widgets.data_views import CopyableTable, SearchableText


_SECTION_SYMBOLS = {
    "Overview": "square.grid.2x2",
    "iTunes Metadata": "music.note.list",
    "Signing": "checkmark.seal",
    "Entitlements": "key",
    "Permissions": "lock.shield",
    "Mach-O": "cpu",
    "Frameworks": "shippingbox",
    "Extensions": "puzzlepiece.extension",
    "URL Schemes": "link",
    "Files": "folder",
    "Raw Data": "curlybraces",
}


def symbol(name: str, size: int, color: str = "#62a6ff") -> QIcon:
    """Tint the native macOS symbol, retaining a high-resolution pixmap on Retina."""
    image = QIcon.fromTheme(name).pixmap(QSize(size, size), 2.0)
    if image.isNull():
        return QIcon()
    painter = QPainter(image)
    painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceIn)
    painter.fillRect(image.rect(), QColor(color))
    painter.end()
    return QIcon(image)


class _FileLabel(QLabel):
    def __init__(self) -> None:
        super().__init__()
        self._caption = ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setObjectName("fileLabel")
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def set_file(self, result: IPAAnalysisResult) -> None:
        name = Path(result.ipa_path).name
        size = result.size_info.get("ipa_size")
        self.setToolTip(result.ipa_path)
        self._caption = f"{name}  ·  {format_bytes(size)}" if size else name
        self._elide()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._elide()

    def _elide(self) -> None:
        self.setText(self.fontMetrics().elidedText(self._caption, Qt.TextElideMode.ElideMiddle, self.width()))


class InspectorView(QWidget):
    def __init__(
        self,
        pages: list[tuple[str, QWidget]],
        navigation: QListWidget,
        stack: QStackedWidget,
        open_button: QPushButton,
        export_button: QPushButton,
    ) -> None:
        super().__init__()
        header = QFrame()
        header.setObjectName("toolHeader")
        badge = QLabel()
        badge.setObjectName("badge")
        badge.setFixedSize(36, 36)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setPixmap(symbol("doc.text.magnifyingglass", 26).pixmap(QSize(26, 26), self.devicePixelRatioF()))
        title = QLabel(tr("IPA Inspector"))
        title.setObjectName("toolTitle")
        self.file_label = _FileLabel()
        identity = QVBoxLayout()
        identity.setSpacing(2)
        identity.addWidget(title)
        identity.addWidget(self.file_label)

        open_button.setObjectName("openIpaButton")
        open_button.setIcon(symbol("folder", 16, "#ffffff"))
        export_button.setIcon(symbol("photo.on.rectangle", 16, "#e2e5eb"))
        toolbar = QHBoxLayout(header)
        toolbar.setContentsMargins(24, 12, 20, 12)
        toolbar.setSpacing(12)
        toolbar.addWidget(badge)
        toolbar.addLayout(identity, 1)
        toolbar.addWidget(export_button)
        toolbar.addWidget(open_button)

        browser = QFrame()
        browser.setObjectName("browser")
        sidebar = QFrame()
        sidebar.setFixedWidth(206)
        heading = QLabel(tr("Sections"))
        heading.setObjectName("sectionTitle")
        heading.setFixedHeight(48)
        navigation.setIconSize(QSize(22, 22))
        navigation.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        navigation.setSpacing(1)
        nav = QVBoxLayout(sidebar)
        nav.setContentsMargins(0, 0, 0, 0)
        nav.setSpacing(0)
        nav.addWidget(heading)
        nav.addWidget(navigation, 1)
        self.summaries: list[CopyableTable] = []
        self.empty_tables: list[tuple[CopyableTable, QLabel]] = []
        for row, (key, page) in enumerate(pages):
            navigation.item(row).setIcon(symbol(_SECTION_SYMBOLS[key], 22))
            self._prepare_page(key, page)

        split = QHBoxLayout(browser)
        split.setContentsMargins(1, 1, 1, 1)
        split.setSpacing(0)
        split.addWidget(sidebar)
        divider = QFrame()
        divider.setFixedWidth(1)
        divider.setStyleSheet("background: #32353a;")
        split.addWidget(divider)
        split.addWidget(stack, 1)
        body = QVBoxLayout()
        body.setContentsMargins(20, 18, 20, 0)
        body.addWidget(browser)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addLayout(body, 1)

    def _prepare_page(self, key: str, page: QWidget) -> None:
        layout = page.layout()
        layout.setContentsMargins(0, 0, 0, 8)
        layout.setSpacing(0)
        tabs = page.findChild(QTabWidget)
        if tabs:
            tabs.tabBar().setDrawBase(False)
            if key == "Overview":
                self.overview_tabs = tabs
        else:
            title = QLabel(tr(key))
            title.setObjectName("sectionTitle")
            title.setFixedHeight(48)
            layout.insertWidget(0, title)

        if key == "Files":
            page.tree.header().setStretchLastSection(False)
            page.tree.setIndentation(14)
            page.tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)
            page.findChild(QSplitter).setSizes([460, 540])

        for table in page.findChildren(CopyableTable):
            table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            table.setShowGrid(False)
            table.setAlternatingRowColors(False)
            table.verticalHeader().setDefaultSectionSize(32)
            if table is getattr(page, "summary", None):
                self.summaries.append(table)
                table.setObjectName("summary")
                table.horizontalHeader().hide()
                table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
                table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
                table.verticalHeader().setMinimumSectionSize(33)
                table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            else:
                empty = QLabel(tr("No items"))
                empty.setObjectName("noItems")
                empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
                QVBoxLayout(table.viewport()).addWidget(empty)
                self.empty_tables.append((table, empty))

        for viewer in page.findChildren(SearchableText):
            viewer.layout().setContentsMargins(16, 12, 16, 4)
            viewer.search.setClearButtonEnabled(True)
            viewer.next_button.setToolTip(tr("Next"))

    def set_result(self, result: IPAAnalysisResult) -> None:
        self.file_label.set_file(result)
        for table, empty in self.empty_tables:
            empty.setVisible(not table.rowCount())
        for table in self.summaries:
            label_width = 0
            for row in range(table.rowCount()):
                label = table.item(row, 0)
                label.setForeground(QColor("#a5abb6"))
                label_width = max(label_width, table.fontMetrics().horizontalAdvance(label.text()))
            table.setColumnWidth(0, max(140, label_width + 48))
        warnings = tr("Warnings")
        if result.errors:
            warnings += f" ({len(result.errors)})"
        self.overview_tabs.setTabText(2, warnings)


INSPECTOR_STYLE = """
QMainWindow, QWidget#emptyState { background: #111316; }
QLabel { color: #eef0f4; background: transparent; border: none; }
QFrame#toolHeader { background: #181b1f; border-bottom: 1px solid #303338; }
QLabel#badge { background: #1c2d41; border: 1px solid #314d72; border-radius: 9px; }
QLabel#toolTitle { font-size: 17px; font-weight: 600; }
QLabel#fileLabel, QLabel#emptyHint, QLabel#emptySubtitle, QLabel#noItems { color: #aaafb9; font-size: 12px; }
QLabel#emptyTitle { font-size: 20px; font-weight: 600; }
QFrame#dropPanel { border: 1px solid transparent; border-radius: 8px; }
QFrame#dropPanel[dragActive="true"] { background: #192637; border: 1px dashed #62a6ff; }
QPushButton {
    color: #e8eaf0; background: #2c3036; border: 1px solid #41454b; border-radius: 7px;
    font-size: 13px; font-weight: 500; min-height: 30px; padding: 0 14px;
}
QPushButton:hover { background: #373c43; }
QPushButton:pressed { background: #23262c; }
QPushButton#openIpaButton { background: #3885f5; border-color: #3885f5; color: white; font-weight: 600; }
QPushButton#openIpaButton:hover { background: #5096ff; }
QPushButton#openIpaButton:pressed { background: #2c6fcf; }
QWidget#emptyState QPushButton { min-width: 154px; min-height: 36px; }
QPushButton:disabled, QPushButton#openIpaButton:disabled { color: #898f97; background: #292d33; border-color: #32363c; }
QFrame#browser { background: #1b1e23; border: 1px solid #313439; border-radius: 8px; }
QLabel#sectionTitle { padding: 0 18px; font-size: 15px; font-weight: 600; border-bottom: 1px solid #32353a; }
QListWidget, QTableWidget, QTreeWidget {
    background: transparent; color: #e6e8ed; border: none; font-size: 13px;
    alternate-background-color: #1d2026; selection-background-color: #225ba8;
    selection-color: white;
}
QListWidget { padding: 7px; }
QListWidget::item { height: 36px; padding: 0 9px; border-radius: 6px; }
QListWidget::item:hover { background: #282c32; }
QListWidget::item:selected { color: white; background: #2a4365; }
QTabWidget::pane { border: none; border-top: 1px solid #32353a; }
QTabWidget::tab-bar { alignment: left; left: 6px; }
QTabBar { background: transparent; }
QTabBar::tab {
    color: #abb2bc; font-size: 13px; padding: 0 13px; height: 46px;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:selected { color: #73aeff; border-color: #3885f5; font-weight: 600; }
QTabBar::tab:hover:!selected { color: white; }
QHeaderView, QHeaderView::section {
    background: #202329; color: #b2b8c2; font-size: 12px;
    border: none; min-height: 31px;
}
QHeaderView::section { padding: 0 14px; }
QTableWidget::item { padding: 3px 14px; border-bottom: 1px solid #272a30; }
QTableWidget#summary { padding: 8px 0 0; }
QTableWidget#summary::item { border: none; }
QTreeWidget::item { padding: 5px 6px; }
QLineEdit, QPlainTextEdit {
    border: 1px solid #353942; background: #121519; color: #e5e9ee;
    selection-background-color: #225ba8; selection-color: white; border-radius: 6px; padding: 6px;
}
QLineEdit:focus, QPlainTextEdit:focus { border-color: #3885f5; }
QPlainTextEdit { font-size: 12px; padding: 10px; }
QSplitter::handle { background: #363940; width: 2px; height: 2px; }
QStatusBar { color: #abb1ba; font-size: 12px; background: #111316; padding: 4px 14px; }
QStatusBar::item { border: none; }
"""
