"""Reusable Qt widgets of the ADAPT GUI.

* :class:`DataTable`     - sortable/filterable table for lists of dicts (fast,
  Python-side sorting with cached display texts; "noise" rows hidden by default)
* :class:`KeyValueView`  - sectioned field/value tree
* :class:`JsonTreeView`  - lazily populated JSON tree with search
* :class:`LogView`       - colour-coded, line-capped log console (batched updates)
* :class:`VerdictBadge`, :class:`PathEdit`
* safe "open file / reveal in Explorer" helpers that never launch sample files
"""

from __future__ import annotations

import csv
import itertools
import json
import logging
import os
import re
import subprocess
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (QBrush, QDesktopServices, QFont, QGuiApplication, QKeySequence, QTextCharFormat,
                           QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView,
                               QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QTableView,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from adapt.gui import theme

log = logging.getLogger("adapt.gui")

DISPLAY = Qt.ItemDataRole.DisplayRole
TOOLTIP = Qt.ItemDataRole.ToolTipRole
FOREGROUND = Qt.ItemDataRole.ForegroundRole
FONT = Qt.ItemDataRole.FontRole
ALIGN = Qt.ItemDataRole.TextAlignmentRole
RECORD_ROLE = Qt.ItemDataRole.UserRole
EXTRA_ROLE = Qt.ItemDataRole.UserRole + 1

NUMERIC_KINDS = {"int", "number", "float", "size", "severity", "score", "duration", "count"}
_RIGHT_ALIGN = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
DISPLAY_LIMIT = 400
TOOLTIP_LIMIT = 4000

# files that may be opened with their default application (never executables / scripts)
SAFE_OPEN_EXTENSIONS = {".txt", ".log", ".json", ".csv", ".xml", ".yml", ".yaml", ".yar", ".yara", ".rules",
                        ".md", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".pcap", ".pcapng", ".etl", ".pml",
                        ".evtx", ".html", ".htm"}
# artefact kinds that may contain live malware -> only ever revealed in Explorer
UNSAFE_ARTIFACT_KINDS = {"dropped_file", "dropped", "memory_dump", "dump", "sample", "unpacked", "payload",
                         "extracted", "carved"}


# ==========================================================================
# small helpers
# ==========================================================================


def is_offscreen() -> bool:
    """True when running without a real display (unit tests / headless)."""
    try:
        return QGuiApplication.platformName().lower() in ("offscreen", "minimal")
    except Exception:  # pragma: no cover
        return False


def human_size(num: Any) -> str:
    try:
        value = float(num)
    except (TypeError, ValueError):
        return str(num or "")
    for unit in ("B", "KB", "MB", "GB"):
        if abs(value) < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def to_text(value: Any, kind: str = "text") -> str:
    """Display text of a report value."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if kind == "size" and isinstance(value, (int, float)):
        return human_size(value)
    if kind == "severity" and isinstance(value, (int, float)):
        return f"{theme.severity_key(value).replace('severity_', '')} ({int(value)})"
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".") if value != int(value) else str(int(value))
    if isinstance(value, (list, tuple, set)):
        parts = [to_text(v) for v in value]
        return ", ".join(p for p in parts if p)
    if isinstance(value, dict):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def single_line(text: str, limit: int = DISPLAY_LIMIT) -> str:
    if "\n" in text or "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " \u23ce ")
    if len(text) > limit:
        text = text[: limit - 1] + "\u2026"
    return text


def copy_to_clipboard(text: str) -> None:
    try:
        QGuiApplication.clipboard().setText(text or "")
    except Exception:  # pragma: no cover - no clipboard available
        log.debug("clipboard unavailable", exc_info=True)


def ask_yes_no(parent: Optional[QWidget], title: str, text: str, default: bool = False,
               informative: str = "") -> bool:
    """Modal Yes/No question. Offscreen (tests): returns ``default`` without blocking."""
    if is_offscreen():
        log.info("%s: %s -> %s (offscreen default)", title, text, "yes" if default else "no")
        return default
    box = QMessageBox(QMessageBox.Icon.Question, title, text,
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    if informative:
        box.setInformativeText(informative)
    box.setDefaultButton(QMessageBox.StandardButton.Yes if default else QMessageBox.StandardButton.No)
    box.setEscapeButton(QMessageBox.StandardButton.No)
    return box.exec() == QMessageBox.StandardButton.Yes


def show_message(parent: Optional[QWidget], title: str, text: str, level: str = "info",
                 details: str = "") -> None:
    """Modal information/warning/error box. Offscreen (tests): only logged."""
    if is_offscreen():
        log.log(logging.ERROR if level == "error" else logging.WARNING if level == "warning" else logging.INFO,
                "%s: %s", title, text)
        return
    icon = {"warning": QMessageBox.Icon.Warning, "error": QMessageBox.Icon.Critical}.get(
        level, QMessageBox.Icon.Information)
    box = QMessageBox(icon, title, text, QMessageBox.StandardButton.Ok, parent)
    if details:
        box.setDetailedText(details)
    box.exec()


def open_url(url: str) -> bool:
    if is_offscreen():
        log.info("(offscreen) would open %s", url)
        return False
    return bool(QDesktopServices.openUrl(QUrl(url)))


def open_local_path(path: str | Path) -> bool:
    """Open a folder or a *safe* file with its default application."""
    p = Path(path)
    if not p.exists():
        log.warning("Path does not exist: %s", p)
        return False
    if is_offscreen():
        log.info("(offscreen) would open %s", p)
        return False
    return bool(QDesktopServices.openUrl(QUrl.fromLocalFile(str(p))))


def reveal_in_explorer(path: str | Path) -> bool:
    """Show ``path`` in Windows Explorer (selected) without opening it."""
    p = Path(path)
    if not p.exists():
        target = p.parent if p.parent.exists() else None
        if target is None:
            log.warning("Path does not exist: %s", p)
            return False
        return open_local_path(target)
    if p.is_dir():
        return open_local_path(p)
    if is_offscreen():
        log.info("(offscreen) would reveal %s", p)
        return False
    if os.name == "nt":
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(f'explorer.exe /select,"{os.path.normpath(str(p))}"', creationflags=flags,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             close_fds=True)
            return True
        except OSError:
            log.debug("explorer /select failed", exc_info=True)
    return open_local_path(p.parent)


def open_artifact(path: str | Path, kind: str = "") -> bool:
    """Open a report artefact safely: viewer files are opened, anything else is only revealed."""
    p = Path(path)
    kind = (kind or "").lower()
    ext = p.suffix.lower()
    if p.is_dir():
        return open_local_path(p)
    if kind in UNSAFE_ARTIFACT_KINDS or ext not in SAFE_OPEN_EXTENSIONS:
        return reveal_in_explorer(p)
    if ext in (".html", ".htm") and kind not in ("report", "html_report", ""):
        return reveal_in_explorer(p)
    return open_local_path(p)


def muted_label(text: str = "", wrap: bool = True) -> QLabel:
    label = QLabel(text)
    label.setObjectName("mutedLabel")
    label.setWordWrap(wrap)
    return label


# ==========================================================================
# record table
# ==========================================================================


class Column:
    """Describes one table column of a list of records (dicts or objects)."""

    def __init__(self, title: str, key: Optional[str] = None, kind: str = "text",
                 getter: Optional[Callable[[Any], Any]] = None, width: Optional[int] = None,
                 max_width: int = 420, tooltip: str = "",
                 color: Optional[Callable[[Any, Any], Optional[str]]] = None):
        self.title = title
        self.key = key or title.lower()
        self.kind = kind
        self.getter = getter
        self.width = width
        self.max_width = max_width
        self.tooltip = tooltip
        self.color = color

    def value(self, record: Any) -> Any:
        if self.getter is not None:
            try:
                return self.getter(record)
            except Exception:
                return None
        if isinstance(record, dict):
            if self.key in record:
                return record.get(self.key)
            cur: Any = record
            for part in self.key.split("."):
                if not isinstance(cur, dict):
                    return None
                cur = cur.get(part)
            return cur
        return getattr(record, self.key, None)

    def text(self, value: Any) -> str:
        return to_text(value, self.kind)

    def color_name(self, value: Any, record: Any) -> Optional[str]:
        if self.color is not None:
            try:
                return self.color(value, record)
            except Exception:
                return None
        if value in (None, ""):
            return None
        if self.kind == "verdict":
            return theme.verdict_key(value)
        if self.kind == "severity":
            return theme.severity_key(value)
        if self.kind == "status":
            return theme.status_key(value)
        if self.kind == "level":
            key = theme.level_key(value)
            return None if key == "info" else key
        return None

    def sort_key(self, value: Any, text: str) -> tuple:
        if value is None or text == "":
            return (2, "")
        if isinstance(value, bool):
            return (0, float(value))
        if isinstance(value, (int, float)):
            return (0, float(value))
        if self.kind in NUMERIC_KINDS:
            try:
                return (0, float(str(value).strip()))
            except ValueError:
                pass
        return (1, text.lower())


class _Row:
    __slots__ = ("record", "order", "hidden", "texts", "colors", "search")

    def __init__(self, record: Any, order: int, hidden: bool):
        self.record = record
        self.order = order
        self.hidden = hidden
        self.texts: Optional[list[str]] = None
        self.colors: Optional[list[Optional[str]]] = None
        self.search: Optional[str] = None


class RecordTableModel(QAbstractTableModel):
    """Table model over a Python list of records with cached display texts."""

    def __init__(self, columns: Sequence[Column], parent=None, *,
                 hidden_predicate: Optional[Callable[[Any], bool]] = None,
                 search_extra: Optional[Callable[[Any], str]] = None,
                 row_color: Optional[Callable[[Any], Optional[str]]] = None):
        super().__init__(parent)
        self.columns = list(columns)
        self._rows: list[_Row] = []
        self._keys: dict[Any, _Row] = {}
        self._hidden_predicate = hidden_predicate
        self._search_extra = search_extra
        self.row_color = row_color
        self.sort_column = -1
        self.sort_order = Qt.SortOrder.AscendingOrder
        self._italic: Optional[QFont] = None

    # ------------------------------------------------------------ Qt API
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=DISPLAY):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and 0 <= section < len(self.columns):
            col = self.columns[section]
            if role == DISPLAY:
                return col.title
            if role == TOOLTIP:
                return col.tooltip or col.title
        return None

    def data(self, index, role=DISPLAY):
        if not index.isValid():
            return None
        r, c = index.row(), index.column()
        if r >= len(self._rows) or c >= len(self.columns):
            return None
        row = self._rows[r]
        if role == DISPLAY:
            return single_line(self._texts(row)[c])
        if role == TOOLTIP:
            text = self._texts(row)[c]
            if len(text) > 60 or "\n" in text:
                return text[:TOOLTIP_LIMIT] + ("\n\u2026" if len(text) > TOOLTIP_LIMIT else "")
            return None
        if role == FOREGROUND:
            self._texts(row)
            name = row.colors[c] if row.colors else None
            if name is None and self.row_color is not None:
                try:
                    name = self.row_color(row.record)
                except Exception:
                    name = None
            if name is None and row.hidden:
                name = "muted"
            return QBrush(theme.color(name)) if name else None
        if role == FONT:
            if row.hidden:
                if self._italic is None:
                    self._italic = QFont()
                    self._italic.setItalic(True)
                return self._italic
            return None
        if role == ALIGN:
            if self.columns[c].kind in NUMERIC_KINDS:
                return _RIGHT_ALIGN
            return None
        if role == RECORD_ROLE:
            return row.record
        return None

    # ------------------------------------------------------------ helpers
    def _is_hidden(self, record: Any) -> bool:
        if self._hidden_predicate is None:
            return False
        try:
            return bool(self._hidden_predicate(record))
        except Exception:
            return False

    def _texts(self, row: _Row) -> list[str]:
        if row.texts is None:
            texts, colors = [], []
            for col in self.columns:
                value = col.value(row.record)
                texts.append(col.text(value))
                colors.append(col.color_name(value, row.record))
            row.texts = texts
            row.colors = colors
        return row.texts

    def search_text(self, row: _Row) -> str:
        if row.search is None:
            parts = list(self._texts(row))
            if self._search_extra is not None:
                try:
                    parts.append(str(self._search_extra(row.record) or ""))
                except Exception:
                    pass
            row.search = "\x1f".join(parts).lower()
        return row.search

    def row_at(self, position: int) -> Optional[_Row]:
        return self._rows[position] if 0 <= position < len(self._rows) else None

    def record(self, position: int) -> Any:
        row = self.row_at(position)
        return row.record if row else None

    def records(self) -> list:
        return [row.record for row in sorted(self._rows, key=lambda r: r.order)]

    def text(self, position: int, column: int) -> str:
        row = self.row_at(position)
        return self._texts(row)[column] if row else ""

    def hidden_count(self) -> int:
        return sum(1 for row in self._rows if row.hidden)

    # ------------------------------------------------------------ updates
    def set_records(self, records: Iterable[Any], key_func: Optional[Callable[[Any], Any]] = None) -> None:
        self.beginResetModel()
        self._rows = [_Row(rec, i, self._is_hidden(rec)) for i, rec in enumerate(records or [])]
        self._keys = {}
        if key_func is not None:
            for row in self._rows:
                try:
                    self._keys[key_func(row.record)] = row
                except Exception:
                    pass
        if 0 <= self.sort_column < len(self.columns):
            self._sort_rows(self.sort_column, self.sort_order)
        self.endResetModel()

    def clear(self) -> None:
        self.set_records([])

    def upsert(self, key: Any, record: Any) -> None:
        """Insert ``record`` or replace the one stored under ``key``."""
        existing = self._keys.get(key)
        if existing is not None:
            existing.record = record
            existing.texts = existing.colors = existing.search = None
            existing.hidden = self._is_hidden(record)
            try:
                pos = self._rows.index(existing)
            except ValueError:
                return
            self.dataChanged.emit(self.index(pos, 0), self.index(pos, len(self.columns) - 1))
            return
        row = _Row(record, len(self._rows), self._is_hidden(record))
        pos = len(self._rows)
        self.beginInsertRows(QModelIndex(), pos, pos)
        self._rows.append(row)
        self._keys[key] = row
        self.endInsertRows()

    def refresh_colors(self) -> None:
        """Re-evaluate cached colours (theme switched)."""
        for row in self._rows:
            row.texts = row.colors = None
        if self._rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._rows) - 1, len(self.columns) - 1))

    def _sort_rows(self, column: int, order) -> None:
        if 0 <= column < len(self.columns):
            col = self.columns[column]
            keyed = []
            for row in self._rows:
                text = self._texts(row)[column]
                keyed.append((col.sort_key(col.value(row.record), text), row.order, row))
            keyed.sort(key=lambda t: (t[0], t[1]), reverse=(order == Qt.SortOrder.DescendingOrder))
            self._rows = [t[2] for t in keyed]
        else:
            self._rows.sort(key=lambda r: r.order)

    def sort(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        self.sort_column = column
        self.sort_order = order
        if not self._rows:
            return
        self.layoutAboutToBeChanged.emit()
        old_rows = list(self._rows)
        persistent = self.persistentIndexList()
        self._sort_rows(column, order)
        position = {id(row): i for i, row in enumerate(self._rows)}
        new_indexes = []
        for idx in persistent:
            if idx.isValid() and idx.row() < len(old_rows):
                new_indexes.append(self.index(position[id(old_rows[idx.row()])], idx.column()))
            else:
                new_indexes.append(QModelIndex())
        if persistent:
            self.changePersistentIndexList(persistent, new_indexes)
        self.layoutChanged.emit()


class RecordFilterProxy(QSortFilterProxyModel):
    """Word filter + hidden-row toggle + optional predicate; sorting is delegated to the source."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._terms: list[str] = []
        self._show_hidden = False
        self._predicate: Optional[Callable[[Any], bool]] = None

    def _change(self, mutate: Callable[[], None]) -> None:
        begin = getattr(self, "beginFilterChange", None)
        if begin is not None:
            begin()
            mutate()
            try:
                self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
            except TypeError:
                self.endFilterChange()
        else:  # pragma: no cover - older Qt
            mutate()
            self.invalidateFilter()

    def set_filter_text(self, text: str) -> None:
        terms = [t for t in (text or "").lower().split() if t]
        if terms != self._terms:
            self._change(lambda: setattr(self, "_terms", terms))

    def set_show_hidden(self, show: bool) -> None:
        if bool(show) != self._show_hidden:
            self._change(lambda: setattr(self, "_show_hidden", bool(show)))

    @property
    def show_hidden(self) -> bool:
        return self._show_hidden

    def set_predicate(self, predicate: Optional[Callable[[Any], bool]]) -> None:
        self._change(lambda: setattr(self, "_predicate", predicate))

    def refilter(self) -> None:
        self._change(lambda: None)

    def filterAcceptsRow(self, source_row, source_parent) -> bool:  # noqa: N802
        model = self.sourceModel()
        row = model.row_at(source_row) if isinstance(model, RecordTableModel) else None
        if row is None:
            return True
        if row.hidden and not self._show_hidden:
            return False
        if self._predicate is not None:
            try:
                if not self._predicate(row.record):
                    return False
            except Exception:
                return False
        if self._terms:
            text = model.search_text(row)
            return all(term in text for term in self._terms)
        return True

    def sort(self, column, order=Qt.SortOrder.AscendingOrder) -> None:
        model = self.sourceModel()
        if isinstance(model, RecordTableModel):
            model.sort(column, order)


class _TableView(QTableView):
    copy_requested = Signal()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Copy):
            self.copy_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class DataTable(QWidget):
    """Filterable, sortable table of records with copy/CSV export."""

    row_selected = Signal(object)    # record or None
    row_activated = Signal(object)   # record (double-click / Enter)

    def __init__(self, columns: Sequence[Column], parent=None, *,
                 hidden_predicate: Optional[Callable[[Any], bool]] = None,
                 hidden_label: str = "Show noise / whitelisted",
                 key_func: Optional[Callable[[Any], Any]] = None,
                 search_extra: Optional[Callable[[Any], str]] = None,
                 row_color: Optional[Callable[[Any], Optional[str]]] = None,
                 filter_placeholder: str = "Filter (all words must match)\u2026",
                 show_filter: bool = True, autosize: bool = True):
        super().__init__(parent)
        self._key_func = key_func
        self._autosize_enabled = autosize
        self._sized = False
        self.model = RecordTableModel(columns, self, hidden_predicate=hidden_predicate,
                                      search_extra=search_extra, row_color=row_color)
        self.proxy = RecordFilterProxy(self)
        self.proxy.setSourceModel(self.model)

        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(filter_placeholder)
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.setVisible(show_filter)
        self.controls = QHBoxLayout()
        self.controls.setContentsMargins(0, 0, 0, 0)
        self.hidden_check: Optional[QCheckBox] = None
        if hidden_predicate is not None:
            self.hidden_check = QCheckBox(hidden_label)
            self.hidden_check.setToolTip("Rows classified as background noise or whitelisted are hidden by default")
            self.hidden_check.toggled.connect(self.set_show_hidden)
        self.count_label = muted_label("", wrap=False)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.addWidget(self.filter_edit, 1)
        top.addLayout(self.controls)
        if self.hidden_check is not None:
            top.addWidget(self.hidden_check)
        top.addWidget(self.count_label)

        self.view = _TableView(self)
        self.view.setModel(self.proxy)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setAlternatingRowColors(True)
        self.view.setWordWrap(False)
        self.view.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 8)
        header = self.view.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setResizeContentsPrecision(150)
        try:
            header.setSortIndicatorClearable(True)
        except AttributeError:  # pragma: no cover - Qt < 6.1
            pass
        header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.view.setSortingEnabled(True)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._context_menu)
        self.view.copy_requested.connect(self.copy_selected)
        self.view.selectionModel().currentRowChanged.connect(self._current_changed)
        self.view.activated.connect(self._activated)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(top)
        layout.addWidget(self.view, 1)

        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(200)
        self._filter_timer.timeout.connect(self._apply_filter)
        self.filter_edit.textChanged.connect(lambda _t: self._filter_timer.start())
        for sig in (self.proxy.rowsInserted, self.proxy.rowsRemoved, self.proxy.modelReset, self.proxy.layoutChanged):
            sig.connect(self._update_count)
        theme.notifier().changed.connect(self._theme_changed)
        self._update_count()

    # ------------------------------------------------------------ data
    def set_records(self, records: Iterable[Any]) -> None:
        self.model.set_records(list(records or []), self._key_func)
        if self._autosize_enabled:
            self.autosize()
        self._update_count()

    def upsert(self, record: Any) -> None:
        key = self._key_func(record) if self._key_func else id(record)
        self.model.upsert(key, record)
        if not self._sized and self._autosize_enabled:
            self.autosize()
        self._update_count()

    def clear(self) -> None:
        self.model.clear()
        self._update_count()

    def records(self) -> list:
        return self.model.records()

    def visible_records(self) -> list:
        return [self.model.record(self.proxy.mapToSource(self.proxy.index(r, 0)).row())
                for r in range(self.proxy.rowCount())]

    def selected_records(self) -> list:
        rows = sorted({self.proxy.mapToSource(idx).row() for idx in self.view.selectionModel().selectedRows()})
        return [self.model.record(r) for r in rows]

    def current_record(self) -> Any:
        idx = self.view.currentIndex()
        if not idx.isValid():
            return None
        return self.model.record(self.proxy.mapToSource(idx).row())

    def row_count(self) -> int:
        return self.model.rowCount()

    def visible_count(self) -> int:
        return self.proxy.rowCount()

    def hidden_count(self) -> int:
        return self.model.hidden_count()

    def add_control(self, widget: QWidget) -> None:
        self.controls.addWidget(widget)

    def set_predicate(self, predicate: Optional[Callable[[Any], bool]]) -> None:
        self.proxy.set_predicate(predicate)
        self._update_count()

    def refilter(self) -> None:
        self.proxy.refilter()
        self._update_count()

    def set_show_hidden(self, show: bool) -> None:
        if self.hidden_check is not None and self.hidden_check.isChecked() != bool(show):
            self.hidden_check.setChecked(bool(show))  # re-enters via toggled
            return
        self.proxy.set_show_hidden(show)
        self._update_count()

    def set_filter_text(self, text: str) -> None:
        self.filter_edit.setText(text)
        self._filter_timer.stop()
        self._apply_filter()

    def select_row(self, visible_row: int = 0) -> None:
        if 0 <= visible_row < self.proxy.rowCount():
            self.view.selectRow(visible_row)
            self.view.setCurrentIndex(self.proxy.index(visible_row, 0))

    def sort_by(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        self.view.sortByColumn(column, order)

    def autosize(self) -> None:
        header = self.view.horizontalHeader()
        if self.model.rowCount() == 0:
            return
        self.view.resizeColumnsToContents()
        last = len(self.model.columns) - 1
        for i, col in enumerate(self.model.columns):
            width = self.view.columnWidth(i)
            if col.width:
                width = max(width, col.width)
            width = min(width, col.max_width)
            width = max(width, header.sectionSizeHint(i), 40)
            if i != last:
                self.view.setColumnWidth(i, width)
        self._sized = True

    # ------------------------------------------------------------ copy/export
    def _rows_as_text(self, records: list, header: bool = True) -> str:
        cols = self.model.columns
        lines = []
        if header:
            lines.append("\t".join(c.title for c in cols))
        for rec in records:
            lines.append("\t".join(c.text(c.value(rec)).replace("\t", " ").replace("\n", " ") for c in cols))
        return "\n".join(lines)

    def copy_selected(self) -> None:
        records = self.selected_records()
        if records:
            copy_to_clipboard(self._rows_as_text(records, header=len(records) > 1))

    def copy_cell(self, index) -> None:
        if index.isValid():
            src = self.proxy.mapToSource(index)
            copy_to_clipboard(self.model.text(src.row(), src.column()))

    def export_csv(self, path: str, visible_only: bool = True) -> int:
        records = self.visible_records() if visible_only else self.records()
        cols = self.model.columns
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)
            writer.writerow([c.title for c in cols])
            for rec in records:
                writer.writerow([c.text(c.value(rec)) for c in cols])
        return len(records)

    def _export_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export table", "table.csv", "CSV files (*.csv)")
        if path:
            try:
                count = self.export_csv(path)
                log.info("Exported %d row(s) to %s", count, path)
            except OSError as exc:
                show_message(self, "Export failed", str(exc), "error")

    def _context_menu(self, pos) -> None:
        index = self.view.indexAt(pos)
        menu = QMenu(self)
        act_cell = menu.addAction("Copy cell")
        act_cell.setEnabled(index.isValid())
        act_rows = menu.addAction("Copy selected rows")
        act_rows.setEnabled(bool(self.view.selectionModel().selectedRows()))
        act_all = menu.addAction("Copy all visible rows")
        menu.addSeparator()
        act_csv = menu.addAction("Export visible rows to CSV\u2026")
        chosen = menu.exec(self.view.viewport().mapToGlobal(pos))
        if chosen is act_cell:
            self.copy_cell(index)
        elif chosen is act_rows:
            self.copy_selected()
        elif chosen is act_all:
            copy_to_clipboard(self._rows_as_text(self.visible_records()))
        elif chosen is act_csv:
            self._export_dialog()

    # ------------------------------------------------------------ slots
    def _apply_filter(self) -> None:
        self.proxy.set_filter_text(self.filter_edit.text())
        self._update_count()

    def _update_count(self, *_args) -> None:
        total = self.model.rowCount()
        visible = self.proxy.rowCount()
        text = f"{visible} of {total}" if visible != total else f"{total} row{'s' if total != 1 else ''}"
        hidden = self.model.hidden_count()
        if hidden and not self.proxy.show_hidden:
            text += f" \u00b7 {hidden} hidden"
        self.count_label.setText(text)

    def _current_changed(self, current, _previous) -> None:
        if current.isValid():
            self.row_selected.emit(self.model.record(self.proxy.mapToSource(current).row()))
        else:
            self.row_selected.emit(None)

    def _activated(self, index) -> None:
        if index.isValid():
            self.row_activated.emit(self.model.record(self.proxy.mapToSource(index).row()))

    def _theme_changed(self, _name: str) -> None:
        self.model.refresh_colors()


# ==========================================================================
# key / value view
# ==========================================================================


class KeyValueView(QTreeWidget):
    """Two-column field/value list grouped in bold sections."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setColumnCount(2)
        self.setHeaderLabels(["Field", "Value"])
        self.setAlternatingRowColors(True)
        self.setUniformRowHeights(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setWordWrap(False)
        self.header().setStretchLastSection(True)
        self.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self._sections: list = []
        theme.notifier().changed.connect(self._theme_changed)

    def _theme_changed(self, _name: str) -> None:
        self.set_sections(self._sections)

    def set_sections(self, sections: Sequence[tuple[str, Sequence[tuple]]]) -> None:
        """``sections`` = [(title, [(field, value[, colour_name]), ...]), ...]."""
        self._sections = list(sections)
        self.clear()
        bold = QFont(self.font())
        bold.setBold(True)
        for title, rows in self._sections:
            parent = self.invisibleRootItem()
            if title:
                sec = QTreeWidgetItem([title, ""])
                sec.setFont(0, bold)
                sec.setForeground(0, QBrush(theme.color("group_title")))
                self.addTopLevelItem(sec)
                sec.setFirstColumnSpanned(True)
                parent = sec
            for entry in rows:
                field, value = entry[0], entry[1]
                colour = entry[2] if len(entry) > 2 else None
                text = value if isinstance(value, str) else to_text(value)
                item = QTreeWidgetItem([str(field), single_line(text, 1000)])
                if len(text) > 80 or "\n" in text:
                    item.setToolTip(1, text[:TOOLTIP_LIMIT])
                item.setData(1, RECORD_ROLE, text)
                if colour:
                    item.setForeground(1, QBrush(theme.color(colour)))
                parent.addChild(item)
        self.expandAll()
        self.resizeColumnToContents(0)
        if self.columnWidth(0) > 320:
            self.setColumnWidth(0, 320)

    def _menu(self, pos) -> None:
        item = self.itemAt(pos)
        menu = QMenu(self)
        act_value = menu.addAction("Copy value")
        act_row = menu.addAction("Copy selected rows")
        act_value.setEnabled(item is not None)
        chosen = menu.exec(self.viewport().mapToGlobal(pos))
        if chosen is act_value and item is not None:
            copy_to_clipboard(str(item.data(1, RECORD_ROLE) or item.text(1) or item.text(0)))
        elif chosen is act_row:
            lines = [f"{it.text(0)}\t{it.data(1, RECORD_ROLE) or it.text(1)}" for it in self.selectedItems()]
            copy_to_clipboard("\n".join(lines))


# ==========================================================================
# JSON tree
# ==========================================================================

_PLACEHOLDER = -1
_LOAD_MORE = -2
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return type(value).__name__


def _json_preview(value: Any) -> str:
    if isinstance(value, dict):
        return f"{{{len(value)} key{'s' if len(value) != 1 else ''}}}"
    if isinstance(value, (list, tuple)):
        return f"[{len(value)} item{'s' if len(value) != 1 else ''}]"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return single_line(str(value), 300)


def _scalar_text(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


class JsonTreeView(QWidget):
    """Lazily populated tree of a JSON-like structure with key/value search."""

    CHUNK = 500
    MAX_MATCHES = 2000
    MAX_VISIT = 400_000

    def __init__(self, parent=None, root_name: str = "root"):
        super().__init__(parent)
        self._data: Any = None
        self._root_name = root_name
        self._nodes: list[tuple[Any, tuple]] = []
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Search keys and values\u2026")
        self.filter_edit.setClearButtonEnabled(True)
        self.expand_button = QPushButton("Expand level")
        self.collapse_button = QPushButton("Collapse all")
        self.info_label = muted_label("", wrap=False)
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.addWidget(self.filter_edit, 1)
        top.addWidget(self.expand_button)
        top.addWidget(self.collapse_button)
        top.addWidget(self.info_label)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(3)
        self.tree.setHeaderLabels(["Key", "Value", "Type"])
        self.tree.setUniformRowHeights(True)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.header().setStretchLastSection(False)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tree.setColumnWidth(0, 280)
        self.tree.setColumnWidth(2, 70)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemExpanded.connect(self._expanded)
        self.tree.itemClicked.connect(self._clicked)
        self.tree.itemActivated.connect(self._clicked)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(top)
        layout.addWidget(self.tree, 1)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(300)
        self._timer.timeout.connect(self._rebuild)
        self.filter_edit.textChanged.connect(lambda _t: self._timer.start())
        self.expand_button.clicked.connect(self.expand_level)
        self.collapse_button.clicked.connect(self.tree.collapseAll)
        self._rebuild()

    # ------------------------------------------------------------ public
    def set_data(self, data: Any, root_name: Optional[str] = None) -> None:
        self._data = data
        if root_name:
            self._root_name = root_name
        self._rebuild()

    def data(self) -> Any:
        return self._data

    def set_filter_text(self, text: str) -> None:
        self.filter_edit.setText(text)
        self._timer.stop()
        self._rebuild()

    def top_level_count(self) -> int:
        return self.tree.topLevelItemCount()

    def expand_level(self) -> None:
        root = self.tree.invisibleRootItem()
        self.tree.setUpdatesEnabled(False)
        try:
            for i in range(root.childCount()):
                root.child(i).setExpanded(True)
        finally:
            self.tree.setUpdatesEnabled(True)

    # ------------------------------------------------------------ build
    def _register(self, value: Any, path: tuple) -> int:
        self._nodes.append((value, path))
        return len(self._nodes) - 1

    def _rebuild(self) -> None:
        self.tree.clear()
        self._nodes = []
        text = self.filter_edit.text().strip()
        data = self._data
        if data is None or (isinstance(data, (dict, list)) and not data):
            self.info_label.setText("no data")
            return
        self.tree.setUpdatesEnabled(False)
        try:
            if text:
                self._build_filtered(text.lower())
            elif isinstance(data, (dict, list, tuple)):
                root_id = self._register(data, ())
                self._add_children(self.tree.invisibleRootItem(), root_id, 0)
                self.info_label.setText(f"{len(data)} top-level entr{'ies' if len(data) != 1 else 'y'}")
            else:
                self._add_item(self.tree.invisibleRootItem(), self._root_name, data, ())
                self.info_label.setText("")
        finally:
            self.tree.setUpdatesEnabled(True)

    def _add_item(self, parent: QTreeWidgetItem, key: Any, value: Any, path: tuple,
                  lazy: bool = True) -> QTreeWidgetItem:
        node_id = self._register(value, path)
        label = f"[{key}]" if isinstance(key, int) else str(key)
        item = QTreeWidgetItem([label, _json_preview(value), _json_type(value)])
        item.setData(0, RECORD_ROLE, node_id)
        if isinstance(value, str) and (len(value) > 80 or "\n" in value):
            item.setToolTip(1, value[:TOOLTIP_LIMIT])
        if isinstance(value, (dict, list, tuple)):
            item.setForeground(1, QBrush(theme.color("muted")))
            if lazy and value:
                placeholder = QTreeWidgetItem(["\u2026"])
                placeholder.setData(0, RECORD_ROLE, _PLACEHOLDER)
                item.addChild(placeholder)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            item.setForeground(1, QBrush(theme.color("accent")))
        elif value is None or isinstance(value, bool):
            item.setForeground(1, QBrush(theme.color("suspicious")))
        parent.addChild(item)
        return item

    def _add_children(self, parent: QTreeWidgetItem, node_id: int, start: int) -> None:
        value, path = self._nodes[node_id]
        if isinstance(value, dict):
            entries = itertools.islice(value.items(), start, start + self.CHUNK)
        else:
            entries = enumerate(value[start:start + self.CHUNK], start)
        count = 0
        for key, child in entries:
            self._add_item(parent, key, child, path + (key,))
            count += 1
        remaining = len(value) - start - count
        if remaining > 0:
            more = QTreeWidgetItem([f"\u2026 {remaining} more (click to load)", "", ""])
            more.setData(0, RECORD_ROLE, _LOAD_MORE)
            more.setData(0, EXTRA_ROLE, [node_id, start + count])
            more.setForeground(0, QBrush(theme.color("accent")))
            parent.addChild(more)

    def _expanded(self, item: QTreeWidgetItem) -> None:
        if item.childCount() == 1 and item.child(0).data(0, RECORD_ROLE) == _PLACEHOLDER:
            item.takeChild(0)
            node_id = item.data(0, RECORD_ROLE)
            if isinstance(node_id, int) and 0 <= node_id < len(self._nodes):
                self.tree.setUpdatesEnabled(False)
                try:
                    self._add_children(item, node_id, 0)
                finally:
                    self.tree.setUpdatesEnabled(True)

    def _clicked(self, item: QTreeWidgetItem, _column: int = 0) -> None:
        if item.data(0, RECORD_ROLE) != _LOAD_MORE:
            return
        info = item.data(0, EXTRA_ROLE) or []
        if len(info) != 2:
            return
        node_id, offset = int(info[0]), int(info[1])
        parent = item.parent() or self.tree.invisibleRootItem()
        parent.removeChild(item)
        self.tree.setUpdatesEnabled(False)
        try:
            self._add_children(parent, node_id, offset)
        finally:
            self.tree.setUpdatesEnabled(True)

    def _build_filtered(self, term: str) -> None:
        matches: list[tuple] = []
        visited = 0
        truncated = False
        stack: list[tuple[Any, tuple]] = [(self._data, ())]
        while stack:
            value, path = stack.pop()
            visited += 1
            if visited > self.MAX_VISIT:
                truncated = True
                break
            key = path[-1] if path else None
            key_match = isinstance(key, str) and term in key.lower()
            if isinstance(value, dict):
                if key_match:
                    matches.append(path)
                stack.extend((v, path + (k,)) for k, v in reversed(list(value.items())))
            elif isinstance(value, (list, tuple)):
                if key_match:
                    matches.append(path)
                stack.extend((value[i], path + (i,)) for i in range(len(value) - 1, -1, -1))
            elif key_match or term in _scalar_text(value).lower():
                matches.append(path)
            if len(matches) >= self.MAX_MATCHES:
                truncated = True
                break
        root = self.tree.invisibleRootItem()
        items: dict[tuple, QTreeWidgetItem] = {}
        for path in matches:
            parent = root
            for depth in range(1, len(path) + 1):
                sub = path[:depth]
                item = items.get(sub)
                if item is None:
                    value = self._resolve(sub)
                    is_leaf = depth == len(path)
                    if parent is not root and parent.childCount() == 1 and \
                            parent.child(0).data(0, RECORD_ROLE) == _PLACEHOLDER:
                        parent.takeChild(0)
                    item = self._add_item(parent, sub[-1], value, sub, lazy=is_leaf)
                    if not is_leaf:
                        item.setExpanded(True)
                    items[sub] = item
                elif depth < len(path):
                    if item.childCount() == 1 and item.child(0).data(0, RECORD_ROLE) == _PLACEHOLDER:
                        item.takeChild(0)
                    item.setExpanded(True)
                parent = item
        self.info_label.setText(f"{len(matches)} match{'es' if len(matches) != 1 else ''}"
                                + (" (truncated)" if truncated else ""))

    def _resolve(self, path: tuple) -> Any:
        cur = self._data
        for part in path:
            try:
                cur = cur[part]
            except (KeyError, IndexError, TypeError):
                return None
        return cur

    # ------------------------------------------------------------ copy
    def path_text(self, path: tuple) -> str:
        text = self._root_name
        for part in path:
            if isinstance(part, int):
                text += f"[{part}]"
            elif _IDENT.match(str(part)):
                text += f".{part}"
            else:
                text += f"[{json.dumps(str(part))}]"
        return text

    def _node_of(self, item: QTreeWidgetItem) -> Optional[tuple[Any, tuple]]:
        node_id = item.data(0, RECORD_ROLE)
        if isinstance(node_id, int) and 0 <= node_id < len(self._nodes):
            return self._nodes[node_id]
        return None

    def _menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        node = self._node_of(item) if item is not None else None
        menu = QMenu(self)
        act_value = menu.addAction("Copy value")
        act_path = menu.addAction("Copy key path")
        act_json = menu.addAction("Copy as JSON")
        for act in (act_value, act_path, act_json):
            act.setEnabled(node is not None)
        chosen = menu.exec(self.tree.viewport().mapToGlobal(pos))
        if node is None or chosen is None:
            return
        value, path = node
        if chosen is act_value:
            copy_to_clipboard(_scalar_text(value) if not isinstance(value, (dict, list, tuple))
                              else _dumps(value))
        elif chosen is act_path:
            copy_to_clipboard(self.path_text(path))
        elif chosen is act_json:
            copy_to_clipboard(_dumps(value))


def _dumps(value: Any, limit: int = 5_000_000) -> str:
    try:
        text = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text if len(text) <= limit else text[:limit] + "\n... (truncated)"


# ==========================================================================
# log console
# ==========================================================================

_LEVEL_NUMBERS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "WARN": 30, "ERROR": 40, "CRITICAL": 50, "FATAL": 50}


class LogView(QWidget):
    """Colour-coded, line-capped log console; appends are batched every 100 ms."""

    LEVELS = (("Debug", 10), ("Info", 20), ("Warning", 30), ("Error", 40))

    def __init__(self, parent=None, max_lines: int = 5000):
        super().__init__(parent)
        self.max_lines = max(100, int(max_lines))
        self._buffer: deque = deque(maxlen=self.max_lines)
        self._pending: list = []
        self._min_level = 20
        self._has_text = False
        self._formats: dict[str, QTextCharFormat] = {}

        self.level_combo = QComboBox()
        for name, number in self.LEVELS:
            self.level_combo.addItem(name, number)
        self.level_combo.setCurrentIndex(1)
        self.level_combo.setToolTip("Minimum level shown")
        self.find_edit = QLineEdit()
        self.find_edit.setPlaceholderText("Find (Enter = next)\u2026")
        self.find_edit.setClearButtonEnabled(True)
        self.autoscroll_check = QCheckBox("Auto-scroll")
        self.autoscroll_check.setChecked(True)
        self.clear_button = QPushButton("Clear")
        self.save_button = QPushButton("Save\u2026")
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.addWidget(QLabel("Level:"))
        top.addWidget(self.level_combo)
        top.addWidget(self.find_edit, 1)
        top.addWidget(self.autoscroll_check)
        top.addWidget(self.clear_button)
        top.addWidget(self.save_button)

        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setUndoRedoEnabled(False)
        self.text.setMaximumBlockCount(self.max_lines)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.text.setFont(theme.monospace_font())
        self.text.setPlaceholderText("Log messages of the running analysis appear here.")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addLayout(top)
        layout.addWidget(self.text, 1)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self.flush)
        self.level_combo.currentIndexChanged.connect(self._level_changed)
        self.find_edit.returnPressed.connect(self.find_next)
        self.clear_button.clicked.connect(self.clear)
        self.save_button.clicked.connect(self._save_dialog)
        theme.notifier().changed.connect(self._theme_changed)

    # ------------------------------------------------------------ input
    def append_record(self, level: Any, message: Any, logger_name: str = "", sample: str = "") -> None:
        levelname = str(level or "INFO").upper()
        number = _LEVEL_NUMBERS.get(levelname, 20)
        text = str(message if message is not None else "")
        line = f"{time.strftime('%H:%M:%S')}  {levelname:<8} {text}"
        entry = (number, levelname, line)
        self._buffer.append(entry)
        if number >= self._min_level:
            self._pending.append(entry)
            if len(self._pending) > self.max_lines:
                del self._pending[: len(self._pending) - self.max_lines]
            if not self._timer.isActive():
                self._timer.start()

    def append_message(self, message: str, level: str = "INFO") -> None:
        self.append_record(level, message)

    def append_payload(self, payload: dict) -> None:
        """Append an ``EV_LOG`` payload (level, message, logger, sample)."""
        payload = payload or {}
        self.append_record(payload.get("level"), payload.get("message"), payload.get("logger", ""),
                           payload.get("sample", ""))

    # ------------------------------------------------------------ output
    def _format(self, levelname: str) -> QTextCharFormat:
        fmt = self._formats.get(levelname)
        if fmt is None:
            fmt = QTextCharFormat()
            fmt.setForeground(QBrush(theme.level_color(levelname)))
            if levelname in ("ERROR", "CRITICAL"):
                fmt.setFontWeight(QFont.Weight.Bold)
            self._formats[levelname] = fmt
        return fmt

    def flush(self) -> None:
        self._timer.stop()
        if not self._pending:
            return
        entries, self._pending = self._pending, []
        cursor = QTextCursor(self.text.document())
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.beginEditBlock()
        for _number, levelname, line in entries:
            if self._has_text:
                cursor.insertBlock()
            cursor.insertText(line, self._format(levelname))
            self._has_text = True
        cursor.endEditBlock()
        if self.autoscroll_check.isChecked():
            bar = self.text.verticalScrollBar()
            bar.setValue(bar.maximum())

    def _render_all(self) -> None:
        self._timer.stop()
        self.text.clear()
        self._has_text = False
        self._pending = [e for e in self._buffer if e[0] >= self._min_level]
        self.flush()

    def set_min_level(self, level: int) -> None:
        for i in range(self.level_combo.count()):
            if self.level_combo.itemData(i) == level:
                self.level_combo.setCurrentIndex(i)
                return

    def _level_changed(self, _index: int) -> None:
        self._min_level = int(self.level_combo.currentData() or 20)
        self._render_all()

    def clear(self) -> None:
        self._buffer.clear()
        self._pending = []
        self.text.clear()
        self._has_text = False

    def plain_text(self) -> str:
        self.flush()
        return self.text.toPlainText()

    def lines(self) -> list[str]:
        return [entry[2] for entry in self._buffer]

    def find_next(self) -> None:
        needle = self.find_edit.text()
        if not needle:
            return
        if not self.text.find(needle):
            cursor = self.text.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            self.text.setTextCursor(cursor)
            self.text.find(needle)

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.lines()) + "\n")

    def _save_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save log", "adapt_log.txt", "Text files (*.txt *.log)")
        if path:
            try:
                self.save(path)
            except OSError as exc:
                show_message(self, "Save failed", str(exc), "error")

    def _theme_changed(self, _name: str) -> None:
        self._formats.clear()
        self._render_all()


# ==========================================================================
# small widgets
# ==========================================================================


class VerdictBadge(QLabel):
    """Coloured verdict pill (MALICIOUS / SUSPICIOUS / CLEAN / UNKNOWN)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("verdictBadge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setMinimumWidth(110)
        self._verdict: Optional[str] = None
        self._score: Any = None
        theme.notifier().changed.connect(self._restyle)
        self.set_verdict(None)

    def set_verdict(self, verdict: Optional[str], score: Any = None) -> None:
        self._verdict = verdict
        self._score = score
        if not verdict:
            self.setText("NO REPORT")
        else:
            text = str(verdict).upper()
            if score not in (None, ""):
                text += f"  \u00b7  {score}"
            self.setText(text)
        self._restyle()

    @property
    def verdict(self) -> Optional[str]:
        return self._verdict

    def _restyle(self, *_args) -> None:
        self.setStyleSheet(theme.badge_style(self._verdict or "unknown"))


class PathEdit(QWidget):
    """Line edit with a Browse button (file, directory or save-file mode)."""

    textChanged = Signal(str)

    def __init__(self, mode: str = "file", parent=None, *, file_filter: str = "All files (*)",
                 placeholder: str = "", caption: str = ""):
        super().__init__(parent)
        self.mode = mode
        self.file_filter = file_filter
        self.caption = caption or ("Select folder" if mode == "dir" else "Select file")
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder)
        self.edit.setClearButtonEnabled(True)
        self.button = QPushButton("Browse\u2026")
        self.button.setAutoDefault(False)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.button)
        self.button.clicked.connect(self._browse)
        self.edit.textChanged.connect(self.textChanged)

    def text(self) -> str:
        return self.edit.text().strip()

    def setText(self, text: Any) -> None:  # noqa: N802
        self.edit.setText("" if text is None else str(text))

    def setPlaceholderText(self, text: str) -> None:  # noqa: N802
        self.edit.setPlaceholderText(text)

    def _start_dir(self) -> str:
        current = os.path.expandvars(self.text() or self.edit.placeholderText() or "")
        if current and os.path.isdir(current):
            return current
        if current and os.path.isdir(os.path.dirname(current)):
            return current
        return ""

    def _browse(self) -> None:
        start = self._start_dir()
        if self.mode == "dir":
            path = QFileDialog.getExistingDirectory(self, self.caption, start)
        elif self.mode == "save":
            path, _ = QFileDialog.getSaveFileName(self, self.caption, start, self.file_filter)
        else:
            path, _ = QFileDialog.getOpenFileName(self, self.caption, start, self.file_filter)
        if path:
            self.edit.setText(os.path.normpath(path))


def make_tool_button(text: str, tooltip: str = "", slot: Optional[Callable] = None) -> QPushButton:
    button = QPushButton(text)
    button.setAutoDefault(False)
    if tooltip:
        button.setToolTip(tooltip)
    if slot is not None:
        button.clicked.connect(slot)
    return button


__all__ = [
    "Column", "RecordTableModel", "RecordFilterProxy", "DataTable", "KeyValueView", "JsonTreeView", "LogView",
    "VerdictBadge", "PathEdit", "is_offscreen", "to_text", "single_line", "copy_to_clipboard", "ask_yes_no",
    "show_message", "open_url", "open_local_path", "reveal_in_explorer", "open_artifact", "muted_label",
    "human_size", "make_tool_button", "RECORD_ROLE", "SAFE_OPEN_EXTENSIONS", "UNSAFE_ARTIFACT_KINDS",
]
