from __future__ import annotations

import html
import time
from datetime import datetime

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QBrush, QShowEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .decode import KIND_LABELS, DecodedFrame, Measurement, Node, format_time
from .theme import Theme, mono_font

MAX_ROWS = 5000
MAX_ADDRESS = 65519
POINT_GROUPS = ["bi", "bo", "counter", "ai", "ao"]
EXTRA_GROUPS = ["dbi", "frozen", "octet"]
GROUP_TITLES = {
    "bi": "Binary Inputs",
    "bo": "Binary Output Status",
    "counter": "Counters",
    "ai": "Analog Inputs",
    "ao": "Analog Output Status",
    "dbi": "Double-bit Binary Inputs",
    "frozen": "Frozen Counters",
    "octet": "Octet Strings",
}
ROLE = Qt.ItemDataRole.UserRole


def clock(timestamp: float) -> str:
    moment = datetime.fromtimestamp(timestamp)
    return moment.strftime("%H:%M:%S.") + f"{moment.microsecond // 1000:03d}"


def _tree(headers: list[str], *, flat: bool = True) -> QTreeWidget:
    tree = QTreeWidget()
    tree.setHeaderLabels(headers)
    tree.setRootIsDecorated(not flat)
    tree.setUniformRowHeights(True)
    tree.setAlternatingRowColors(True)
    tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    tree.header().setStretchLastSection(True)
    return tree


class PointsPanel(QWidget):
    point_selected = pyqtSignal(str, int)

    def __init__(self, theme: Theme) -> None:
        super().__init__()
        self.theme = theme
        self.tree = _tree(["Point", "Value", "Flags", "Updated", "Device time"], flat=False)
        self.tree.setColumnWidth(0, 80)
        self.tree.setColumnWidth(1, 100)
        self.tree.setColumnWidth(2, 130)
        self.tree.setColumnWidth(3, 100)
        self.groups: dict[str, QTreeWidgetItem] = {}
        self.items: dict[tuple[str, int], QTreeWidgetItem] = {}
        self.flashing: dict[tuple[str, int], float] = {}
        for kind in POINT_GROUPS:
            self._group(kind)
        self.hint = QLabel("No points yet. Connect and run an Integrity Poll to read every point.")
        self.hint.setWordWrap(True)
        self.hint.setStyleSheet(f"color: {theme.muted.name()}; padding: 2px 4px;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        layout.addWidget(self.tree)
        layout.addWidget(self.hint)
        self.timer = QTimer(self)
        self.timer.setInterval(250)
        self.timer.timeout.connect(self._fade)
        self.tree.itemSelectionChanged.connect(self._selected)

    def _group(self, kind: str) -> QTreeWidgetItem:
        if kind in self.groups:
            return self.groups[kind]
        item = QTreeWidgetItem([GROUP_TITLES.get(kind, kind)])
        font = item.font(0)
        font.setBold(True)
        item.setFont(0, font)
        item.setData(0, ROLE, None)
        order = POINT_GROUPS + EXTRA_GROUPS
        position = sum(1 for other in self.groups if order.index(other) < order.index(kind))
        self.tree.insertTopLevelItem(position, item)
        item.setFirstColumnSpanned(True)
        item.setExpanded(True)
        self.groups[kind] = item
        return item

    def clear(self) -> None:
        for kind in list(self.groups):
            group = self.groups[kind]
            group.takeChildren()
            group.setText(0, GROUP_TITLES.get(kind, kind))
        self.items.clear()
        self.flashing.clear()
        self.hint.show()

    def update_points(self, measurements: list[Measurement]) -> None:
        now = time.time()
        stamp = clock(now)
        touched = set()
        for m in measurements:
            key = (m.kind, m.index)
            item = self.items.get(key)
            if item is None:
                group = self._group(m.kind)
                item = _IndexItem([str(m.index)])
                item.setData(0, ROLE, key)
                group.addChild(item)
                self.items[key] = item
                touched.add(m.kind)
                changed = False
            else:
                changed = item.text(1) != m.value_text
            item.setText(1, m.value_text)
            if m.flags is not None:
                item.setText(2, m.flag_text or "none set")
                bad = not m.flags & 0x01
                item.setForeground(2, QBrush(self.theme.warn if bad else self.theme.text))
            if m.time is not None:
                item.setText(4, format_time(m.time))
            item.setText(3, stamp)
            if changed:
                self.flashing[key] = now + 1.0
                for column in range(5):
                    item.setBackground(column, QBrush(self.theme.flash))
        for kind in touched:
            group = self.groups[kind]
            group.sortChildren(0, Qt.SortOrder.AscendingOrder)
            group.setText(0, f"{GROUP_TITLES.get(kind, kind)} ({group.childCount()})")
        if self.items:
            self.hint.hide()
        if self.flashing and not self.timer.isActive():
            self.timer.start()

    def _fade(self) -> None:
        now = time.time()
        for key in [k for k, expiry in self.flashing.items() if expiry <= now]:
            del self.flashing[key]
            item = self.items.get(key)
            if item is not None:
                for column in range(5):
                    item.setBackground(column, QBrush())
        if not self.flashing:
            self.timer.stop()

    def _selected(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        key = items[0].data(0, ROLE)
        if key:
            self.point_selected.emit(key[0], key[1])


class _IndexItem(QTreeWidgetItem):
    def __lt__(self, other: QTreeWidgetItem) -> bool:
        try:
            return int(self.text(0)) < int(other.text(0))
        except ValueError:
            return self.text(0) < other.text(0)


class CommandPanel(QGroupBox):
    send = pyqtSignal(str, int, object, str, str)

    def __init__(self, theme: Theme) -> None:
        super().__init__("Command")
        self.theme = theme
        self.kind = QComboBox()
        self.kind.addItem("Binary output (CROB)", "crob")
        self.kind.addItem("Analog output (setpoint)", "analog")
        self.index = QSpinBox()
        self.index.setRange(0, 65535)
        self.operation = QComboBox()
        for name in ("LATCH_ON", "LATCH_OFF", "PULSE_ON", "PULSE_OFF"):
            self.operation.addItem(name.replace("_", " ").title(), name)
        self.value = QDoubleSpinBox()
        self.value.setRange(-1e12, 1e12)
        self.value.setDecimals(3)
        self.analog_type = QComboBox()
        self.analog_type.addItem("32-bit integer (g41v1)", "int32")
        self.analog_type.addItem("16-bit integer (g41v2)", "int16")
        self.analog_type.addItem("Single-precision float (g41v3)", "float32")
        self.analog_type.addItem("Double-precision float (g41v4)", "float64")
        self.mode = QComboBox()
        self.mode.addItem("SELECT then OPERATE", "sbo")
        self.mode.addItem("DIRECT OPERATE", "direct")
        self.button = QPushButton("Send Command")
        self.result = QLabel("No command sent yet.")
        self.result.setWordWrap(True)
        self.result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.form = QFormLayout()
        self.form.addRow("Type", self.kind)
        self.form.addRow("Index", self.index)
        self.form.addRow("Operation", self.operation)
        self.form.addRow("Value", self.value)
        self.form.addRow("Data type", self.analog_type)
        self.form.addRow("Mode", self.mode)
        layout = QVBoxLayout(self)
        layout.addLayout(self.form)
        layout.addWidget(self.button)
        layout.addWidget(self.result)
        layout.addStretch(1)
        self.kind.currentIndexChanged.connect(self._kind_changed)
        self.button.clicked.connect(self._send)
        self._kind_changed()

    def _kind_changed(self) -> None:
        analog = self.kind.currentData() == "analog"
        self.form.setRowVisible(self.operation, not analog)
        self.form.setRowVisible(self.value, analog)
        self.form.setRowVisible(self.analog_type, analog)

    def _send(self) -> None:
        kind = self.kind.currentData()
        value = self.value.value() if kind == "analog" else self.operation.currentData()
        self.result.setStyleSheet(f"color: {self.theme.muted.name()};")
        self.result.setText("Waiting for the outstation...")
        self.send.emit(kind, self.index.value(), value, self.mode.currentData(), self.analog_type.currentData())

    def select_point(self, kind: str, index: int) -> None:
        if kind == "bo":
            self.kind.setCurrentIndex(0)
            self.index.setValue(index)
        elif kind == "ao":
            self.kind.setCurrentIndex(1)
            self.index.setValue(index)

    def show_result(self, result) -> None:
        color = self.theme.ok if result.success else self.theme.error
        what = "CROB" if result.kind == "crob" else "Setpoint"
        text = f"<b>{html.escape(result.text)}</b>"
        if result.stages:
            text += f"<br>{what} {html.escape(result.detail)} on index {result.index}"
        if result.iin:
            text += f"<br>IIN: {html.escape(', '.join(result.iin))}"
        self.result.setStyleSheet(f"color: {color.name()};")
        self.result.setText(text)


class FramesPanel(QWidget):
    frame_selected = pyqtSignal(object)
    cleared = pyqtSignal()

    def __init__(self, theme: Theme) -> None:
        super().__init__()
        self.theme = theme
        self.count = 0
        self.following = True
        self.tree = _tree(["#", "Time", "Dir", "Src", "Dst", "Bytes", "Summary"])
        for column, width in enumerate((52, 96, 46, 52, 52, 50)):
            self.tree.setColumnWidth(column, width)
        self.auto_scroll = QCheckBox("Follow newest")
        self.auto_scroll.setChecked(True)
        self.clear_button = QPushButton("Clear")
        self.info = QLabel("")
        self.info.setStyleSheet(f"color: {theme.muted.name()};")
        bar = QHBoxLayout()
        bar.setContentsMargins(4, 2, 4, 2)
        bar.addWidget(self.auto_scroll)
        bar.addWidget(self.info, 1)
        bar.addWidget(self.clear_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(bar)
        layout.addWidget(self.tree)
        self.tree.itemSelectionChanged.connect(self._selected)
        self.clear_button.clicked.connect(self.clear)

    def clear(self) -> None:
        self.tree.clear()
        self.count = 0
        self.following = True
        self.info.setText("")
        self.cleared.emit()

    def add_frame(self, frame: DecodedFrame) -> None:
        self.count += 1
        outgoing = frame.direction == "tx"
        item = QTreeWidgetItem(
            [
                str(self.count),
                clock(frame.timestamp),
                "TX" if outgoing else "RX",
                "" if frame.source is None else str(frame.source),
                "" if frame.destination is None else str(frame.destination),
                str(len(frame.raw)),
                frame.summary,
            ]
        )
        item.setData(0, ROLE, frame)
        item.setToolTip(6, frame.summary)
        color = self.theme.tx if outgoing else self.theme.rx
        item.setForeground(2, QBrush(color))
        font = item.font(2)
        font.setBold(True)
        item.setFont(2, font)
        if not frame.valid or not frame.crc_ok:
            for column in range(7):
                item.setForeground(column, QBrush(self.theme.error))
        self.tree.addTopLevelItem(item)
        while self.tree.topLevelItemCount() > MAX_ROWS:
            self.tree.takeTopLevelItem(0)
        self.info.setText(f"{self.count} frames")
        if self.auto_scroll.isChecked():
            self.tree.scrollToBottom()
            if not self.tree.selectedItems() or self.following:
                self.following = True
                self.tree.setCurrentItem(item)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self.auto_scroll.isChecked():
            QTimer.singleShot(0, self.tree.scrollToBottom)

    def _selected(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        last = self.tree.topLevelItem(self.tree.topLevelItemCount() - 1)
        self.following = items[0] is last
        self.frame_selected.emit(items[0].data(0, ROLE))


class EventsPanel(QWidget):
    def __init__(self, theme: Theme) -> None:
        super().__init__()
        self.theme = theme
        self.count = 0
        self.tree = _tree(["Time", "Source", "Point", "Value", "Flags", "Device time", "Object"])
        for column, width in enumerate((96, 104, 160, 80, 104, 170)):
            self.tree.setColumnWidth(column, width)
        self.auto_scroll = QCheckBox("Follow newest")
        self.auto_scroll.setChecked(True)
        self.clear_button = QPushButton("Clear")
        self.info = QLabel("Events and unsolicited responses appear here.")
        self.info.setStyleSheet(f"color: {theme.muted.name()};")
        bar = QHBoxLayout()
        bar.setContentsMargins(4, 2, 4, 2)
        bar.addWidget(self.auto_scroll)
        bar.addWidget(self.info, 1)
        bar.addWidget(self.clear_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(bar)
        layout.addWidget(self.tree)
        self.clear_button.clicked.connect(self.clear)

    def clear(self) -> None:
        self.tree.clear()
        self.count = 0
        self.info.setText("Events and unsolicited responses appear here.")

    def add(self, measurements: list[Measurement], source: str) -> None:
        events = [m for m in measurements if m.event or source == "Unsolicited"]
        if not events:
            return
        stamp = clock(time.time())
        self.tree.setUpdatesEnabled(False)
        item = None
        for m in events:
            self.count += 1
            item = QTreeWidgetItem(
                [
                    stamp,
                    source,
                    f"{KIND_LABELS.get(m.kind, m.kind)} {m.index}",
                    m.value_text,
                    m.flag_text,
                    format_time(m.time),
                    f"g{m.group}v{m.variation}",
                ]
            )
            if source == "Unsolicited":
                item.setForeground(1, QBrush(self.theme.warn))
            self.tree.addTopLevelItem(item)
        while self.tree.topLevelItemCount() > MAX_ROWS:
            self.tree.takeTopLevelItem(0)
        self.tree.setUpdatesEnabled(True)
        self.info.setText(f"{self.count} events")
        if item is not None and self.auto_scroll.isChecked():
            self.tree.scrollToBottom()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self.auto_scroll.isChecked():
            QTimer.singleShot(0, self.tree.scrollToBottom)


class DetailPanel(QSplitter):
    def __init__(self, theme: Theme) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self.theme = theme
        self.frame: DecodedFrame | None = None
        self.tree = _tree(["Field", "Value"], flat=False)
        self.tree.setColumnWidth(0, 300)
        self.tree.setAlternatingRowColors(False)
        self.hex = QTextEdit()
        self.hex.setReadOnly(True)
        self.hex.setFont(mono_font())
        self.hex.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.legend = QLabel("Select a frame to decode it. Select a field to highlight its bytes.")
        self.legend.setWordWrap(True)
        self.legend.setStyleSheet(f"color: {theme.muted.name()}; padding: 2px 4px;")
        right = QWidget()
        box = QVBoxLayout(right)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(2)
        box.addWidget(self.hex)
        box.addWidget(self.legend)
        self.addWidget(self.tree)
        self.addWidget(right)
        self.setStretchFactor(0, 3)
        self.setStretchFactor(1, 1)
        self.setSizes([370, 170])
        self.tree.itemSelectionChanged.connect(self._selected)

    def clear(self) -> None:
        self.frame = None
        self.tree.clear()
        self.hex.clear()
        self.legend.setText("Select a frame to decode it. Select a field to highlight its bytes.")

    def show_frame(self, frame: DecodedFrame | None) -> None:
        if frame is None:
            self.clear()
            return
        self.frame = frame
        self.tree.clear()
        for node in frame.tree:
            item = self._item(node)
            self.tree.addTopLevelItem(item)
            self._expand(item, 2)
        self._render(frozenset())
        self.legend.setText(
            f"{len(frame.raw)} bytes. CRC bytes are dimmed. Select a field on the left to highlight its bytes."
        )

    def _item(self, node: Node) -> QTreeWidgetItem:
        item = QTreeWidgetItem([node.name, node.value])
        item.setData(0, ROLE, self._positions(node))
        item.setToolTip(1, node.value)
        if node.value.endswith("(INVALID)") or node.name in ("Truncated", "Undecoded"):
            item.setForeground(1, QBrush(self.theme.error))
        for child in node.children:
            item.addChild(self._item(child))
        if node.children and not self._is_leaf_group(node):
            font = item.font(0)
            font.setBold(True)
            item.setFont(0, font)
        return item

    @staticmethod
    def _is_leaf_group(node: Node) -> bool:
        return node.name.startswith("[")

    def _positions(self, node: Node) -> frozenset[int]:
        if node.raw:
            return frozenset(node.raw)
        found: set[int] = set()
        for child in node.children:
            found |= self._positions(child)
        return frozenset(found)

    def _expand(self, item: QTreeWidgetItem, depth: int) -> None:
        if depth <= 0:
            return
        item.setExpanded(True)
        for index in range(item.childCount()):
            self._expand(item.child(index), depth - 1)

    def _selected(self) -> None:
        items = self.tree.selectedItems()
        positions = items[0].data(0, ROLE) if items else frozenset()
        self._render(positions or frozenset())
        if not items or self.frame is None:
            return
        if positions:
            ordered = sorted(positions)
            span = f"byte {ordered[0]}" if len(ordered) == 1 else f"bytes {ordered[0]} to {ordered[-1]}"
            self.legend.setText(f"{items[0].text(0)}: {span} of {len(self.frame.raw)}. CRC bytes are dimmed.")
        else:
            self.legend.setText(
                f"{items[0].text(0)}: these bytes arrived in an earlier transport segment, "
                "one of the frames just above this one."
            )

    def _render(self, selected: frozenset[int]) -> None:
        if self.frame is None:
            return
        raw = self.frame.raw
        crc = self.frame.crc_indexes
        mark = self.theme.highlight.name()
        dim = self.theme.crc.name()
        offset_color = self.theme.muted.name()
        lines = []
        for start in range(0, len(raw), 16):
            chunk = raw[start : start + 16]
            cells = []
            for position, byte in enumerate(chunk, start):
                style = ""
                if position in selected:
                    style += f"background-color:{mark};"
                if position in crc:
                    style += f"color:{dim};"
                text = f"{byte:02X}"
                cells.append(f'<span style="{style}">{text}</span>' if style else text)
                if position - start == 7:
                    cells.append("")
            gap = " " * ((16 - len(chunk)) * 3 + (1 if len(chunk) <= 8 else 0))
            ascii_text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(
                f'<span style="color:{offset_color};">{start:04X}</span>  '
                + " ".join(cells)
                + gap
                + f'  <span style="color:{offset_color};">{html.escape(ascii_text)}</span>'
            )
        self.hex.setHtml(
            f'<pre style="font-family:\'{self.hex.font().family()}\'; margin:4px;">' + "\n".join(lines) + "</pre>"
        )
        if selected:
            spacing = self.hex.fontMetrics().lineSpacing()
            line = min(selected) // 16
            visible = self.hex.viewport().height()
            self.hex.verticalScrollBar().setValue(max(0, int(line * spacing - visible / 2 + spacing)))


class FindAddressDialog(QDialog):
    start = pyqtSignal(int, int)
    use_address = pyqtSignal(int)

    def __init__(self, theme: Theme, target: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.theme = theme
        self.address: int | None = None
        self.setWindowTitle("Find Outstation Address")
        self.setMinimumWidth(580)
        intro = QLabel(
            f"Search {target} for the DNP3 address of the outstation.\n\n"
            "Step 1 reads the frame many outstations send as soon as a master connects. "
            "Its source field is the outstation address.\n"
            "Step 2 runs only if nothing arrives. It sends Request Link Status to every address "
            "in the range and waits for the one that answers."
        )
        intro.setWordWrap(True)
        intro.setMinimumHeight(intro.heightForWidth(540))
        self.low = QSpinBox()
        self.low.setRange(0, MAX_ADDRESS)
        self.high = QSpinBox()
        self.high.setRange(0, MAX_ADDRESS)
        self.high.setValue(255)
        row = QHBoxLayout()
        row.addWidget(QLabel("Sweep addresses"))
        row.addWidget(self.low)
        row.addWidget(QLabel("to"))
        row.addWidget(self.high)
        row.addStretch(1)
        self.status = QLabel("Ready.")
        self.status.setWordWrap(True)
        self.status.setMinimumHeight(self.status.fontMetrics().lineSpacing() * 3)
        self.status.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.search = QPushButton("Search")
        self.search.setDefault(True)
        self.use = QPushButton("Use This Address")
        self.use.setEnabled(False)
        self.close_button = QPushButton("Close")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.search)
        buttons.addWidget(self.use)
        buttons.addWidget(self.close_button)
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.addWidget(intro)
        layout.addLayout(row)
        layout.addWidget(self.status)
        layout.addLayout(buttons)
        self.search.clicked.connect(self._search)
        self.use.clicked.connect(self._use)
        self.close_button.clicked.connect(self.reject)

    def _search(self) -> None:
        low, high = sorted((self.low.value(), self.high.value()))
        self.address = None
        self.search.setEnabled(False)
        self.use.setEnabled(False)
        self.status.setStyleSheet("")
        self.status.setText("Starting...")
        self.start.emit(low, high)

    def _use(self) -> None:
        if self.address is not None:
            self.use_address.emit(self.address)
            self.accept()

    def progress(self, text: str) -> None:
        self.status.setText(text + "...")

    def finished_search(self, result) -> None:
        self.search.setEnabled(True)
        self.address = result.address
        if result.address is None:
            self.status.setStyleSheet(f"color: {self.theme.error.name()};")
            self.status.setText(result.detail)
            return
        self.status.setStyleSheet(f"color: {self.theme.ok.name()};")
        self.status.setText(f"<b>Outstation address: {result.address}</b> (found by {result.method})<br>{html.escape(result.detail)}")
        self.use.setEnabled(True)
        self.use.setDefault(True)

