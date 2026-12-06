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
    QLineEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import secauth
from .commands import pulse_defaults
from .decode import KIND_LABELS, SECURITY_STAT_NAMES, DecodedFrame, Measurement, Node, format_time
from .discovery import ALL_PORTS, DEFAULT_PORT, MAX_HOSTS, MAX_HOSTS_ALL_PORTS, local_networks, parse_ports, parse_targets
from .theme import Theme, mono_font

MAX_ROWS = 5000
MAX_ADDRESS = 65519
POINT_GROUPS = ["bi", "bo", "counter", "ai", "ao"]
EXTRA_GROUPS = ["dbi", "frozen", "octet", "secstat"]
GROUP_TITLES = {
    "bi": "Binary Inputs",
    "bo": "Binary Output Status",
    "counter": "Counters",
    "ai": "Analog Inputs",
    "ao": "Analog Output Status",
    "dbi": "Double-bit Binary Inputs",
    "frozen": "Frozen Counters",
    "octet": "Octet Strings",
    "secstat": "Security Statistics",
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
        self.tree = _tree(["Point", "Value", "Flags", "Object", "From", "Class", "Updated"], flat=False)
        for column, width in enumerate((70, 84, 96, 104, 112, 46)):
            self.tree.setColumnWidth(column, width)
        header = self.tree.headerItem()
        header.setToolTip(3, "The object the value arrived in. Static is the current value, event is a recorded change.")
        header.setToolTip(4, "The poll or unsolicited response that delivered the value")
        header.setToolTip(5, "The event class of the point, known once an event for it arrives in a Class 1, 2 or 3 poll")
        self.groups: dict[str, QTreeWidgetItem] = {}
        self.items: dict[tuple[str, int], QTreeWidgetItem] = {}
        self.classes: dict[tuple[str, int], int] = {}
        self.flashing: dict[tuple[str, int], float] = {}
        for kind in POINT_GROUPS:
            self._group(kind)
        self.hint = QLabel("No points yet. Connect and run an Integrity Poll to read every point.")
        self.legend = QLabel(
            "Object shows what carried the value: static is the current value (Class 0), "
            "event is a recorded change (Class 1, 2 or 3)."
        )
        self.legend.setWordWrap(True)
        self.legend.setStyleSheet(f"color: {theme.muted.name()}; padding: 2px 4px;")
        self.hint.setWordWrap(True)
        self.hint.setStyleSheet(f"color: {theme.muted.name()}; padding: 2px 4px;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        layout.addWidget(self.tree)
        layout.addWidget(self.hint)
        layout.addWidget(self.legend)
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
        self.classes.clear()
        self.flashing.clear()
        self.hint.show()

    def update_points(self, measurements: list[Measurement], source: str = "") -> None:
        now = time.time()
        learned = int(source[6]) if source.startswith("Class ") and source[6:7] in "123" else None
        stamp = clock(now)
        touched = set()
        for m in measurements:
            key = (m.kind, m.index)
            item = self.items.get(key)
            if item is None:
                group = self._group(m.kind)
                item = _IndexItem([str(m.index)])
                item.setData(0, ROLE, key)
                if m.kind == "secstat" and m.index < len(SECURITY_STAT_NAMES):
                    for column in range(2):
                        item.setToolTip(column, SECURITY_STAT_NAMES[m.index])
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
            item.setText(3, f"g{m.group}v{m.variation} {'event' if m.event else 'static'}")
            item.setForeground(3, QBrush(self.theme.warn if m.event else self.theme.text))
            item.setText(4, source)
            if learned is not None and m.event:
                self.classes[key] = learned
            if key in self.classes:
                item.setText(5, str(self.classes[key]))
            item.setText(6, stamp)
            if m.time is not None:
                item.setToolTip(6, f"Device time {format_time(m.time)}")
            if changed:
                self.flashing[key] = now + 1.0
                for column in range(7):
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
                for column in range(7):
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
    send = pyqtSignal(str, int, object, str, str, str, int, int, int)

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
        self.trip_close = QComboBox()
        self.trip_close.addItem("None", "NUL")
        self.trip_close.addItem("Close", "CLOSE")
        self.trip_close.addItem("Trip", "TRIP")
        self.trip_close.setToolTip("The trip close code of the control block, used by breaker style outputs")
        self.on_time = QSpinBox()
        self.on_time.setRange(0, 2147483647)
        self.on_time.setSuffix(" ms")
        self.on_time.setToolTip("How long the output is held on in each pulse")
        self.off_time = QSpinBox()
        self.off_time.setRange(0, 2147483647)
        self.off_time.setSuffix(" ms")
        self.off_time.setToolTip("How long the output is held off in each pulse")
        self.count = QSpinBox()
        self.count.setRange(1, 255)
        self.count.setToolTip("How many times the pulse is repeated")
        self.value = QDoubleSpinBox()
        self.value.setRange(-1e12, 1e12)
        self.value.setDecimals(6)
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
        self.form.addRow("Trip or close", self.trip_close)
        self.form.addRow("On time", self.on_time)
        self.form.addRow("Off time", self.off_time)
        self.form.addRow("Count", self.count)
        self.form.addRow("Value", self.value)
        self.form.addRow("Data type", self.analog_type)
        self.form.addRow("Mode", self.mode)
        layout = QVBoxLayout(self)
        layout.addLayout(self.form)
        layout.addWidget(self.button)
        layout.addWidget(self.result)
        layout.addStretch(1)
        self.kind.currentIndexChanged.connect(self._kind_changed)
        self.operation.currentIndexChanged.connect(self._operation_changed)
        self.button.clicked.connect(self._send)
        self._operation_changed()

    def _is_pulse(self) -> bool:
        return self.kind.currentData() == "crob" and str(self.operation.currentData()).startswith("PULSE")

    def _operation_changed(self) -> None:
        if str(self.operation.currentData()).startswith("PULSE"):
            on_time, off_time = pulse_defaults(self.operation.currentData())
            self.on_time.setValue(on_time)
            self.off_time.setValue(off_time)
            self.count.setValue(1)
        self._kind_changed()

    def _kind_changed(self) -> None:
        analog = self.kind.currentData() == "analog"
        pulse = self._is_pulse()
        self.form.setRowVisible(self.operation, not analog)
        self.form.setRowVisible(self.trip_close, not analog)
        self.form.setRowVisible(self.on_time, pulse)
        self.form.setRowVisible(self.off_time, pulse)
        self.form.setRowVisible(self.count, pulse)
        self.form.setRowVisible(self.value, analog)
        self.form.setRowVisible(self.analog_type, analog)

    def _send(self) -> None:
        kind = self.kind.currentData()
        value = self.value.value() if kind == "analog" else self.operation.currentData()
        self.result.setStyleSheet(f"color: {self.theme.muted.name()};")
        self.result.setText("Waiting for the outstation...")
        self.send.emit(
            kind,
            self.index.value(),
            value,
            self.mode.currentData(),
            self.analog_type.currentData(),
            self.trip_close.currentData(),
            self.on_time.value() if self._is_pulse() else -1,
            self.off_time.value() if self._is_pulse() else -1,
            self.count.value() if self._is_pulse() else 1,
        )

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
        self.auto_selecting = False
        self.tree = _tree(["#", "Time", "Dir", "Src", "Dst", "Bytes", "Summary"])
        for column, width in enumerate((52, 96, 46, 52, 52, 50)):
            self.tree.setColumnWidth(column, width)
        self.auto_scroll = QCheckBox("Follow newest")
        self.auto_scroll.setChecked(True)
        self.auto_scroll.setToolTip("Select each new frame as it arrives. Selecting a frame yourself turns this off.")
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
        self.tree.itemPressed.connect(self._pressed)
        self.clear_button.clicked.connect(self.clear)

    def _pressed(self, *_) -> None:
        self.auto_scroll.setChecked(False)

    def clear(self) -> None:
        self.tree.clear()
        self.count = 0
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
            self.auto_selecting = True
            self.tree.setCurrentItem(item)
            self.auto_selecting = False

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self.auto_scroll.isChecked():
            QTimer.singleShot(0, self.tree.scrollToBottom)

    def _selected(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        if not self.auto_selecting:
            self.auto_scroll.setChecked(False)
        self.frame_selected.emit(items[0].data(0, ROLE))


class EventsPanel(QWidget):
    cleared = pyqtSignal()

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
        self.cleared.emit()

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
            gap = " " * ((16 - len(chunk)) * 3 + (1 if len(chunk) < 8 else 0))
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


class SecureAuthDialog(QDialog):
    def __init__(self, enabled: bool, user: int, key_text: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.key = b""
        self.setWindowTitle("Secure Authentication")
        self.setMinimumWidth(580)
        intro = QLabel(
            "Some outstations protect controls and writes with DNP3 Secure Authentication version 5. "
            "They answer a protected request with a challenge and only carry it out when the master proves "
            "it knows the key.\n\n"
            "Enter the user number and the update key that are configured on the outstation. "
            "When it connects, dnp3-master sets up session keys with them and then answers every challenge. "
            "The key is kept in memory only and is not saved."
        )
        intro.setWordWrap(True)
        intro.setMinimumHeight(intro.heightForWidth(540))
        self.enabled = QCheckBox("Use Secure Authentication")
        self.enabled.setChecked(enabled)
        self.user = QSpinBox()
        self.user.setRange(0, 65535)
        self.user.setValue(user)
        self.user.setToolTip("The default user in DNP3 Secure Authentication is number 1")
        self.key_edit = QLineEdit(key_text)
        self.key_edit.setFont(mono_font())
        self.key_edit.setPlaceholderText("32 hex digits for AES-128 or 64 for AES-256")
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_key = QCheckBox("Show")
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_edit, 1)
        key_row.addWidget(self.show_key)
        form = QFormLayout()
        form.addRow("User number", self.user)
        form.addRow("Update key", key_row)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setMinimumHeight(self.status.fontMetrics().lineSpacing() * 2)
        self.status.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.ok = QPushButton("OK")
        self.ok.setDefault(True)
        self.cancel = QPushButton("Cancel")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.ok)
        buttons.addWidget(self.cancel)
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.addWidget(intro)
        layout.addWidget(self.enabled)
        layout.addLayout(form)
        layout.addWidget(self.status)
        layout.addLayout(buttons)
        self.enabled.toggled.connect(self._toggled)
        self.show_key.toggled.connect(self._show_key)
        self.ok.clicked.connect(self._accept)
        self.cancel.clicked.connect(self.reject)
        self._toggled(enabled)

    def _toggled(self, enabled: bool) -> None:
        self.user.setEnabled(enabled)
        self.key_edit.setEnabled(enabled)
        self.show_key.setEnabled(enabled)
        self.status.setText("")

    def _show_key(self, shown: bool) -> None:
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password)

    def _accept(self) -> None:
        if self.enabled.isChecked():
            try:
                self.key = secauth.parse_update_key(self.key_edit.text())
            except secauth.AuthError as exc:
                self.status.setText(str(exc))
                return
        self.accept()


class FindAddressDialog(QDialog):
    start = pyqtSignal(int, int)
    stop = pyqtSignal()
    use_address = pyqtSignal(int)

    def __init__(self, theme: Theme, target: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.theme = theme
        self.address: int | None = None
        self.running = False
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
        if self.running:
            self.search.setEnabled(False)
            self.status.setText("Stopping...")
            self.stop.emit()
            return
        low, high = sorted((self.low.value(), self.high.value()))
        self.address = None
        self.running = True
        self.search.setText("Stop")
        self.use.setEnabled(False)
        self.low.setEnabled(False)
        self.high.setEnabled(False)
        self.status.setStyleSheet("")
        self.status.setText("Starting...")
        self.start.emit(low, high)

    def _use(self) -> None:
        if self.address is not None:
            self.use_address.emit(self.address)
            self.accept()

    def progress(self, text: str) -> None:
        if self.running:
            self.status.setText(text + "...")

    def finished_search(self, result) -> None:
        self.running = False
        self.search.setText("Search")
        self.search.setEnabled(True)
        self.low.setEnabled(True)
        self.high.setEnabled(True)
        self.address = result.address
        if result.address is None:
            stopped = result.detail == "Stopped."
            self.status.setStyleSheet("" if stopped else f"color: {self.theme.error.name()};")
            self.status.setText(result.detail)
            return
        self.status.setStyleSheet(f"color: {self.theme.ok.name()};")
        self.status.setText(f"<b>Outstation address: {result.address}</b> (found by {result.method})<br>{html.escape(result.detail)}")
        self.use.setEnabled(True)
        self.use.setDefault(True)


class DiscoverDialog(QDialog):
    start = pyqtSignal(object, object, int, int)
    stop = pyqtSignal()
    use_target = pyqtSignal(str, int, object)

    def __init__(self, theme: Theme, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.theme = theme
        self.running = False
        self.setWindowTitle("Discover Outstations")
        self.resize(760, 560)

        self.target = QComboBox()
        self.target.setEditable(True)
        for label, value in local_networks():
            self.target.addItem(label, value)
        self.target.setToolTip("A subnet (192.0.2.0/24), a range (192.0.2.10-50), a host, or several separated by commas")
        self.ports = QComboBox()
        self.ports.addItem(f"Default port ({DEFAULT_PORT})", str(DEFAULT_PORT))
        self.ports.addItem("Ports of my choice", "")
        self.ports.addItem("All ports (1 to 65535)", ALL_PORTS)
        self.custom_ports = QLineEdit()
        self.custom_ports.setPlaceholderText("20000, 20010-20020")
        self.low = QSpinBox()
        self.low.setRange(0, MAX_ADDRESS)
        self.high = QSpinBox()
        self.high.setRange(0, MAX_ADDRESS)
        self.high.setValue(255)
        sweep = QHBoxLayout()
        sweep.addWidget(self.low)
        sweep.addWidget(QLabel("to"))
        sweep.addWidget(self.high)
        sweep.addStretch(1)
        ports = QHBoxLayout()
        ports.addWidget(self.ports)
        ports.addWidget(self.custom_ports, 1)
        form = QFormLayout()
        form.addRow("Scan", self.target)
        form.addRow("Ports", ports)
        form.addRow("Addresses to try on a silent port", sweep)

        self.warning = QLabel(
            "A scan connects to every open port it finds. Many outstations accept one master at a time, "
            "so the scan can disconnect a master that is already talking to them. "
            "Scan only networks you own or are allowed to test."
        )
        self.warning.setWordWrap(True)
        self.warning.setStyleSheet(f"color: {theme.warn.name()};")
        self.warning.setMinimumHeight(self.warning.fontMetrics().lineSpacing() * 3)

        self.button = QPushButton("Start Scan")
        self.button.setDefault(True)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        run = QHBoxLayout()
        run.addWidget(self.button)
        run.addWidget(self.progress, 1)
        self.status = QLabel("Ready.")
        self.status.setWordWrap(True)
        self.status.setMinimumHeight(self.status.fontMetrics().lineSpacing() * 2)
        self.status.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)

        self.results = _tree(["Host", "Port", "Outstation address", "Found by"])
        self.results.setColumnWidth(0, 170)
        self.results.setColumnWidth(1, 80)
        self.results.setColumnWidth(2, 150)
        self.use = QPushButton("Use Selected")
        self.use.setEnabled(False)
        self.close_button = QPushButton("Close")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.use)
        buttons.addWidget(self.close_button)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addLayout(form)
        layout.addWidget(self.warning)
        layout.addLayout(run)
        layout.addWidget(self.status)
        layout.addWidget(self.results, 1)
        layout.addLayout(buttons)

        self.ports.currentIndexChanged.connect(self._ports_changed)
        self.button.clicked.connect(self._toggle)
        self.use.clicked.connect(self._use)
        self.close_button.clicked.connect(self.reject)
        self.results.itemSelectionChanged.connect(lambda: self.use.setEnabled(bool(self.results.selectedItems())))
        self.results.itemDoubleClicked.connect(lambda *_: self._use())
        self._ports_changed()

    def _ports_changed(self) -> None:
        self.custom_ports.setVisible(self.ports.currentData() == "")

    def _target_text(self) -> str:
        text = self.target.currentText().strip()
        index = self.target.findText(text)
        return self.target.itemData(index) if index >= 0 else text

    def _fail(self, text: str) -> None:
        self.status.setStyleSheet(f"color: {self.theme.error.name()};")
        self.status.setText(text)

    def _toggle(self) -> None:
        if self.running:
            self.button.setEnabled(False)
            self.status.setText("Stopping...")
            self.stop.emit()
            return
        port_text = self.ports.currentData() or self.custom_ports.text()
        try:
            ports = parse_ports(port_text)
            limit = MAX_HOSTS_ALL_PORTS if len(ports) > 1024 else MAX_HOSTS
            hosts = parse_targets(self._target_text(), limit)
        except ValueError as exc:
            self._fail(str(exc))
            return
        low, high = sorted((self.low.value(), self.high.value()))
        self.results.clear()
        self.use.setEnabled(False)
        self.running = True
        self.button.setText("Stop")
        self.status.setStyleSheet("")
        self.status.setText(
            f"Scanning {len(hosts)} host{'s' if len(hosts) != 1 else ''} on {len(ports)} port{'s' if len(ports) != 1 else ''}..."
        )
        self.progress.setRange(0, 0)
        for widget in (self.target, self.ports, self.custom_ports, self.low, self.high):
            widget.setEnabled(False)
        self.start.emit(hosts, ports, low, high)

    def on_progress(self, done: int, total: int, text: str) -> None:
        if not self.running:
            return
        self.progress.setRange(0, max(total, 1))
        self.progress.setValue(done)
        self.status.setText(text)

    def on_hit(self, hit) -> None:
        item = QTreeWidgetItem(
            [hit.host, str(hit.port), "" if hit.address is None else str(hit.address), hit.method]
        )
        item.setData(0, ROLE, hit)
        item.setToolTip(3, hit.detail)
        color = self.theme.ok if hit.confirmed else self.theme.muted
        for column in range(4):
            item.setForeground(column, QBrush(color))
        key = self._order(hit)
        position = 0
        while position < self.results.topLevelItemCount():
            if self._order(self.results.topLevelItem(position).data(0, ROLE)) > key:
                break
            position += 1
        self.results.insertTopLevelItem(position, item)

    @staticmethod
    def _order(hit) -> tuple:
        try:
            host = tuple(int(part) for part in hit.host.split("."))
        except ValueError:
            host = (999, hit.host)
        return (host, hit.port)

    def on_done(self, summary: str) -> None:
        self.running = False
        self.button.setText("Start Scan")
        self.button.setEnabled(True)
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        for widget in (self.target, self.ports, self.custom_ports, self.low, self.high):
            widget.setEnabled(True)
        found = any(self.results.topLevelItem(i).data(0, ROLE).confirmed for i in range(self.results.topLevelItemCount()))
        failed = summary.startswith(("The scan failed", "A scan of", "Disconnect"))
        color = self.theme.error if failed else self.theme.ok if found else self.theme.text
        self.status.setStyleSheet(f"color: {color.name()};")
        self.status.setText(summary)
        if self.results.topLevelItemCount() == 1:
            self.results.setCurrentItem(self.results.topLevelItem(0))

    def _use(self) -> None:
        items = self.results.selectedItems()
        if not items:
            return
        hit = items[0].data(0, ROLE)
        self.use_target.emit(hit.host, hit.port, hit.address)
        self.accept()

