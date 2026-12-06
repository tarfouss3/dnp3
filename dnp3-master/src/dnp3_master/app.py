from __future__ import annotations

import argparse
import html
import sys

from PyQt6.QtCore import QSettings, Qt
from PyQt6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .engine import CONNECTED, CONNECTING, DISCONNECTED, Engine
from .panels import (
    MAX_ADDRESS,
    CommandPanel,
    DetailPanel,
    DiscoverDialog,
    EventsPanel,
    FindAddressDialog,
    FramesPanel,
    PointsPanel,
    SecureAuthDialog,
)
from .theme import current_theme


def _separator() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.VLine)
    line.setFrameShadow(QFrame.Shadow.Sunken)
    return line


class MainWindow(QMainWindow):
    def __init__(self, settings: QSettings | None = None) -> None:
        super().__init__()
        self.settings = settings
        self.theme = current_theme()
        self.engine = Engine(self)
        self.dialog: FindAddressDialog | None = None
        self.discover_dialog: DiscoverDialog | None = None
        self.busy = False
        self.searching = False
        self.alive = False
        self.state = DISCONNECTED
        self.tx = 0
        self.rx = 0
        self.auth_enabled = False
        self.auth_user = 1
        self.auth_key = b""
        self.auth_key_text = ""
        self.setWindowTitle("DNP3 Master")
        self.resize(1500, 900)

        self.host = QLineEdit("127.0.0.1")
        self.host.setMinimumWidth(170)
        self.host.setPlaceholderText("host or IP address")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(20000)
        self.master = QSpinBox()
        self.master.setRange(0, MAX_ADDRESS)
        self.master.setValue(1)
        self.outstation = QSpinBox()
        self.outstation.setRange(0, MAX_ADDRESS)
        self.outstation.setValue(10)
        self.discover = QPushButton("Discover")
        self.discover.setToolTip("Scan a subnet for DNP3 outstations when you do not know the host or the port")
        self.find = QPushButton("Find Address")
        self.find.setToolTip("Find the outstation address on this host and port when you do not know it")
        self.secure = QPushButton("Secure Auth: off")
        self.secure.setToolTip(
            "Set the user number and update key for an outstation that uses DNP3 Secure Authentication"
        )
        self.connect_button = QPushButton("Connect")
        self.connect_button.setDefault(True)
        self.connect_button.setMinimumWidth(110)
        self.lamp = QLabel()
        self.lamp.setFixedSize(12, 12)

        connection = QHBoxLayout()
        connection.addWidget(self.discover)
        connection.addWidget(_separator())
        connection.addWidget(QLabel("Host"))
        connection.addWidget(self.host, 1)
        connection.addWidget(QLabel("Port"))
        connection.addWidget(self.port)
        connection.addWidget(QLabel("Master address"))
        connection.addWidget(self.master)
        connection.addWidget(QLabel("Outstation address"))
        connection.addWidget(self.outstation)
        connection.addWidget(self.find)
        connection.addWidget(self.secure)
        connection.addWidget(_separator())
        connection.addWidget(self.lamp)
        connection.addWidget(self.connect_button)

        self.integrity = QPushButton("Integrity Poll")
        self.integrity.setToolTip("READ Class 0, 1, 2 and 3: every point and every stored event (Ctrl+I)")
        self.event = QPushButton("Event Poll")
        self.event.setToolTip("READ Class 1, 2 and 3: only the stored events (Ctrl+E)")
        self.class_poll = QPushButton("Class Poll")
        self.class_poll.setToolTip("READ a single class. An event that arrives this way tells you its class.")
        class_menu = QMenu(self.class_poll)
        for number, text in (
            (0, "Class 0  (static data only)"),
            (1, "Class 1 events"),
            (2, "Class 2 events"),
            (3, "Class 3 events"),
        ):
            class_menu.addAction(text, lambda n=number: self.engine.class_poll(n))
        self.class_poll.setMenu(class_menu)
        self.auto = QCheckBox("Auto poll")
        self.auto_kind = QComboBox()
        self.auto_kind.addItem("Event poll", "event")
        self.auto_kind.addItem("Integrity poll", "integrity")
        self.auto_interval = QDoubleSpinBox()
        self.auto_interval.setRange(0.5, 3600)
        self.auto_interval.setDecimals(1)
        self.auto_interval.setValue(5)
        self.auto_interval.setSuffix(" s")
        self.unsol_on = QPushButton("Enable Unsolicited")
        self.unsol_on.setToolTip("Ask the outstation to report events on its own")
        self.unsol_off = QPushButton("Disable Unsolicited")
        self.unsol_off.setToolTip("Ask the outstation to stop reporting events on its own")
        self.clear_restart = QPushButton("Clear Restart")
        self.clear_restart.setToolTip(
            "WRITE 0 to IIN bit 7. An outstation sets DEVICE_RESTART when it starts and keeps it until a master clears it."
        )
        self.poll_on_connect = QCheckBox("Integrity poll on connect")
        self.poll_on_connect.setChecked(True)

        polling = QHBoxLayout()
        polling.addWidget(self.integrity)
        polling.addWidget(self.event)
        polling.addWidget(self.class_poll)
        polling.addWidget(_separator())
        polling.addWidget(self.auto)
        polling.addWidget(self.auto_kind)
        polling.addWidget(QLabel("every"))
        polling.addWidget(self.auto_interval)
        polling.addWidget(_separator())
        polling.addWidget(self.unsol_on)
        polling.addWidget(self.unsol_off)
        polling.addWidget(_separator())
        polling.addWidget(self.clear_restart)
        polling.addStretch(1)
        polling.addWidget(self.poll_on_connect)

        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.banner_close = QPushButton("Dismiss")
        self.banner_box = QFrame()
        banner_layout = QHBoxLayout(self.banner_box)
        banner_layout.setContentsMargins(8, 4, 8, 4)
        banner_layout.addWidget(self.banner, 1)
        banner_layout.addWidget(self.banner_close)
        self.banner_box.hide()

        self.points = PointsPanel(self.theme)
        self.command = CommandPanel(self.theme)
        self.frames = FramesPanel(self.theme)
        self.events = EventsPanel(self.theme)
        self.detail = DetailPanel(self.theme)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.frames, "Frames")
        self.tabs.addTab(self.events, "Events")

        left = QSplitter(Qt.Orientation.Vertical)
        left.addWidget(self.points)
        left.addWidget(self.command)
        left.setStretchFactor(0, 3)
        left.setStretchFactor(1, 1)
        right = QSplitter(Qt.Orientation.Vertical)
        right.addWidget(self.tabs)
        right.addWidget(self.detail)
        right.setStretchFactor(0, 1)
        right.setStretchFactor(1, 2)
        self.main_split = QSplitter(Qt.Orientation.Horizontal)
        self.main_split.addWidget(left)
        self.main_split.addWidget(right)
        self.main_split.setStretchFactor(0, 2)
        self.main_split.setStretchFactor(1, 3)
        self.main_split.setSizes([680, 820])
        left.setSizes([470, 320])
        right.setSizes([250, 540])

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(8, 8, 8, 4)
        layout.setSpacing(6)
        layout.addLayout(connection)
        layout.addLayout(polling)
        layout.addWidget(self.banner_box)
        layout.addWidget(self.main_split, 1)
        self.setCentralWidget(central)

        self.iin_label = QLabel("IIN: none received")
        self.counter_label = QLabel("TX 0   RX 0")
        self.secure_label = QLabel("")
        self.secure_separator = _separator()
        self.secure_label.hide()
        self.secure_separator.hide()
        self.statusBar().addPermanentWidget(self.secure_label)
        self.statusBar().addPermanentWidget(self.secure_separator)
        self.statusBar().addPermanentWidget(self.iin_label)
        self.statusBar().addPermanentWidget(_separator())
        self.statusBar().addPermanentWidget(self.counter_label)
        self.statusBar().showMessage("Not connected.")

        self.connect_button.clicked.connect(self._toggle_connection)
        self.find.clicked.connect(self._open_find)
        self.secure.clicked.connect(self._open_secure)
        self.discover.clicked.connect(self._open_discover)
        self.integrity.clicked.connect(self.engine.integrity_poll)
        self.event.clicked.connect(self.engine.event_poll)
        self.auto.toggled.connect(self._auto_changed)
        self.auto_kind.currentIndexChanged.connect(self._auto_changed)
        self.auto_interval.valueChanged.connect(self._auto_changed)
        self.unsol_on.clicked.connect(lambda: self.engine.set_unsolicited(True))
        self.unsol_off.clicked.connect(lambda: self.engine.set_unsolicited(False))
        self.clear_restart.clicked.connect(self.engine.clear_restart)
        self.banner_close.clicked.connect(self.banner_box.hide)
        self.host.returnPressed.connect(self._toggle_connection)
        self.command.send.connect(self.engine.send_command)
        self.points.point_selected.connect(self.command.select_point)
        self.frames.frame_selected.connect(self.detail.show_frame)
        self.frames.cleared.connect(self._frames_cleared)
        self.events.cleared.connect(self._events_counted)
        QShortcut(QKeySequence("Ctrl+I"), self, activated=self._shortcut_integrity)
        QShortcut(QKeySequence("Ctrl+E"), self, activated=self._shortcut_event)

        self.engine.state_changed.connect(self._state_changed)
        self.engine.frame_decoded.connect(self._frame)
        self.engine.measurements.connect(self._measurements)
        self.engine.command_done.connect(self.command.show_result)
        self.engine.busy_changed.connect(self._busy_changed)
        self.engine.notice.connect(self._notice)
        self.engine.iin_changed.connect(self._iin_changed)
        self.engine.discovery_progress.connect(self._discovery_progress)
        self.engine.discovery_done.connect(self._discovery_done)
        self.engine.scan_done.connect(self._scan_done)
        self.engine.answered.connect(self._answered)
        self.engine.secure_changed.connect(self._secure_changed)

        self._load_settings()
        self._apply_state(DISCONNECTED)

    def _load_settings(self) -> None:
        if self.settings is None:
            return
        self.host.setText(self.settings.value("host", "127.0.0.1", str))
        self.port.setValue(self.settings.value("port", 20000, int))
        self.master.setValue(self.settings.value("master", 1, int))
        self.outstation.setValue(self.settings.value("outstation", 10, int))
        geometry = self.settings.value("geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)

    def _save_settings(self) -> None:
        if self.settings is None:
            return
        self.settings.setValue("host", self.host.text().strip())
        self.settings.setValue("port", self.port.value())
        self.settings.setValue("master", self.master.value())
        self.settings.setValue("outstation", self.outstation.value())
        self.settings.setValue("geometry", self.saveGeometry())

    def closeEvent(self, event: QCloseEvent) -> None:
        self._save_settings()
        self.engine.shutdown()
        super().closeEvent(event)

    def _target(self) -> tuple[str, int]:
        return self.host.text().strip() or "127.0.0.1", self.port.value()

    def _toggle_connection(self) -> None:
        if self.state == DISCONNECTED and self.searching:
            return
        if self.state == DISCONNECTED:
            host, port = self._target()
            self.banner_box.hide()
            self.points.clear()
            self._apply_state(CONNECTING)
            self.engine.connect_to(
                host,
                port,
                self.master.value(),
                self.outstation.value(),
                self.poll_on_connect.isChecked(),
                (self.auth_user, self.auth_key) if self.auth_enabled else None,
            )
        elif self.state == CONNECTED:
            self.engine.disconnect_from()

    def _shortcut_integrity(self) -> None:
        if self.integrity.isEnabled():
            self.engine.integrity_poll()

    def _shortcut_event(self) -> None:
        if self.event.isEnabled():
            self.engine.event_poll()

    def _auto_changed(self) -> None:
        if self.state == CONNECTED:
            self.engine.set_auto_poll(
                self.auto.isChecked(), self.auto_interval.value(), self.auto_kind.currentData()
            )

    def _state_changed(self, state: str, text: str) -> None:
        self._apply_state(state)
        self.statusBar().showMessage(text)
        if state == DISCONNECTED and (text.startswith("Could not") or text.startswith("Connection lost")):
            self._notice("error", text)
        if state == CONNECTED:
            self._auto_changed()
        if state == DISCONNECTED:
            self.iin_label.setText("IIN: none received")

    def _apply_state(self, state: str) -> None:
        self.state = state
        if state != CONNECTED:
            self.alive = False
        connected = state == CONNECTED
        idle = state == DISCONNECTED and not self.searching
        for widget in (self.host, self.port, self.master, self.outstation):
            widget.setEnabled(idle)
        self.find.setEnabled(idle)
        self.secure.setEnabled(idle)
        self.discover.setEnabled(idle)
        if not connected:
            self.secure_label.hide()
            self.secure_separator.hide()
        self.connect_button.setEnabled(connected or idle)
        self.connect_button.setText("Disconnect" if connected else "Connecting..." if state == CONNECTING else "Connect")
        if connected and self.alive:
            color, tip = self.theme.ok, "Connected, the outstation is answering"
        elif connected:
            color, tip = self.theme.warn, "TCP connected, no DNP3 frame from the outstation yet"
        elif state == CONNECTING:
            color, tip = self.theme.warn, "Connecting"
        else:
            color, tip = self.theme.muted, "Searching" if self.searching else "Disconnected"
        self.lamp.setStyleSheet(f"background-color: {color.name()}; border-radius: 6px;")
        self.lamp.setToolTip(tip)
        self._apply_busy()

    def _answered(self, alive: bool, text: str) -> None:
        self.alive = alive
        if alive and text and self.state == CONNECTED:
            self.statusBar().showMessage(text)
        self._apply_state(self.state)

    def _set_searching(self, searching: bool) -> None:
        self.searching = searching
        self._apply_state(self.state)

    def _busy_changed(self, busy: bool) -> None:
        self.busy = busy
        self._apply_busy()

    def _apply_busy(self) -> None:
        ready = self.state == CONNECTED and not self.busy
        for widget in (
            self.integrity,
            self.event,
            self.class_poll,
            self.unsol_on,
            self.unsol_off,
            self.clear_restart,
            self.command.button,
        ):
            widget.setEnabled(ready)

    def _frame(self, frame) -> None:
        if frame.direction == "tx":
            self.tx += 1
        else:
            self.rx += 1
        self.counter_label.setText(f"TX {self.tx}   RX {self.rx}")
        self.frames.add_frame(frame)
        if (
            frame.direction == "rx"
            and frame.crc_ok
            and not frame.valid
            and self.state == CONNECTED
            and frame.source == self.outstation.value()
            and self.banner_box.isHidden()
        ):
            self._notice(
                "warning",
                f"The outstation sent a response that could not be decoded completely. "
                f"See frame {self.frames.count} in the frame view.",
            )

    def _frames_cleared(self) -> None:
        self.tx = 0
        self.rx = 0
        self.counter_label.setText("TX 0   RX 0")
        self.detail.clear()

    def _measurements(self, measurements: list, source: str) -> None:
        self.points.update_points(measurements, source)
        self.events.add(measurements, source)
        self._events_counted()

    def _events_counted(self) -> None:
        count = self.events.count
        self.tabs.setTabText(1, f"Events ({count})" if count else "Events")

    def _iin_changed(self, names: list) -> None:
        self.iin_label.setText("IIN: " + (", ".join(names) if names else "none set"))

    def _notice(self, level: str, text: str) -> None:
        color = self.theme.error if level == "error" else self.theme.warn
        self.banner.setText(html.escape(text))
        self.banner_box.setStyleSheet(
            f"QFrame {{ border: 1px solid {color.name()}; border-radius: 4px; }} "
            f"QLabel {{ border: none; color: {color.name()}; }}"
        )
        self.banner_box.show()

    def _open_secure(self) -> None:
        dialog = SecureAuthDialog(self.auth_enabled, self.auth_user, self.auth_key_text, self)
        if dialog.exec() != SecureAuthDialog.DialogCode.Accepted:
            return
        self.auth_enabled = dialog.enabled.isChecked()
        self.auth_user = dialog.user.value()
        self.auth_key_text = dialog.key_edit.text().strip()
        self.auth_key = dialog.key
        self.secure.setText(f"Secure Auth: user {self.auth_user}" if self.auth_enabled else "Secure Auth: off")

    def _secure_changed(self, active: bool, summary: str) -> None:
        if self.state != CONNECTED:
            return
        if active:
            self.secure_label.setText(f"Secure Auth: session keys set, {summary}")
            self.secure_label.setStyleSheet(f"color: {self.theme.ok.name()};")
        else:
            self.secure_label.setText("Secure Auth: no session keys")
            self.secure_label.setStyleSheet(f"color: {self.theme.error.name()};")
        self.secure_label.show()
        self.secure_separator.show()

    def _open_find(self) -> None:
        host, port = self._target()
        self.banner_box.hide()
        dialog = FindAddressDialog(self.theme, f"{host}:{port}", self)
        self.dialog = dialog
        dialog.start.connect(self._start_find)
        dialog.stop.connect(self.engine.stop_find)
        dialog.use_address.connect(self.outstation.setValue)
        dialog.finished.connect(self._find_closed)
        dialog.open()

    def _open_discover(self) -> None:
        self.banner_box.hide()
        dialog = DiscoverDialog(self.theme, self)
        self.discover_dialog = dialog
        dialog.start.connect(self._start_scan)
        dialog.stop.connect(self.engine.stop_scan)
        dialog.use_target.connect(self._use_target)
        dialog.finished.connect(self._discover_closed)
        self.engine.scan_progress.connect(dialog.on_progress)
        self.engine.scan_hit.connect(dialog.on_hit)
        self.engine.scan_done.connect(dialog.on_done)
        dialog.open()

    def _start_scan(self, hosts: list, ports: list, low: int, high: int) -> None:
        self._set_searching(True)
        self.engine.start_scan(hosts, ports, self.master.value(), low, high)

    def _scan_done(self, _summary: str) -> None:
        self._set_searching(False)

    def _use_target(self, host: str, port: int, address) -> None:
        self.host.setText(host)
        self.port.setValue(port)
        if address is not None:
            self.outstation.setValue(address)
        self.statusBar().showMessage(f"Target set to {host}:{port}. Press Connect.")

    def _discover_closed(self) -> None:
        self.engine.stop_scan()
        dialog, self.discover_dialog = self.discover_dialog, None
        if dialog is not None:
            self.engine.scan_progress.disconnect(dialog.on_progress)
            self.engine.scan_hit.disconnect(dialog.on_hit)
            self.engine.scan_done.disconnect(dialog.on_done)

    def _start_find(self, low: int, high: int) -> None:
        host, port = self._target()
        self.tabs.setCurrentIndex(0)
        self._set_searching(True)
        self.engine.find_address(host, port, self.master.value(), low, high)

    def _find_closed(self) -> None:
        self.engine.stop_find()
        self.dialog = None

    def _discovery_progress(self, text: str) -> None:
        self.statusBar().showMessage(text)
        if self.dialog is not None:
            self.dialog.progress(text)

    def _discovery_done(self, result) -> None:
        self._set_searching(False)
        if result.address is None:
            self.statusBar().showMessage(result.detail)
        else:
            self.statusBar().showMessage(f"Outstation address {result.address} found by {result.method}.")
        if self.dialog is not None:
            self.dialog.finished_search(result)


def _bounded(name: str, low: int, high: int):
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be a whole number, not {text!r}") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{name} must be between {low} and {high}, not {value}")
        return value

    return parse


def main() -> int:
    parser = argparse.ArgumentParser(prog="dnp3-master", description="Desktop GUI DNP3 master.")
    parser.add_argument("--version", action="version", version=f"dnp3-master {__version__}")
    parser.add_argument("--host", help="outstation host or IP address")
    parser.add_argument("--port", type=_bounded("the port", 1, 65535), help="outstation TCP port (default 20000)")
    parser.add_argument(
        "--master", type=_bounded("the master address", 0, MAX_ADDRESS), help="master address (default 1)"
    )
    parser.add_argument(
        "--outstation",
        type=_bounded("the outstation address", 0, MAX_ADDRESS),
        help="outstation address (default 10)",
    )
    args, qt_args = parser.parse_known_args()

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("dnp3-master")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("dnp3-master")
    app.setStyle("Fusion")
    window = MainWindow(QSettings())
    if args.host:
        window.host.setText(args.host)
    if args.port:
        window.port.setValue(args.port)
    if args.master is not None:
        window.master.setValue(args.master)
    if args.outstation is not None:
        window.outstation.setValue(args.outstation)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
