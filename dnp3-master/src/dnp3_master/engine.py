from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field

from dnp3.master import DefaultSOEHandler, Master, MasterConfig, MasterTcpRunner
from dnp3.master.tcp_runner import LinkError, MasterRunnerError, ResponseTimeoutError
from dnp3.transport_io.channel import ChannelError, TcpConfig
from dnp3.transport_io.tcp_client import TcpClientChannel
from PyQt6.QtCore import QObject, pyqtSignal

from .commands import (
    ANALOG_TYPES,
    CommandError,
    analog_block,
    crob_block,
    direct_operate_task,
    operate_task,
    select_task,
)
from .decode import DecodedFrame, FrameDecoder, FrameSplitter, build_link_frame, iin_names

DISCONNECTED = "disconnected"
CONNECTING = "connecting"
CONNECTED = "connected"

CONNECT_TIMEOUT = 5.0
RESPONSE_TIMEOUT = 5.0
IDLE_LISTEN = 0.15
REQUEST_LINK_STATUS = 0xC9
LINK_STATUS = 11
SWEEP_BATCH = 32


@dataclass
class CommandResult:
    kind: str
    index: int
    detail: str
    mode: str
    stages: list[tuple[str, str]] = field(default_factory=list)
    iin: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def success(self) -> bool:
        return not self.error and bool(self.stages) and all(status == "SUCCESS" for _, status in self.stages)

    @property
    def text(self) -> str:
        if self.error:
            return self.error
        return ", ".join(f"{stage}: {status}" for stage, status in self.stages)


@dataclass
class DiscoveryResult:
    address: int | None
    method: str
    detail: str


class TapChannel:
    def __init__(self, inner, callback) -> None:
        self._inner = inner
        self._callback = callback

    def __getattr__(self, name):
        return getattr(self._inner, name)

    @property
    def state(self):
        return self._inner.state

    @property
    def is_open(self) -> bool:
        return self._inner.is_open

    @property
    def statistics(self):
        return self._inner.statistics

    async def open(self) -> None:
        await self._inner.open()

    async def close(self) -> None:
        await self._inner.close()

    async def read(self, max_bytes: int) -> bytes:
        data = await self._inner.read(max_bytes)
        if data:
            self._callback("rx", data)
        return data

    async def read_exactly(self, num_bytes: int) -> bytes:
        data = await self._inner.read_exactly(num_bytes)
        if data:
            self._callback("rx", data)
        return data

    async def write(self, data: bytes) -> int:
        self._callback("tx", bytes(data))
        return await self._inner.write(data)

    async def write_all(self, data: bytes) -> None:
        self._callback("tx", bytes(data))
        await self._inner.write_all(data)


class Engine(QObject):
    state_changed = pyqtSignal(str, str)
    frame_decoded = pyqtSignal(object)
    measurements = pyqtSignal(object, str)
    command_done = pyqtSignal(object)
    busy_changed = pyqtSignal(bool)
    notice = pyqtSignal(str, str)
    iin_changed = pyqtSignal(object)
    discovery_progress = pyqtSignal(str)
    discovery_done = pyqtSignal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name="dnp3-engine", daemon=True)
        self._thread.start()
        self._state = DISCONNECTED
        self._runner: MasterTcpRunner | None = None
        self._master: Master | None = None
        self._channel: TapChannel | None = None
        self._lock: asyncio.Lock | None = None
        self._idle_task: asyncio.Task | None = None
        self._auto_task: asyncio.Task | None = None
        self._auto_interval = 0.0
        self._auto_kind = "event"
        self._label = ""
        self._outstation = 10
        self._warned: set[int] = set()
        self._decoder = FrameDecoder()
        self._splitters = {"tx": FrameSplitter(), "rx": FrameSplitter()}
        self._echoes: list = []
        self._last_iin: int | None = None

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _submit(self, coro) -> None:
        asyncio.run_coroutine_threadsafe(coro, self._loop)

    @property
    def state(self) -> str:
        return self._state

    def connect_to(self, host: str, port: int, master: int, outstation: int, poll: bool) -> None:
        self._submit(self._connect(host, port, master, outstation, poll))

    def disconnect_from(self) -> None:
        self._submit(self._disconnect("Disconnected"))

    def integrity_poll(self) -> None:
        self._submit(self._exchange("Integrity poll", lambda r: r.integrity_poll()))

    def event_poll(self) -> None:
        self._submit(self._exchange("Event poll", lambda r: r.class_poll()))

    def set_unsolicited(self, enabled: bool) -> None:
        if enabled:
            self._submit(self._exchange("Enable unsolicited", lambda r: r.enable_unsolicited()))
        else:
            self._submit(self._exchange("Disable unsolicited", lambda r: r.disable_unsolicited()))

    def set_auto_poll(self, enabled: bool, seconds: float, kind: str) -> None:
        self._submit(self._set_auto_poll(enabled, seconds, kind))

    def send_command(self, kind: str, index: int, value, mode: str, analog_type: str = "int32") -> None:
        self._submit(self._command(kind, index, value, mode, analog_type))

    def find_address(self, host: str, port: int, master: int, low: int, high: int) -> None:
        self._submit(self._find_address(host, port, master, low, high))

    def shutdown(self) -> None:
        future = asyncio.run_coroutine_threadsafe(self._disconnect(""), self._loop)
        try:
            future.result(timeout=3)
        except Exception:
            pass
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=3)

    def _set_state(self, state: str, text: str) -> None:
        self._state = state
        self.state_changed.emit(state, text)

    def _reset_stream(self) -> None:
        self._decoder.reset()
        self._splitters = {"tx": FrameSplitter(), "rx": FrameSplitter()}
        self._warned.clear()

    def _on_bytes(self, direction: str, data: bytes) -> None:
        now = time.time()
        for raw in self._splitters[direction].feed(data):
            self._on_frame(self._decoder.decode(direction, raw, now))

    def _on_frame(self, frame: DecodedFrame) -> None:
        self.frame_decoded.emit(frame)
        if frame.direction != "rx":
            return
        if (
            self._state == CONNECTED
            and frame.source is not None
            and frame.source != self._outstation
            and frame.source not in self._warned
        ):
            self._warned.add(frame.source)
            self.notice.emit(
                "warning",
                f"Frames are arriving from address {frame.source}, but the outstation address is set to "
                f"{self._outstation}. The master ignores them. Set the outstation address to {frame.source}.",
            )
        app = frame.app
        if app is None or not app.is_response:
            return
        if app.iin is not None and app.iin != self._last_iin:
            self._last_iin = app.iin
            self.iin_changed.emit(iin_names(app.iin))
        if frame.commands:
            self._echoes.extend(frame.commands)
        if frame.measurements:
            source = "Unsolicited" if app.uns else (self._label or "Response")
            self.measurements.emit(list(frame.measurements), source)

    async def _connect(self, host: str, port: int, master: int, outstation: int, poll: bool) -> None:
        if self._state != DISCONNECTED:
            return
        self._set_state(CONNECTING, f"Connecting to {host}:{port}")
        self._reset_stream()
        self._outstation = outstation
        self._last_iin = None
        self._lock = asyncio.Lock()
        channel = TapChannel(
            TcpClientChannel(config=TcpConfig(host=host, port=port, connect_timeout=CONNECT_TIMEOUT)),
            self._on_bytes,
        )
        try:
            await asyncio.wait_for(channel.open(), timeout=CONNECT_TIMEOUT + 1)
            self._master = Master(
                handler=DefaultSOEHandler(),
                config=MasterConfig(address=master, outstation_address=outstation),
            )
            self._runner = MasterTcpRunner(
                master=self._master,
                host=host,
                port=port,
                channel=channel,
                response_timeout=RESPONSE_TIMEOUT,
            )
            await self._runner.open()
        except (ChannelError, MasterRunnerError, OSError, TimeoutError) as exc:
            try:
                await channel.close()
            except Exception:
                pass
            self._runner = None
            self._master = None
            self._set_state(DISCONNECTED, f"Could not connect to {host}:{port}: {exc or type(exc).__name__}")
            return
        self._channel = channel
        self._set_state(CONNECTED, f"Connected to {host}:{port} as master {master}, outstation {outstation}")
        self._idle_task = asyncio.create_task(self._idle())
        if poll:
            await asyncio.sleep(0.4)
            if self._channel is channel:
                await self._exchange("Integrity poll", lambda r: r.integrity_poll())

    async def _disconnect(self, text: str) -> None:
        if self._state == DISCONNECTED and self._runner is None:
            return
        for task in (self._idle_task, self._auto_task):
            if task is not None and task is not asyncio.current_task():
                task.cancel()
        self._idle_task = None
        self._auto_task = None
        runner, channel = self._runner, self._channel
        self._runner = None
        self._master = None
        self._channel = None
        self.busy_changed.emit(False)
        if text:
            self._set_state(DISCONNECTED, text)
        else:
            self._state = DISCONNECTED
        if runner is not None:
            try:
                await runner.close()
            except Exception:
                pass
        if channel is not None:
            try:
                await channel.close()
            except Exception:
                pass

    async def _idle(self) -> None:
        while self._runner is not None and self._lock is not None:
            runner = self._runner
            if not self._lock.locked():
                async with self._lock:
                    try:
                        await runner.listen_unsolicited(timeout=IDLE_LISTEN)
                    except (LinkError, ChannelError, MasterRunnerError, OSError) as exc:
                        await self._link_lost(exc)
                        return
            await asyncio.sleep(0.05)

    async def _link_lost(self, exc: Exception) -> None:
        if self._state != CONNECTED:
            return
        await self._disconnect(
            f"Connection lost: {exc}. The outstation may have closed it because another master connected."
        )

    async def _exchange(self, label: str, call) -> bool:
        runner, lock = self._runner, self._lock
        if runner is None or lock is None:
            return False
        async with lock:
            if self._runner is not runner:
                return False
            self._label = label
            self.busy_changed.emit(True)
            try:
                await call(runner)
                return True
            except ResponseTimeoutError:
                self.notice.emit("error", self._timeout_text(label))
                return False
            except (LinkError, ChannelError, OSError) as exc:
                await self._link_lost(exc)
                return False
            except MasterRunnerError as exc:
                self.notice.emit("error", f"{label}: {exc}")
                return False
            finally:
                self._label = ""
                self.busy_changed.emit(False)

    def _timeout_text(self, label: str) -> str:
        if self._warned:
            seen = ", ".join(str(address) for address in sorted(self._warned))
            return (
                f"{label}: no usable response within {RESPONSE_TIMEOUT:g} s. Replies are arriving from address "
                f"{seen}, but the outstation address is set to {self._outstation}, so the master ignores them. "
                f"Disconnect and set the outstation address to {seen}."
            )
        return (
            f"{label}: no response within {RESPONSE_TIMEOUT:g} s. "
            "Check the outstation address, or disconnect and use Find Address."
        )

    async def _set_auto_poll(self, enabled: bool, seconds: float, kind: str) -> None:
        if self._auto_task is not None:
            self._auto_task.cancel()
            self._auto_task = None
        self._auto_interval = max(seconds, 0.5)
        self._auto_kind = kind
        if enabled and self._runner is not None:
            self._auto_task = asyncio.create_task(self._auto())

    async def _auto(self) -> None:
        while self._runner is not None:
            await asyncio.sleep(self._auto_interval)
            if self._runner is None:
                return
            if self._auto_kind == "integrity":
                await self._exchange("Auto integrity poll", lambda r: r.integrity_poll())
            else:
                await self._exchange("Auto event poll", lambda r: r.class_poll())

    async def _command(self, kind: str, index: int, value, mode: str, analog_type: str) -> None:
        master = self._master
        if kind == "crob":
            detail = str(value)
        else:
            detail = f"{float(value):.15g} as {ANALOG_TYPES[analog_type][2]}"
        result = CommandResult(kind=kind, index=index, detail=detail, mode=mode)
        if master is None or self._runner is None:
            result.error = "Not connected."
            self.command_done.emit(result)
            return
        try:
            block = crob_block(index, value) if kind == "crob" else analog_block(index, value, analog_type)
        except CommandError as exc:
            result.error = f"Not sent. {exc}"
            self.command_done.emit(result)
            return

        async def stage(name: str, build) -> bool:
            self._echoes = []
            ok = await self._exchange(f"{name.title()} command", lambda r: r.request(build()))
            if not ok:
                result.error = f"{name}: no usable response"
                return False
            result.iin = iin_names(self._last_iin)
            if self._echoes:
                status = ", ".join(echo.status_text for echo in self._echoes)
            else:
                status = "NO STATUS RETURNED"
            result.stages.append((name, status))
            return status == "SUCCESS"

        if mode == "sbo":
            if await stage("SELECT", lambda: master.build_select(select_task(block))):
                await stage("OPERATE", lambda: master.build_operate(operate_task(block)))
        else:
            await stage("DIRECT OPERATE", lambda: master.build_direct_operate(direct_operate_task(block)))
        self.command_done.emit(result)

    async def _find_address(self, host: str, port: int, master: int, low: int, high: int) -> None:
        if self._state != DISCONNECTED:
            self.discovery_done.emit(DiscoveryResult(None, "", "Disconnect before searching for the address."))
            return
        self._reset_stream()
        self.discovery_progress.emit(f"Connecting to {host}:{port}")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=CONNECT_TIMEOUT)
        except (OSError, TimeoutError) as exc:
            self.discovery_done.emit(
                DiscoveryResult(None, "", f"Could not connect to {host}:{port}: {exc or type(exc).__name__}")
            )
            return
        splitter = FrameSplitter()
        decoder = FrameDecoder()

        async def receive(timeout: float) -> list[DecodedFrame]:
            frames: list[DecodedFrame] = []
            deadline = self._loop.time() + timeout
            while True:
                remaining = deadline - self._loop.time()
                if remaining <= 0:
                    break
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=remaining)
                except TimeoutError:
                    break
                if not data:
                    break
                now = time.time()
                for raw in splitter.feed(data):
                    frame = decoder.decode("rx", raw, now)
                    self.frame_decoded.emit(frame)
                    frames.append(frame)
                if frames:
                    deadline = min(deadline, self._loop.time() + 0.2)
            return frames

        result = DiscoveryResult(None, "", f"No DNP3 outstation answered on {host}:{port} for addresses {low} to {high}.")
        try:
            self.discovery_progress.emit("Waiting for a frame the outstation sends on connect")
            frames = [f for f in await receive(2.0) if f.valid and f.crc_ok and f.source is not None]
            if frames:
                first = frames[0]
                result = DiscoveryResult(
                    first.source,
                    "frame sent on connect",
                    f"The outstation sent {first.summary.split('  |  ')[0]} as soon as the connection opened. "
                    f"Its source field is {first.source}.",
                )
            else:
                tx = FrameDecoder()
                address = low
                while address <= high and result.address is None:
                    last = min(address + SWEEP_BATCH - 1, high)
                    self.discovery_progress.emit(f"Sending Request Link Status to addresses {address} to {last}")
                    for destination in range(address, last + 1):
                        raw = build_link_frame(REQUEST_LINK_STATUS, destination, master)
                        writer.write(raw)
                        self.frame_decoded.emit(tx.decode("tx", raw, time.time()))
                    await writer.drain()
                    for frame in await receive(0.3 if last < high else 1.5):
                        if frame.valid and frame.crc_ok and frame.source is not None:
                            result = DiscoveryResult(
                                frame.source,
                                "link status sweep",
                                f"Address {frame.source} answered Request Link Status with {frame.link_function}.",
                            )
                            break
                    address = last + 1
        except (OSError, ConnectionError) as exc:
            result = DiscoveryResult(None, "", f"The connection failed during the search: {exc}")
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1)
            except Exception:
                pass
        self.discovery_done.emit(result)
