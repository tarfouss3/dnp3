from __future__ import annotations

import asyncio
import logging
import threading
import hmac
import time
from collections import deque
from dataclasses import dataclass, field

from dnp3.application.builder import build_all_objects_request, build_write_request
from dnp3.application.fragment import ObjectBlock
from dnp3.application.qualifiers import ObjectHeader
from dnp3.core.enums import FunctionCode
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
    pulse_defaults,
    select_task,
)
from . import secauth
from .decode import IIN2, MAC_ALGORITHMS, DecodedFrame, FrameDecoder, FrameSplitter, build_link_frame, iin_names
from .discovery import failure_reason, probe_dnp3, scan

DISCONNECTED = "disconnected"
CONNECTING = "connecting"
CONNECTED = "connected"

CONNECT_TIMEOUT = 5.0
RESPONSE_TIMEOUT = 5.0
IDLE_LISTEN = 0.15
RESTART_BIT = 7
LINK_STATUS_REPLY = 0x8B
REFUSAL_BITS = 0x07
CONFIRM = 0x00
RESPONSE = 0x81
UNSOLICITED_RESPONSE = 0x82
UNS_BIT = 0x10
REKEY_RETRY = 15.0
SENT_KEPT = 8
CONFIRM_WAIT = 0.2
CONFIRM_WAIT_KNOWN = 1.0
PENDING_WAIT = 0.05

logging.getLogger("dnp3").setLevel(logging.ERROR)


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


class AuthFailed(MasterRunnerError):
    def __init__(self, text: str, stage: str = "AUTHENTICATION FAILED") -> None:
        super().__init__(text)
        self.stage = stage


def _sent_key(fragment: bytes) -> tuple[bool, int]:
    return bool(fragment[0] & UNS_BIT), fragment[0] & 0x0F


def _clause(exc: Exception) -> str:
    text = str(exc).rstrip(".")
    return text[:1].lower() + text[1:]


class _Raw:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def to_bytes(self) -> bytes:
        return self._data


@dataclass
class SecureRunner(MasterTcpRunner):
    auth_user: int = 1
    update_key: bytes | None = None
    keys: secauth.SessionKeys | None = field(default=None, init=False, repr=False)
    keyed_at: float = field(default=0.0, init=False, repr=False)
    tried_at: float = field(default=0.0, init=False, repr=False)
    summary: str = field(default="", init=False, repr=False)
    replies: int = field(default=0, init=False, repr=False)
    confirms_challenged: bool | None = field(default=None, init=False, repr=False)
    _sent: dict[tuple[bool, int], bytes] = field(default_factory=dict, init=False, repr=False)
    _queued: deque[bytes] = field(default_factory=deque, init=False, repr=False)
    _held: bytes = field(default=b"", init=False, repr=False)
    _inflight: tuple[bool, int] | None = field(default=None, init=False, repr=False)
    _challenged: set[int] = field(default_factory=set, init=False, repr=False)

    async def request(self, request):
        try:
            return await super().request(request)
        finally:
            self._inflight = None

    async def send(self, request, *, deadline: float | None = None) -> None:
        data = request.to_bytes()
        if len(data) >= 2 and data[1] != secauth.AUTH_REQUEST:
            key = _sent_key(data)
            self._sent.pop(key, None)
            self._sent[key] = data
            while len(self._sent) > SENT_KEPT:
                del self._sent[next(iter(self._sent))]
            if data[1] != CONFIRM:
                self._inflight = key
        await super().send(request, deadline=deadline)

    async def _read_fragment_bytes(self, deadline: float) -> bytes:
        while True:
            if self._queued:
                return self._queued.popleft()
            data = await super()._read_fragment_bytes(deadline)
            if not secauth.is_auth_response(data):
                self._seen(data)
                return data
            await self._answer(data, deadline)

    def _seen(self, fragment: bytes) -> None:
        if fragment and not fragment[0] & UNS_BIT:
            self._inflight = None

    async def _await_challenge(self, window: float, deadline: float, stop_on_response: bool = False) -> bool:
        limit = asyncio.get_running_loop().time() + window
        while True:
            try:
                data = await super()._read_fragment_bytes(limit)
            except ResponseTimeoutError:
                return False
            if secauth.is_auth_response(data):
                await self._answer(data, max(deadline, limit))
                return True
            self._seen(data)
            self._queued.append(data)
            if stop_on_response and self._inflight is None:
                return False

    async def _send_confirm(self, sequence: int, *, uns: bool, deadline: float) -> None:
        if self.keys is not None and uns and self._inflight is not None:
            sent = self._sent.get(self._inflight)
            known = sent is not None and sent[1] in self._challenged
            await self._await_challenge(CONFIRM_WAIT_KNOWN if known else PENDING_WAIT, deadline, True)
        await super()._send_confirm(sequence, uns=uns, deadline=deadline)
        if self.keys is None or self.confirms_challenged is False:
            return
        window = CONFIRM_WAIT_KNOWN if self.confirms_challenged else CONFIRM_WAIT
        answered = await self._await_challenge(window, deadline)
        if not answered and self.confirms_challenged is None:
            self.confirms_challenged = False

    async def _answer(self, fragment: bytes, deadline: float) -> None:
        try:
            variation, data = secauth.first_object(fragment)
            if variation == 7:
                failure = secauth.parse_failure(data)
                if failure.code == 1:
                    self.keys = None
                    self.tried_at = 0.0
                detail = f" ({failure.text})" if failure.text else ""
                if failure.code == 7:
                    raise AuthFailed(
                        f"the outstation refused it: {failure.name}{detail}. "
                        f"User {self.auth_user} is authenticated but is not allowed to do this",
                        "NOT AUTHORIZED",
                    )
                raise AuthFailed(f"the outstation reported an authentication error: {failure.name}{detail}")
            if variation != 1 or self.update_key is None:
                return
            challenge = secauth.parse_challenge(data)
            key = _sent_key(fragment)
            challenged = self._sent.get(key)
            if challenged is not None:
                self._challenged.add(challenged[1])
                if challenged[1] == CONFIRM:
                    self.confirms_challenged = True
                if key == self._inflight:
                    self._inflight = None
            if self.keys is None:
                if challenged is None or challenged[1] == CONFIRM:
                    return
                raise AuthFailed(
                    "the outstation challenged it, and there are no session keys because the key exchange failed"
                )
            if challenged is None:
                return
            value = secauth.mac(challenge.algorithm, self.keys.control, fragment, challenged)
        except secauth.AuthError as exc:
            raise AuthFailed(_clause(exc)) from exc
        reply = secauth.challenge_reply(secauth.sequence_of(fragment), challenge.sequence, self.auth_user, value)
        await super().send(_Raw(reply), deadline=deadline)
        self._sent.pop(key, None)
        self.replies += 1

    def needs_keys(self) -> bool:
        if self.update_key is None:
            return False
        now = time.monotonic()
        if self.keys is not None:
            return now - self.keyed_at > secauth.REKEY_SECONDS
        return now - self.tried_at > REKEY_RETRY

    async def _auth_exchange(self, request: bytes, deadline: float) -> bytes:
        await super().send(_Raw(request), deadline=deadline)
        while True:
            data = await super()._read_fragment_bytes(deadline)
            if len(data) < 2:
                continue
            if data[1] == UNSOLICITED_RESPONSE:
                self._held = data
                continue
            if data[0] & UNS_BIT:
                continue
            if secauth.sequence_of(data) != secauth.sequence_of(request):
                continue
            if data[1] == RESPONSE:
                raise AuthFailed(
                    "the outstation answered the session key request with a plain response, "
                    "so it does not seem to use Secure Authentication"
                )
            if secauth.is_auth_response(data):
                return data

    async def establish(self) -> None:
        if self.update_key is None:
            return
        self._require_open()
        self.tried_at = time.monotonic()
        deadline = self._deadline(None)
        try:
            self.keys = await self._new_keys(deadline)
        except (AuthFailed, ResponseTimeoutError):
            self.keys = None
            await self._release(deadline)
            raise
        except BaseException:
            self.keys = None
            raise
        self.keyed_at = time.monotonic()
        await self._release(deadline)

    async def _release(self, deadline: float) -> None:
        data, self._held = self._held, b""
        if not data:
            return
        info = self.master.process_response(data)
        if info is not None and info.is_unsolicited and info.con:
            await self._send_confirm(info.sequence, uns=True, deadline=deadline)
            self.master.on_confirm_sent()

    async def _new_keys(self, deadline: float) -> secauth.SessionKeys:
        try:
            status = self._key_status(
                await self._auth_exchange(
                    secauth.status_request(self.master.next_request_sequence(), self.auth_user), deadline
                )
            )
            keys = secauth.new_session_keys()
            wrapped = secauth.wrap_keys(self.update_key, keys, status)
            change = secauth.key_change(self.master.next_request_sequence(), status.sequence, self.auth_user, wrapped)
            result = self._key_status(await self._auth_exchange(change, deadline))
            if result.status != secauth.KEY_STATUS_OK:
                raise AuthFailed(
                    f"the outstation did not accept the session keys (key status {result.status_name}). "
                    "The update key or the user number is probably wrong"
                )
            expected = secauth.mac(result.mac_algorithm, keys.monitor, change)
            if not result.mac or not hmac.compare_digest(result.mac, expected):
                raise AuthFailed(
                    "the outstation accepted the session keys but its reply is not signed with them, "
                    "so it cannot be trusted"
                )
        except secauth.AuthError as exc:
            raise AuthFailed(_clause(exc)) from exc
        self.summary = (
            f"user {self.auth_user}, {secauth.WRAP_NAMES[status.wrap_algorithm]} key wrap, "
            f"{MAC_ALGORITHMS.get(result.mac_algorithm, 'MAC algorithm ' + str(result.mac_algorithm))}"
        )
        return keys

    def _key_status(self, fragment: bytes) -> secauth.KeyStatus:
        variation, data = secauth.first_object(fragment)
        if variation == 7:
            failure = secauth.parse_failure(data)
            detail = f" ({failure.text})" if failure.text else ""
            raise AuthFailed(
                f"the outstation refused the session key exchange: {failure.name}{detail}. "
                "The update key or the user number is probably wrong"
            )
        if variation != 5:
            raise AuthFailed(f"the outstation answered the session key exchange with g120v{variation}")
        return secauth.parse_key_status(data)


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
    answered = pyqtSignal(bool, str)
    scan_progress = pyqtSignal(int, int, str)
    scan_hit = pyqtSignal(object)
    scan_done = pyqtSignal(str)
    secure_changed = pyqtSignal(bool, str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name="dnp3-engine", daemon=True)
        self._thread.start()
        self._state = DISCONNECTED
        self._runner: SecureRunner | None = None
        self._master: Master | None = None
        self._channel: TapChannel | None = None
        self._lock: asyncio.Lock | None = None
        self._idle_task: asyncio.Task | None = None
        self._auto_task: asyncio.Task | None = None
        self._auto_interval = 0.0
        self._auto_kind = "event"
        self._label = ""
        self._outstation = 10
        self._master_address = 1
        self._target = ""
        self._rx_frames = 0
        self._warned: set[int] = set()
        self._decoder = FrameDecoder()
        self._splitters = {"tx": FrameSplitter(), "rx": FrameSplitter()}
        self._echoes: list = []
        self._last_iin: int | None = None
        self._scan_stop: asyncio.Event | None = None
        self._auth_seen: str = ""
        self._auth_failed = ""
        self._auth_notified = False
        self._answered = False
        self._refused: list[str] = []
        self._search_task: asyncio.Task | None = None
        self._searching = False
        self._replies: set[asyncio.Task] = set()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _submit(self, coro) -> None:
        asyncio.run_coroutine_threadsafe(coro, self._loop)

    @property
    def state(self) -> str:
        return self._state

    def connect_to(
        self, host: str, port: int, master: int, outstation: int, poll: bool, auth: tuple[int, bytes] | None = None
    ) -> None:
        self._submit(self._connect(host, port, master, outstation, poll, auth))

    def disconnect_from(self) -> None:
        self._submit(self._disconnect("Disconnected"))

    def integrity_poll(self) -> None:
        self._submit(self._exchange("Integrity poll", lambda r: r.integrity_poll()))

    def event_poll(self) -> None:
        self._submit(self._exchange("Event poll", lambda r: r.class_poll()))

    def class_poll(self, number: int) -> None:
        if number == 0:
            self._submit(self._exchange("Class 0 poll", self._read_class_0))
        else:
            self._submit(
                self._exchange(
                    f"Class {number} poll",
                    lambda r: r.class_poll(class_1=number == 1, class_2=number == 2, class_3=number == 3),
                )
            )

    def _read_class_0(self, runner: MasterTcpRunner):
        request = build_all_objects_request(FunctionCode.READ, 60, 1, seq=runner.master.next_request_sequence())
        return runner.request(request)

    def clear_restart(self) -> None:
        self._submit(self._exchange("Clear restart", self._write_restart))

    def _write_restart(self, runner: MasterTcpRunner):
        block = ObjectBlock(
            header=ObjectHeader(group=80, variation=1, qualifier=0x00),
            data=bytes([RESTART_BIT, RESTART_BIT, 0x00]),
        )
        return runner.request(build_write_request((block,), seq=runner.master.next_request_sequence()))

    def set_unsolicited(self, enabled: bool) -> None:
        if enabled:
            self._submit(self._exchange("Enable unsolicited", lambda r: r.enable_unsolicited()))
        else:
            self._submit(self._exchange("Disable unsolicited", lambda r: r.disable_unsolicited()))

    def set_auto_poll(self, enabled: bool, seconds: float, kind: str) -> None:
        self._submit(self._set_auto_poll(enabled, seconds, kind))

    def send_command(
        self,
        kind: str,
        index: int,
        value,
        mode: str,
        analog_type: str = "int32",
        trip_close: str = "NUL",
        on_time: int = -1,
        off_time: int = -1,
        count: int = 1,
    ) -> None:
        timing = (None if on_time < 0 else on_time, None if off_time < 0 else off_time, count)
        self._submit(self._command(kind, index, value, mode, analog_type, trip_close, timing))

    def find_address(self, host: str, port: int, master: int, low: int, high: int) -> None:
        self._submit(self._start_find(host, port, master, low, high))

    def stop_find(self) -> None:
        self._submit(self._stop_find())

    def start_scan(self, hosts: list[str], ports: list[int], master: int, low: int, high: int) -> None:
        self._submit(self._scan(hosts, ports, master, low, high))

    def stop_scan(self) -> None:
        self._submit(self._stop_scan())

    def shutdown(self) -> None:
        asyncio.run_coroutine_threadsafe(self._stop_scan(), self._loop)
        asyncio.run_coroutine_threadsafe(self._stop_find(), self._loop)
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
        if not frame.crc_ok or frame.source is None:
            return
        self._rx_frames += 1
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
        if frame.source != self._outstation or frame.destination != self._master_address:
            return
        if not self._answered:
            self._answered = True
            if self._state == CONNECTED:
                self.answered.emit(True, self._answered_text())
        if frame.link_function == "REQUEST_LINK_STATUS":
            self._reply_link_status()
            return
        app = frame.app
        if app is None or not app.is_response:
            return
        self._on_auth(frame)
        if not app.uns and app.iin is not None:
            second = (app.iin >> 8) & REFUSAL_BITS
            self._refused = [name for bit, name in enumerate(IIN2) if second & (1 << bit)]
        if app.iin is not None and app.iin != self._last_iin:
            self._last_iin = app.iin
            self.iin_changed.emit(iin_names(app.iin))
        if frame.commands:
            self._echoes.extend(frame.commands)
        if frame.measurements:
            source = "Unsolicited" if app.uns else (self._label or "Response")
            self.measurements.emit(list(frame.measurements), source)

    def _answered_text(self) -> str:
        return (
            f"Connected to {self._target} as master {self._master_address}. "
            f"Outstation {self._outstation} is answering."
        )

    def _reply_link_status(self) -> None:
        channel = self._channel
        if channel is None:
            return
        frame = build_link_frame(LINK_STATUS_REPLY, self._outstation, self._master_address)
        task = asyncio.ensure_future(channel.write_all(frame))
        self._replies.add(task)
        task.add_done_callback(self._reply_done)

    def _reply_done(self, task: asyncio.Task) -> None:
        self._replies.discard(task)
        if not task.cancelled():
            task.exception()

    def _on_auth(self, frame: DecodedFrame) -> None:
        runner = self._runner
        if runner is not None and runner.update_key is not None:
            return
        for item in frame.auth:
            if item.variation == 1:
                self._auth_seen = f"an authentication challenge ({item.text})"
            elif item.variation == 7:
                self._auth_seen = f"an authentication error ({item.text})"
            else:
                continue
            if not self._auth_notified:
                self._auth_notified = True
                self.notice.emit(
                    "warning",
                    f"This outstation uses DNP3 Secure Authentication. It answered with {self._auth_seen}. "
                    "No update key is set, so dnp3-master cannot answer and the outstation will not carry out "
                    "requests it protects. Disconnect, open Secure Auth and enter the user number and update key.",
                )

    async def _connect(
        self, host: str, port: int, master: int, outstation: int, poll: bool, auth: tuple[int, bytes] | None = None
    ) -> None:
        if self._state != DISCONNECTED:
            return
        if self._searching:
            self._set_state(DISCONNECTED, "A search is still running. Stop it before connecting.")
            return
        self._answered = False
        self._set_state(CONNECTING, f"Connecting to {host}:{port}")
        self._reset_stream()
        self._outstation = outstation
        self._master_address = master
        self._target = f"{host}:{port}"
        self._rx_frames = 0
        self._last_iin = None
        self._auth_seen = ""
        self._auth_notified = False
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
            self._runner = SecureRunner(
                master=self._master,
                host=host,
                port=port,
                channel=channel,
                response_timeout=RESPONSE_TIMEOUT,
                auth_user=auth[0] if auth else 1,
                update_key=auth[1] if auth else None,
            )
            await self._runner.open()
        except (ChannelError, MasterRunnerError, OSError, TimeoutError) as exc:
            try:
                await channel.close()
            except Exception:
                pass
            self._runner = None
            self._master = None
            self._set_state(DISCONNECTED, f"Could not connect to {host}:{port}: {failure_reason(exc)}.")
            return
        self._channel = channel
        if self._answered:
            self._set_state(CONNECTED, self._answered_text())
            self.answered.emit(True, self._answered_text())
        else:
            self._set_state(
                CONNECTED,
                f"TCP connected to {host}:{port}. Waiting for a DNP3 frame from outstation {outstation}.",
            )
            self.answered.emit(False, "")
        self._idle_task = asyncio.create_task(self._idle())
        if auth:
            await self._exchange("Secure Authentication", None)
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
                    except AuthFailed as exc:
                        self.notice.emit("error", f"Secure Authentication: {exc}.")
                    except (LinkError, ChannelError, MasterRunnerError, OSError) as exc:
                        await self._link_lost(exc)
                        return
            await asyncio.sleep(0.05)

    def _foreign_bytes(self) -> int:
        return self._splitters["rx"].discarded if self._rx_frames == 0 else 0

    async def _link_lost(self, exc: Exception) -> None:
        if self._state != CONNECTED:
            return
        foreign = self._foreign_bytes()
        if foreign:
            text = (
                f"Connection lost: the service on {self._target} answered with {foreign} bytes that are not DNP3 "
                "and closed the connection, so this port is probably not a DNP3 outstation."
            )
        elif self._rx_frames == 0:
            text = (
                f"Connection lost: the service on {self._target} closed the connection without sending a DNP3 "
                "frame, so this port is probably not a DNP3 outstation."
            )
        else:
            text = "Connection lost: the outstation closed it, possibly because another master connected."
        await self._disconnect(text)

    async def _exchange(self, label: str, call) -> bool:
        runner, lock = self._runner, self._lock
        if runner is None or lock is None:
            return False
        async with lock:
            if self._runner is not runner:
                return False
            self.busy_changed.emit(True)
            try:
                ok = await self._request(runner, label, call)
                if ok and self._refused and call is not None:
                    self.notice.emit(
                        "warning",
                        f"{label}: the outstation refused it with {', '.join(self._refused)}. Nothing was changed.",
                    )
                return ok
            finally:
                self.busy_changed.emit(False)

    async def _request(self, runner: SecureRunner, label: str, call) -> bool:
        self._auth_seen = ""
        self._auth_failed = ""
        self._refused = []
        try:
            if runner.needs_keys():
                await self._establish(runner)
            self._label = label
            if call is not None:
                await call(runner)
            return True
        except ResponseTimeoutError:
            self.notice.emit("error", self._timeout_text(label))
            return False
        except AuthFailed as exc:
            self._auth_failed = exc.stage
            self.notice.emit("error", f"{label}: {exc}.")
            return False
        except (LinkError, ChannelError, OSError) as exc:
            await self._link_lost(exc)
            return False
        except MasterRunnerError as exc:
            self.notice.emit("error", f"{label}: {exc}")
            return False
        finally:
            self._label = ""

    async def _establish(self, runner: SecureRunner) -> None:
        self._label = "Secure Authentication"
        try:
            await runner.establish()
        except ResponseTimeoutError:
            self.secure_changed.emit(False, "")
            self.notice.emit(
                "error",
                f"Secure Authentication: the outstation did not answer the session key request for user "
                f"{runner.auth_user} within {RESPONSE_TIMEOUT:g} s, so there are no session keys. It may not know "
                "this user number, or it may not use Secure Authentication. Requests it protects will fail.",
            )
        except AuthFailed as exc:
            self.secure_changed.emit(False, "")
            self.notice.emit("error", f"Secure Authentication: {exc}. Requests the outstation protects will fail.")
        else:
            self.secure_changed.emit(True, runner.summary)
        finally:
            self._label = ""

    def _timeout_text(self, label: str) -> str:
        foreign = self._foreign_bytes()
        if foreign:
            return (
                f"{label}: no DNP3 response within {RESPONSE_TIMEOUT:g} s. The service on {self._target} answered "
                f"with {foreign} bytes that are not DNP3, so this port is probably not a DNP3 outstation."
            )
        if self._auth_seen:
            return (
                f"{label}: the outstation answered with {self._auth_seen} instead of doing it. "
                "It uses DNP3 Secure Authentication. Disconnect, open Secure Auth and enter the user number "
                "and update key."
            )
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

    async def _command(
        self,
        kind: str,
        index: int,
        value,
        mode: str,
        analog_type: str,
        trip_close: str = "NUL",
        timing: tuple = (None, None, 1),
    ) -> None:
        master = self._master
        on_time, off_time, count = timing
        if kind == "crob":
            detail = str(value) if trip_close == "NUL" else f"{value} {trip_close}"
            if str(value).startswith("PULSE"):
                defaults = pulse_defaults(value)
                shown_on = defaults[0] if on_time is None else on_time
                shown_off = defaults[1] if off_time is None else off_time
                detail += f" (on {shown_on} ms, off {shown_off} ms, count {count})"
        else:
            detail = f"{float(value):.15g} as {ANALOG_TYPES[analog_type][2]}"
        result = CommandResult(kind=kind, index=index, detail=detail, mode=mode)
        if master is None or self._runner is None:
            result.error = "Not connected."
            self.command_done.emit(result)
            return
        try:
            if kind == "crob":
                block = crob_block(index, value, trip_close, on_time, off_time, count)
            else:
                block = analog_block(index, value, analog_type)
        except CommandError as exc:
            result.error = f"Not sent. {exc}"
            self.command_done.emit(result)
            return

        runner, lock = self._runner, self._lock

        async def stage(name: str, build) -> bool:
            if self._runner is not runner:
                result.error = f"{name}: the connection was lost"
                return False
            self._echoes = []
            ok = await self._request(runner, f"{name.title()} command", lambda r: r.request(build()))
            if self._auth_seen and not self._echoes:
                result.stages.append((name, "AUTHENTICATION REQUIRED"))
                return False
            if self._auth_failed:
                result.stages.append((name, self._auth_failed))
                return False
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

        async with lock:
            self.busy_changed.emit(True)
            try:
                if mode == "sbo":
                    if await stage("SELECT", lambda: master.build_select(select_task(block))):
                        await stage("OPERATE", lambda: master.build_operate(operate_task(block)))
                else:
                    await stage("DIRECT OPERATE", lambda: master.build_direct_operate(direct_operate_task(block)))
            finally:
                self.busy_changed.emit(False)
        self.command_done.emit(result)

    async def _start_find(self, host: str, port: int, master: int, low: int, high: int) -> None:
        if self._state != DISCONNECTED:
            self.discovery_done.emit(DiscoveryResult(None, "", "Disconnect before searching for the address."))
            return
        if self._searching:
            self.discovery_done.emit(DiscoveryResult(None, "", "Another search is still running. Stop it first."))
            return
        self._searching = True
        self._search_task = asyncio.create_task(self._find_address(host, port, master, low, high))

    async def _stop_find(self) -> None:
        task = self._search_task
        if task is not None and not task.done():
            task.cancel()

    async def _find_address(self, host: str, port: int, master: int, low: int, high: int) -> None:
        self._reset_stream()
        try:
            result = await probe_dnp3(
                host,
                port,
                master,
                low,
                high,
                on_frame=self.frame_decoded.emit,
                on_progress=self.discovery_progress.emit,
                connect_timeout=CONNECT_TIMEOUT,
            )
            found = DiscoveryResult(result.address, result.method, result.detail)
        except asyncio.CancelledError:
            found = DiscoveryResult(None, "", "Stopped.")
        finally:
            self._searching = False
            self._search_task = None
        self.discovery_done.emit(found)

    async def _scan(self, hosts: list[str], ports: list[int], master: int, low: int, high: int) -> None:
        if self._state != DISCONNECTED:
            self.scan_done.emit("Disconnect before scanning.")
            return
        if self._scan_stop is not None:
            return
        if self._searching:
            self.scan_done.emit("Another search is still running. Stop it first.")
            return
        self._searching = True
        self._scan_stop = asyncio.Event()
        try:
            summary = await scan(
                hosts, ports, master, low, high, self._scan_stop, self.scan_progress.emit, self.scan_hit.emit
            )
        except Exception as exc:
            summary = f"The scan failed: {exc}"
        finally:
            self._scan_stop = None
            self._searching = False
        self.scan_done.emit(summary)

    async def _stop_scan(self) -> None:
        if self._scan_stop is not None:
            self._scan_stop.set()
