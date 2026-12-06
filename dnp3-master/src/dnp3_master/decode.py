from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

START = b"\x05\x64"
HEADER_LEN = 10
BLOCK_LEN = 16

LINK_PRIMARY = {
    0: "RESET_LINK_STATES",
    1: "RESET_USER_PROCESS",
    2: "TEST_LINK_STATES",
    3: "CONFIRMED_USER_DATA",
    4: "UNCONFIRMED_USER_DATA",
    9: "REQUEST_LINK_STATUS",
}

LINK_SECONDARY = {
    0: "ACK",
    1: "NACK",
    11: "LINK_STATUS",
    14: "NOT_FUNCTIONING",
    15: "NOT_SUPPORTED",
}

FUNCTIONS = {
    0: "CONFIRM",
    1: "READ",
    2: "WRITE",
    3: "SELECT",
    4: "OPERATE",
    5: "DIRECT_OPERATE",
    6: "DIRECT_OPERATE_NR",
    7: "IMMED_FREEZE",
    8: "IMMED_FREEZE_NR",
    9: "FREEZE_CLEAR",
    10: "FREEZE_CLEAR_NR",
    11: "FREEZE_AT_TIME",
    12: "FREEZE_AT_TIME_NR",
    13: "COLD_RESTART",
    14: "WARM_RESTART",
    15: "INITIALIZE_DATA",
    16: "INITIALIZE_APPL",
    17: "START_APPL",
    18: "STOP_APPL",
    19: "SAVE_CONFIG",
    20: "ENABLE_UNSOLICITED",
    21: "DISABLE_UNSOLICITED",
    22: "ASSIGN_CLASS",
    23: "DELAY_MEASURE",
    24: "RECORD_CURRENT_TIME",
    25: "OPEN_FILE",
    26: "CLOSE_FILE",
    27: "DELETE_FILE",
    28: "GET_FILE_INFO",
    29: "AUTHENTICATE_FILE",
    30: "ABORT_FILE",
    31: "ACTIVATE_CONFIG",
    32: "AUTHENTICATE_REQ",
    33: "AUTH_REQ_NO_ACK",
    129: "RESPONSE",
    130: "UNSOLICITED_RESPONSE",
    131: "AUTHENTICATE_RESP",
}

RESPONSE_FUNCTIONS = (129, 130, 131)
FUNCTION_READ = 1

IIN1 = [
    "BROADCAST",
    "CLASS_1_EVENTS",
    "CLASS_2_EVENTS",
    "CLASS_3_EVENTS",
    "NEED_TIME",
    "LOCAL_CONTROL",
    "DEVICE_TROUBLE",
    "DEVICE_RESTART",
]

IIN2 = [
    "NO_FUNC_CODE_SUPPORT",
    "OBJECT_UNKNOWN",
    "PARAMETER_ERROR",
    "EVENT_BUFFER_OVERFLOW",
    "ALREADY_EXECUTING",
    "CONFIG_CORRUPT",
    "RESERVED_1",
    "RESERVED_2",
]

COMMON_FLAGS = ["ONLINE", "RESTART", "COMM_LOST", "REMOTE_FORCED", "LOCAL_FORCED"]

FLAG_NAMES = {
    "bi": [*COMMON_FLAGS, "CHATTER_FILTER", "RESERVED", "STATE"],
    "dbi": [*COMMON_FLAGS, "CHATTER_FILTER", "STATE_LOW", "STATE_HIGH"],
    "bo": [*COMMON_FLAGS, "RESERVED", "RESERVED", "STATE"],
    "counter": [*COMMON_FLAGS, "ROLLOVER", "DISCONTINUITY", "RESERVED"],
    "frozen": [*COMMON_FLAGS, "ROLLOVER", "DISCONTINUITY", "RESERVED"],
    "ai": [*COMMON_FLAGS, "OVER_RANGE", "REFERENCE_ERR", "RESERVED"],
    "ao": [*COMMON_FLAGS, "OVER_RANGE", "REFERENCE_ERR", "RESERVED"],
}

VALUE_BITS = {"bi": 0x80, "bo": 0x80, "dbi": 0xC0}

DOUBLE_BIT = {0: "INTERMEDIATE", 1: "OFF", 2: "ON", 3: "INDETERMINATE"}

KIND_LABELS = {
    "bi": "Binary Input",
    "dbi": "Double-bit Binary Input",
    "bo": "Binary Output Status",
    "counter": "Counter",
    "frozen": "Frozen Counter",
    "ai": "Analog Input",
    "ao": "Analog Output Status",
    "octet": "Octet String",
    "secstat": "Security Statistic",
}

COMMAND_STATUS = {
    0: "SUCCESS",
    1: "TIMEOUT",
    2: "NO_SELECT",
    3: "FORMAT_ERROR",
    4: "NOT_SUPPORTED",
    5: "ALREADY_ACTIVE",
    6: "HARDWARE_ERROR",
    7: "LOCAL",
    8: "TOO_MANY_OBJS",
    9: "NOT_AUTHORIZED",
    10: "AUTOMATION_INHIBIT",
    11: "PROCESSING_LIMITED",
    12: "OUT_OF_RANGE",
    13: "DOWNSTREAM_LOCAL",
    14: "ALREADY_COMPLETE",
    15: "BLOCKED",
    16: "CANCELLED",
    17: "BLOCKED_OTHER_MASTER",
    18: "DOWNSTREAM_FAIL",
    126: "NON_PARTICIPATING",
    127: "UNDEFINED",
}

OP_TYPES = {0: "NUL", 1: "PULSE_ON", 2: "PULSE_OFF", 3: "LATCH_ON", 4: "LATCH_OFF"}
TRIP_CLOSE = {0: "NUL", 1: "CLOSE", 2: "TRIP", 3: "RESERVED"}

RANGE_CODES = {
    0: "1-byte start and stop",
    1: "2-byte start and stop",
    2: "4-byte start and stop",
    6: "all objects, no range",
    7: "1-byte count",
    8: "2-byte count",
    9: "4-byte count",
    11: "free format",
}

PREFIX_CODES = {
    0: "no prefix",
    1: "1-byte index prefix",
    2: "2-byte index prefix",
    3: "4-byte index prefix",
    4: "1-byte size prefix",
    5: "2-byte size prefix",
    6: "4-byte size prefix",
}

CLASS_NAMES = {1: "Class 0", 2: "Class 1", 3: "Class 2", 4: "Class 3"}

GROUP_NAMES = {
    1: "Binary Input",
    2: "Binary Input Event",
    3: "Double-bit Binary Input",
    4: "Double-bit Binary Input Event",
    10: "Binary Output Status",
    11: "Binary Output Event",
    12: "Binary Output Command",
    20: "Counter",
    21: "Frozen Counter",
    22: "Counter Event",
    23: "Frozen Counter Event",
    30: "Analog Input",
    32: "Analog Input Event",
    40: "Analog Output Status",
    41: "Analog Output Command",
    42: "Analog Output Event",
    50: "Time and Date",
    110: "Octet String",
    111: "Octet String Event",
    121: "Security Statistic",
    122: "Security Statistic Event",
}

SECURITY_STATS = {(121, 1): False, (122, 1): False, (122, 2): True}
SECURITY_STAT_TITLES = {
    (121, 1): "Security Statistic 32-bit with flag",
    (122, 1): "Security Statistic Event 32-bit with flag",
    (122, 2): "Security Statistic Event 32-bit with flag and time",
}
SECURITY_STAT_NAMES = [
    "Unexpected messages",
    "Authorization failures",
    "Authentication failures",
    "Reply timeouts",
    "Rekeys due to authentication failure",
    "Total messages sent",
    "Total messages received",
    "Critical messages sent",
    "Critical messages received",
    "Discarded messages",
    "Error messages sent",
    "Error messages received",
    "Successful authentications",
    "Session key changes",
    "Failed session key changes",
    "Update key changes",
    "Failed update key changes",
    "Rekeys due to restarts",
]

AUTH_GROUP = 120
AUTH_OBJECTS = {
    1: "Authentication Challenge",
    2: "Authentication Reply",
    3: "Authentication Aggressive Mode Request",
    4: "Session Key Status Request",
    5: "Session Key Status",
    6: "Session Key Change",
    7: "Authentication Error",
    8: "User Certificate",
    9: "Message Authentication Code",
    10: "User Status Change",
    11: "Update Key Change Request",
    12: "Update Key Change Reply",
    13: "Update Key Change",
    14: "Update Key Change Signature",
    15: "Update Key Change Confirmation",
}
AUTH_FIXED = {3: 6, 4: 2}

MAC_ALGORITHMS = {
    0: "none, no MAC value in this message",
    1: "HMAC-SHA-1 truncated to 4 octets",
    2: "HMAC-SHA-1 truncated to 10 octets",
    3: "HMAC-SHA-256 truncated to 8 octets",
    4: "HMAC-SHA-256 truncated to 16 octets",
    5: "HMAC-SHA-1 truncated to 8 octets",
    6: "AES-GMAC",
}
CHALLENGE_REASONS = {1: "CRITICAL"}
KEY_WRAP_ALGORITHMS = {1: "AES-128 key wrap", 2: "AES-256 key wrap"}
KEY_STATUS = {1: "OK", 2: "NOT_INIT", 3: "COMM_FAIL", 4: "AUTH_FAIL"}
AUTH_ERRORS = {
    1: "Authentication failed",
    2: "Unexpected response",
    3: "No response",
    4: "Aggressive mode not supported",
    5: "MAC algorithm not supported",
    6: "Key wrap algorithm not supported",
    7: "Authorization failed",
    8: "Update key change method not permitted",
    9: "Invalid signature",
    10: "Invalid certification data",
    11: "Unknown user",
    12: "Max session key status requests exceeded",
}


@dataclass(frozen=True)
class Spec:
    kind: str
    label: str
    fmt: str | None = None
    flags: bool = True
    time: str | None = None
    event: bool = False

    @property
    def size(self) -> int:
        size = 1 if self.flags else 0
        if self.fmt:
            size += struct.calcsize(self.fmt)
        if self.time == "abs":
            size += 6
        elif self.time == "rel":
            size += 2
        return size


def _specs() -> dict[tuple[int, int], Spec]:
    specs: dict[tuple[int, int], Spec] = {}

    def put(group, variation, kind, label, fmt=None, flags=True, time=None, event=False):
        specs[(group, variation)] = Spec(kind, label, fmt, flags, time, event)

    put(1, 2, "bi", "Binary Input with flags")
    put(2, 1, "bi", "Binary Input Event", event=True)
    put(2, 2, "bi", "Binary Input Event with absolute time", time="abs", event=True)
    put(2, 3, "bi", "Binary Input Event with relative time", time="rel", event=True)
    put(3, 2, "dbi", "Double-bit Binary Input with flags")
    put(4, 1, "dbi", "Double-bit Binary Input Event", event=True)
    put(4, 2, "dbi", "Double-bit Binary Input Event with absolute time", time="abs", event=True)
    put(4, 3, "dbi", "Double-bit Binary Input Event with relative time", time="rel", event=True)
    put(10, 2, "bo", "Binary Output Status with flags")
    put(11, 1, "bo", "Binary Output Event", event=True)
    put(11, 2, "bo", "Binary Output Event with time", time="abs", event=True)

    put(20, 1, "counter", "Counter 32-bit with flag", "<I")
    put(20, 2, "counter", "Counter 16-bit with flag", "<H")
    put(20, 5, "counter", "Counter 32-bit", "<I", flags=False)
    put(20, 6, "counter", "Counter 16-bit", "<H", flags=False)
    put(21, 1, "frozen", "Frozen Counter 32-bit with flag", "<I")
    put(21, 2, "frozen", "Frozen Counter 16-bit with flag", "<H")
    put(21, 5, "frozen", "Frozen Counter 32-bit with flag and time", "<I", time="abs")
    put(21, 6, "frozen", "Frozen Counter 16-bit with flag and time", "<H", time="abs")
    put(21, 9, "frozen", "Frozen Counter 32-bit", "<I", flags=False)
    put(21, 10, "frozen", "Frozen Counter 16-bit", "<H", flags=False)
    put(22, 1, "counter", "Counter Event 32-bit with flag", "<I", event=True)
    put(22, 2, "counter", "Counter Event 16-bit with flag", "<H", event=True)
    put(22, 5, "counter", "Counter Event 32-bit with flag and time", "<I", time="abs", event=True)
    put(22, 6, "counter", "Counter Event 16-bit with flag and time", "<H", time="abs", event=True)
    put(23, 1, "frozen", "Frozen Counter Event 32-bit with flag", "<I", event=True)
    put(23, 2, "frozen", "Frozen Counter Event 16-bit with flag", "<H", event=True)
    put(23, 5, "frozen", "Frozen Counter Event 32-bit with flag and time", "<I", time="abs", event=True)
    put(23, 6, "frozen", "Frozen Counter Event 16-bit with flag and time", "<H", time="abs", event=True)

    put(30, 1, "ai", "Analog Input 32-bit with flag", "<i")
    put(30, 2, "ai", "Analog Input 16-bit with flag", "<h")
    put(30, 3, "ai", "Analog Input 32-bit", "<i", flags=False)
    put(30, 4, "ai", "Analog Input 16-bit", "<h", flags=False)
    put(30, 5, "ai", "Analog Input single-precision float with flag", "<f")
    put(30, 6, "ai", "Analog Input double-precision float with flag", "<d")
    put(40, 1, "ao", "Analog Output Status 32-bit with flag", "<i")
    put(40, 2, "ao", "Analog Output Status 16-bit with flag", "<h")
    put(40, 3, "ao", "Analog Output Status single-precision float with flag", "<f")
    put(40, 4, "ao", "Analog Output Status double-precision float with flag", "<d")

    events = [
        (1, "32-bit", "<i", None),
        (2, "16-bit", "<h", None),
        (3, "32-bit with time", "<i", "abs"),
        (4, "16-bit with time", "<h", "abs"),
        (5, "single-precision float", "<f", None),
        (6, "double-precision float", "<d", None),
        (7, "single-precision float with time", "<f", "abs"),
        (8, "double-precision float with time", "<d", "abs"),
    ]
    for variation, text, fmt, time in events:
        put(32, variation, "ai", f"Analog Input Event {text}", fmt, time=time, event=True)
        put(42, variation, "ao", f"Analog Output Event {text}", fmt, time=time, event=True)
    return specs


SPECS = _specs()

PACKED = {
    (1, 1): ("bi", "Binary Input packed format", 1),
    (3, 1): ("dbi", "Double-bit Binary Input packed format", 2),
    (10, 1): ("bo", "Binary Output packed format", 1),
    (80, 1): ("iin", "Internal Indications packed format", 1),
}

ANALOG_COMMANDS = {
    (41, 1): ("Analog Output 32-bit", "<i"),
    (41, 2): ("Analog Output 16-bit", "<h"),
    (41, 3): ("Analog Output single-precision float", "<f"),
    (41, 4): ("Analog Output double-precision float", "<d"),
}

TIME_OBJECTS = {
    (50, 1): "Time and Date absolute time",
    (50, 3): "Time and Date absolute time at last recorded time",
    (51, 1): "Time and Date CTO synchronized",
    (51, 2): "Time and Date CTO unsynchronized",
}

DELAY_OBJECTS = {
    (52, 1): ("Time Delay coarse", "s"),
    (52, 2): ("Time Delay fine", "ms"),
}


def _crc_table() -> list[int]:
    table = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC_TABLE = _crc_table()


def crc16(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc = (crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]
    return ~crc & 0xFFFF


def frame_length(length_byte: int) -> int:
    data_len = max(length_byte - 5, 0)
    return HEADER_LEN + data_len + 2 * ((data_len + BLOCK_LEN - 1) // BLOCK_LEN)


def build_link_frame(control: int, destination: int, source: int, user_data: bytes = b"") -> bytes:
    header = START + struct.pack("<BBHH", 5 + len(user_data), control, destination, source)
    out = header + struct.pack("<H", crc16(header))
    for offset in range(0, len(user_data), BLOCK_LEN):
        block = user_data[offset : offset + BLOCK_LEN]
        out += block + struct.pack("<H", crc16(block))
    return out


def flag_text(kind: str, flags: int | None) -> str:
    if flags is None:
        return ""
    names = FLAG_NAMES.get(kind, COMMON_FLAGS)
    skip = VALUE_BITS.get(kind, 0)
    out = []
    for bit in range(8):
        mask = 1 << bit
        if flags & mask and not skip & mask and bit < len(names):
            out.append(names[bit])
    return ", ".join(out)


def format_value(kind: str, value: object, double: bool = False) -> str:
    if kind in ("bi", "bo"):
        return "ON" if value else "OFF"
    if kind == "dbi":
        return DOUBLE_BIT.get(int(value), str(value))
    if isinstance(value, float):
        return f"{value:.15g}" if double else f"{value:.7g}"
    if isinstance(value, bytes):
        text = value.decode("ascii", "replace")
        return f"{value.hex(' ')} ({text})" if text.isprintable() else value.hex(" ")
    return str(value)


def _dnp_time(raw: bytes) -> datetime | None:
    millis = int.from_bytes(raw, "little")
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=millis)
    except OverflowError:
        return None


def format_time(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.strftime("%Y-%m-%d %H:%M:%S.") + f"{value.microsecond // 1000:03d} UTC"


@dataclass
class Node:
    name: str
    value: str = ""
    raw: tuple[int, ...] = ()
    children: list[Node] = field(default_factory=list)

    def add(self, name: str, value: str = "", raw: tuple[int, ...] = ()) -> Node:
        child = Node(name, value, raw)
        self.children.append(child)
        return child


@dataclass(frozen=True)
class Measurement:
    kind: str
    index: int
    value: object
    flags: int | None
    time: datetime | None
    event: bool
    group: int
    variation: int

    @property
    def flag_text(self) -> str:
        return flag_text(self.kind, self.flags)

    @property
    def value_text(self) -> str:
        spec = SPECS.get((self.group, self.variation))
        return format_value(self.kind, self.value, double=spec is not None and spec.fmt == "<d")


@dataclass(frozen=True)
class CommandEcho:
    kind: str
    index: int
    status: int
    detail: str
    group: int
    variation: int

    @property
    def status_text(self) -> str:
        return COMMAND_STATUS.get(self.status, f"UNKNOWN ({self.status})")


@dataclass(frozen=True)
class AuthObject:
    variation: int
    name: str
    user: int | None
    text: str


@dataclass
class AppInfo:
    function: int
    sequence: int
    fir: bool
    fin: bool
    con: bool
    uns: bool
    iin: int | None = None

    @property
    def function_name(self) -> str:
        return FUNCTIONS.get(self.function, f"UNKNOWN ({self.function})")

    @property
    def is_response(self) -> bool:
        return self.function in RESPONSE_FUNCTIONS

    @property
    def iin_names(self) -> list[str]:
        return iin_names(self.iin)


def iin_names(iin: int | None) -> list[str]:
    if iin is None:
        return []
    first, second = iin & 0xFF, iin >> 8
    names = [name for bit, name in enumerate(IIN1) if first & (1 << bit)]
    names += [name for bit, name in enumerate(IIN2) if second & (1 << bit)]
    return names


@dataclass
class DecodedFrame:
    raw: bytes
    direction: str
    timestamp: float
    tree: list[Node] = field(default_factory=list)
    summary: str = ""
    source: int | None = None
    destination: int | None = None
    link_function: str = ""
    crc_indexes: frozenset[int] = frozenset()
    crc_ok: bool = True
    valid: bool = True
    app: AppInfo | None = None
    measurements: list[Measurement] = field(default_factory=list)
    commands: list[CommandEcho] = field(default_factory=list)
    auth: list[AuthObject] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)


class FrameSplitter:
    def __init__(self) -> None:
        self.buffer = bytearray()
        self.discarded = 0

    def feed(self, data: bytes) -> list[bytes]:
        self.buffer += data
        frames = []
        while True:
            start = self.buffer.find(START)
            if start < 0:
                keep = 1 if self.buffer.endswith(b"\x05") else 0
                self.discarded += len(self.buffer) - keep
                del self.buffer[: len(self.buffer) - keep]
                break
            if start:
                self.discarded += start
                del self.buffer[:start]
            if len(self.buffer) < HEADER_LEN:
                break
            header_crc = self.buffer[8] | (self.buffer[9] << 8)
            if self.buffer[2] < 5 or crc16(bytes(self.buffer[:8])) != header_crc:
                self.discarded += 1
                del self.buffer[:1]
                continue
            size = frame_length(self.buffer[2])
            if len(self.buffer) < size:
                break
            frames.append(bytes(self.buffer[:size]))
            del self.buffer[:size]
        return frames


class Truncated(Exception):
    pass


class Cursor:
    def __init__(self, data: bytes, positions: list[int]) -> None:
        self.data = data
        self.positions = positions
        self.offset = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, size: int) -> tuple[bytes, tuple[int, ...]]:
        if size > self.remaining:
            raise Truncated
        chunk = self.data[self.offset : self.offset + size]
        raw = tuple(p for p in self.positions[self.offset : self.offset + size] if p >= 0)
        self.offset += size
        return chunk, raw

    def rest(self) -> tuple[bytes, tuple[int, ...]]:
        return self.take(self.remaining)


def _bit(value: int, bit: int) -> int:
    return (value >> bit) & 1


class FrameDecoder:
    def __init__(self) -> None:
        self.partial: dict[str, tuple[bytearray, list[int]]] = {}

    def reset(self) -> None:
        self.partial.clear()

    def decode(self, direction: str, raw: bytes, timestamp: float) -> DecodedFrame:
        frame = DecodedFrame(raw=raw, direction=direction, timestamp=timestamp)
        if len(raw) < HEADER_LEN or raw[:2] != START:
            frame.valid = False
            frame.summary = "Not a DNP3 frame"
            frame.tree.append(Node("Undecoded bytes", raw.hex(" "), tuple(range(len(raw)))))
            return frame

        link = Node("Data Link Layer")
        frame.tree.append(link)
        length, control, destination, source = struct.unpack("<BBHH", raw[2:8])
        frame.source, frame.destination = source, destination
        link.add("Start", "05 64", (0, 1))
        link.add("Length", f"{length} (control, addresses and {max(length - 5, 0)} bytes of user data)", (2,))

        prm = _bit(control, 6)
        code = control & 0x0F
        names = LINK_PRIMARY if prm else LINK_SECONDARY
        frame.link_function = names.get(code, f"UNKNOWN ({code})")
        ctrl = link.add("Control", f"0x{control:02X}", (3,))
        ctrl.add("DIR", f"{_bit(control, 7)} ({'from master' if _bit(control, 7) else 'from outstation'})", (3,))
        ctrl.add("PRM", f"{prm} ({'primary, starts a transaction' if prm else 'secondary, answers one'})", (3,))
        if prm:
            ctrl.add("FCB", f"{_bit(control, 5)} (frame count bit)", (3,))
            ctrl.add("FCV", f"{_bit(control, 4)} (frame count bit {'valid' if _bit(control, 4) else 'ignored'})", (3,))
        else:
            ctrl.add("Reserved", str(_bit(control, 5)), (3,))
            ctrl.add("DFC", f"{_bit(control, 4)} (data flow control)", (3,))
        ctrl.add("Function", f"{code} ({frame.link_function})", (3,))
        link.add("Destination", str(destination), (4, 5))
        link.add("Source", str(source), (6, 7))

        header_crc = struct.unpack("<H", raw[8:10])[0]
        header_ok = header_crc == crc16(raw[:8])
        frame.crc_ok = header_ok
        link.add("Header CRC", f"0x{header_crc:04X} ({'valid' if header_ok else 'INVALID'})", (8, 9))
        crc_indexes = {8, 9}

        data_len = max(length - 5, 0)
        user = bytearray()
        positions: list[int] = []
        offset = HEADER_LEN
        block_number = 0
        blocks = Node("User data blocks")
        while data_len > 0 and offset < len(raw):
            size = min(BLOCK_LEN, data_len)
            block = raw[offset : offset + size]
            crc_raw = raw[offset + size : offset + size + 2]
            block_number += 1
            if len(block) < size or len(crc_raw) < 2:
                frame.valid = False
                blocks.add(f"Block {block_number}", "truncated", tuple(range(offset, len(raw))))
                break
            crc = struct.unpack("<H", crc_raw)[0]
            ok = crc == crc16(block)
            frame.crc_ok = frame.crc_ok and ok
            user += block
            positions += range(offset, offset + size)
            crc_positions = (offset + size, offset + size + 1)
            crc_indexes.update(crc_positions)
            blocks.add(
                f"Block {block_number}",
                f"{size} byte{'s' if size != 1 else ''}, CRC 0x{crc:04X} ({'valid' if ok else 'INVALID'})",
                tuple(range(offset, offset + size + 2)),
            )
            offset += size + 2
            data_len -= size
        frame.crc_indexes = frozenset(crc_indexes)
        if blocks.children:
            blocks.value = f"{block_number} block{'s' if block_number != 1 else ''}, {len(user)} bytes, one CRC after every 16 bytes"
            link.children.append(blocks)

        frame.summary = frame.link_function
        if not frame.crc_ok:
            frame.summary += " (CRC error)"
            return frame
        if not user or not prm or code not in (3, 4):
            return frame

        self._transport(frame, direction, bytes(user), positions)
        return frame

    def _transport(self, frame: DecodedFrame, direction: str, user: bytes, positions: list[int]) -> None:
        header = user[0]
        fin, fir, sequence = _bit(header, 7), _bit(header, 6), header & 0x3F
        transport = Node("Transport Layer", f"0x{header:02X}", (positions[0],))
        transport.add("FIN", f"{fin} ({'last segment' if fin else 'more segments follow'})", (positions[0],))
        transport.add("FIR", f"{fir} ({'first segment' if fir else 'not the first segment'})", (positions[0],))
        transport.add("Sequence", str(sequence), (positions[0],))
        frame.tree.append(transport)

        if fir:
            self.partial[direction] = (bytearray(), [])
        if direction not in self.partial:
            frame.summary = "Transport segment without a first segment"
            return
        data, earlier = self.partial[direction]
        earlier[:] = [-1] * len(earlier)
        data += user[1:]
        earlier += positions[1:]
        if not fin:
            frame.summary = f"Transport segment {sequence}, application data continues"
            return
        del self.partial[direction]
        self._application(frame, bytes(data), list(earlier))

    def _application(self, frame: DecodedFrame, data: bytes, positions: list[int]) -> None:
        app = Node("Application Layer")
        frame.tree.append(app)
        cursor = Cursor(data, positions)
        try:
            (control,), raw = cursor.take(1)
            (function,), function_raw = cursor.take(1)
        except Truncated:
            app.value = "truncated"
            frame.valid = False
            return
        info = AppInfo(
            function=function,
            sequence=control & 0x0F,
            fir=bool(_bit(control, 7)),
            fin=bool(_bit(control, 6)),
            con=bool(_bit(control, 5)),
            uns=bool(_bit(control, 4)),
        )
        frame.app = info
        ctrl = app.add("Control", f"0x{control:02X}", raw)
        ctrl.add("FIR", f"{_bit(control, 7)} ({'first fragment' if info.fir else 'not the first fragment'})", raw)
        ctrl.add("FIN", f"{_bit(control, 6)} ({'last fragment' if info.fin else 'more fragments follow'})", raw)
        ctrl.add("CON", f"{_bit(control, 5)} ({'confirmation requested' if info.con else 'no confirmation requested'})", raw)
        ctrl.add("UNS", f"{_bit(control, 4)} ({'unsolicited' if info.uns else 'solicited'})", raw)
        ctrl.add("Sequence", str(info.sequence), raw)
        app.add("Function code", f"{function} ({info.function_name})", function_raw)

        if info.is_response:
            try:
                iin_bytes, iin_raw = cursor.take(2)
            except Truncated:
                app.add("Internal Indications", "truncated")
                frame.valid = False
                return
            info.iin = iin_bytes[0] | (iin_bytes[1] << 8)
            names = info.iin_names
            iin = app.add("Internal Indications", ", ".join(names) if names else "none set", iin_raw)
            first = iin.add("IIN1", f"0x{iin_bytes[0]:02X}", iin_raw[:1])
            for bit in range(7, -1, -1):
                first.add(IIN1[bit], str(_bit(iin_bytes[0], bit)), iin_raw[:1])
            second = iin.add("IIN2", f"0x{iin_bytes[1]:02X}", iin_raw[1:])
            for bit in range(7, -1, -1):
                second.add(IIN2[bit], str(_bit(iin_bytes[1], bit)), iin_raw[1:])

        cto: datetime | None = None
        while cursor.remaining:
            try:
                cto = self._object_header(frame, app, cursor, function, cto)
            except Truncated:
                app.add("Truncated", "the object data ends before the header says it should")
                frame.valid = False
                break
            except _Unknown as unknown:
                rest, raw = cursor.rest()
                app.add("Undecoded", f"{unknown} ({len(rest)} bytes: {rest.hex(' ')})", raw)
                break
        frame.summary = self._summary(frame, info)

    def _object_header(
        self, frame: DecodedFrame, app: Node, cursor: Cursor, function: int, cto: datetime | None
    ) -> datetime | None:
        start = cursor.offset
        (group, variation, qualifier), head_raw = cursor.take(3)
        prefix_code, range_code = (qualifier >> 4) & 0x07, qualifier & 0x0F
        title = self._object_title(group, variation)
        header = app.add(f"Object g{group}v{variation}", title, head_raw)
        header.add("Group", str(group), head_raw[:1])
        header.add("Variation", str(variation), head_raw[1:2])
        qual = header.add("Qualifier", f"0x{qualifier:02X}", head_raw[2:3])
        qual.add("Object prefix", f"{prefix_code} ({PREFIX_CODES.get(prefix_code, 'reserved')})", head_raw[2:3])
        qual.add("Range specifier", f"{range_code} ({RANGE_CODES.get(range_code, 'reserved')})", head_raw[2:3])

        first_index = 0
        count = 0
        if range_code in (0, 1, 2):
            width = (1, 2, 4)[range_code]
            start_bytes, start_raw = cursor.take(width)
            stop_bytes, stop_raw = cursor.take(width)
            first_index = int.from_bytes(start_bytes, "little")
            stop = int.from_bytes(stop_bytes, "little")
            count = max(stop - first_index + 1, 0)
            rng = header.add("Range", f"index {first_index} to {stop} ({count} object{'s' if count != 1 else ''})", start_raw + stop_raw)
            rng.add("Start", str(first_index), start_raw)
            rng.add("Stop", str(stop), stop_raw)
        elif range_code in (7, 8, 9):
            width = {7: 1, 8: 2, 9: 4}[range_code]
            count_bytes, count_raw = cursor.take(width)
            count = int.from_bytes(count_bytes, "little")
            header.add("Count", str(count), count_raw)
        elif range_code == 6:
            header.add("Range", "all objects of this group and variation")
        elif qualifier == 0x5B:
            (count,), count_raw = cursor.take(1)
            header.add("Count", str(count), count_raw)
            frame.headers.append(self._header_summary(group, variation, 7, 0, count))
            for _ in range(count):
                size_bytes, size_raw = cursor.take(2)
                size = int.from_bytes(size_bytes, "little")
                data, raw = cursor.take(size)
                self._free_format(frame, header, group, variation, data, size_raw, raw)
            header.raw = tuple(p for p in cursor.positions[start : cursor.offset] if p >= 0)
            return cto
        else:
            raise _Unknown(f"range specifier {range_code} is not supported")

        frame.headers.append(self._header_summary(group, variation, range_code, first_index, count))
        has_data = function != FUNCTION_READ and group != 60 and range_code != 6 and variation != 0
        if not has_data:
            width = {1: 1, 2: 2, 3: 4}.get(prefix_code, 0)
            if width and range_code in (7, 8, 9):
                indexes = []
                where: tuple[int, ...] = ()
                for _ in range(count):
                    index_bytes, index_raw = cursor.take(width)
                    indexes.append(int.from_bytes(index_bytes, "little"))
                    where += index_raw
                header.add("Indexes", ", ".join(str(i) for i in indexes), where)
            header.raw = tuple(p for p in cursor.positions[start : cursor.offset] if p >= 0)
            return cto

        prefix_width = {0: 0, 1: 1, 2: 2, 3: 4}.get(prefix_code)
        if prefix_width is None:
            raise _Unknown(f"object prefix {prefix_code} is not supported")
        key = (group, variation)

        if key in PACKED:
            if prefix_width:
                raise _Unknown("a packed object cannot have an index prefix")
            self._packed(frame, header, cursor, key, first_index, count)
        else:
            for position in range(count):
                index = first_index + position
                index_raw: tuple[int, ...] = ()
                if prefix_width:
                    index_bytes, index_raw = cursor.take(prefix_width)
                    index = int.from_bytes(index_bytes, "little")
                cto = self._object(frame, header, cursor, key, index, index_raw, cto)
        header.raw = tuple(p for p in cursor.positions[start : cursor.offset] if p >= 0)
        return cto

    def _packed(self, frame: DecodedFrame, header: Node, cursor: Cursor, key: tuple[int, int], first: int, count: int) -> None:
        kind, _, bits = PACKED[key]
        data, raw = cursor.take((count * bits + 7) // 8)
        for position in range(count):
            shift = position * bits
            value = (data[shift // 8] >> (shift % 8)) & ((1 << bits) - 1)
            index = first + position
            byte_raw = raw[shift // 8 : shift // 8 + 1]
            if kind == "iin":
                name = (IIN1 + IIN2)[index] if index < 16 else f"bit {index}"
                header.add(f"[{index}] {name}", str(value), byte_raw)
                continue
            real = value if kind == "dbi" else bool(value)
            measurement = Measurement(kind, index, real, None, None, False, key[0], key[1])
            frame.measurements.append(measurement)
            header.add(f"[{index}]", measurement.value_text, byte_raw)

    def _object(
        self,
        frame: DecodedFrame,
        header: Node,
        cursor: Cursor,
        key: tuple[int, int],
        index: int,
        index_raw: tuple[int, ...],
        cto: datetime | None,
    ) -> datetime | None:
        group, variation = key
        if key in SPECS:
            spec = SPECS[key]
            data, raw = cursor.take(spec.size)
            offset = 0
            flags = None
            if spec.flags:
                flags = data[0]
                offset = 1
            if spec.fmt:
                width = struct.calcsize(spec.fmt)
                value = struct.unpack(spec.fmt, data[offset : offset + width])[0]
                value_raw = raw[offset : offset + width]
                offset += width
            elif spec.kind == "dbi":
                value = (flags or 0) >> 6
                value_raw = raw[:1]
            else:
                value = bool((flags or 0) & 0x80)
                value_raw = raw[:1]
            when = None
            time_raw: tuple[int, ...] = ()
            if spec.time == "abs":
                when = _dnp_time(data[offset : offset + 6])
                time_raw = raw[offset : offset + 6]
            elif spec.time == "rel":
                delta = int.from_bytes(data[offset : offset + 2], "little")
                when = cto + timedelta(milliseconds=delta) if cto else None
                time_raw = raw[offset : offset + 2]
            measurement = Measurement(spec.kind, index, value, flags, when, spec.event, group, variation)
            frame.measurements.append(measurement)
            text = measurement.value_text
            if measurement.flag_text:
                text += f"  [{measurement.flag_text}]"
            node = header.add(f"[{index}]", text, index_raw + raw)
            if index_raw:
                node.add("Index", str(index), index_raw)
            if flags is not None:
                node.add("Flags", f"0x{flags:02X} ({measurement.flag_text or 'none set'})", raw[:1])
            node.add("Value", measurement.value_text, value_raw)
            if time_raw:
                shown = format_time(when) if when else "relative time, no common time of occurrence before it"
                node.add("Time", shown, time_raw)
            return cto

        if key in SECURITY_STATS:
            timed = SECURITY_STATS[key]
            data, raw = cursor.take(13 if timed else 7)
            flags = data[0]
            association, value = struct.unpack("<HI", data[1:7])
            when = _dnp_time(data[7:13]) if timed else None
            measurement = Measurement("secstat", index, value, flags, when, group == 122, group, variation)
            frame.measurements.append(measurement)
            name = SECURITY_STAT_NAMES[index] if index < len(SECURITY_STAT_NAMES) else "statistic"
            text = f"{value}  ({name})"
            if measurement.flag_text:
                text += f"  [{measurement.flag_text}]"
            node = header.add(f"[{index}]", text, index_raw + raw)
            if index_raw:
                node.add("Index", f"{index} ({name})", index_raw)
            node.add("Flags", f"0x{flags:02X} ({measurement.flag_text or 'none set'})", raw[:1])
            node.add("Association ID", str(association), raw[1:3])
            node.add("Count", str(value), raw[3:7])
            if timed:
                node.add("Time", format_time(when) or "out of range", raw[7:13])
            return cto

        if key == (12, 1):
            data, raw = cursor.take(11)
            code, repeat = data[0], data[1]
            on_time, off_time = struct.unpack("<II", data[2:10])
            status = data[10]
            op = OP_TYPES.get(code & 0x0F, f"UNKNOWN ({code & 0x0F})")
            tcc = TRIP_CLOSE[code >> 6]
            detail = op if tcc == "NUL" else f"{op} {tcc}"
            echo = CommandEcho("crob", index, status, detail, group, variation)
            frame.commands.append(echo)
            node = header.add(f"[{index}]", f"{detail}, status {echo.status_text}", index_raw + raw)
            if index_raw:
                node.add("Index", str(index), index_raw)
            control = node.add("Control code", f"0x{code:02X}", raw[:1])
            control.add("Trip close code", f"{code >> 6} ({tcc})", raw[:1])
            control.add("Clear", str(_bit(code, 5)), raw[:1])
            control.add("Queue", str(_bit(code, 4)), raw[:1])
            control.add("Operation type", f"{code & 0x0F} ({op})", raw[:1])
            node.add("Count", str(repeat), raw[1:2])
            node.add("On time", f"{on_time} ms", raw[2:6])
            node.add("Off time", f"{off_time} ms", raw[6:10])
            node.add("Status", f"{status} ({echo.status_text})", raw[10:11])
            return cto

        if key in ANALOG_COMMANDS:
            _, fmt = ANALOG_COMMANDS[key]
            width = struct.calcsize(fmt)
            data, raw = cursor.take(width + 1)
            value = struct.unpack(fmt, data[:width])[0]
            status = data[width]
            shown = format_value("ao", value, double=fmt == "<d")
            echo = CommandEcho("analog", index, status, shown, group, variation)
            frame.commands.append(echo)
            node = header.add(f"[{index}]", f"{shown}, status {echo.status_text}", index_raw + raw)
            if index_raw:
                node.add("Index", str(index), index_raw)
            node.add("Value", shown, raw[:width])
            node.add("Status", f"{status} ({echo.status_text})", raw[width:])
            return cto

        if key in TIME_OBJECTS:
            data, raw = cursor.take(6)
            when = _dnp_time(data)
            header.add("Time", format_time(when) or "out of range", raw)
            return when if group == 51 else cto

        if key in DELAY_OBJECTS:
            _, unit = DELAY_OBJECTS[key]
            data, raw = cursor.take(2)
            header.add("Delay", f"{int.from_bytes(data, 'little')} {unit}", raw)
            return cto

        if group == AUTH_GROUP and variation in AUTH_FIXED:
            data, raw = cursor.take(AUTH_FIXED[variation])
            self._auth(frame, header.add(AUTH_OBJECTS[variation], "", index_raw + raw), variation, data, raw)
            return cto

        if group in (110, 111):
            data, raw = cursor.take(variation)
            measurement = Measurement("octet", index, data, None, None, group == 111, group, variation)
            frame.measurements.append(measurement)
            node = header.add(f"[{index}]", measurement.value_text, index_raw + raw)
            if index_raw:
                node.add("Index", str(index), index_raw)
            return cto

        raise _Unknown(f"object g{group}v{variation} is not decoded")

    def _free_format(
        self,
        frame: DecodedFrame,
        header: Node,
        group: int,
        variation: int,
        data: bytes,
        size_raw: tuple[int, ...],
        raw: tuple[int, ...],
    ) -> None:
        name = AUTH_OBJECTS.get(variation, "object") if group == AUTH_GROUP else "object"
        node = header.add(name, f"{len(data)} bytes", size_raw + raw)
        node.add("Size", str(len(data)), size_raw)
        if group == AUTH_GROUP and variation in AUTH_OBJECTS:
            self._auth(frame, node, variation, data, raw)
        else:
            node.add("Data", data.hex(" "), raw)

    def _auth(self, frame: DecodedFrame, node: Node, variation: int, data: bytes, raw: tuple[int, ...]) -> None:
        name = AUTH_OBJECTS[variation]
        cursor = Cursor(data, list(raw) + [-1] * (len(data) - len(raw)))
        user: int | None = None
        parts: list[str] = []

        def number(label: str, size: int, names: dict[int, str] | None = None) -> int:
            chunk, where = cursor.take(size)
            value = int.from_bytes(chunk, "little")
            shown = f"{value} ({names.get(value, 'unknown')})" if names is not None else str(value)
            node.add(label, shown, where)
            return value

        def rest(label: str) -> bytes:
            chunk, where = cursor.rest()
            node.add(label, f"{len(chunk)} bytes: {chunk.hex(' ')}" if chunk else "empty", where)
            return chunk

        try:
            if variation == 1:
                sequence = number("Challenge sequence number", 4)
                user = number("User number", 2)
                algorithm = number("MAC algorithm", 1, MAC_ALGORITHMS)
                reason = number("Reason for challenge", 1, CHALLENGE_REASONS)
                rest("Challenge data")
                parts = [
                    f"sequence {sequence}",
                    f"user {user}",
                    MAC_ALGORITHMS.get(algorithm, f"MAC algorithm {algorithm}"),
                    f"reason {CHALLENGE_REASONS.get(reason, reason)}",
                ]
            elif variation == 2:
                sequence = number("Challenge sequence number", 4)
                user = number("User number", 2)
                rest("MAC value")
                parts = [f"sequence {sequence}", f"user {user}"]
            elif variation == 3:
                sequence = number("Challenge sequence number", 4)
                user = number("User number", 2)
                parts = [f"sequence {sequence}", f"user {user}"]
            elif variation == 4:
                user = number("User number", 2)
                parts = [f"user {user}"]
            elif variation == 5:
                sequence = number("Key change sequence number", 4)
                user = number("User number", 2)
                number("Key wrap algorithm", 1, KEY_WRAP_ALGORITHMS)
                status = number("Key status", 1, KEY_STATUS)
                number("MAC algorithm", 1, MAC_ALGORITHMS)
                length = number("Challenge data length", 2)
                chunk, where = cursor.take(length)
                node.add("Challenge data", f"{len(chunk)} bytes: {chunk.hex(' ')}" if chunk else "empty", where)
                rest("MAC value")
                parts = [f"sequence {sequence}", f"user {user}", f"key status {KEY_STATUS.get(status, status)}"]
            elif variation == 6:
                sequence = number("Key change sequence number", 4)
                user = number("User number", 2)
                rest("Wrapped key data")
                parts = [f"sequence {sequence}", f"user {user}"]
            elif variation == 7:
                sequence = number("Sequence number", 4)
                user = number("User number", 2)
                number("Association ID", 2)
                code = number("Error code", 1, AUTH_ERRORS)
                chunk, where = cursor.take(6)
                node.add("Time of error", format_time(_dnp_time(chunk)) or "out of range", where)
                text, where = cursor.rest()
                node.add("Error text", text.decode("utf-8", "replace") if text else "empty", where)
                parts = [f"sequence {sequence}", f"user {user}", AUTH_ERRORS.get(code, f"error code {code}")]
            elif variation == 9:
                rest("MAC value")
            else:
                rest("Data")
        except Truncated:
            node.add("Truncated", "the object is shorter than its layout")
            frame.valid = False
        node.value = ", ".join(parts) if parts else node.value
        frame.auth.append(AuthObject(variation, name, user, ", ".join(parts)))

    @staticmethod
    def _object_title(group: int, variation: int) -> str:
        key = (group, variation)
        if variation == 0 and group in GROUP_NAMES:
            return f"{GROUP_NAMES[group]}, any variation"
        if key in SPECS:
            return SPECS[key].label
        if key in PACKED:
            return PACKED[key][1]
        if key in SECURITY_STAT_TITLES:
            return SECURITY_STAT_TITLES[key]
        if key == (12, 1):
            return "Control Relay Output Block"
        if key in ANALOG_COMMANDS:
            return ANALOG_COMMANDS[key][0]
        if key in TIME_OBJECTS:
            return TIME_OBJECTS[key]
        if key in DELAY_OBJECTS:
            return DELAY_OBJECTS[key][0]
        if group == 60 and variation in CLASS_NAMES:
            return f"{CLASS_NAMES[variation]} data"
        if group == 110:
            return f"Octet String, {variation} bytes"
        if group == 111:
            return f"Octet String Event, {variation} bytes"
        if group == AUTH_GROUP and variation in AUTH_OBJECTS:
            return f"Secure Authentication: {AUTH_OBJECTS[variation]}"
        return "unknown object"

    @staticmethod
    def _header_summary(group: int, variation: int, range_code: int, first: int, count: int) -> str:
        if group == 60 and variation in CLASS_NAMES:
            return CLASS_NAMES[variation]
        text = f"g{group}v{variation}"
        if range_code == 6:
            return text
        if range_code in (0, 1, 2):
            return f"{text} [{first}..{first + count - 1}]" if count else text
        return f"{text} x{count}"

    @staticmethod
    def _summary(frame: DecodedFrame, info: AppInfo) -> str:
        parts = [info.function_name.replace("_", " ")]
        if frame.auth:
            parts.append("Secure Authentication: " + ", ".join(a.name for a in frame.auth))
        elif frame.commands:
            parts.append(", ".join(f"{c.detail} on index {c.index}" for c in frame.commands))
            if info.is_response:
                parts.append("status " + ", ".join(c.status_text for c in frame.commands))
        elif frame.headers:
            shown = frame.headers[:6]
            text = ", ".join(shown)
            if len(frame.headers) > len(shown):
                text += f" and {len(frame.headers) - len(shown)} more"
            parts.append(text)
        if info.is_response and info.iin_names:
            parts.append("IIN: " + ", ".join(info.iin_names))
        return "  |  ".join(parts)


class _Unknown(Exception):
    pass
