from __future__ import annotations

import struct

from dnp3.application.fragment import ObjectBlock
from dnp3.application.qualifiers import ObjectHeader
from dnp3.master.commands import DirectOperateTask, OperateTask, SelectTask

CROB_GROUP = 12
ANALOG_GROUP = 41
SHORT_PREFIX = 0x17
LONG_PREFIX = 0x28

CROB_OPERATIONS = {
    "PULSE_ON": (1, 1000, 0),
    "PULSE_OFF": (2, 0, 1000),
    "LATCH_ON": (3, 0, 0),
    "LATCH_OFF": (4, 0, 0),
}

TRIP_CLOSE_CODES = {"NUL": 0, "CLOSE": 1, "TRIP": 2}

ANALOG_TYPES = {
    "int32": (1, "<i", "32-bit integer", -(2**31), 2**31 - 1),
    "int16": (2, "<h", "16-bit integer", -(2**15), 2**15 - 1),
    "float32": (3, "<f", "single-precision float", None, None),
    "float64": (4, "<d", "double-precision float", None, None),
}


class CommandError(ValueError):
    pass


def _prefix(index: int) -> tuple[int, bytes]:
    if not 0 <= index <= 0xFFFF:
        raise CommandError(f"Index {index} is outside the range 0 to 65535.")
    if index <= 0xFF:
        return SHORT_PREFIX, bytes([1, index])
    return LONG_PREFIX, struct.pack("<HH", 1, index)


def crob_block(index: int, operation: str, trip_close: str = "NUL") -> ObjectBlock:
    if operation not in CROB_OPERATIONS:
        raise CommandError(f"Unknown operation {operation}.")
    if trip_close not in TRIP_CLOSE_CODES:
        raise CommandError(f"Unknown trip close code {trip_close}.")
    code, on_time, off_time = CROB_OPERATIONS[operation]
    code |= TRIP_CLOSE_CODES[trip_close] << 6
    qualifier, prefix = _prefix(index)
    data = prefix + struct.pack("<BBIIB", code, 1, on_time, off_time, 0)
    return ObjectBlock(header=ObjectHeader(group=CROB_GROUP, variation=1, qualifier=qualifier), data=data)


def analog_block(index: int, value: float, kind: str) -> ObjectBlock:
    if kind not in ANALOG_TYPES:
        raise CommandError(f"Unknown analog type {kind}.")
    variation, fmt, label, low, high = ANALOG_TYPES[kind]
    number = float(value)
    if low is not None:
        if not number.is_integer():
            raise CommandError(
                f"{number:.15g} is not a whole number, so a {label} cannot carry it. "
                "Choose a float type, or enter a whole number."
            )
        if not low <= number <= high:
            raise CommandError(f"{number:g} is outside the {label} range {low} to {high}.")
        packed = struct.pack(fmt, int(number))
    else:
        try:
            packed = struct.pack(fmt, number)
        except (OverflowError, struct.error) as exc:
            raise CommandError(f"{number:g} does not fit in a {label}.") from exc
    qualifier, prefix = _prefix(index)
    return ObjectBlock(
        header=ObjectHeader(group=ANALOG_GROUP, variation=variation, qualifier=qualifier),
        data=prefix + packed + b"\x00",
    )


class _Prebuilt:
    block: ObjectBlock

    def _build_control_blocks(self) -> list[ObjectBlock]:
        return [self.block]


class _Select(_Prebuilt, SelectTask):
    pass


class _Operate(_Prebuilt, OperateTask):
    pass


class _DirectOperate(_Prebuilt, DirectOperateTask):
    pass


def select_task(block: ObjectBlock) -> SelectTask:
    task = _Select()
    task.block = block
    return task


def operate_task(block: ObjectBlock) -> OperateTask:
    task = _Operate()
    task.block = block
    return task


def direct_operate_task(block: ObjectBlock) -> DirectOperateTask:
    task = _DirectOperate()
    task.block = block
    return task
