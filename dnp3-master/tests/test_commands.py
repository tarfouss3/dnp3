import struct

import pytest
from dnp3.application.builder import build_direct_operate_request

from dnp3_master.commands import (
    CommandError,
    analog_block,
    crob_block,
    direct_operate_task,
    operate_task,
    select_task,
)
from dnp3_master.decode import FrameDecoder, build_link_frame


def wire(block):
    return block.to_bytes()


def decode_request(block):
    application = build_direct_operate_request(objects=(block,), seq=0).to_bytes()
    frame = build_link_frame(0xC4, 10, 1, bytes([0xC0]) + application)
    return FrameDecoder().decode("tx", frame, 0.0)


def test_crob_matches_the_frame_seen_on_the_wire():
    assert wire(crob_block(0, "LATCH_OFF")).hex() == "0c011701000401000000000000000000"
    assert wire(crob_block(0, "LATCH_ON")).hex() == "0c011701000301000000000000000000"


def test_pulse_carries_its_times():
    data = wire(crob_block(3, "PULSE_ON"))
    assert data[:5] == bytes([12, 1, 0x17, 1, 3])
    assert struct.unpack("<BBIIB", data[5:]) == (1, 1, 1000, 0, 0)
    assert struct.unpack("<BBIIB", wire(crob_block(3, "PULSE_OFF"))[5:]) == (2, 1, 0, 1000, 0)


def test_index_above_255_uses_two_byte_count_and_index():
    data = wire(crob_block(300, "LATCH_ON"))
    assert data[:3] == bytes([12, 1, 0x28])
    assert struct.unpack("<HH", data[3:7]) == (1, 300)
    assert len(data) == 3 + 4 + 11
    frame = decode_request(crob_block(300, "LATCH_ON"))
    assert frame.valid
    assert [(c.index, c.detail) for c in frame.commands] == [(300, "LATCH_ON")]


@pytest.mark.parametrize(
    ("kind", "variation", "fmt", "value"),
    [("int32", 1, "<i", 1300), ("int16", 2, "<h", -42), ("float32", 3, "<f", 72.5), ("float64", 4, "<d", 72.125)],
)
def test_analog_types(kind, variation, fmt, value):
    data = wire(analog_block(1, value, kind))
    assert data[:5] == bytes([41, variation, 0x17, 1, 1])
    assert struct.unpack(fmt, data[5:-1])[0] == value
    assert data[-1] == 0
    frame = decode_request(analog_block(1, value, kind))
    assert [(c.kind, c.index, c.group, c.variation) for c in frame.commands] == [("analog", 1, 41, variation)]


def test_fraction_is_refused_for_integer_types():
    with pytest.raises(CommandError, match="not a whole number"):
        analog_block(0, 72.5, "int32")
    with pytest.raises(CommandError, match="not a whole number"):
        analog_block(0, 0.1, "int16")


def test_out_of_range_values_are_refused():
    with pytest.raises(CommandError, match="outside the 16-bit integer range"):
        analog_block(0, 40000, "int16")
    with pytest.raises(CommandError, match="outside the 32-bit integer range"):
        analog_block(0, 3e9, "int32")
    with pytest.raises(CommandError, match="does not fit"):
        analog_block(0, 1e300, "float32")
    with pytest.raises(CommandError, match="outside the range"):
        crob_block(70000, "LATCH_ON")


def test_tasks_build_the_three_requests():
    block = crob_block(0, "LATCH_ON")
    select = select_task(block).build_request(seq=1).to_bytes()
    operate = operate_task(block).build_request(seq=2).to_bytes()
    direct = direct_operate_task(block).build_request(seq=3).to_bytes()
    assert (select[1], operate[1], direct[1]) == (3, 4, 5)
    assert select[2:] == operate[2:] == direct[2:] == wire(block)


def test_pulse_times_and_count_default_to_one_second_once():
    assert struct.unpack("<BBIIB", wire(crob_block(0, "PULSE_ON"))[5:]) == (1, 1, 1000, 0, 0)
    assert struct.unpack("<BBIIB", wire(crob_block(0, "PULSE_OFF"))[5:]) == (2, 1, 0, 1000, 0)
    assert struct.unpack("<BBIIB", wire(crob_block(0, "LATCH_ON"))[5:]) == (3, 1, 0, 0, 0)


def test_pulse_times_and_count_can_be_set():
    data = wire(crob_block(4, "PULSE_ON", "TRIP", on_time=250, off_time=750, count=3))
    assert struct.unpack("<BBIIB", data[5:]) == (0x81, 3, 250, 750, 0)
    frame = decode_request(crob_block(4, "PULSE_ON", "TRIP", on_time=250, off_time=750, count=3))
    application = next(node for node in frame.tree if node.name == "Application Layer")
    point = next(node for node in application.children if node.name == "Object g12v1").children[-1]
    shown = {child.name: child.value for child in point.children}
    assert (shown["Count"], shown["On time"], shown["Off time"]) == ("3", "250 ms", "750 ms")


def test_pulse_times_and_count_are_range_checked():
    with pytest.raises(CommandError, match="on time"):
        crob_block(0, "PULSE_ON", on_time=-1)
    with pytest.raises(CommandError, match="off time"):
        crob_block(0, "PULSE_ON", off_time=2**32)
    with pytest.raises(CommandError, match="count"):
        crob_block(0, "PULSE_ON", count=256)
    with pytest.raises(CommandError, match="count"):
        crob_block(0, "PULSE_ON", count=0)
    assert wire(crob_block(0, "PULSE_ON", on_time=2**32 - 1))[7:11] == b"\xff\xff\xff\xff"
