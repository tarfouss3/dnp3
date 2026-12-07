import struct

import pytest

from dnp3_master.commands import CommandError, crob_block
from dnp3_master.decode import FrameDecoder, FrameSplitter, build_link_frame
from dnp3_master.engine import failure_reason

NULL_UNSOLICITED = bytes.fromhex("05640a4401000a006e25c0f08282008e66")


def request(function, objects):
    application = bytes([0xC1, function]) + objects
    return FrameDecoder().decode("tx", build_link_frame(0xC4, 10, 1, bytes([0xC1]) + application), 0.0)


def application(frame):
    return next(node for node in frame.tree if node.name == "Application Layer")


def test_variation_zero_is_named():
    frame = request(1, bytes([30, 0, 0x06, 20, 0, 0x06, 1, 0, 0x06]))
    titles = [node.value for node in application(frame).children if node.name.startswith("Object")]
    assert titles == ["Analog Input, any variation", "Counter, any variation", "Binary Input, any variation"]


@pytest.mark.parametrize(("function", "group"), [(7, 20), (22, 1)])
def test_variation_zero_never_carries_data(function, group):
    frame = request(function, bytes([group, 0, 0x00, 0, 4]))
    assert frame.valid
    names = [node.name for node in application(frame).children]
    assert "Undecoded" not in names and "Truncated" not in names
    assert frame.headers == [f"g{group}v0 [0..4]"]


def test_read_with_index_prefix_lists_the_indexes():
    frame = request(1, bytes([30, 0, 0x17, 2, 0, 5]))
    assert frame.valid
    header = next(node for node in application(frame).children if node.name == "Object g30v0")
    indexes = next(node for node in header.children if node.name == "Indexes")
    assert indexes.value == "0, 5"
    assert len(indexes.raw) == 2


def test_splitter_counts_bytes_that_are_not_dnp3():
    splitter = FrameSplitter()
    assert splitter.feed(b"HTTP/1.0 400 Bad Request\r\n") == []
    assert splitter.discarded == 26
    assert splitter.feed(NULL_UNSOLICITED) == [NULL_UNSOLICITED]
    assert splitter.discarded == 26
    clean = FrameSplitter()
    clean.feed(NULL_UNSOLICITED[:9])
    clean.feed(NULL_UNSOLICITED[9:])
    assert clean.discarded == 0


def test_trip_close_code_is_in_the_top_two_bits():
    assert crob_block(0, "PULSE_ON").to_bytes()[5] == 0x01
    assert crob_block(0, "PULSE_ON", "CLOSE").to_bytes()[5] == 0x41
    assert crob_block(0, "PULSE_ON", "TRIP").to_bytes()[5] == 0x81
    assert crob_block(0, "LATCH_ON", "TRIP").to_bytes()[5] == 0x83
    with pytest.raises(CommandError, match="trip close"):
        crob_block(0, "PULSE_ON", "BOTH")


def test_trip_close_shows_in_the_decoded_command():
    block = crob_block(2, "PULSE_ON", "TRIP").to_bytes()
    frame = request(5, block)
    assert [(c.index, c.detail) for c in frame.commands] == [(2, "PULSE_ON TRIP")]
    plain = request(5, crob_block(2, "PULSE_ON").to_bytes())
    assert [c.detail for c in plain.commands] == ["PULSE_ON"]


def test_restart_clear_request_decodes_as_a_write_of_bit_7():
    frame = request(2, bytes([80, 1, 0x00, 7, 7, 0x00]))
    assert frame.valid and frame.app.function_name == "WRITE"
    header = next(node for node in application(frame).children if node.name == "Object g80v1")
    bit = header.children[-1]
    assert (bit.name, bit.value) == ("[7] DEVICE_RESTART", "0")


def test_connection_failures_read_plainly():
    assert failure_reason(ConnectionRefusedError(111, "Connect call failed")) == "connection refused"
    assert failure_reason(TimeoutError()) == "no answer, the connection timed out"
    wrapped = RuntimeError("Failed to connect to 127.0.0.1:20059: [Errno 111] Connect call failed")
    assert failure_reason(wrapped) == "connection refused"
    try:
        try:
            raise ConnectionRefusedError(111, "refused")
        except OSError as inner:
            raise RuntimeError("channel error") from inner
    except RuntimeError as outer:
        assert failure_reason(outer) == "connection refused"
    assert failure_reason(RuntimeError("something else")) == "something else"


def test_splitter_resyncs_through_junk_that_contains_start_bytes():
    import random

    random.seed(7)
    good = [
        build_link_frame(0x44, 1, 10, bytes([0xC0, 0xC0 | (i % 16), 0x81, 0, 0, 30, 1, 0, 0, 0, 1]) + i.to_bytes(4, "little"))
        for i in range(400)
    ]
    stream = bytearray()
    for frame in good:
        if random.random() < 0.4:
            junk = bytes(random.getrandbits(8) for _ in range(random.randint(1, 40)))
            if random.random() < 0.5:
                junk += b"\x05\x64" + bytes([random.randint(5, 255)])
            stream += junk
        stream += frame
    splitter = FrameSplitter()
    out = []
    for offset in range(0, len(stream), 97):
        out += splitter.feed(bytes(stream[offset : offset + 97]))
    assert out == good
    assert splitter.discarded == len(stream) - sum(len(frame) for frame in good)


def test_splitter_drops_a_frame_whose_header_crc_is_wrong():
    broken = bytearray(NULL_UNSOLICITED)
    broken[4] ^= 0xFF
    splitter = FrameSplitter()
    assert splitter.feed(bytes(broken) + NULL_UNSOLICITED) == [NULL_UNSOLICITED]
    assert splitter.discarded == len(broken)


def test_link_status_reply_is_a_secondary_frame_from_the_master():
    frame = FrameDecoder().decode("tx", build_link_frame(0x8B, 10, 1), 0.0)
    assert frame.link_function == "LINK_STATUS"
    assert (frame.source, frame.destination) == (1, 10)
    control = next(node for node in frame.tree[0].children if node.name == "Control")
    shown = {child.name: child.value.split(" ")[0] for child in control.children}
    assert (shown["DIR"], shown["PRM"]) == ("1", "0")
