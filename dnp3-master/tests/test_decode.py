import pytest

from dnp3_master.decode import (
    FrameDecoder,
    FrameSplitter,
    build_link_frame,
    crc16,
    frame_length,
)

RESET_LINK = "056405c00a000100b1ac"
NULL_UNSOLICITED = "05640a4401000a006e25c0f08282008e66"
LINK_ACK = "0564050001000a002edd"
INTEGRITY_READ = "056414c40a0001008fedc1c0013c02063c03063c04063c0106923f"
INTEGRITY_RESPONSE = (
    "0564da4401000a0051e2c1e0818000200128030000000119000009d90001000112000000020001a9050000029463"
    "012803000000810100010200010b0128d4a403000000810100010200011601280300c9a000000100000000010001"
    "000000000200495b01000000002a01280300000001aa050072c90001000132000000020001000000002011c00128"
    "0300020001a8050000020001aa056e2a0000020001a9050000010200000281017e33011e01000002011900000001"
    "12000000904101a9050000140100000201000000000108270000000001000000000a020000028101c65f01280100"
    "000201aa0500000132000000847d0100000000f9dc"
)
SELECT_REQUEST = "056418c40a0001003d3ac3c1030c0117010004010000000000000e06000000ffff"
SELECT_RESPONSE = "05641a4401000a00af5dc2c18180000c0117010004010000000084ae0000000000ffff"
REJECTED_RESPONSE = "05641a4401000a00af5dc5c48180040c01170105030100000000e24d00000000048726"
ANALOG_RESPONSE = "0564144401000a00aaacc6c5818000290117010014050000003b13"
UNSOLICITED_EVENTS = (
    "05642e4401000a008299c8f182800020012801000200017d0500e3d0001601280100000001010000002a0128f68f"
    "0100000001140500006c06"
)


def decode(hex_text, direction="rx"):
    return FrameDecoder().decode(direction, bytes.fromhex(hex_text), 0.0)


def find(nodes, *path):
    node = None
    for name in path:
        node = next(n for n in nodes if n.name.startswith(name))
        nodes = node.children
    return node


def values(frame, kind, event=None):
    return {
        m.index: m.value
        for m in frame.measurements
        if m.kind == kind and (event is None or m.event == event)
    }


def test_crc_check_value():
    assert crc16(b"123456789") == 0xEA82


@pytest.mark.parametrize(("length", "size"), [(5, 10), (6, 13), (21, 28), (22, 31), (255, 292)])
def test_frame_length(length, size):
    assert frame_length(length) == size


def test_build_link_frame_matches_the_wire():
    assert build_link_frame(0xC0, 10, 1).hex() == RESET_LINK


def test_splitter_handles_joined_split_and_noisy_input():
    first, second = bytes.fromhex(NULL_UNSOLICITED), bytes.fromhex(LINK_ACK)
    splitter = FrameSplitter()
    assert splitter.feed(b"\xff\x00" + first + second) == [first, second]
    assert splitter.feed(first[:7]) == []
    assert splitter.feed(first[7:] + second[:3]) == [first]
    assert splitter.feed(second[3:]) == [second]


def test_link_only_frame():
    frame = decode(RESET_LINK, "tx")
    assert (frame.source, frame.destination) == (1, 10)
    assert frame.link_function == "RESET_LINK_STATES"
    assert frame.summary == "RESET_LINK_STATES"
    assert frame.crc_ok and frame.valid and frame.app is None
    assert find(frame.tree, "Data Link", "Control", "PRM").value.startswith("1")
    assert find(frame.tree, "Data Link", "Header CRC").value == "0xACB1 (valid)"


def test_secondary_frame_uses_secondary_function_names():
    frame = decode(LINK_ACK)
    assert frame.link_function == "ACK"
    assert (frame.source, frame.destination) == (10, 1)


def test_null_unsolicited_response():
    frame = decode(NULL_UNSOLICITED)
    assert frame.app.function_name == "UNSOLICITED_RESPONSE"
    assert frame.app.uns and frame.app.con and frame.app.fir and frame.app.fin
    assert frame.app.iin_names == ["CLASS_1_EVENTS", "DEVICE_RESTART"]
    assert frame.measurements == []


def test_integrity_read_lists_the_classes():
    frame = decode(INTEGRITY_READ, "tx")
    assert frame.app.function_name == "READ"
    assert frame.headers == ["Class 1", "Class 2", "Class 3", "Class 0"]
    assert frame.measurements == []


def test_integrity_response_static_values():
    frame = decode(INTEGRITY_RESPONSE)
    assert frame.crc_ok and frame.valid
    assert len(frame.raw) == 251
    assert frame.app.iin_names == ["DEVICE_RESTART"]
    assert values(frame, "ai", event=False) == {0: 25, 1: 18, 2: 1449}
    assert values(frame, "bi", event=False) == {0: True, 1: False, 2: False}
    assert values(frame, "bo", event=False) == {0: True, 1: False, 2: False}
    assert values(frame, "counter", event=False) == {0: 0, 1: 0, 2: 0}
    assert values(frame, "ao", event=False) == {0: 1450, 1: 50, 2: 0}
    assert len(frame.measurements) == 33
    assert {m.flag_text for m in frame.measurements} == {"ONLINE"}


def test_select_request_and_response():
    request = decode(SELECT_REQUEST, "tx")
    assert request.app.function_name == "SELECT"
    assert [(c.kind, c.index, c.detail) for c in request.commands] == [("crob", 0, "LATCH_OFF")]
    response = decode(SELECT_RESPONSE)
    assert [(c.index, c.status_text) for c in response.commands] == [(0, "SUCCESS")]
    assert "status SUCCESS" in response.summary


def test_rejected_command_status_and_iin():
    frame = decode(REJECTED_RESPONSE)
    assert [(c.index, c.detail, c.status_text) for c in frame.commands] == [(5, "LATCH_ON", "NOT_SUPPORTED")]
    assert frame.app.iin_names == ["DEVICE_RESTART", "PARAMETER_ERROR"]


def test_analog_command_echo():
    frame = decode(ANALOG_RESPONSE)
    assert [(c.kind, c.index, c.detail, c.status_text) for c in frame.commands] == [
        ("analog", 0, "1300", "SUCCESS")
    ]


def test_unsolicited_events():
    frame = decode(UNSOLICITED_EVENTS)
    assert frame.app.uns
    assert [(m.kind, m.index, m.value, m.event) for m in frame.measurements] == [
        ("ai", 2, 1405, True),
        ("counter", 0, 1, True),
        ("ao", 0, 1300, True),
    ]


def test_field_positions_skip_the_block_crcs():
    frame = decode(SELECT_RESPONSE)
    status = find(frame.tree, "Application", "Object g12v1", "[0]", "Status")
    assert status.raw == (32,)
    assert {8, 9, 26, 27, 33, 34} == set(frame.crc_indexes)
    block = find(frame.tree, "Application", "Object g12v1", "[0]")
    assert not set(block.raw) & set(frame.crc_indexes)


def test_corrupted_block_is_reported_and_not_decoded():
    raw = bytearray.fromhex(SELECT_RESPONSE)
    raw[12] ^= 0xFF
    frame = FrameDecoder().decode("rx", bytes(raw), 0.0)
    assert not frame.crc_ok
    assert "CRC error" in frame.summary
    assert frame.app is None and frame.commands == []


def test_two_transport_segments_are_reassembled():
    whole = decode(UNSOLICITED_EVENTS)
    raw = bytes.fromhex(UNSOLICITED_EVENTS)
    user = bytearray()
    offset, remaining = 10, raw[2] - 5
    while remaining > 0:
        size = min(16, remaining)
        user += raw[offset : offset + size]
        offset += size + 2
        remaining -= size
    application = bytes(user[1:])
    first = build_link_frame(0x44, 1, 10, bytes([0x40]) + application[:20])
    second = build_link_frame(0x44, 1, 10, bytes([0x81]) + application[20:])
    decoder = FrameDecoder()
    head = decoder.decode("rx", first, 0.0)
    tail = decoder.decode("rx", second, 0.0)
    assert head.app is None and "continues" in head.summary
    assert tail.measurements == whole.measurements
    assert tail.app.function_name == "UNSOLICITED_RESPONSE"


def test_unknown_object_is_shown_not_dropped():
    application = bytes([0xC0, 0x81, 0x00, 0x00, 0x46, 0x01, 0x07, 0x01, 0xAA, 0xBB])
    frame = FrameDecoder().decode("rx", build_link_frame(0x44, 1, 10, bytes([0xC0]) + application), 0.0)
    undecoded = find(frame.tree, "Application", "Undecoded")
    assert "g70v1" in undecoded.value and "aa bb" in undecoded.value


def test_truncated_object_data_is_flagged():
    application = bytes([0xC0, 0x81, 0x00, 0x00, 0x1E, 0x01, 0x00, 0x00, 0x02, 0x01, 0x19])
    frame = FrameDecoder().decode("rx", build_link_frame(0x44, 1, 10, bytes([0xC0]) + application), 0.0)
    assert not frame.valid
    assert find(frame.tree, "Application", "Truncated") is not None


def test_not_a_dnp3_frame():
    frame = FrameDecoder().decode("rx", b"GET / HTTP/1.1\r\n", 0.0)
    assert not frame.valid and frame.summary == "Not a DNP3 frame"
