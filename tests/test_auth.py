import struct

from dnp3_master.decode import FrameDecoder, build_link_frame

TIME = struct.pack("<Q", 1765000000000)[:6]
CROB = bytes([12, 1, 0x17, 1, 0, 3, 1]) + bytes(8) + b"\x00"


def free(variation, data):
    return bytes([120, variation, 0x5B, 1]) + struct.pack("<H", len(data)) + data


def fixed(variation, data):
    return bytes([120, variation, 0x07, 1]) + data


def decode(function, objects, response):
    if response:
        application = bytes([0xC1, function, 0x00, 0x00]) + objects
        raw = build_link_frame(0x44, 1, 10, bytes([0xC1]) + application)
    else:
        application = bytes([0xC1, function]) + objects
        raw = build_link_frame(0xC4, 10, 1, bytes([0xC1]) + application)
    return FrameDecoder().decode("rx" if response else "tx", raw, 0.0)


def fields(frame, index=-1):
    application = next(node for node in frame.tree if node.name == "Application Layer")
    headers = [node for node in application.children if node.name.startswith("Object g120")]
    return {child.name: child.value for child in headers[index].children[-1].children}


def test_challenge():
    frame = decode(0x83, free(1, struct.pack("<IHBB", 5, 1, 4, 1) + bytes.fromhex("a1a2a3a4")), True)
    assert frame.valid and frame.app.function_name == "AUTHENTICATE_RESP"
    got = fields(frame)
    assert got["Challenge sequence number"] == "5"
    assert got["User number"] == "1"
    assert got["MAC algorithm"] == "4 (HMAC-SHA-256 truncated to 16 octets)"
    assert got["Reason for challenge"] == "1 (CRITICAL)"
    assert got["Challenge data"] == "4 bytes: a1 a2 a3 a4"
    assert [(a.variation, a.user) for a in frame.auth] == [(1, 1)]
    assert "Authentication Challenge" in frame.summary


def test_reply():
    frame = decode(0x20, free(2, struct.pack("<IH", 5, 1) + bytes(range(0x10, 0x20))), False)
    got = fields(frame)
    assert frame.app.function_name == "AUTHENTICATE_REQ"
    assert (got["Challenge sequence number"], got["User number"]) == ("5", "1")
    assert got["MAC value"].startswith("16 bytes: 10 11 12")


def test_session_key_status_request_uses_a_count_qualifier():
    frame = decode(0x20, fixed(4, struct.pack("<H", 1)), False)
    assert frame.valid
    assert fields(frame) == {"User number": "1"}


def test_session_key_status():
    data = struct.pack("<IHBBBH", 7, 1, 1, 1, 4, 4) + bytes.fromhex("b1b2b3b4") + bytes(range(0x50, 0x60))
    got = fields(decode(0x83, free(5, data), True))
    assert got["Key change sequence number"] == "7"
    assert got["Key wrap algorithm"] == "1 (AES-128 key wrap)"
    assert got["Key status"] == "1 (OK)"
    assert got["Challenge data length"] == "4"
    assert got["Challenge data"] == "4 bytes: b1 b2 b3 b4"
    assert got["MAC value"].startswith("16 bytes: 50 51")


def test_session_key_change():
    got = fields(decode(0x20, free(6, struct.pack("<IH", 7, 1) + bytes(range(0x30, 0x38))), False))
    assert got["Key change sequence number"] == "7"
    assert got["Wrapped key data"] == "8 bytes: 30 31 32 33 34 35 36 37"


def test_error():
    frame = decode(0x83, free(7, struct.pack("<IHHB", 5, 1, 0, 11) + TIME + b"bad"), True)
    got = fields(frame)
    assert got["Sequence number"] == "5"
    assert got["Association ID"] == "0"
    assert got["Error code"] == "11 (Unknown user)"
    assert got["Time of error"] == "2025-12-06 05:46:40.000 UTC"
    assert got["Error text"] == "bad"
    assert frame.auth[0].text.endswith("Unknown user")


def test_aggressive_mode_keeps_the_command_between_the_two_objects():
    objects = fixed(3, struct.pack("<IH", 6, 1)) + CROB + free(9, bytes(range(0x40, 0x48)))
    frame = decode(0x05, objects, False)
    assert frame.valid
    assert [a.variation for a in frame.auth] == [3, 9]
    assert [(c.index, c.detail) for c in frame.commands] == [(0, "LATCH_ON")]
    assert fields(frame, 0) == {"Challenge sequence number": "6", "User number": "1"}
    assert fields(frame, 1)["MAC value"] == "8 bytes: 40 41 42 43 44 45 46 47"


def test_short_challenge_is_flagged_not_crashed():
    frame = decode(0x83, free(1, b"\x05\x00\x00"), True)
    assert not frame.valid


def test_security_statistics_are_decoded():
    objects = bytes([121, 1, 0x00, 5, 6]) + bytes([0x01]) + struct.pack("<HI", 0, 42) + bytes([0x01]) + struct.pack("<HI", 0, 7)
    frame = decode(0x81, objects + bytes([30, 2, 0x00, 0, 0, 0x01, 9, 0]), True)
    assert frame.valid
    stats = [(m.kind, m.index, m.value, m.event) for m in frame.measurements if m.kind == "secstat"]
    assert stats == [("secstat", 5, 42, False), ("secstat", 6, 7, False)]
    assert [(m.kind, m.index, m.value) for m in frame.measurements if m.kind == "ai"] == [("ai", 0, 9)]
    application = next(node for node in frame.tree if node.name == "Application Layer")
    header = next(node for node in application.children if node.name.startswith("Object g121v1"))
    first = next(child for child in header.children if child.name == "[5]")
    assert header.value == "Security Statistic 32-bit with flag"
    assert first.value == "42  (Total messages sent)  [ONLINE]"
    assert {child.name: child.value for child in first.children}["Association ID"] == "0"


def test_security_statistic_events_carry_a_time():
    objects = bytes([122, 2, 0x17, 1, 2]) + bytes([0x01]) + struct.pack("<HI", 3, 1) + TIME
    frame = decode(0x82, objects, True)
    assert frame.valid
    assert [(m.kind, m.index, m.value, m.event) for m in frame.measurements] == [("secstat", 2, 1, True)]
    assert frame.measurements[0].time is not None


def test_key_status_without_a_mac_names_the_algorithm():
    status = struct.pack("<IHBBBH", 1, 1, 1, 2, 0, 4) + bytes.fromhex("a1a2a3a4")
    frame = decode(0x83, free(5, status), True)
    assert fields(frame)["MAC algorithm"] == "0 (none, no MAC value in this message)"
