import pytest

from dnp3_master import secauth

SHA256_AES128 = {
    "update_key": bytes([0xFF]) * 16,
    "status_request": "c020780407010100",
    "key_status": "c083800078055b010f000100000001000102000400b90ada4b",
    "key_change": (
        "c12078065b01460001000000010028e31a32ed7c5d6633bc736bbb006f271e626cc4a801f8571c1737d007d34d0fc9c1"
        "4433774dfdad4faec9794d37c2024b998db4f46fd1fb845d0d7630535019"
    ),
    "key_status_ok": "c183800078055b011f000200000001000101040400cc6fe147d420ec38d9494dbde9dc26934a328d50",
    "request": "c202500100070700",
    "challenge": "c283800078015b010c000100000000000401ed97d1ca",
    "reply": "c22078025b01160001000000010033644c9403c9f4fe49e9d9c8238ad379",
    "mac_algorithm": 4,
    "wrap_algorithm": 1,
}
SHA1_AES256 = {
    "update_key": bytes([0xFF]) * 32,
    "status_request": "c020780407010100",
    "key_status": "c083800078055b010f0001000000010002020004003be37153",
    "key_change": (
        "c12078065b014600010000000100da113f5912d1ddc506983925126037d9880cf04fae42c69c63569f7f30834208edd6"
        "e837a247d0ff02e2aae9080c97eaca66c5cefabdf598ae40283d0a69e452"
    ),
    "key_status_ok": "c183800078055b01190002000000010002010204009708890f97a9405ee253cfc5334e",
    "request": "c202500100070700",
    "challenge": "c283800078015b010c000100000000000201ad3d1314",
    "reply": "c22078025b011000010000000100e29949abd6ea893650f6",
    "mac_algorithm": 2,
    "wrap_algorithm": 2,
}
RECORDINGS = [SHA256_AES128, SHA1_AES256]


def fragment(recording, name):
    return bytes.fromhex(recording[name])


def session(recording):
    change = fragment(recording, "key_change")
    variation, data = secauth.first_object(change, 2)
    assert variation == 6
    return secauth.unwrap_keys(recording["update_key"], data[6:])


@pytest.mark.parametrize("recording", RECORDINGS)
def test_status_request_matches_the_reference_master(recording):
    assert secauth.status_request(0, 1) == fragment(recording, "status_request")


@pytest.mark.parametrize("recording", RECORDINGS)
def test_key_status_is_parsed(recording):
    variation, data = secauth.first_object(fragment(recording, "key_status"))
    status = secauth.parse_key_status(data)
    assert variation == 5
    assert (status.sequence, status.user, status.status_name) == (1, 1, "NOT_INIT")
    assert status.wrap_algorithm == recording["wrap_algorithm"]
    assert len(status.challenge) == 4 and status.mac == b"" and status.raw == data


@pytest.mark.parametrize("recording", RECORDINGS)
def test_wrapped_keys_carry_the_key_status_the_outstation_sent(recording):
    keys, echoed = session(recording)
    _, data = secauth.first_object(fragment(recording, "key_status"))
    assert len(keys.control) == len(keys.monitor) == 16
    assert echoed[: len(data)] == data and not any(echoed[len(data) :])


@pytest.mark.parametrize("recording", RECORDINGS)
def test_key_change_matches_the_reference_master(recording):
    keys, _ = session(recording)
    _, data = secauth.first_object(fragment(recording, "key_status"))
    status = secauth.parse_key_status(data)
    wrapped = secauth.wrap_keys(recording["update_key"], keys, status)
    assert secauth.key_change(1, status.sequence, 1, wrapped) == fragment(recording, "key_change")


@pytest.mark.parametrize("recording", RECORDINGS)
def test_outstation_signs_the_key_change_with_the_monitor_key(recording):
    keys, _ = session(recording)
    _, data = secauth.first_object(fragment(recording, "key_status_ok"))
    status = secauth.parse_key_status(data)
    assert status.status == secauth.KEY_STATUS_OK
    assert status.mac_algorithm == recording["mac_algorithm"]
    assert status.mac == secauth.mac(status.mac_algorithm, keys.monitor, fragment(recording, "key_change"))


@pytest.mark.parametrize("recording", RECORDINGS)
def test_challenge_reply_matches_the_reference_master(recording):
    keys, _ = session(recording)
    challenge_fragment = fragment(recording, "challenge")
    variation, data = secauth.first_object(challenge_fragment)
    challenge = secauth.parse_challenge(data)
    assert variation == 1 and challenge.algorithm == recording["mac_algorithm"] and challenge.reason == 1
    value = secauth.mac(challenge.algorithm, keys.control, challenge_fragment, fragment(recording, "request"))
    reply = secauth.challenge_reply(secauth.sequence_of(challenge_fragment), challenge.sequence, 1, value)
    assert reply == fragment(recording, "reply")


@pytest.mark.parametrize(("algorithm", "size"), [(1, 4), (2, 10), (3, 8), (4, 16), (5, 8)])
def test_mac_is_truncated_to_the_size_of_its_algorithm(algorithm, size):
    assert len(secauth.mac(algorithm, b"k" * 16, b"data")) == size


def test_unsupported_mac_algorithm_is_refused():
    with pytest.raises(secauth.AuthError, match="MAC algorithm 6"):
        secauth.mac(6, b"k" * 16, b"data")


def test_update_key_of_the_wrong_length_for_the_key_wrap_is_refused():
    _, data = secauth.first_object(fragment(SHA256_AES128, "key_status"))
    status = secauth.parse_key_status(data)
    with pytest.raises(secauth.AuthError, match="needs a 16 byte update key"):
        secauth.wrap_keys(bytes(32), secauth.new_session_keys(), status)


def test_wrong_update_key_does_not_unwrap():
    change = fragment(SHA256_AES128, "key_change")
    _, data = secauth.first_object(change, 2)
    with pytest.raises(secauth.AuthError):
        secauth.unwrap_keys(bytes([0xAA]) * 16, data[6:])


@pytest.mark.parametrize(
    "text",
    ["ff" * 16, "FF " * 16, "0x" + "ab" * 32, ":".join(["01"] * 16), "-".join(["01"] * 16)],
)
def test_update_key_text_is_accepted_in_common_hex_forms(text):
    assert len(secauth.parse_update_key(text)) in (16, 32)


@pytest.mark.parametrize("text", ["", "ff" * 15, "ff" * 24, "zz" * 16, "f" * 31])
def test_bad_update_key_text_is_refused(text):
    with pytest.raises(secauth.AuthError):
        secauth.parse_update_key(text)


def test_authentication_error_object_is_parsed():
    data = bytes.fromhex("0500000001000000") + bytes([7]) + bytes(6) + b"nope"
    failure = secauth.parse_failure(data)
    assert (failure.sequence, failure.user, failure.name, failure.text) == (5, 1, "Authorization failed", "nope")


def test_session_keys_are_random():
    assert secauth.new_session_keys() != secauth.new_session_keys()
