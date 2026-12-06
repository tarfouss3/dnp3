from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

AUTH_REQUEST = 0x20
AUTH_RESPONSE = 0x83
AUTH_GROUP = 120
FREE_FORMAT = 0x5B
COUNT_8 = 0x07
SESSION_KEY_SIZE = 16
KEY_STATUS_OK = 1
REKEY_SECONDS = 600.0

MAC_MODES = {
    1: ("sha1", 4),
    2: ("sha1", 10),
    3: ("sha256", 8),
    4: ("sha256", 16),
    5: ("sha1", 8),
}
WRAP_KEY_SIZES = {1: 16, 2: 32}
WRAP_NAMES = {1: "AES-128", 2: "AES-256"}
KEY_STATUS_NAMES = {1: "OK", 2: "NOT_INIT", 3: "COMM_FAIL", 4: "AUTH_FAIL"}
ERROR_NAMES = {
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


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Challenge:
    sequence: int
    user: int
    algorithm: int
    reason: int
    data: bytes


@dataclass(frozen=True)
class KeyStatus:
    sequence: int
    user: int
    wrap_algorithm: int
    status: int
    mac_algorithm: int
    challenge: bytes
    mac: bytes
    raw: bytes

    @property
    def status_name(self) -> str:
        return KEY_STATUS_NAMES.get(self.status, f"status {self.status}")


@dataclass(frozen=True)
class AuthFailure:
    sequence: int
    user: int
    association: int
    code: int
    text: str

    @property
    def name(self) -> str:
        return ERROR_NAMES.get(self.code, f"error code {self.code}")


@dataclass(frozen=True)
class SessionKeys:
    control: bytes
    monitor: bytes


def parse_update_key(text: str) -> bytes:
    cleaned = "".join(text.split()).replace(":", "").replace("-", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    try:
        key = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise AuthError("The update key must be written in hex, for example 32 hex digits for AES-128.") from exc
    if len(key) not in WRAP_KEY_SIZES.values():
        raise AuthError(
            f"The update key is {len(key)} bytes. It must be 16 bytes (AES-128) or 32 bytes (AES-256), "
            "so 32 or 64 hex digits."
        )
    return key


def is_auth_response(fragment: bytes) -> bool:
    return len(fragment) >= 2 and fragment[1] == AUTH_RESPONSE


def sequence_of(fragment: bytes) -> int:
    return fragment[0] & 0x0F


def _header(sequence: int) -> bytes:
    return bytes([0xC0 | (sequence & 0x0F), AUTH_REQUEST])


def _free(variation: int, data: bytes) -> bytes:
    return bytes([AUTH_GROUP, variation, FREE_FORMAT, 1]) + struct.pack("<H", len(data)) + data


def status_request(sequence: int, user: int) -> bytes:
    return _header(sequence) + bytes([AUTH_GROUP, 4, COUNT_8, 1]) + struct.pack("<H", user)


def key_change(sequence: int, key_sequence: int, user: int, wrapped: bytes) -> bytes:
    return _header(sequence) + _free(6, struct.pack("<IH", key_sequence, user) + wrapped)


def challenge_reply(sequence: int, challenge_sequence: int, user: int, mac_value: bytes) -> bytes:
    return _header(sequence) + _free(2, struct.pack("<IH", challenge_sequence, user) + mac_value)


def first_object(fragment: bytes, header: int = 4) -> tuple[int, bytes]:
    body = fragment[header:]
    if len(body) < 3 or body[0] != AUTH_GROUP:
        raise AuthError("The authentication response carries no group 120 object.")
    variation, qualifier = body[1], body[2]
    if qualifier != FREE_FORMAT:
        raise AuthError(f"The authentication response uses qualifier 0x{qualifier:02X}, not the free format 0x5B.")
    if len(body) < 6 or body[3] != 1:
        raise AuthError("The authentication response has a malformed free format header.")
    size = struct.unpack_from("<H", body, 4)[0]
    data = body[6 : 6 + size]
    if len(data) != size:
        raise AuthError("The authentication object is shorter than its stated size.")
    return variation, data


def parse_challenge(data: bytes) -> Challenge:
    if len(data) < 8:
        raise AuthError("The challenge object is too short.")
    sequence, user, algorithm, reason = struct.unpack_from("<IHBB", data)
    return Challenge(sequence, user, algorithm, reason, data[8:])


def parse_key_status(data: bytes) -> KeyStatus:
    if len(data) < 11:
        raise AuthError("The session key status object is too short.")
    sequence, user, wrap_algorithm, status, mac_algorithm, length = struct.unpack_from("<IHBBBH", data)
    challenge = data[11 : 11 + length]
    if len(challenge) != length:
        raise AuthError("The session key status object is shorter than its challenge data length.")
    return KeyStatus(sequence, user, wrap_algorithm, status, mac_algorithm, challenge, data[11 + length :], data)


def parse_failure(data: bytes) -> AuthFailure:
    if len(data) < 15:
        raise AuthError("The authentication error object is too short.")
    sequence, user, association, code = struct.unpack_from("<IHHB", data)
    return AuthFailure(sequence, user, association, code, data[15:].decode("utf-8", "replace"))


def mac(algorithm: int, key: bytes, *parts: bytes) -> bytes:
    if algorithm not in MAC_MODES:
        raise AuthError(f"The outstation asked for MAC algorithm {algorithm}, which dnp3-master does not support.")
    digest, size = MAC_MODES[algorithm]
    return hmac.new(key, b"".join(parts), getattr(hashlib, digest)).digest()[:size]


def new_session_keys() -> SessionKeys:
    return SessionKeys(os.urandom(SESSION_KEY_SIZE), os.urandom(SESSION_KEY_SIZE))


def wrap_keys(update_key: bytes, keys: SessionKeys, status: KeyStatus) -> bytes:
    expected = WRAP_KEY_SIZES.get(status.wrap_algorithm)
    if expected is None:
        raise AuthError(
            f"The outstation asked for key wrap algorithm {status.wrap_algorithm}, which dnp3-master does not support."
        )
    if len(update_key) != expected:
        raise AuthError(
            f"The outstation uses {WRAP_NAMES[status.wrap_algorithm]} key wrap, which needs a {expected} byte "
            f"update key, but the update key entered is {len(update_key)} bytes."
        )
    plain = struct.pack("<H", len(keys.control)) + keys.control + keys.monitor + status.raw
    plain += bytes(-len(plain) % 8)
    return aes_key_wrap(update_key, plain)


def unwrap_keys(update_key: bytes, wrapped: bytes) -> tuple[SessionKeys, bytes]:
    try:
        plain = aes_key_unwrap(update_key, wrapped)
    except (InvalidUnwrap, ValueError) as exc:
        raise AuthError("The wrapped key data does not unwrap with this update key.") from exc
    size = struct.unpack_from("<H", plain)[0]
    control = plain[2 : 2 + size]
    monitor = plain[2 + size : 2 + 2 * size]
    return SessionKeys(control, monitor), plain[2 + 2 * size :]
