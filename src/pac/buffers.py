"""Kerberos PAC buffer parsing and checksum validation.

The ticket is a lowercase even length hexadecimal text.  Decoding it yields a
little endian buffer count (one to eight) followed by a zero version word.
Each sixteen byte descriptor holds type, length, offset and reserved; the
reserved word must be zero, lengths are one to 4096, offsets are eight byte
aligned, lie outside the descriptor table, stay inside the whole blob and the
payload ranges do not overlap.  Descriptors are strictly increasing by
offset, their types are unique, and the logon information (type 1) and server
checksum (type 6) buffers must both be present.

The server checksum is exactly thirty two lowercase hex characters: the first
thirty two hex chars of SHA-256 over the ticket key followed by every buffer
payload except the checksum buffers (server checksum and privilege service
checksum), concatenated in descriptor order -- never in type sorted order.

The logon buffer carries a positive user id, one to thirty two unique and
strictly increasing group ids below 2**31, and two single byte length prefixed
printable ASCII strings (server then domain) with no trailing bytes.

Policy requires a non empty effective group set of at most sixteen groups; a
ticket carrying the built in administrators group (512) must also carry the
privilege service checksum buffer (type 7).

Validation walks parse, checksum, logon, policy and summary.  A refusal reports
the stage it failed at and the prefix of stages already walked including that
stage, and never echoes the ticket key.  The same input always yields the same
result.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid pac"
STAGES = ("parse", "checksum", "logon", "policy", "summary")

LOGON_INFO = 1
CREDENTIAL_INFO = 2
SERVER_CHECKSUM = 6
PRIVSVC_CHECKSUM = 7
UPN_DNS_INFO = 10
CLIENT_INFO = 11

PRIVILEGED = 512
MAX_GROUPS = 32
MAX_EFFECTIVE = 16
MAX_BUFFERS = 8
MAX_PAYLOAD = 4096

HEX_LOWER = frozenset("0123456789abcdef")
HEX_LOWER_BYTES = frozenset(b"0123456789abcdef")
CHECKSUM_TYPES = (SERVER_CHECKSUM, PRIVSVC_CHECKSUM)


def _u32(raw: bytes, at: int) -> int:
    return int.from_bytes(raw[at : at + 4], "little")


def buffer_bytes(pac, kind):
    """Return the single payload of one buffer type."""
    matches = [buffer for buffer in pac["buffers"] if buffer["type"] == kind]
    if len(matches) != 1:
        raise ValueError(ERROR)
    return matches[0]["payload"]


def parse_pac(data_hex):
    """Decode the PAC hex text, header, descriptors and payload slices."""
    if not isinstance(data_hex, str):
        raise ValueError(ERROR)
    if len(data_hex) % 2 != 0 or any(char not in HEX_LOWER for char in data_hex):
        raise ValueError(ERROR)
    raw = bytes.fromhex(data_hex)

    if len(raw) < 8:
        raise ValueError(ERROR)
    count = _u32(raw, 0)
    version = _u32(raw, 4)
    if not 1 <= count <= MAX_BUFFERS or version != 0:
        raise ValueError(ERROR)

    table_end = 8 + 16 * count
    if len(raw) < table_end:
        raise ValueError(ERROR)

    buffers = []
    for index in range(count):
        base = 8 + 16 * index
        kind = _u32(raw, base)
        size = _u32(raw, base + 4)
        offset = _u32(raw, base + 8)
        reserved = _u32(raw, base + 12)

        if reserved != 0:
            raise ValueError(ERROR)
        if not 1 <= size <= MAX_PAYLOAD:
            raise ValueError(ERROR)
        if offset % 8 != 0:
            raise ValueError(ERROR)
        if offset < table_end:
            raise ValueError(ERROR)
        end = offset + size
        if end > len(raw):
            raise ValueError(ERROR)

        buffers.append(
            {
                "type": kind,
                "size": size,
                "offset": offset,
                "reserved": reserved,
                "payload": raw[offset:end],
            }
        )

    # Descriptors must be strictly increasing by offset (this also makes the
    # offsets unique) and their payload ranges must not overlap.
    for left, right in zip(buffers, buffers[1:]):
        if left["offset"] >= right["offset"]:
            raise ValueError(ERROR)
        if left["offset"] + left["size"] > right["offset"]:
            raise ValueError(ERROR)

    kinds = [buffer["type"] for buffer in buffers]
    if len(set(kinds)) != len(kinds):
        raise ValueError(ERROR)
    if LOGON_INFO not in kinds or SERVER_CHECKSUM not in kinds:
        raise ValueError(ERROR)

    return {"count": count, "buffers": buffers, "types": kinds}


def _ticket_key_bytes(key) -> bytes:
    if isinstance(key, str):
        return key.encode("ascii")
    return bytes(key)


def verify_checksum(pac, key):
    """Compare the full server checksum against descriptor ordered payloads."""
    result = {"state": "rejected", "reason": ""}
    stored = buffer_bytes(pac, SERVER_CHECKSUM)

    # The stored checksum must itself be exactly thirty two lowercase hex
    # characters; anything else is a checksum failure, never a crash.
    if len(stored) != 32 or any(byte not in HEX_LOWER_BYTES for byte in stored):
        result["reason"] = "checksum_mismatch"
        return result

    material = _ticket_key_bytes(key)
    for buffer in pac["buffers"]:  # descriptor order, not type sorted order
        if buffer["type"] in CHECKSUM_TYPES:
            continue
        material += buffer["payload"]

    expected = hashlib.sha256(material).hexdigest()[:32].encode("ascii")
    if stored != expected:
        result["reason"] = "checksum_mismatch"
        return result

    result["state"] = "ok"
    return result


def _read_printable_text(raw: bytes, cursor: int):
    """Read one single byte length prefixed printable ASCII text."""
    if cursor >= len(raw):
        raise ValueError(ERROR)
    length = raw[cursor]
    cursor += 1
    if length == 0 or cursor + length > len(raw):
        raise ValueError(ERROR)
    chunk = raw[cursor : cursor + length]
    if any(byte < 0x20 or byte > 0x7E for byte in chunk):
        raise ValueError(ERROR)
    return chunk.decode("ascii"), cursor + length


def parse_logon_info(data):
    """Decode the strict logon information buffer."""
    raw = bytes(data)
    if len(raw) < 8:
        raise ValueError(ERROR)

    user_id = _u32(raw, 0)
    group_count = _u32(raw, 4)
    if user_id <= 0:
        raise ValueError(ERROR)
    if not 1 <= group_count <= MAX_GROUPS:
        raise ValueError(ERROR)

    groups_end = 8 + 4 * group_count
    if len(raw) < groups_end:
        raise ValueError(ERROR)

    groups = [_u32(raw, 8 + 4 * index) for index in range(group_count)]
    # Unique and strictly increasing; every group id stays below 2**31.
    if any(group >= 2 ** 31 for group in groups):
        raise ValueError(ERROR)
    if any(left >= right for left, right in zip(groups, groups[1:])):
        raise ValueError(ERROR)

    cursor = groups_end
    server, cursor = _read_printable_text(raw, cursor)
    domain, cursor = _read_printable_text(raw, cursor)
    if cursor != len(raw):
        raise ValueError(ERROR)

    return {"user_id": user_id, "groups": groups, "server": server, "domain": domain}


def effective_groups(pac, extra=()):
    """Merge logon groups with extra groups, sorted and unique."""
    logon = parse_logon_info(buffer_bytes(pac, LOGON_INFO))
    merged = sorted(set(logon["groups"]) | {int(group) for group in extra})
    return merged


def check_policy(pac, groups):
    """Check the effective group set against the ticket buffers."""
    result = {"state": "rejected", "reason": ""}
    if not groups:
        result["reason"] = "no_groups"
        return result
    if len(groups) > MAX_EFFECTIVE:
        result["reason"] = "too_many_groups"
        return result
    if PRIVILEGED in groups and PRIVSVC_CHECKSUM not in pac["types"]:
        result["reason"] = "privileged_group_unverified"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # Stages walked through the failing stage, inclusive.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["user_id"] = 0
    result["groups"] = []
    result["server"] = ""
    result["ticket_key"] = ""
    return result


def validate_ticket(data_hex, key, extra=()):
    """Walk parse, checksum, logon, policy and summary."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "user_id": 0,
        "groups": [],
        "server": "",
        "ticket_key": "",
    }

    # Stage 1: unpack and structurally validate the PAC.
    try:
        pac = parse_pac(data_hex)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_pac")

    # Stage 2: verify the server checksum over descriptor ordered payloads.
    verdict = verify_checksum(pac, key)
    if verdict["state"] != "ok":
        return _reject(result, "checksum", verdict["reason"])

    # Stage 3: decode the strict logon information and merge effective groups.
    try:
        logon = parse_logon_info(buffer_bytes(pac, LOGON_INFO))
        groups = effective_groups(pac, extra)
    except (TypeError, ValueError):
        return _reject(result, "logon", "malformed_logon_info")

    # Stage 4: policy over the effective group set and carried buffers.
    ruled = check_policy(pac, groups)
    if ruled["state"] != "ok":
        return _reject(result, "policy", ruled["reason"])

    # Stage 5: deterministic summary token; the raw ticket key is never returned.
    checksum_text = buffer_bytes(pac, SERVER_CHECKSUM).decode("ascii")
    material = "|".join(
        [str(logon["user_id"]), ",".join(str(group) for group in groups), checksum_text]
    )
    result.update(
        state="accepted",
        stage="summary",
        stages=list(STAGES),
        user_id=logon["user_id"],
        groups=groups,
        server=logon["server"],
        ticket_key=hashlib.sha256(material.encode("ascii")).hexdigest()[:16],
    )
    return result
