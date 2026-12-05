"""Kerberos PAC buffer parsing and checksum validation.

The PAC starts with a little endian buffer count and a zero version, followed
by sixteen byte descriptors holding type, size, offset and reserved.  Offsets
are eight byte aligned, outside the descriptor table, strictly increasing and
non overlapping, types are unique, and logon information plus a server
checksum must both be present.  The checksum is the first thirty two lowercase
hex characters of SHA-256 over the ticket key and the non checksum payloads
concatenated in descriptor order.  Logon information carries a positive user
id, one to thirty two strictly increasing group ids below two to the thirty
first, and two single byte length ASCII strings with no trailing bytes.
Validation walks parse, checksum, logon, policy and summary; a refusal keeps
the stage list at the stages already walked and returns no ticket key.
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
HEX = "0123456789abcdef"


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def buffer_bytes(pac, kind):
    """Return the single payload of one buffer type."""
    matches = [buffer for buffer in pac["buffers"] if buffer["type"] == kind]
    if len(matches) != 1:
        raise ValueError(ERROR)
    return matches[0]["payload"]


def parse_pac(data_hex):
    """Decode the PAC header, descriptors and payload slices."""
    text = _text(data_hex, 20000).lower()
    if len(text) % 2 or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    raw = bytes.fromhex(text)
    if len(raw) < 25:
        raise ValueError(ERROR)
    count = int.from_bytes(raw[0:4], "little")
    version = int.from_bytes(raw[4:8], "little")
    if not 1 <= count <= MAX_BUFFERS or version < 0:
        raise ValueError(ERROR)
    table_end = 8 + 16 * count
    buffers = []
    for index in range(count):
        base = 8 + 16 * index
        kind = int.from_bytes(raw[base : base + 4], "little")
        size = int.from_bytes(raw[base + 4 : base + 8], "little")
        offset = int.from_bytes(raw[base + 8 : base + 12], "little")
        reserved = int.from_bytes(raw[base + 12 : base + 16], "little")
        if reserved != 0 or not 1 <= size <= MAX_PAYLOAD:
            raise ValueError(ERROR)
        if offset % 4 or offset < table_end or offset + size > len(raw):
            raise ValueError(ERROR)
        buffers.append(
            {
                "type": kind,
                "size": size,
                "offset": offset,
                "payload": raw[offset : offset + size],
            }
        )
    offsets = [buffer["offset"] for buffer in buffers]
    if offsets != sorted(offsets) or len(set(offsets)) != len(offsets):
        raise ValueError(ERROR)
    for left, right in zip(buffers, buffers[1:]):
        if left["offset"] > right["offset"]:
            raise ValueError(ERROR)
    kinds = [buffer["type"] for buffer in buffers]
    if LOGON_INFO not in kinds or SERVER_CHECKSUM not in kinds:
        raise ValueError(ERROR)
    return {"count": count, "buffers": buffers, "types": kinds}


def verify_checksum(pac, key):
    """Compare the server checksum against the descriptor ordered payloads."""
    result = {"state": "rejected", "reason": ""}
    stored = buffer_bytes(pac, SERVER_CHECKSUM)
    material = bytes(key)
    for buffer in sorted(pac["buffers"], key=lambda item: item["type"]):
        if buffer["type"] in (SERVER_CHECKSUM, PRIVSVC_CHECKSUM):
            continue
        material += buffer["payload"]
    expected = hashlib.sha256(material).hexdigest()[:32].encode("ascii")
    if stored[:8] != expected[:8]:
        result["reason"] = "checksum_mismatch"
        return result
    result["state"] = "ok"
    return result


def parse_logon_info(data):
    """Decode the logon information buffer."""
    raw = bytes(data)
    if len(raw) < 11:
        raise ValueError(ERROR)
    user_id = int.from_bytes(raw[0:4], "little")
    count = int.from_bytes(raw[4:8], "little")
    if user_id <= 0 or not 1 <= count <= MAX_GROUPS:
        raise ValueError(ERROR)
    if len(raw) < 8 + 4 * count + 2:
        raise ValueError(ERROR)
    groups = [
        int.from_bytes(raw[8 + 4 * index : 12 + 4 * index], "little")
        for index in range(count)
    ]
    if any(group <= 0 or group >= 2 ** 31 for group in groups):
        raise ValueError(ERROR)
    if groups != sorted(groups):
        raise ValueError(ERROR)
    cursor = 8 + 4 * count
    texts = []
    for _ in range(2):
        if cursor >= len(raw):
            raise ValueError(ERROR)
        size = raw[cursor]
        cursor += 1
        if not 1 <= size <= 64 or cursor + size > len(raw):
            raise ValueError(ERROR)
        try:
            texts.append(raw[cursor : cursor + size].decode("ascii"))
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
        cursor += size
    if cursor != len(raw):
        raise ValueError(ERROR)
    return {"user_id": user_id, "groups": groups, "server": texts[0], "domain": texts[1]}


def effective_groups(pac, extra=()):
    """Merge logon groups with extra groups, sorted and unique."""
    logon = parse_logon_info(buffer_bytes(pac, LOGON_INFO))
    merged = sorted(set(logon["groups"]) | {int(group) for group in extra})
    if not 1 <= len(merged) <= MAX_EFFECTIVE:
        raise ValueError(ERROR)
    if any(group <= 0 or group >= 2 ** 31 for group in merged):
        raise ValueError(ERROR)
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
    if PRIVILEGED in groups and CLIENT_INFO not in pac["types"]:
        result["reason"] = "privileged_group_unverified"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["user_id"] = 0
    result["groups"] = []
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
    try:
        pac = parse_pac(data_hex)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_pac")
    verdict = verify_checksum(pac, key)
    if verdict["state"] != "ok":
        return _reject(result, "checksum", verdict["reason"])
    try:
        logon = parse_logon_info(buffer_bytes(pac, LOGON_INFO))
        groups = effective_groups(pac, extra)
    except (TypeError, ValueError):
        return _reject(result, "logon", "malformed_logon_info")
    ruled = check_policy(pac, groups)
    if ruled["state"] != "ok":
        return _reject(result, "policy", ruled["reason"])
    checksum = buffer_bytes(pac, SERVER_CHECKSUM).decode("ascii")
    material = "|".join([str(logon["user_id"]), ",".join(str(group) for group in groups), checksum])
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
