"""Public smoke tests for PAC parsing."""

from __future__ import annotations

import hashlib

import pytest

from pac import (
    LOGON_INFO,
    PRIVSVC_CHECKSUM,
    SERVER_CHECKSUM,
    STAGES,
    UPN_DNS_INFO,
    buffer_bytes,
    effective_groups,
    parse_logon_info,
    parse_pac,
    validate_ticket,
    verify_checksum,
)

KEY = b"ticket-key"
PRIVSVC = 7


def logon(uid=1001, groups=(513, 515), server="DC01", domain="EXAMPLE"):
    raw = uid.to_bytes(4, "little") + len(groups).to_bytes(4, "little")
    for group in groups:
        raw += group.to_bytes(4, "little")
    for text in (server, domain):
        chunk = text.encode("ascii")
        raw += bytes([len(chunk)]) + chunk
    return raw


def checksum(entries, key=KEY):
    material = bytes(key) + b"".join(payload for kind, payload in entries
                                     if kind not in (SERVER_CHECKSUM, PRIVSVC_CHECKSUM))
    return hashlib.sha256(material).hexdigest()[:32].encode("ascii")


def build(entries, key=KEY, align=8):
    count = len(entries)
    offset = 8 + 16 * count
    table = b""
    body = b""
    for kind, payload in entries:
        table += (kind.to_bytes(4, "little") + len(payload).to_bytes(4, "little")
                  + offset.to_bytes(4, "little") + b"\x00\x00\x00\x00")
        body += payload
        offset += len(payload)
        if align:
            pad = (-offset) % align
            body += b"\x00" * pad
            offset += pad
    return (bytes(count.to_bytes(4, "little") + b"\x00\x00\x00\x00" + table) + body).hex()


def ticket(entries=None, key=KEY):
    entries = entries or [(LOGON_INFO, logon()), (SERVER_CHECKSUM, b"")]
    filled = [(kind, checksum(entries, key) if kind == SERVER_CHECKSUM and not payload else payload)
              for kind, payload in entries]
    return build(filled, key)


def patch_offset(hex_text, index, offset):
    raw = bytearray(bytes.fromhex(hex_text))
    base = 8 + 16 * index + 8
    raw[base : base + 4] = offset.to_bytes(4, "little")
    return bytes(raw).hex()


def swap_descriptors(hex_text, left, right):
    raw = bytearray(bytes.fromhex(hex_text))
    first = bytes(raw[8 + 16 * left : 8 + 16 * (left + 1)])
    second = bytes(raw[8 + 16 * right : 8 + 16 * (right + 1)])
    raw[8 + 16 * left : 8 + 16 * (left + 1)] = second
    raw[8 + 16 * right : 8 + 16 * (right + 1)] = first
    return bytes(raw).hex()


def test_pac_header_hex_and_version() -> None:
    text = ticket()
    pac = parse_pac(text)
    assert pac["count"] == 2
    assert pac["types"] == [LOGON_INFO, SERVER_CHECKSUM]
    assert buffer_bytes(pac, LOGON_INFO) == logon()
    with pytest.raises(ValueError):
        parse_pac(text.upper())
    with pytest.raises(ValueError):
        parse_pac("abc")
    with pytest.raises(ValueError):
        parse_pac(text[:-1])
    raw = bytearray(bytes.fromhex(text))
    raw[4:8] = (1).to_bytes(4, "little")
    with pytest.raises(ValueError):
        parse_pac(bytes(raw).hex())


def test_descriptors_are_aligned_ordered_and_bounded() -> None:
    text = ticket([(LOGON_INFO, logon()), (UPN_DNS_INFO, b"ann@example"), (SERVER_CHECKSUM, b"")])
    assert parse_pac(text)["count"] == 3
    with pytest.raises(ValueError):
        parse_pac(patch_offset(text, 1, 92))
    with pytest.raises(ValueError):
        parse_pac(patch_offset(text, 1, 8))
    with pytest.raises(ValueError):
        parse_pac(patch_offset(text, 1, 41))
    same = build([(LOGON_INFO, logon()), (SERVER_CHECKSUM, b"")])
    with pytest.raises(ValueError):
        parse_pac(patch_offset(same, 1, 40))


def test_checksum_binds_the_payloads() -> None:
    text = ticket()
    pac = parse_pac(text)
    assert verify_checksum(pac, KEY)["state"] == "ok"
    assert verify_checksum(pac, b"other")["reason"] == "checksum_mismatch"
    tampered = build([(LOGON_INFO, logon()), (SERVER_CHECKSUM, b"0" * 32)])
    assert verify_checksum(parse_pac(tampered), KEY)["reason"] == "checksum_mismatch"
    ordered = ticket([(UPN_DNS_INFO, b"ann@example"), (LOGON_INFO, logon()),
                      (SERVER_CHECKSUM, b"")])
    assert verify_checksum(parse_pac(ordered), KEY)["state"] == "ok"


def test_logon_information_is_strict() -> None:
    parsed = parse_logon_info(logon(groups=(513, 515)))
    assert parsed == {"user_id": 1001, "groups": [513, 515], "server": "DC01", "domain": "EXAMPLE"}
    with pytest.raises(ValueError):
        parse_logon_info(logon(groups=(515, 513)))
    with pytest.raises(ValueError):
        parse_logon_info(logon(groups=(513, 513)))
    with pytest.raises(ValueError):
        parse_logon_info(logon(groups=()))
    with pytest.raises(ValueError):
        parse_logon_info(logon() + b"junk")
    with pytest.raises(ValueError):
        parse_logon_info(logon(uid=0))
    text = ticket([(LOGON_INFO, logon()), (PRIVSVC, b"x" * 32), (SERVER_CHECKSUM, b"")])
    pac = parse_pac(text)
    assert effective_groups(pac, (500,)) == [500, 513, 515]


def test_ticket_validation_walks_all_stages() -> None:
    text = ticket()
    done = validate_ticket(text, KEY)
    assert done["state"] == "accepted"
    assert done["stage"] == "summary"
    assert done["stages"] == list(STAGES)
    assert done["user_id"] == 1001
    assert done["groups"] == [513, 515]
    assert done["server"] == "DC01"
    assert len(done["ticket_key"]) == 16
    assert validate_ticket(text, KEY) == done
    cheated = validate_ticket(ticket(), b"other")
    assert cheated["stage"] == "checksum"
    assert cheated["stages"] == ["parse", "checksum"]
    assert cheated["ticket_key"] == ""
    privileged = ticket([(LOGON_INFO, logon(groups=(512, 513))), (SERVER_CHECKSUM, b"")])
    denied = validate_ticket(privileged, KEY)
    assert denied["stage"] == "policy"
    assert denied["stages"] == ["parse", "checksum", "logon", "policy"]
    assert denied["reason"] == "privileged_group_unverified"
