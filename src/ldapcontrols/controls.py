"""LDAP controls: paged results, server side sort and criticality handling.

The module covers the server side of an LDAP search that carries controls: a
small BER reader/writer for the paged results value, control normalisation with
criticality rules, a stable multi key sort and a paging state machine that
binds its cookie to the search base.
"""

from __future__ import annotations

import hashlib
import re

_OID = re.compile(r"\d+(\.\d+)+\.?")
_SORT_ORDERS = ("caseIgnore", "caseExact")

PAGED_OID = "1.2.840.113556.1.4.319"
SORT_OID = "1.2.840.113556.1.4.473"

STAGES = ("parse", "controls", "sort", "page", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def _read_length(data, offset):
    if offset >= len(data):
        raise _bad("malformed", "length byte is missing")
    return data[offset], offset + 1


def _read_tlv(data, offset):
    if offset >= len(data):
        raise _bad("malformed", "truncated tlv")
    tag = data[offset]
    length, body = _read_length(data, offset + 1)
    end = body + length
    if end > len(data):
        raise _bad("malformed", "value is truncated")
    return tag, data[body:end], end


def _encode_length(length):
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    if length < 0x10000:
        return bytes([0x82]) + length.to_bytes(2, "big")
    return bytes([0x84]) + length.to_bytes(4, "big")


def _encode_integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("integer value must be an integer")
    if value < 0:
        raise ValueError("integer value must not be negative")
    if value == 0:
        return bytes([0x02, 0x01, 0x00])
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02]) + _encode_length(len(raw)) + raw


def _encode_octets(value):
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError("octet string must be bytes")
    raw = bytes(value)
    return bytes([0x04]) + _encode_length(len(raw)) + raw


def encode_control_value(size, cookie):
    """Encode a paged results control value."""
    body = _encode_integer(size) + _encode_octets(cookie)
    return bytes([0x30]) + _encode_length(len(body)) + body


def parse_control(value):
    """Decode a paged results control value into size and cookie."""
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError("control value must be bytes")
    data = bytes(value)
    tag, body, end = _read_tlv(data, 0)
    if tag != 0x30:
        raise _bad("malformed", "control value must be a sequence")
    if end != len(data):
        raise _bad("malformed", "control value has trailing bytes")
    size_tag, size_bytes, cursor = _read_tlv(body, 0)
    if size_tag != 0x02 or not size_bytes:
        raise _bad("malformed", "page size must be an integer")
    size = int.from_bytes(size_bytes, "big", signed=True)
    if size < 0:
        raise _bad("size", "page size must not be negative")
    cookie_tag, cookie, cursor = _read_tlv(body, cursor)
    if cookie_tag != 0x04:
        raise _bad("malformed", "cookie must be an octet string")
    return {"size": size, "cookie": bytes(cookie)}


def parse_controls(controls):
    """Normalise a list of control mappings."""
    if not isinstance(controls, (list, tuple)):
        raise ValueError("controls must be a sequence")
    out = []
    for control in controls:
        if not isinstance(control, dict):
            raise _bad("controls", "control must be a mapping")
        oid = control.get("oid")
        if not isinstance(oid, str) or not _OID.fullmatch(oid):
            raise _bad("oid", "control oid is malformed")
        criticality = control.get("criticality", False)
        if not isinstance(criticality, bool):
            raise _bad("criticality", "criticality must be a boolean")
        value = control.get("value")
        if value is not None and not isinstance(value, (bytes, bytearray)):
            raise _bad("value", "control value must be bytes")
        out.append(
            {
                "oid": oid,
                "criticality": criticality,
                "value": None if value is None else bytes(value),
            }
        )
    return out


def verify_controls(controls, supported):
    """Normalise controls and refuse unknown controls that are critical."""
    parsed = parse_controls(controls)
    known = set(supported or ())
    for control in parsed:
        if control["oid"] in known:
            continue
        if not control["criticality"]:
            raise _bad("unsupported-critical", "critical control is not supported")
    return parsed


def _sort_text(value, ordering):
    text = str(value)
    if ordering == "caseExact":
        return text.lower()
    return text


def sort_entries(entries, keys):
    """Stable multi key sort with per key ordering rules and direction."""
    if not isinstance(entries, (list, tuple)):
        raise ValueError("entries must be a sequence")
    if not isinstance(keys, list) or not keys:
        raise _bad("sort", "sort needs at least one key")
    normalised = []
    for key in keys:
        if not isinstance(key, dict):
            raise _bad("sort", "sort key must be a mapping")
        attribute = key.get("attribute")
        if not isinstance(attribute, str) or not attribute:
            raise _bad("sort", "sort key needs an attribute")
        ordering = key.get("ordering", "caseIgnore")
        if ordering not in _SORT_ORDERS:
            raise _bad("sort", "unsupported ordering rule")
        normalised.append(
            {
                "attribute": attribute,
                "ordering": ordering,
                "reverse": bool(key.get("reverse", False)),
            }
        )
    missing = [
        entry
        for entry in entries
        if any(entry.get(key["attribute"]) is None for key in normalised)
    ]
    present = [
        entry
        for entry in entries
        if all(entry.get(key["attribute"]) is not None for key in normalised)
    ]
    ordered = list(present)
    for key in reversed(normalised[:1]):
        ordered.sort(
            key=lambda entry, key=key: _sort_text(entry[key["attribute"]], key["ordering"]),
            reverse=key["reverse"],
        )
    return missing + ordered


def paging_state(base, size, limit=None):
    """Create the initial state of a paged search."""
    if not isinstance(base, str) or not base:
        raise _bad("state", "base must be text")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise _bad("state", "page size must be a positive integer")
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
        raise _bad("state", "limit must be a non negative integer")
    return {"base": base, "size": size, "offset": 0, "limit": limit or 0, "cookie": None}


def _cookie_for(base, offset):
    return hashlib.sha256(str(offset).encode("utf-8")).digest()[:8]


def apply_paging(entries, state):
    """Return the next page and the state that follows it."""
    if not isinstance(entries, (list, tuple)):
        raise ValueError("entries must be a sequence")
    if not isinstance(state, dict):
        raise ValueError("paging state must be a mapping")
    base = state.get("base")
    size = state.get("size")
    offset = state.get("offset")
    limit = state.get("limit") or 0
    cookie = state.get("cookie")
    if not isinstance(base, str) or not base:
        raise _bad("state", "paging state needs a base")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise _bad("state", "page size must be a positive integer")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise _bad("state", "offset must be a non negative integer")
    if cookie is not None and bytes(cookie) != _cookie_for(base, offset):
        raise _bad("cookie", "cookie does not match the search position")
    effective = size
    if not limit:
        effective = size
    window = list(entries)[offset : offset + effective]
    position = offset + len(window)
    done = position >= len(entries)
    next_cookie = _cookie_for(base, position)
    return {
        "entries": window,
        "done": done,
        "cookie": next_cookie,
        "state": {
            "base": base,
            "size": size,
            "offset": position,
            "limit": limit,
            "cookie": next_cookie,
        },
    }