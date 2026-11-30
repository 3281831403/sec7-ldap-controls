"""Public smoke tests for LDAP control handling."""

from __future__ import annotations

import pytest

from ldapcontrols import (
    PAGED_OID,
    apply_paging,
    encode_control_value,
    paging_state,
    parse_control,
    parse_controls,
    sort_entries,
    verify_controls,
)


def test_ber_control_round_trips_including_long_form():
    assert parse_control(encode_control_value(500, b"")) == {"size": 500, "cookie": b""}
    assert parse_control(encode_control_value(0, b"\x00\x01")) == {"size": 0, "cookie": b"\x00\x01"}

    big = b"c" * 200
    assert parse_control(encode_control_value(1000, big)) == {"size": 1000, "cookie": big}

    with pytest.raises(ValueError):
        parse_control(encode_control_value(10, b"x") + b"\x00")
    with pytest.raises(ValueError):
        parse_control(b"\x30\x80\x02\x01\x00\x00")
    with pytest.raises(ValueError):
        parse_control(b"\x30\x03\x02\x01\x00")


def test_control_normalisation_and_criticality():
    loaded = [{"oid": PAGED_OID, "value": encode_control_value(10, b"")}]
    normalised = parse_controls(loaded)

    assert normalised == [
        {"oid": PAGED_OID, "criticality": False, "value": encode_control_value(10, b"")}
    ]

    with pytest.raises(ValueError):
        parse_controls([{"oid": "1.2.3.", "criticality": False}])
    with pytest.raises(ValueError):
        parse_controls([{"oid": PAGED_OID, "criticality": "true"}])
    with pytest.raises(ValueError):
        parse_controls([{"oid": PAGED_OID, "value": "text"}])

    assert verify_controls([{"oid": "1.2.3.4"}], [PAGED_OID])[0]["oid"] == "1.2.3.4"
    with pytest.raises(ValueError):
        verify_controls([{"oid": "1.2.3.4", "criticality": True}], [PAGED_OID])


def test_sort_is_stable_and_multi_key():
    entries = [
        {"cn": "beta", "sn": "Zed"},
        {"cn": "Alpha", "sn": "Young"},
        {"cn": "alpha", "sn": "Adams"},
        {"cn": "Beta", "sn": "Adams"},
    ]

    ordered = sort_entries(entries, [{"attribute": "cn"}, {"attribute": "sn"}])

    assert [entry["cn"] for entry in ordered] == ["alpha", "Alpha", "Beta", "beta"]
    assert [entry["sn"] for entry in ordered] == ["Adams", "Young", "Adams", "Zed"]

    descending = sort_entries(entries, [{"attribute": "cn", "reverse": True}])
    assert [entry["cn"] for entry in descending] == ["beta", "Beta", "Alpha", "alpha"]


def test_paging_clamps_and_closes_with_an_empty_cookie():
    entries = [{"id": index} for index in range(5)]
    state = paging_state("dc=example,dc=com", 3, limit=2)

    first = apply_paging(entries, state)
    assert [entry["id"] for entry in first["entries"]] == [0, 1]
    assert first["done"] is False
    assert first["cookie"]

    second = apply_paging(entries, first["state"])
    assert [entry["id"] for entry in second["entries"]] == [2, 3]

    third = apply_paging(entries, second["state"])
    assert [entry["id"] for entry in third["entries"]] == [4]
    assert third["done"] is True
    assert third["cookie"] == b""


def test_cookie_binds_the_base_and_missing_values_sort_last():
    ordered = sort_entries([{"cn": "b"}, {"cn": "a"}, {"sn": "no-cn"}], [{"attribute": "cn"}])
    assert [entry.get("cn") for entry in ordered[:2]] == ["a", "b"]
    assert ordered[2] == {"sn": "no-cn"}

    entries = [{"id": index} for index in range(6)]
    page = apply_paging(entries, paging_state("dc=one", 2))
    other = dict(page["state"], base="dc=two")

    with pytest.raises(ValueError):
        apply_paging(entries, other)