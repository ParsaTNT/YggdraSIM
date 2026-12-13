"""Regression tests for the Falcon-selected ES10c.GetProfilesInfo behavior."""

import json

import pytest
from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.profile_store import sync_profiles_to_store
from SIMCARD.state import SimProfileEntry
from SIMCARD.utils import read_tlv

_AID_A = "A0000005591010FFFFFFFF8900000101"
_AID_B = "A0000005591010FFFFFFFF8900000102"
_ICCID_A = "89049032000000000001"
_ICCID_B = "89049032000000000002"


def _engine(tmp_path):
    config = tmp_path / "isdr-config.json"
    config.write_text(json.dumps({"eid": "89049032000000000000000000000001"}))
    engine = SimulatedSimCardEngine(
        isdr_config_path=str(config),
        euicc_store_root=str(tmp_path / "euicc-store"),
        profile_store_path=str(tmp_path / "profile-store"),
    )
    profiles = [
        SimProfileEntry(
            aid=_AID_A,
            iccid=_ICCID_A,
            state="enabled",
            profile_class="operational",
            nickname="Alpha",
            service_provider="Test Operator",
            profile_name="Profile A",
        ),
        SimProfileEntry(aid=_AID_B, iccid=_ICCID_B, state="disabled", profile_class="test"),
    ]
    engine.state.profiles = profiles
    sync_profiles_to_store(engine.state.profile_store_path, profiles)
    return engine


def _store_data(engine, payload):
    apdu = bytes((0x80, 0xE2, 0x91, 0x00, len(payload))) + payload
    response, sw1, sw2 = engine.transmit(apdu)
    return bytes(response), sw1, sw2


def _profile_fields(response):
    outer_tag, outer_value, _, _ = read_tlv(response, 0)
    assert outer_tag == bytes.fromhex("BF2D")
    list_tag, list_value, _, _ = read_tlv(outer_value, 0)
    assert list_tag == bytes.fromhex("A0")
    fields = []
    offset = 0
    while offset < len(list_value):
        profile_tag, profile_value, _, offset = read_tlv(list_value, offset)
        assert profile_tag == bytes.fromhex("E3")
        row = {}
        field_offset = 0
        while field_offset < len(profile_value):
            tag, value, _, field_offset = read_tlv(profile_value, field_offset)
            row[tag.hex().upper()] = value.hex().upper()
        fields.append(row)
    return fields


@pytest.mark.parametrize(
    ("selector", "expected_iccid"),
    [
        (bytes.fromhex("A0124F10") + bytes.fromhex(_AID_A), "98400923000000000010"),
        (bytes.fromhex("A00C5A0A98400923000000000099"), None),
    ],
)
def test_get_profiles_info_filters_aid_or_returns_empty_no_match(
    tmp_path, selector, expected_iccid
):
    engine = _engine(tmp_path)
    body = selector + bytes.fromhex("5C045A4F9F70")
    payload = bytes.fromhex("BF2D") + bytes((len(body),)) + body

    response, sw1, sw2 = _store_data(engine, payload)

    assert (sw1, sw2) == (0x90, 0x00)
    if expected_iccid is None:
        assert _profile_fields(response) == []
    else:
        assert _profile_fields(response) == [
            {
                "5A": expected_iccid,
                "4F": _AID_A,
                "9F70": "01",
            }
        ]


def test_get_profiles_info_omits_requested_missing_optional_value(tmp_path):
    engine = _engine(tmp_path)
    search = bytes.fromhex("A0124F10") + bytes.fromhex(_AID_B)
    tag_list = bytes.fromhex("5C0190")
    body = search + tag_list
    payload = bytes.fromhex("BF2D") + bytes((len(body),)) + body

    response, sw1, sw2 = _store_data(engine, payload)

    assert (sw1, sw2) == (0x90, 0x00)
    assert _profile_fields(response) == [{}]


def test_get_profiles_info_state_query_returns_6985_during_refresh(tmp_path):
    engine = _engine(tmp_path)
    action_body = bytes.fromhex("A0124F10") + bytes.fromhex(_AID_B) + bytes.fromhex("010101")
    action = bytes.fromhex("BF31") + bytes((len(action_body),)) + action_body
    response, sw1, sw2 = _store_data(engine, action)
    assert (sw1, sw2) == (0x90, 0x00)
    assert response == bytes.fromhex("BF3103800100")
    assert engine.sgp.has_pending_profile_state_change

    response, sw1, sw2 = _store_data(engine, bytes.fromhex("BF2D045C029F70"))

    assert (response, sw1, sw2) == (b"", 0x69, 0x85)
    assert [profile.state for profile in engine.state.profiles] == ["enabled", "disabled"]
