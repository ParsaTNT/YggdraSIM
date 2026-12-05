"""Regression coverage for the Falcon M1-06 ES10c lifecycle boundary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.profile_store import sync_profiles_to_store
from SIMCARD.state import SimProfileEntry, SimProfileImage
from SIMCARD.utils import tlv

SOURCE_AID = "A0000005591010FFFFFFFF8900001101"
TARGET_AID = "A0000005591010FFFFFFFF8900001102"


def _request(tag: str, aid: str, *, refresh: bool = False) -> bytes:
    body = tlv("4F", bytes.fromhex(aid))
    if tag in ("BF31", "BF32"):
        body += tlv("01", bytes((refresh,)))
    command = tlv(tag, body)
    return bytes((0x80, 0xE2, 0x91, 0x00, len(command))) + command


def _new_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimulatedSimCardEngine:
    monkeypatch.setenv("YGGDRASIM_DISABLE_QUIRKS", "1")
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    config_path = tmp_path / "identity.json"
    config_path.write_text(
        json.dumps(
            {
                "eid": "89049032123451234512345678901235",
                "root_ci_pkid_hex": "0102030405060708090A0B0C0D0E0F10",
                "scp03_keys": {
                    "kenc_hex": "11111111111111111111111111111111",
                    "kmac_hex": "11111111111111111111111111111111",
                    "dek_hex": "11111111111111111111111111111111",
                    "kvn": 48,
                },
            }
        ),
        encoding="utf-8",
    )
    engine = SimulatedSimCardEngine(
        isdr_config_path=str(config_path),
        euicc_store_root=str(tmp_path / "euicc"),
        profile_store_path=str(tmp_path / "profiles"),
    )
    engine.state.profiles = [
        SimProfileEntry(
            aid=SOURCE_AID,
            iccid="89881111111111111111",
            state="enabled",
            profile_class="operational",
        ),
        SimProfileEntry(
            aid=TARGET_AID,
            iccid="89881111111111111112",
            state="disabled",
            profile_class="test",
        ),
    ]
    engine.state.active_profile_aid = SOURCE_AID
    sync_profiles_to_store(engine.state.profile_store_path, engine.state.profiles)
    return engine


def _states(engine: SimulatedSimCardEngine) -> list[str]:
    return [profile.state for profile in engine.state.profiles]


def _respond_to_queued_refresh(engine: SimulatedSimCardEngine) -> None:
    engine.transmit(bytes.fromhex("80120000"))
    terminal_response = bytes.fromhex("810301010082028281830100")
    engine.transmit(bytes((0x80, 0x14, 0, 0, len(terminal_response))) + terminal_response)


def test_refresh_switch_waits_for_terminal_response_and_failed_response_preserves_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    response = engine.transmit(_request("BF31", TARGET_AID, refresh=True))
    assert response == (bytes.fromhex("BF3103800100"), 0x90, 0x00)
    assert _states(engine) == ["enabled", "disabled"]
    assert engine.state.notifications == []

    assert engine.transmit(bytes.fromhex("80120000"))[1:] == (0x90, 0x00)
    terminal_response = bytes.fromhex("810301010082028281830120")
    engine.transmit(bytes((0x80, 0x14, 0, 0, len(terminal_response))) + terminal_response)
    assert _states(engine) == ["enabled", "disabled"]
    assert engine.state.notifications == []


def test_reset_completes_refresh_gated_profile_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    engine.transmit(_request("BF31", TARGET_AID, refresh=True))

    engine.reset()

    assert _states(engine) == ["disabled", "enabled"]
    assert [(entry.operation, entry.aid) for entry in engine.state.notifications] == [
        (engine.sgp.NOTIF_DISABLE, SOURCE_AID),
        (engine.sgp.NOTIF_ENABLE, TARGET_AID),
    ]


def test_mismatched_terminal_response_does_not_complete_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    engine.transmit(_request("BF31", TARGET_AID, refresh=True))
    engine.transmit(bytes.fromhex("80120000"))
    terminal_response = bytes.fromhex("810302010082028281830100")

    engine.transmit(bytes((0x80, 0x14, 0, 0, len(terminal_response))) + terminal_response)

    assert _states(engine) == ["enabled", "disabled"]
    assert engine.state.notifications == []


def test_profile_preconditions_policy_and_cat_busy_are_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    assert engine.transmit(_request("BF31", SOURCE_AID))[0] == bytes.fromhex("BF3103800102")
    assert engine.transmit(_request("BF32", TARGET_AID))[0] == bytes.fromhex("BF3203800102")
    assert engine.transmit(_request("BF33", SOURCE_AID))[0] == bytes.fromhex("BF3303800102")

    engine.state.profiles[0].profile_image = SimProfileImage(header_pol=b"\x40")
    assert engine.transmit(_request("BF31", TARGET_AID))[0] == bytes.fromhex("BF3103800103")
    engine.state.profiles[0].profile_image = None
    engine.state.toolkit.active_proactive_command = b"in-flight"
    assert engine.transmit(_request("BF31", TARGET_AID))[0] == bytes.fromhex("BF3103800105")


def test_delete_policy_prevents_profile_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    engine.state.profiles[1].profile_image = SimProfileImage(header_pol=b"\x20")

    response = engine.transmit(_request("BF33", TARGET_AID))

    assert response == (bytes.fromhex("BF3303800103"), 0x90, 0x00)
    assert len(engine.state.profiles) == 2
    assert engine.state.notifications == []


def test_disabling_test_profile_restores_prior_operational_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = _new_engine(tmp_path, monkeypatch)
    assert engine.transmit(_request("BF31", TARGET_AID))[0] == bytes.fromhex("BF3103800100")
    _respond_to_queued_refresh(engine)

    response = engine.transmit(_request("BF32", TARGET_AID))

    assert response == (bytes.fromhex("BF3203800100"), 0x90, 0x00)
    assert _states(engine) == ["enabled", "disabled"]
    assert [(entry.operation, entry.aid) for entry in engine.state.notifications] == [
        (engine.sgp.NOTIF_DISABLE, SOURCE_AID),
        (engine.sgp.NOTIF_ENABLE, TARGET_AID),
        (engine.sgp.NOTIF_DISABLE, TARGET_AID),
        (engine.sgp.NOTIF_ENABLE, SOURCE_AID),
    ]
