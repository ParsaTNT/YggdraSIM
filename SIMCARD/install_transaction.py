# SPDX-License-Identifier: GPL-3.0-or-later
"""Recovery record for a profile installation spanning the two card stores."""

from __future__ import annotations

import copy
import os
from typing import Any

from yggdrasim_common.inventory_crypto import read_secret_json_file, write_secret_json_file

from SIMCARD.euicc_store import EUICC_MANIFEST_FILENAME, apply_euicc_state_payload
from SIMCARD.state import SimCardState

INSTALL_TRANSACTION_FILENAME = "install-transaction.json"


def _paths(state: SimCardState) -> tuple[str, str, str] | None:
    profile_root = str(state.profile_store_path or "").strip()
    euicc_root = str(state.euicc_store_path or "").strip()
    if not profile_root or not euicc_root:
        return None
    profile_root = os.path.abspath(os.path.expanduser(profile_root))
    euicc_root = os.path.abspath(os.path.expanduser(euicc_root))
    return (
        os.path.join(profile_root, INSTALL_TRANSACTION_FILENAME),
        os.path.join(profile_root, "profile-states.json"),
        os.path.join(euicc_root, EUICC_MANIFEST_FILENAME),
    )


def _read_record(path: str) -> dict[str, Any]:
    value = read_secret_json_file(path, protect_plaintext_on_read=True)
    if (
        not isinstance(value, dict)
        or set(value) != {"version", "profile_states", "euicc_state"}
        or type(value["version"]) is not int
        or value["version"] != 1
        or not isinstance(value["profile_states"], dict)
        or (value["euicc_state"] is not None and not isinstance(value["euicc_state"], dict))
    ):
        raise ValueError("The installation recovery record is invalid.")
    profile_states = value["profile_states"]
    states = profile_states.get("states")
    if (
        type(profile_states.get("store_version")) is not int
        or profile_states["store_version"] != 1
        or not isinstance(states, dict)
        or any(
            not isinstance(aid, str)
            or not aid.strip()
            or not isinstance(state, str)
            or state not in {"enabled", "disabled"}
            for aid, state in states.items()
        )
        or sum(state == "enabled" for state in states.values()) > 1
    ):
        raise ValueError("The installation recovery profile snapshot is invalid.")
    euicc_state = value["euicc_state"]
    if euicc_state is not None and (
        type(euicc_state.get("store_version")) is not int or euicc_state["store_version"] != 1
    ):
        raise ValueError("The installation recovery eUICC snapshot is invalid.")
    return value


def previous_profile_states(profile_root: str) -> dict[str, Any] | None:
    """Return the committed profile snapshot while an installation is incomplete."""
    path = os.path.join(profile_root, INSTALL_TRANSACTION_FILENAME)
    if not os.path.lexists(path):
        return None
    return _read_record(path)["profile_states"]


def begin_install_transaction(state: SimCardState) -> bool:
    """Record the previous state before changing either persistent store."""
    paths = _paths(state)
    if paths is None:
        return False
    journal, profile_states, euicc_manifest = paths
    if os.path.lexists(journal):
        raise ValueError("An unfinished installation requires recovery.")
    previous_profiles = read_secret_json_file(profile_states, protect_plaintext_on_read=True)
    previous_euicc = (
        read_secret_json_file(euicc_manifest, protect_plaintext_on_read=True)
        if os.path.exists(euicc_manifest)
        else None
    )
    if not isinstance(previous_profiles, dict) or (
        previous_euicc is not None and not isinstance(previous_euicc, dict)
    ):
        raise ValueError("The existing card state cannot be journalled.")
    write_secret_json_file(
        journal,
        {"version": 1, "profile_states": previous_profiles, "euicc_state": previous_euicc},
    )
    return True


def recover_install_transaction(state: SimCardState) -> bool:
    """Roll back an incomplete installation before exposing card state."""
    paths = _paths(state)
    if paths is None:
        return False
    journal, profile_states, euicc_manifest = paths
    if not os.path.lexists(journal):
        return False
    record = _read_record(journal)
    # Validate both snapshots before modifying either live store. The local
    # import avoids a cycle: profile_store consults the recovery record.
    from SIMCARD.profile_store import load_profiles_from_store

    load_profiles_from_store(os.path.dirname(profile_states))
    if record["euicc_state"] is not None:
        apply_euicc_state_payload(copy.deepcopy(state), record["euicc_state"], apply_identity=False)
    write_secret_json_file(profile_states, record["profile_states"])
    if record["euicc_state"] is None:
        try:
            os.remove(euicc_manifest)
        except FileNotFoundError:
            pass
    else:
        write_secret_json_file(euicc_manifest, record["euicc_state"])
    os.remove(journal)
    return True


def finish_install_transaction(state: SimCardState) -> None:
    """Commit by removing the recovery record after both stores have been written."""
    paths = _paths(state)
    if paths is not None:
        os.remove(paths[0])
