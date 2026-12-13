"""Falcon compatibility regression for the SGP.22 ES10b GetRAT response."""

from SIMCARD.euicc_store import load_euicc_store_into_state, sync_euicc_store
from SIMCARD.sgp import SgpLogic
from SIMCARD.state import (
    SimCardState,
    SimEuiccInfoConfig,
    SimProfilePolicyAuthorizationRule,
    SimProfilePolicyOperator,
)


def test_empty_rules_authorisation_table_uses_the_defined_field_tag():
    state = SimCardState(
        atr=b"",
        eid="89049032000000000000000000000000",
        iccid="",
        imsi="",
        default_dp_address="",
        root_ci_pkid=b"",
    )
    assert SgpLogic(state)._build_rat_response() == bytes.fromhex("BF4302A000")


def test_rules_authorisation_table_preserves_order_owner_and_consent_fields():
    state = _state_with_rule_table(
        [
            SimProfilePolicyAuthorizationRule(
                ppr_ids=[1],
                allowed_operators=[SimProfilePolicyOperator(mcc_mnc=bytes.fromhex("42F618"))],
                consent_required=False,
            ),
            SimProfilePolicyAuthorizationRule(
                ppr_ids=[1, 2],
                allowed_operators=[SimProfilePolicyOperator(mcc_mnc=bytes.fromhex("EEEEEE"))],
                consent_required=True,
            ),
        ]
    )

    assert SgpLogic(state)._build_rat_response() == bytes.fromhex(
        "BF4327A025"
        "301080020640A1073005800342F618820100"
        "301180020560A10730058003EEEEEE82020780"
    )


def test_rules_authorisation_table_persists_with_euicc_store(tmp_path):
    configured = _state_with_rule_table(
        [
            SimProfilePolicyAuthorizationRule(
                ppr_ids=[2],
                allowed_operators=[
                    SimProfilePolicyOperator(
                        mcc_mnc=bytes.fromhex("42F618"), gid1=b"\x05", gid2=b""
                    )
                ],
                consent_required=True,
            )
        ]
    )
    configured.euicc_store_path = str(tmp_path)
    sync_euicc_store(configured)
    restored = SimCardState(
        atr=b"",
        eid=configured.eid,
        iccid="",
        imsi="",
        default_dp_address="",
        root_ci_pkid=b"",
    )

    assert load_euicc_store_into_state(str(tmp_path), restored)
    assert SgpLogic(restored)._build_rat_response() == bytes.fromhex(
        "BF431AA018301680020520A10C300A800342F618810105820082020780"
    )


def _state_with_rule_table(rules):
    return SimCardState(
        atr=b"",
        eid="89049032000000000000000000000000",
        iccid="",
        imsi="",
        default_dp_address="",
        root_ci_pkid=b"",
        euicc_info=SimEuiccInfoConfig(rules_authorisation_table=rules),
    )
