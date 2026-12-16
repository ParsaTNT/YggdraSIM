"""Falcon's SGP.22 server-address check at the live LPA boundary."""

import base64
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from SCP11.live.models import InitiateAuthenticationResponse
from SCP11.live.orchestrator import SGP22Orchestrator
from SCP11.live.pysim_support import encode_rsp_type


def test_initiate_authentication_rejects_signed_server_address_substitution() -> None:
    server_signed1 = encode_rsp_type(
        "ServerSigned1",
        {
            "transactionId": b"transaction-01",
            "euiccChallenge": b"challenge-000001",
            "serverAddress": "attacker.example.test",
            "serverChallenge": b"server-00000001",
        },
    )
    provider = Mock()
    provider.initiate_authentication.return_value = InitiateAuthenticationResponse(
        transaction_id=base64.b64encode(b"transaction-01").decode("ascii"),
        server_signed1=base64.b64encode(server_signed1).decode("ascii"),
        server_signature1=base64.b64encode(b"signature").decode("ascii"),
        server_certificate=base64.b64encode(b"certificate").decode("ascii"),
        euicc_ci_pkid_to_be_used=base64.b64encode(b"ci-key-id").decode("ascii"),
    )
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(REMOTE_DP_ALLOW_LOCAL_FALLBACK=False),
        apdu_channel=Mock(),
        profile_provider=provider,
    )
    orchestrator._validate_provider_server_certificate = Mock()

    with pytest.raises(ValueError, match="server address"):
        orchestrator._initiate_authentication_with_provider(
            b"\xbf\x20\x00", smdp_address="trusted.example.test"
        )

    provider.initiate_authentication.assert_called_once()


def test_initiate_authentication_accepts_matching_signed_server_address() -> None:
    server_signed1 = encode_rsp_type(
        "ServerSigned1",
        {
            "transactionId": b"transaction-01",
            "euiccChallenge": b"challenge-000001",
            "serverAddress": "trusted.example.test",
            "serverChallenge": b"server-00000001",
        },
    )
    provider = Mock()
    provider.initiate_authentication.return_value = InitiateAuthenticationResponse(
        transaction_id=base64.b64encode(b"transaction-01").decode("ascii"),
        server_signed1=base64.b64encode(server_signed1).decode("ascii"),
        server_signature1=base64.b64encode(b"signature").decode("ascii"),
        server_certificate=base64.b64encode(b"certificate").decode("ascii"),
        euicc_ci_pkid_to_be_used=base64.b64encode(b"ci-key-id").decode("ascii"),
    )
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(REMOTE_DP_ALLOW_LOCAL_FALLBACK=False),
        apdu_channel=Mock(),
        profile_provider=provider,
    )
    validate_certificate = Mock()
    orchestrator._validate_provider_server_certificate = validate_certificate

    auth_seed = orchestrator._initiate_authentication_with_provider(
        b"\xbf\x20\x00", smdp_address="trusted.example.test"
    )

    assert auth_seed["server_signed1"] == server_signed1
    validate_certificate.assert_called_once()
