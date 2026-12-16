"""Falcon's profile-metadata consistency check for remote downloads."""

import base64
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from SCP11.live.orchestrator import SGP22Orchestrator


def _tlv(tag: bytes, value: bytes) -> bytes:
    if len(value) >= 0x80:
        raise ValueError("test TLV value must fit a short-form length")
    return tag + bytes([len(value)]) + value


def _bpp_with_metadata(metadata: bytes) -> bytes:
    mac_protected_metadata = _tlv(b"\x88", metadata + (b"\x00" * 8))
    return _tlv(b"\xbf\x36", _tlv(b"\xa1", mac_protected_metadata))


def test_mismatched_es9_profile_metadata_cancels_before_installation() -> None:
    auth_metadata = b"\xbf\x25\x03\x80\x01\x01"
    bpp_metadata = b"\xbf\x25\x03\x80\x01\x02"
    provider = Mock()
    provider.get_bound_profile_package.return_value = SimpleNamespace(
        bound_profile_package=base64.b64encode(_bpp_with_metadata(bpp_metadata)).decode("ascii"),
    )
    provider.cancel_session.return_value = {
        "header": {"functionExecutionStatus": "Executed-Success"}
    }
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(REMOTE_DP_ALLOW_LOCAL_FALLBACK=False),
        apdu_channel=Mock(),
        profile_provider=provider,
    )
    orchestrator.state.transaction_id = b"transaction-01"
    orchestrator.state.prepare_download_response_b64 = base64.b64encode(b"prepare-response").decode(
        "ascii"
    )
    orchestrator.state.profile_metadata = auth_metadata
    orchestrator._send_cancel_session_request = Mock(return_value=b"signed-cancel")

    with pytest.raises(RuntimeError, match="metadata mismatch"):
        orchestrator._phase_get_bound_profile_package(smdp_address="smdp.example.test")

    orchestrator._send_cancel_session_request.assert_called_once_with(reason=4)
    provider.cancel_session.assert_called_once()
    assert orchestrator.state.bpp_bytes == b""


def test_matching_es9_profile_metadata_allows_bpp_delivery() -> None:
    metadata = b"\xbf\x25\x03\x80\x01\x01"
    provider = Mock()
    provider.get_bound_profile_package.return_value = SimpleNamespace(
        bound_profile_package=base64.b64encode(_bpp_with_metadata(metadata)).decode("ascii"),
    )
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(REMOTE_DP_ALLOW_LOCAL_FALLBACK=False),
        apdu_channel=Mock(),
        profile_provider=provider,
    )
    orchestrator.state.transaction_id = b"transaction-01"
    orchestrator.state.prepare_download_response_b64 = base64.b64encode(b"prepare-response").decode(
        "ascii"
    )
    orchestrator.state.profile_metadata = metadata
    orchestrator._send_cancel_session_request = Mock()

    assert orchestrator._phase_get_bound_profile_package(smdp_address="smdp.example.test") is True

    orchestrator._send_cancel_session_request.assert_not_called()
    provider.cancel_session.assert_not_called()
    assert orchestrator.state.bpp_bytes == _bpp_with_metadata(metadata)


def test_authenticate_client_profile_metadata_is_retained_as_der() -> None:
    metadata = b"\xbf\x25\x03\x80\x01\x01"
    provider = Mock()
    provider.authenticate_client.return_value = SimpleNamespace(
        smdp_signed2=base64.b64encode(b"signed2").decode("ascii"),
        smdp_signature2=base64.b64encode(b"signature2").decode("ascii"),
        smdp_certificate=base64.b64encode(b"certificate").decode("ascii"),
        profile_metadata=base64.b64encode(metadata).decode("ascii"),
    )
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(REMOTE_DP_ALLOW_LOCAL_FALLBACK=False),
        apdu_channel=Mock(),
        profile_provider=provider,
    )
    orchestrator.state.transaction_id = b"transaction-01"
    orchestrator.state.authenticate_server_response_b64 = base64.b64encode(b"auth-server").decode(
        "ascii"
    )
    orchestrator._provider_certificate_payload_supported = Mock(return_value=True)

    with patch(
        "SCP11.live.orchestrator.PayloadBuilder.build_prepare_download_remote",
        return_value=b"prepare-download-request",
    ):
        payload = orchestrator._get_prepare_download_payload_from_provider(
            smdp_address="smdp.example.test"
        )

    assert payload == b"prepare-download-request"
    assert orchestrator.state.profile_metadata == metadata
