"""Tests for signed cancellation after successful server authentication."""

import datetime
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from pySim.esim import rsp
from SIMCARD.state import SimSgpSession
from tests.test_simcard_backend import (
    CARD_BACKEND_ENV,
    ISDR_AID,
    SIM_EIM_IDENTITY_ENV,
    SIM_EUICC_STORE_ENV,
    SIM_ISDR_CONFIG_ENV,
    SIM_PROFILE_STORE_ENV,
    build_authenticate_server_payload,
    create_card_connection,
    extract_euicc_challenge,
    read_tlv,
    send_store_data_payload,
    verify_raw_ecdsa_signature,
    wrap_tlv,
)


@pytest.mark.parametrize("reason", [0, 1, 2, 3, 4, 5, 127, 6, 126, 128, 255])
def test_authenticated_cancellation_is_signed_and_rejects_wrong_transaction(reason, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    oid = ObjectIdentifier("1.3.6.1.4.1.55555.1")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test DPauth")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.RegisteredID(oid)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    environment = {
        CARD_BACKEND_ENV: "sim",
        "YGGDRASIM_DISABLE_QUIRKS": "1",
        SIM_EIM_IDENTITY_ENV: "",
        SIM_EUICC_STORE_ENV: str(tmp_path / "euicc"),
        SIM_ISDR_CONFIG_ENV: str(tmp_path / "missing.json"),
        SIM_PROFILE_STORE_ENV: str(tmp_path / "profiles"),
        "YGGDRASIM_RUNTIME_ROOT": str(tmp_path),
    }
    with mock.patch.dict("os.environ", environment):
        card = create_card_connection(reader_index=0)
        _, sw1, sw2 = card.transmit(list(bytes.fromhex(f"00A4040010{ISDR_AID}")))
        assert (sw1, sw2) == (0x90, 0x00)
        challenge, sw1, sw2 = card.transmit(list(bytes.fromhex("80E2910003BF2E00")))
        assert (sw1, sw2) == (0x90, 0x00)
        transaction = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
        auth = build_authenticate_server_payload(
            transaction_id=transaction,
            euicc_challenge=extract_euicc_challenge(challenge),
            server_address="rsp.example.com",
            server_challenge=b"\x66" * 16,
            cert_der=cert,
            cert_private_key=key,
            ctx_params=wrap_tlv("A0", wrap_tlv("81", wrap_tlv("04", b"ctx"))),
        )
        response, sw1, sw2 = send_store_data_payload(card, auth)
        assert (sw1, sw2) == (0x90, 0x00)
        _, outer, _, _ = read_tlv(response, 0)
        tag, body, _, _ = read_tlv(outer, 0)
        assert tag == b"\xa0"
        _, _, _, offset = read_tlv(body, 0)
        _, _, _, offset = read_tlv(body, offset)
        _, _, cert_der, _ = read_tlv(body, offset)
        euicc_cert = x509.load_der_x509_certificate(cert_der)

        def cancel(identifier, cancel_reason=reason):
            request = wrap_tlv(
                "BF41", wrap_tlv("80", identifier) + wrap_tlv("81", bytes([cancel_reason]))
            )
            value, first, second = send_store_data_payload(card, request)
            assert (first, second) == (0x90, 0x00)
            return rsp.asn1.decode("CancelSessionResponse", value)

        result = cancel(transaction)
        if reason not in {0, 1, 2, 3, 4, 5, 127}:
            assert result == ("cancelSessionResponseError", 127)
            assert cancel(b"\xff" * 16, 1) == ("cancelSessionResponseError", 5)
            value, sw1, sw2 = send_store_data_payload(
                card,
                wrap_tlv("BF41", wrap_tlv("80", transaction) + wrap_tlv("81", b"\x01")),
            )
            assert (sw1, sw2) == (0x90, 0x00)
            valid = rsp.asn1.decode("CancelSessionResponse", value)
            assert valid[0] == "cancelSessionResponseOk"
            assert valid[1]["euiccCancelSessionSigned"]["reason"] == 1
            assert cancel(transaction, 1) == ("cancelSessionResponseError", 5)
            return
        assert cancel(b"\xff" * 16) == ("cancelSessionResponseError", 5)
        assert result[0] == "cancelSessionResponseOk"
        signed = result[1]["euiccCancelSessionSigned"]
        assert signed == {
            "transactionId": transaction,
            "smdpOid": oid.dotted_string,
            "reason": reason,
        }
        signed_der = rsp.asn1.encode("EuiccCancelSessionSigned", signed)
        verify_raw_ecdsa_signature(euicc_cert, signed_der, result[1]["euiccCancelSessionSignature"])
        assert card._engine.state.sgp_session == SimSgpSession()
        assert cancel(transaction) == ("cancelSessionResponseError", 5)
