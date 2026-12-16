"""Check SM-DP+ entity identifiers independently of a particular test OID."""

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from SIMCARD.sgp import SgpLogic


def _certificate(oids):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test SM-DP+")])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.RegisteredID(ObjectIdentifier(oid)) for oid in oids]),
            False,
        )
        .sign(key, hashes.SHA256())
    )


def test_smdp_identity_accepts_other_registered_oid():
    assert (
        SgpLogic._certificate_smdp_entity(_certificate(["1.3.6.1.4.1.55555.123"]))
        == "1.3.6.1.4.1.55555.123"
    )


def test_smdp_identity_rejects_ambiguous_registered_oids():
    assert (
        SgpLogic._certificate_smdp_entity(_certificate(["2.999.10", "1.3.6.1.4.1.55555.123"])) == ""
    )
