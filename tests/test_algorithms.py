import pytest

from pqc_assess.algorithms import QuantumClass as Q
from pqc_assess.algorithms import classify_cyclonedx, classify_name


@pytest.mark.parametrize(
    "name,expected",
    [
        ("RSA-2048", Q.VULNERABLE), ("rsa2048", Q.VULNERABLE), ("ECDSA-P256", Q.VULNERABLE),
        ("Ed448-sign", Q.VULNERABLE), ("DSA-1024", Q.VULNERABLE), ("ecdh-sha2-nistp256", Q.VULNERABLE),
        ("diffie-hellman-group14-sha256", Q.VULNERABLE), ("P-384", Q.VULNERABLE),
        # Regression: v0.1 substring matching flagged FN-DSA as classical DSA.
        ("FN-DSA-512", Q.PQC), ("ML-DSA-65", Q.PQC), ("SLH-DSA-SHA2-128s", Q.PQC), ("Kyber768", Q.PQC),
        ("HQC-KEM", Q.PQC), ("LMS-hash-sig", Q.PQC), ("XMSS-SHA2_10_256", Q.PQC),
        ("X25519MLKEM768", Q.HYBRID), ("SecP256r1MLKEM768", Q.HYBRID), ("mlkem768x25519-sha256", Q.HYBRID),
        ("sntrup761x25519-sha512@openssh.com", Q.HYBRID),
        ("AES-256-GCM", Q.SYMMETRIC), ("SHA-256", Q.SYMMETRIC),
        # Regression: v0.1 matched 'dh'/'rsa' inside unrelated words.
        ("ParaDHash", Q.UNKNOWN), ("universal-thing", Q.UNKNOWN), ("", Q.UNKNOWN),
    ],
)
def test_classify_name(name, expected):
    assert classify_name(name) is expected


def test_cyclonedx_quantum_level_wins_over_name():
    comp = {"name": "mystery-alg", "cryptoProperties": {"algorithmProperties": {"primitive": "signature", "nistQuantumSecurityLevel": 0}}}
    assert classify_cyclonedx(comp) is Q.VULNERABLE
    comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] = 3
    assert classify_cyclonedx(comp) is Q.PQC


def test_cyclonedx_oid_lookup():
    comp = {"name": "x", "cryptoProperties": {"oid": "2.16.840.1.101.3.4.3.18"}}
    assert classify_cyclonedx(comp) is Q.PQC
