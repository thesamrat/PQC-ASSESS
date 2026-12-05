"""Quantum-safety classification of cryptographic algorithms.

Used by CBOM and CSV evidence ingestion and by the scanner. Classification
order, most to least authoritative:

1. CycloneDX 1.6 ``nistQuantumSecurityLevel`` (0 = quantum-vulnerable).
2. Known OIDs.
3. Name patterns with explicit boundaries, so ``FN-DSA`` is not mistaken for
   classical ``DSA`` and ``universal`` does not match ``RSA``.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Optional


class QuantumClass(str, Enum):
    VULNERABLE = "quantum_vulnerable"  # Shor-breakable public-key crypto
    HYBRID = "hybrid_pqc"  # classical + PQC combined (quantum-safe if either holds)
    PQC = "pqc"  # standalone post-quantum algorithm
    SYMMETRIC = "symmetric_or_hash"  # Grover-affected only; safe at adequate sizes
    UNKNOWN = "unknown"


QUANTUM_SAFE = {QuantumClass.HYBRID, QuantumClass.PQC}

# OID -> (display name, class)
OID_TABLE = {
    "1.2.840.113549.1.1.1": ("RSA", QuantumClass.VULNERABLE),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", QuantumClass.VULNERABLE),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", QuantumClass.VULNERABLE),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", QuantumClass.VULNERABLE),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", QuantumClass.VULNERABLE),
    "1.2.840.10045.2.1": ("EC", QuantumClass.VULNERABLE),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", QuantumClass.VULNERABLE),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", QuantumClass.VULNERABLE),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", QuantumClass.VULNERABLE),
    "1.2.840.10040.4.1": ("DSA", QuantumClass.VULNERABLE),
    "1.3.101.110": ("X25519", QuantumClass.VULNERABLE),
    "1.3.101.111": ("X448", QuantumClass.VULNERABLE),
    "1.3.101.112": ("Ed25519", QuantumClass.VULNERABLE),
    "1.3.101.113": ("Ed448", QuantumClass.VULNERABLE),
    # NIST PQC (CSOR arc 2.16.840.1.101.3.4)
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", QuantumClass.PQC),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", QuantumClass.PQC),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", QuantumClass.PQC),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", QuantumClass.PQC),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", QuantumClass.PQC),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", QuantumClass.PQC),
    "1.2.840.113549.1.9.16.3.17": ("HSS/LMS", QuantumClass.PQC),
}
for _i, _n in enumerate(
    [
        "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
    ]
):
    OID_TABLE[f"2.16.840.1.101.3.4.3.{20 + _i}"] = (_n, QuantumClass.PQC)

EC_CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}

# `(?<![a-z])` / `(?![a-z])` give "letter boundaries": digits and punctuation
# count as separators, so "rsa2048" and "RSA-4096" match but "universal" does not.
_B = r"(?<![a-z])"
_E = r"(?![a-z])"

_PQC_PATTERNS = [
    r"ml[-_ ]?kem", r"ml[-_ ]?dsa", r"slh[-_ ]?dsa", r"fn[-_ ]?dsa", r"kyber", r"dilithium",
    r"falcon", r"sphincs", _B + r"hqc" + _E, _B + r"lms" + _E, _B + r"hss" + _E,
    _B + r"xmss", r"frodo", _B + r"bike" + _E, r"mceliece", r"sntrup", r"ntru[-_ ]?prime",
]
_HYBRID_PATTERNS = [
    # X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519-sha256, sntrup761x25519
    r"(x25519|x448|secp\d{3}r1|p-?\d{3})[-_ ]?(ml[-_ ]?kem|kyber)",
    r"(ml[-_ ]?kem\d*|kyber\d*|sntrup\d*)[-_ ]?(x25519|x448|secp\d{3}r1|p-?\d{3}|nistp\d{3})",
    r"hybrid",
]
_CLASSICAL_PATTERNS = [
    _B + r"rsa", r"ecdsa", _B + r"ecdhe?" + _E, _B + r"ffdhe?", _B + r"dhe?" + _E,
    r"diffie[-_ ]?hellman", _B + r"(?<!ml-)(?<!slh-)(?<!fn-)(?<!ml_)(?<!fn_)dsa" + _E,
    _B + r"eddsa", r"ed25519", r"ed448", r"x25519", r"x448", r"curve25519", r"secp\d{3}[rk]1",
    r"prime256v1", _B + r"p-?(192|224|256|384|521)" + _E, r"brainpool", _B + r"ecc" + _E,
    _B + r"elgamal",
]
_SYMMETRIC_PATTERNS = [
    _B + r"aes", r"chacha20", r"poly1305", _B + r"sha-?(1|2|224|256|384|512|3)", r"shake\d+",
    r"hmac", _B + r"3des" + _E, r"blake2", _B + r"camellia", _B + r"sm4" + _E, _B + r"kmac",
]

_compiled = {
    "pqc": [re.compile(p) for p in _PQC_PATTERNS],
    "hybrid": [re.compile(p) for p in _HYBRID_PATTERNS],
    "classical": [re.compile(p) for p in _CLASSICAL_PATTERNS],
    "symmetric": [re.compile(p) for p in _SYMMETRIC_PATTERNS],
}


def _any(kind: str, text: str) -> bool:
    return any(rx.search(text) for rx in _compiled[kind])


def classify_name(name: str) -> QuantumClass:
    """Classify an algorithm/asset name such as 'RSA-2048' or 'X25519MLKEM768'."""
    text = (name or "").lower().strip()
    if not text:
        return QuantumClass.UNKNOWN
    if _any("hybrid", text):
        return QuantumClass.HYBRID
    pqc = _any("pqc", text)
    classical = _any("classical", text)
    if pqc and classical:
        return QuantumClass.HYBRID
    if pqc:
        return QuantumClass.PQC
    if classical:
        return QuantumClass.VULNERABLE
    if _any("symmetric", text):
        return QuantumClass.SYMMETRIC
    return QuantumClass.UNKNOWN


def classify_oid(oid: Optional[str]) -> QuantumClass:
    if not oid:
        return QuantumClass.UNKNOWN
    entry = OID_TABLE.get(oid.strip())
    return entry[1] if entry else QuantumClass.UNKNOWN


_ASYMMETRIC_PRIMITIVES = {"pke", "signature", "kem", "key-agree", "keyagree"}


def classify_cyclonedx(component: dict) -> QuantumClass:
    """Classify a CycloneDX 1.6 component that carries cryptoProperties."""
    cprops = component.get("cryptoProperties") or {}
    algo = cprops.get("algorithmProperties") or {}
    primitive = str(algo.get("primitive", "")).lower()
    name = " ".join(
        str(x)
        for x in (component.get("name"), algo.get("parameterSetIdentifier"), algo.get("curve"))
        if x
    )
    by_name = classify_name(name)
    level = algo.get("nistQuantumSecurityLevel")
    if level is not None:
        try:
            level = int(level)
        except (TypeError, ValueError):
            level = None
    if level is not None:
        if level == 0:
            return QuantumClass.VULNERABLE
        if by_name in QUANTUM_SAFE:
            return by_name
        if primitive in _ASYMMETRIC_PRIMITIVES:
            return QuantumClass.PQC
        return QuantumClass.SYMMETRIC
    by_oid = classify_oid(cprops.get("oid"))
    if by_oid is not QuantumClass.UNKNOWN:
        return by_oid
    return by_name
