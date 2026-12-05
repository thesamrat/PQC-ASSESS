"""Minimal, dependency-free X.509 DER reader.

Extracts only what a PQC assessment needs: public-key algorithm and size,
signature algorithm, issuer, and validity window. Not a validator.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from pqc_assess.algorithms import EC_CURVE_OIDS, OID_TABLE, QuantumClass


class DERError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> Tuple[int, int, int]:
    """Return (tag, content_start, content_end) for the element at pos."""
    if pos + 2 > len(data):
        raise DERError("truncated")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DERError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise DERError("truncated content")
    return tag, pos, end


def _children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tag, cs, ce = _tlv(data, pos)
        out.append((tag, cs, ce))
        pos = ce
    return out


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise DERError("empty OID")
    first = raw[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _alg_oid(data: bytes, seq: Tuple[int, int, int]) -> Tuple[str, Optional[Tuple[int, int, int]]]:
    kids = _children(data, seq[1], seq[2])
    if not kids or kids[0][0] != 0x06:
        raise DERError("AlgorithmIdentifier without OID")
    params = kids[1] if len(kids) > 1 else None
    return decode_oid(data[kids[0][1]:kids[0][2]]), params


def _parse_time(tag: int, raw: bytes) -> datetime:
    s = raw.decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime YYMMDDHHMM[SS]
        yy = int(s[:2])
        s = ("19" if yy >= 50 else "20") + s
    fmt = "%Y%m%d%H%M%S" if len(s) >= 14 else "%Y%m%d%H%M"
    return datetime.strptime(s[:14] if len(s) >= 14 else s, fmt).replace(tzinfo=timezone.utc)


_NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O"}


def _parse_name(data: bytes, start: int, end: int) -> str:
    parts = []
    for _set_tag, ss, se in _children(data, start, end):
        for _seq_tag, qs, qe in _children(data, ss, se):
            kids = _children(data, qs, qe)
            if len(kids) >= 2 and kids[0][0] == 0x06:
                key = _NAME_OIDS.get(decode_oid(data[kids[0][1]:kids[0][2]]))
                if key:
                    parts.append(f"{key}={data[kids[1][1]:kids[1][2]].decode('utf-8', 'replace')}")
    return ", ".join(parts)


def parse_certificate(der: bytes) -> Dict[str, object]:
    """Parse a DER certificate into a small dict of PQC-relevant fields."""
    _, cs, ce = _tlv(der, 0)
    cert = _children(der, cs, ce)
    if len(cert) < 2:
        raise DERError("not a certificate")
    tbs = _children(der, cert[0][1], cert[0][2])
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0  # optional [0] version
    _serial, _sig, issuer, validity, _subject, spki = tbs[i:i + 6]

    not_before, not_after = (
        _parse_time(t, der[s:e]) for t, s, e in _children(der, validity[1], validity[2])[:2]
    )
    spki_kids = _children(der, spki[1], spki[2])
    key_oid, key_params = _alg_oid(der, spki_kids[0])
    key_name, key_class = OID_TABLE.get(key_oid, (key_oid, QuantumClass.UNKNOWN))
    bits: Optional[int] = None

    if key_oid == "1.2.840.113549.1.1.1":
        bitstr = der[spki_kids[1][1] + 1:spki_kids[1][2]]  # skip unused-bits byte
        _, rs, re_ = _tlv(bitstr, 0)
        modulus = _children(bitstr, rs, re_)[0]
        bits = int.from_bytes(bitstr[modulus[1]:modulus[2]], "big").bit_length()
    elif key_oid == "1.2.840.10045.2.1" and key_params and key_params[0] == 0x06:
        curve = EC_CURVE_OIDS.get(decode_oid(der[key_params[1]:key_params[2]]))
        key_name = f"EC {curve}" if curve else "EC"
        bits = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}.get(curve or "")
    elif key_oid == "1.3.101.112":
        bits = 256
    elif key_oid == "1.3.101.113":
        bits = 456

    sig_oid, _ = _alg_oid(der, cert[1])
    sig_name = OID_TABLE.get(sig_oid, (sig_oid, QuantumClass.UNKNOWN))[0]

    return {
        "key_type": key_name,
        "key_bits": bits,
        "key_quantum_class": key_class.value,
        "sig_algorithm": sig_name,
        "issuer": _parse_name(der, issuer[1], issuer[2]) or None,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "validity_days": (not_after - not_before).days,
        "days_remaining": (not_after - datetime.now(timezone.utc)).days,
    }
