from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
from typing import Optional, Tuple

from pqc_assess.models import ScanResult

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768")


def _probe_openssl_hybrid(host: str, port: int, timeout: float = 6.0) -> Tuple[Optional[str], str]:
    """Attempt hybrid PQC key exchange negotiation using OpenSSL 3.5+."""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None, "openssl_not_found"

    for group in HYBRID_GROUPS:
        cmd = [
            openssl_bin,
            "s_client",
            "-connect",
            f"{host}:{port}",
            "-servername",
            host,
            "-tls1_3",
            "-groups",
            group,
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
            combined = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="ignore")
            lower = combined.lower()
            if "unknown group" in lower or "invalid group" in lower or "error setting groups" in lower:
                return None, "openssl_upgrade_needed"
            if re.search(rf"(Negotiated TLS1\.3 group|Server Temp Key):.*{re.escape(group)}", combined, re.I):
                return group, "supported"
        except subprocess.TimeoutExpired:
            return None, "timeout"
        except OSError:
            return None, "openssl_error"

    return None, "not_negotiated"


def _extract_cert_key_info(der_cert: bytes) -> Tuple[Optional[str], Optional[int]]:
    """Extract public key algorithm and bit size from DER cert using OpenSSL or basic fallback."""
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "x509", "-inform", "DER", "-noout", "-text"],
                input=der_cert,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=4.0,
                check=False,
            )
            text = proc.stdout.decode("utf-8", errors="ignore")
            if "rsaEncryption" in text:
                m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
                return "RSA", int(m.group(1)) if m else None
            if "id-ecPublicKey" in text:
                m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
                return "ECDSA", int(m.group(1)) if m else None
            if "ML-DSA" in text or "SLH-DSA" in text:
                return "PQC-DSA", None
        except Exception:
            pass
    return "RSA/ECC (Unparsed)", None


def scan_domain(host: str, port: int = 443, timeout: float = 6.0) -> ScanResult:
    """Probe a domain for TLS 1.3, hybrid ML-KEM key exchange, and leaf certificate algorithm."""
    clean_host = host.replace("https://", "").replace("http://", "").split("/")[0].strip()
    result = ScanResult(host=clean_host, port=port)

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                result.reachable = True
                result.tls_version = ssock.version()
                result.tls13_supported = result.tls_version == "TLSv1.3"
                cert = ssock.getpeercert()
                der_cert = ssock.getpeercert(binary_form=True)
                if cert:
                    issuer_tuples = cert.get("issuer", ())
                    issuer_parts = [
                        f"{k}={v}" for rdn in issuer_tuples for k, v in rdn if k in ("organizationName", "commonName")
                    ]
                    result.cert_issuer = ", ".join(issuer_parts) if issuer_parts else None
                    result.cert_not_after = cert.get("notAfter")
                if der_cert:
                    ktype, kbits = _extract_cert_key_info(der_cert)
                    result.cert_key_type = ktype
                    result.cert_key_bits = kbits
                    result.quantum_vulnerable_cert = ktype != "PQC-DSA"
    except Exception as exc:
        result.reachable = False
        result.error = str(exc)
        return result

    group, status = _probe_openssl_hybrid(clean_host, port, timeout=timeout)
    result.hybrid_pqc_group = group
    result.hybrid_pqc_supported = group is not None
    result.hybrid_probe_status = status
    return result
