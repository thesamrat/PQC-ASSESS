"""Live probes: TLS 1.3 + hybrid ML-KEM, certificate posture, and SSH KEX.

Only connect to systems you own or are authorised to test.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from pqc_assess import __version__
from pqc_assess.algorithms import QuantumClass, classify_name
from pqc_assess.models import ScanResult, ScanSet
from pqc_assess.x509lite import DERError, parse_certificate

# Hybrid TLS groups (IANA names as used by OpenSSL 3.5+).
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
# Hybrid / PQC SSH key exchange methods.
HYBRID_SSH_KEX = (
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
_DEFAULT_PORTS = {"https": 443, "tls": 443, "ssh": 22}


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    protocol: str  # "tls" | "ssh"


def parse_target(raw: str, default_port: Optional[int] = None, protocol: Optional[str] = None) -> Target:
    """Parse 'host', 'host:port', 'https://host:8443/x', 'ssh://host', '[::1]:443'."""
    text = raw.strip()
    if not text:
        raise ValueError("empty target")
    if "://" not in text:
        text = "tls://" + text
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    proto = protocol or ("ssh" if scheme == "ssh" else "tls")
    host = parts.hostname
    if not host:
        raise ValueError(f"cannot parse target '{raw}'")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in '{raw}'") from exc
    port = port or default_port or _DEFAULT_PORTS.get(scheme, _DEFAULT_PORTS[proto])
    return Target(host=host.lower(), port=port, protocol=proto)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# OpenSSL capability detection
# ---------------------------------------------------------------------------


def find_openssl() -> Optional[str]:
    return os.environ.get("PQC_ASSESS_OPENSSL") or shutil.which("openssl")


def openssl_version(binary: Optional[str] = None) -> Tuple[Optional[str], Optional[Tuple[int, int]]]:
    binary = binary or find_openssl()
    if not binary:
        return None, None
    try:
        out = subprocess.run([binary, "version"], capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    text = out.stdout.decode("utf-8", "ignore").strip()
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)", text)
    return text or None, ((int(m.group(1)), int(m.group(2))) if m else None)


def openssl_supports_mlkem(binary: Optional[str] = None) -> bool:
    _, ver = openssl_version(binary)
    return ver is not None and ver >= (3, 5)


_UNSUPPORTED_GROUP = re.compile(
    r"cannot be set|unknown group|invalid group|error setting groups|ssl_conf_cmd\(-groups|"
    r"call to ssl_conf_cmd.*failed|unsupported group",
    re.I,
)
_NEGOTIATED = re.compile(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*([A-Za-z0-9_-]+)", re.I)


def classify_s_client_output(text: str) -> Tuple[Optional[str], str]:
    """Interpret `openssl s_client -groups <hybrids>` output.

    Returns (negotiated_hybrid_group | None, status) where status is one of
    supported, not_negotiated, openssl_upgrade_needed, inconclusive.
    """
    if _UNSUPPORTED_GROUP.search(text):
        return None, "openssl_upgrade_needed"
    m = _NEGOTIATED.search(text)
    if m:
        group = m.group(1)
        if any(group.lower() == g.lower() for g in HYBRID_GROUPS) or classify_name(group) is QuantumClass.HYBRID:
            return group, "supported"
        return None, "not_negotiated"
    low = text.lower()
    if "handshake failure" in low or "no suitable key share" in low or "alert" in low or "no shared" in low:
        return None, "not_negotiated"
    return None, "inconclusive"


def probe_tls_hybrid(host: str, port: int, timeout: float = 8.0, binary: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Offer ONLY hybrid groups; a server that completes the handshake supports one."""
    binary = binary or find_openssl()
    if not binary:
        return None, "openssl_not_found"
    if not openssl_supports_mlkem(binary):
        return None, "openssl_upgrade_needed"
    cmd = [binary, "s_client", "-connect", f"{host}:{port}", "-tls1_3", "-groups", ":".join(HYBRID_GROUPS)]
    if not _is_ip(host):
        cmd += ["-servername", host]
    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except OSError:
        return None, "openssl_error"
    return classify_s_client_output((proc.stdout + b"\n" + proc.stderr).decode("utf-8", "ignore"))


# ---------------------------------------------------------------------------
# TLS probe
# ---------------------------------------------------------------------------


def _tls_handshake(host: str, port: int, timeout: float, verify: bool):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        ssock = ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host)
    except Exception:
        sock.close()
        raise
    with ssock:
        return ssock.version(), ssock.getpeercert(binary_form=True)


def scan_tls(host: str, port: int = 443, timeout: float = 8.0, probe_hybrid: bool = True) -> ScanResult:
    result = ScanResult(host=host, port=port, protocol="tls")
    try:
        try:
            version, der = _tls_handshake(host, port, timeout, verify=True)
            result.cert_verified = True
        except ssl.SSLCertVerificationError as exc:
            version, der = _tls_handshake(host, port, timeout, verify=False)
            result.cert_verified = False
            result.notes.append(f"Certificate did not verify ({exc.verify_message}); probed without verification.")
    except Exception as exc:  # noqa: BLE001 - report any connection failure
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    result.reachable = True
    result.tls_version = version
    result.tls13_supported = version == "TLSv1.3"
    if der:
        try:
            info = parse_certificate(der)
            result.cert_key_type = info["key_type"]
            result.cert_key_bits = info["key_bits"]
            result.cert_sig_algorithm = info["sig_algorithm"]
            result.cert_issuer = info["issuer"]
            result.cert_not_before = info["not_before"]
            result.cert_not_after = info["not_after"]
            result.cert_validity_days = info["validity_days"]
            result.cert_days_remaining = info["days_remaining"]
            qc = info["key_quantum_class"]
            result.quantum_vulnerable_cert = None if qc == QuantumClass.UNKNOWN.value else qc == QuantumClass.VULNERABLE.value
        except (DERError, ValueError, IndexError) as exc:
            result.notes.append(f"Could not parse certificate: {exc}")

    if probe_hybrid:
        group, status = probe_tls_hybrid(host, port, timeout=timeout)
        result.hybrid_probe_status = status
        result.hybrid_pqc_group = group
        result.hybrid_pqc_supported = True if status == "supported" else False if status == "not_negotiated" else None
        if status == "openssl_upgrade_needed":
            result.notes.append(
                "Local OpenSSL is older than 3.5, so hybrid ML-KEM could not be tested. Install OpenSSL 3.5+ "
                "or point PQC_ASSESS_OPENSSL at one. This says nothing about the server."
            )
    return result


# ---------------------------------------------------------------------------
# SSH probe (pure Python: read the server's KEXINIT)
# ---------------------------------------------------------------------------

_MAX_PACKET = 256 * 1024


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_banner(sock: socket.socket) -> str:
    data = b""
    while True:
        line = b""
        while not line.endswith(b"\n"):
            ch = sock.recv(1)
            if not ch:
                raise ConnectionError("connection closed before SSH banner")
            line += ch
            if len(line) > 1024:
                raise ValueError("SSH banner too long")
        data += line
        if line.startswith(b"SSH-"):
            return line.decode("utf-8", "replace").strip()
        if len(data) > 8192:
            raise ValueError("no SSH banner")


def parse_kexinit(payload: bytes) -> Tuple[List[str], List[str]]:
    """Return (kex_algorithms, server_host_key_algorithms) from a KEXINIT payload."""
    if not payload or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT")
    pos = 17  # msg byte + 16-byte cookie
    lists: List[List[str]] = []
    for _ in range(2):
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        pos += 4
        lists.append([x for x in payload[pos:pos + n].decode("ascii", "replace").split(",") if x])
        pos += n
    return lists[0], lists[1]


def scan_ssh(host: str, port: int = 22, timeout: float = 8.0) -> ScanResult:
    result = ScanResult(host=host, port=port, protocol="ssh")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            result.ssh_banner = _read_banner(sock)
            sock.sendall(f"SSH-2.0-pqc_assess_{__version__}\r\n".encode())
            (length,) = struct.unpack(">I", _recv_exact(sock, 4))
            if not 5 <= length <= _MAX_PACKET:
                raise ValueError(f"implausible SSH packet length {length}")
            packet = _recv_exact(sock, length)
            pad = packet[0]
            kex, hostkeys = parse_kexinit(packet[1:length - pad])
    except Exception as exc:  # noqa: BLE001
        result.error = f"{type(exc).__name__}: {exc}"
        return result

    result.reachable = True
    result.ssh_kex_algorithms = kex
    result.ssh_host_key_algorithms = hostkeys
    hybrid = [k for k in kex if k in HYBRID_SSH_KEX]
    result.hybrid_pqc_supported = bool(hybrid)
    result.hybrid_pqc_group = hybrid[0] if hybrid else None
    result.hybrid_probe_status = "supported" if hybrid else "not_negotiated"
    if hybrid and kex[0] not in HYBRID_SSH_KEX:
        result.notes.append(f"Hybrid KEX offered but not preferred (server prefers {kex[0]}).")
    if not hybrid:
        result.notes.append("No hybrid PQC KEX offered. OpenSSH 9.0+ offers sntrup761x25519 and 10.0+ mlkem768x25519 by default.")
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def scan_domain(host: str, port: int = 443, timeout: float = 8.0) -> ScanResult:
    """Backward-compatible single TLS probe (accepts URLs and host:port)."""
    t = parse_target(host, default_port=port)
    return scan_tls(t.host, t.port, timeout=timeout)


def scan_target(target: Target, timeout: float = 8.0) -> ScanResult:
    if target.protocol == "ssh":
        return scan_ssh(target.host, target.port, timeout=timeout)
    return scan_tls(target.host, target.port, timeout=timeout)


def scan_targets(targets: Iterable[Target], timeout: float = 8.0, workers: int = 8) -> ScanSet:
    targets = list(dict.fromkeys(targets))
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as pool:
        results = list(pool.map(lambda t: scan_target(t, timeout), targets))
    version_text, _ = openssl_version()
    return ScanSet(results=results, tool_openssl=version_text)
