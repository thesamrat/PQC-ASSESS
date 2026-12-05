"""Live probes: TLS 1.3 + hybrid ML-KEM, certificate posture, and SSH KEX.

Everything is pure Python: no OpenSSL command-line tool is required.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from pqc_assess import __version__
from pqc_assess.algorithms import QuantumClass
from pqc_assess.models import ScanResult, ScanSet
from pqc_assess.tlsprobe import GROUPS
from pqc_assess.tlsprobe import probe_hybrid as _probe
from pqc_assess.x509lite import DERError, parse_certificate

# Hybrid TLS groups probed (IANA names).
HYBRID_GROUPS = tuple(GROUPS.values())
# Hybrid / PQC SSH key exchange methods.
HYBRID_SSH_KEX = (
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
_DEFAULT_PORTS = {"https": 443, "tls": 443, "ssh": 22, "smtp": 25}


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    protocol: str  # "tls" | "ssh" | "smtp"


def parse_target(raw: str, default_port: Optional[int] = None, protocol: Optional[str] = None) -> Target:
    """Parse 'host', 'host:port', 'https://host:8443/x', 'ssh://host', '[::1]:443'."""
    text = raw.strip()
    if not text:
        raise ValueError("empty target")
    if "://" not in text:
        text = "tls://" + text
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    proto = protocol or (scheme if scheme in ("ssh", "smtp") else "tls")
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


def probe_tls_hybrid(host: str, port: int, timeout: float = 8.0) -> Tuple[Optional[str], str]:
    """Hybrid ML-KEM check via the pure-Python ClientHello probe (no OpenSSL CLI needed)."""
    r = _probe(host, port, timeout=timeout)
    return r.group, r.status


# ---------------------------------------------------------------------------
# TLS probe
# ---------------------------------------------------------------------------


def _plain_connect(host: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((host, port), timeout=timeout)


def _tls_handshake(host: str, port: int, timeout: float, verify: bool, connect=None):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = (connect or _plain_connect)(host, port, timeout)
    try:
        ssock = ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host)
    except Exception:
        sock.close()
        raise
    with ssock:
        return ssock.version(), ssock.getpeercert(binary_form=True)


def scan_tls(
    host: str, port: int = 443, timeout: float = 8.0, probe_hybrid: bool = True,
    connect=None, role: str = "web",
) -> ScanResult:
    """TLS version, certificate posture and hybrid ML-KEM support of one endpoint.

    ``connect(host, port, timeout)`` returns a socket ready for a TLS ClientHello
    (plain TCP by default; SMTP after STARTTLS for mail servers).
    """
    result = ScanResult(host=host, port=port, protocol="tls", role=role)
    try:
        try:
            version, der = _tls_handshake(host, port, timeout, verify=True, connect=connect)
            result.cert_verified = True
        except ssl.SSLCertVerificationError as exc:
            version, der = _tls_handshake(host, port, timeout, verify=False, connect=connect)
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
        if connect is None:
            r = _probe(host, port, timeout=timeout)
        else:
            try:
                sock = connect(host, port, timeout)
            except Exception as exc:  # noqa: BLE001
                r = None
                result.hybrid_probe_status = "inconclusive"
                result.notes.append(f"Hybrid probe could not reconnect: {exc}")
            else:
                try:
                    r = _probe(host, port, timeout=timeout, sock=sock)
                finally:
                    sock.close()
        if r is not None:
            result.hybrid_probe_status = r.status if r.status != "unreachable" else "inconclusive"
            result.hybrid_pqc_group = r.group
            result.hybrid_pqc_supported = r.supported
            if r.supported is None:
                result.notes.append(f"Hybrid key-exchange probe inconclusive: {r.detail}.")
    return result


# ---------------------------------------------------------------------------
# SMTP STARTTLS (mail servers)
# ---------------------------------------------------------------------------


class StartTLSUnavailable(ConnectionError):
    pass


def _smtp_reply(f) -> Tuple[int, List[str]]:
    lines = []
    while True:
        line = f.readline(1024)
        if not line:
            raise ConnectionError("SMTP connection closed")
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        lines.append(text[4:])
        if len(text) < 4 or text[3] != "-":
            return int(text[:3]), lines
        if len(lines) > 100:
            raise ValueError("SMTP reply too long")


def smtp_starttls_connect(host: str, port: int = 25, timeout: float = 10.0) -> socket.socket:
    """Open SMTP, negotiate STARTTLS, and return the socket ready for a ClientHello."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        f = sock.makefile("rb")
        code, _ = _smtp_reply(f)
        if code != 220:
            raise ConnectionError(f"SMTP greeting {code}")
        sock.sendall(b"EHLO pqc-assess.invalid\r\n")
        code, caps = _smtp_reply(f)
        if code != 250:
            raise ConnectionError(f"EHLO rejected ({code})")
        if not any(c.upper().startswith("STARTTLS") for c in caps):
            raise StartTLSUnavailable("server does not offer STARTTLS (mail travels unencrypted)")
        sock.sendall(b"STARTTLS\r\n")
        code, _ = _smtp_reply(f)
        if code != 220:
            raise ConnectionError(f"STARTTLS rejected ({code})")
        f.close()
        return sock
    except Exception:
        sock.close()
        raise


def scan_smtp(host: str, port: int = 25, timeout: float = 10.0) -> ScanResult:
    r = scan_tls(host, port, timeout=timeout, connect=smtp_starttls_connect, role="mail")
    if r.error and "StartTLSUnavailable" in r.error:
        r.reachable = True
        r.tls13_supported = False
        r.hybrid_pqc_supported = False
        r.hybrid_probe_status = "not_negotiated"
        r.notes.append("No STARTTLS: mail to this server is not encrypted in transit at all.")
    return r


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
    if target.protocol == "smtp":
        return scan_smtp(target.host, target.port, timeout=timeout)
    if target.protocol == "ssh":
        return scan_ssh(target.host, target.port, timeout=timeout)
    return scan_tls(target.host, target.port, timeout=timeout)


def scan_targets(targets: Iterable[Target], timeout: float = 8.0, workers: int = 8) -> ScanSet:
    targets = list(dict.fromkeys(targets))
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as pool:
        results = list(pool.map(lambda t: scan_target(t, timeout), targets))
    return ScanSet(results=results, tool_openssl=None)
