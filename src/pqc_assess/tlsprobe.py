"""Pure-Python TLS 1.3 probe for hybrid post-quantum key exchange.

Sends a single TLS 1.3 ClientHello that offers *only* hybrid ML-KEM groups
and reads the server's first reply:

* ServerHello / HelloRetryRequest selecting a hybrid group -> supported
* handshake_failure (or similar) alert, or a TLS 1.2 reply  -> not supported
* anything else                                             -> inconclusive

The probe never completes the handshake or derives keys, needs no OpenSSL
command-line tool, and sends no more than a browser's first message.
The ML-KEM key share is a well-formed encapsulation key (all coefficients
below q), so servers' FIPS 203 input checks accept it.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Callable, List, Optional

# IANA TLS Supported Groups codepoints
GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}
OFFERED = (0x11EC, 0x11EB, 0x11ED)

_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_ALERTS = {
    10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
    110: "unsupported_extension", 112: "unrecognized_name", 120: "no_application_protocol",
}
# Alerts that mean "I do not support what you offered" (a conclusive negative).
_NEGATIVE_ALERTS = {40, 70, 71}

_Q = 3329


@dataclass
class HybridProbeResult:
    status: str  # supported | not_negotiated | inconclusive | unreachable
    group: Optional[str] = None
    detail: str = ""
    tls13: Optional[bool] = None
    notes: List[str] = field(default_factory=list)

    @property
    def supported(self) -> Optional[bool]:
        return {"supported": True, "not_negotiated": False}.get(self.status)


def _mlkem768_encapsulation_key() -> bytes:
    """A syntactically valid ML-KEM-768 encapsulation key (1184 bytes)."""
    out = bytearray()
    rnd = os.urandom(768 * 2)
    coeffs = [int.from_bytes(rnd[i:i + 2], "little") % _Q for i in range(0, len(rnd), 2)]
    for i in range(0, 768, 2):  # ByteEncode_12
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)  # + rho


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def _vec16(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def build_client_hello(server_name: Optional[str], alpn: Optional[List[str]] = None) -> bytes:
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        exts += _ext(0x0000, _vec16(b"\x00" + _vec16(name)))
    exts += _ext(0x000A, _vec16(b"".join(struct.pack(">H", g) for g in OFFERED)))
    sigalgs = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601)
    exts += _ext(0x000D, _vec16(b"".join(struct.pack(">H", s) for s in sigalgs)))
    exts += _ext(0x002B, b"\x02\x03\x04")  # supported_versions: TLS 1.3 only
    exts += _ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes: psk_dhe_ke
    share = _mlkem768_encapsulation_key() + os.urandom(32)  # X25519MLKEM768 = ML-KEM ek || X25519
    exts += _ext(0x0033, _vec16(struct.pack(">HH", 0x11EC, len(share)) + share))
    if alpn:
        protos = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
        exts += _ext(0x0010, _vec16(protos))

    body = (
        b"\x03\x03" + os.urandom(32)
        + b"\x20" + os.urandom(32)  # legacy_session_id (middlebox compatibility)
        + _vec16(b"\x13\x01\x13\x02\x13\x03")
        + b"\x01\x00"
        + _vec16(exts)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return buf


def parse_server_reply(read: Callable[[int], bytes]) -> HybridProbeResult:
    """Interpret the server's first records. ``read(n)`` returns exactly n bytes."""
    hs_buf = b""
    for _ in range(8):
        ctype, _ver, length = struct.unpack(">BHH", read(5))
        payload = read(length)
        if ctype == 21:  # alert
            desc = payload[1] if len(payload) > 1 else -1
            name = _ALERTS.get(desc, f"alert_{desc}")
            status = "not_negotiated" if desc in _NEGATIVE_ALERTS else "inconclusive"
            return HybridProbeResult(status=status, detail=f"server alert: {name}")
        if ctype != 22:
            return HybridProbeResult(status="inconclusive", detail=f"unexpected record type {ctype}")
        hs_buf += payload
        if len(hs_buf) < 4:
            continue
        hs_len = int.from_bytes(hs_buf[1:4], "big")
        if len(hs_buf) < 4 + hs_len:
            continue
        if hs_buf[0] != 2:
            return HybridProbeResult(status="inconclusive", detail=f"unexpected handshake type {hs_buf[0]}")
        return _parse_server_hello(hs_buf[4:4 + hs_len])
    return HybridProbeResult(status="inconclusive", detail="no ServerHello received")


def _parse_server_hello(body: bytes) -> HybridProbeResult:
    random = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len + 2 + 1  # session id, cipher suite, compression
    is_hrr = random == _HRR_RANDOM
    version = None
    group = None
    if pos + 2 <= len(body):
        ext_len = struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2
        end = min(len(body), pos + ext_len)
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", body[pos:pos + 4])
            data = body[pos + 4:pos + 4 + elen]
            pos += 4 + elen
            if etype == 0x002B and len(data) >= 2:
                version = struct.unpack(">H", data[:2])[0]
            elif etype == 0x0033 and len(data) >= 2:
                group = struct.unpack(">H", data[:2])[0]
    if version != 0x0304:
        return HybridProbeResult(status="not_negotiated", tls13=False,
                                 detail="server answered with TLS 1.2 or earlier (no hybrid key exchange)")
    if group in GROUPS:
        kind = "HelloRetryRequest" if is_hrr else "ServerHello"
        return HybridProbeResult(status="supported", group=GROUPS[group], tls13=True,
                                 detail=f"{kind} selected {GROUPS[group]}")
    if group is not None:
        return HybridProbeResult(status="inconclusive", tls13=True,
                                 detail=f"server selected a group that was not offered (0x{group:04x})")
    return HybridProbeResult(status="inconclusive", tls13=True, detail="ServerHello without key_share")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_hybrid(
    host: str,
    port: int = 443,
    timeout: float = 8.0,
    server_name: Optional[str] = None,
    sock: Optional[socket.socket] = None,
    alpn: Optional[List[str]] = None,
) -> HybridProbeResult:
    """Probe one endpoint. Pass ``sock`` to reuse a connected socket (e.g. after SMTP STARTTLS)."""
    own = sock is None
    if own:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            return HybridProbeResult(status="unreachable", detail=f"{type(exc).__name__}: {exc}")
    if server_name is None and not _is_ip(host):
        server_name = host
    try:
        sock.settimeout(timeout)
        sock.sendall(build_client_hello(server_name, alpn))
        return parse_server_reply(lambda n: _recv_exact(sock, n))
    except (socket.timeout, TimeoutError):
        return HybridProbeResult(status="inconclusive", detail="timed out waiting for the server")
    except OSError as exc:
        # Some stacks reset the connection to reject unknown groups, but
        # middleboxes do too, so a reset is not conclusive either way.
        return HybridProbeResult(status="inconclusive", detail=f"connection dropped: {exc}")
    except (struct.error, IndexError, ValueError) as exc:
        return HybridProbeResult(status="inconclusive", detail=f"unparseable reply: {exc}")
    finally:
        if own:
            try:
                sock.close()
            except OSError:
                pass
