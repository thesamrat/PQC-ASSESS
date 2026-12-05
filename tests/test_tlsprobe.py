import socket
import ssl
import struct
import threading

import pytest

from pqc_assess.tlsprobe import (
    _HRR_RANDOM,
    _Q,
    build_client_hello,
    parse_server_reply,
    probe_hybrid,
)



def _reader(data: bytes):
    buf = {"pos": 0}

    def read(n):
        chunk = data[buf["pos"]:buf["pos"] + n]
        if len(chunk) < n:
            raise ConnectionError("eof")
        buf["pos"] += n
        return chunk
    return read


def _record(ctype: int, payload: bytes) -> bytes:
    return struct.pack(">BHH", ctype, 0x0303, len(payload)) + payload


def _server_hello(random: bytes, exts: bytes) -> bytes:
    body = b"\x03\x03" + random + b"\x20" + b"\x00" * 32 + b"\x13\x01" + b"\x00" + struct.pack(">H", len(exts)) + exts
    return _record(22, b"\x02" + len(body).to_bytes(3, "big") + body)


def _ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


# --- ClientHello -------------------------------------------------------------

def _parse_hello_extensions(hello: bytes) -> dict:
    body = hello[9:]
    pos = 2 + 32
    pos += 1 + body[pos]
    pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 1 + body[pos]
    end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    exts = {}
    while pos < end:
        t, ln = struct.unpack(">HH", body[pos:pos + 4])
        exts[t] = body[pos + 4:pos + 4 + ln]
        pos += 4 + ln
    return exts


def test_client_hello_offers_only_hybrid_groups_with_valid_mlkem_share():
    hello = build_client_hello("example.com")
    assert hello[0] == 0x16 and hello[5] == 0x01
    exts = _parse_hello_extensions(hello)
    groups = [struct.unpack(">H", exts[0x000A][i:i + 2])[0] for i in range(2, len(exts[0x000A]), 2)]
    assert groups == [0x11EC, 0x11EB, 0x11ED]
    assert exts[0x002B] == b"\x02\x03\x04"  # TLS 1.3 only
    assert b"example.com" in exts[0x0000]
    ks = exts[0x0033]
    group, length = struct.unpack(">HH", ks[2:6])
    share = ks[6:6 + length]
    assert group == 0x11EC and len(share) == 1184 + 32
    ek = share[:1152]
    for i in range(0, len(ek), 3):  # every ML-KEM coefficient must be < q (FIPS 203 modulus check)
        a = ek[i] | ((ek[i + 1] & 0x0F) << 8)
        b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        assert a < _Q and b < _Q


def test_no_sni_for_ip_addresses():
    assert 0x0000 not in _parse_hello_extensions(build_client_hello(None))


# --- Reply parsing -------------------------------------------------------------

def test_server_hello_selecting_hybrid():
    exts = _ext(0x002B, b"\x03\x04") + _ext(0x0033, b"\x11\xec" + struct.pack(">H", 4) + b"abcd")
    r = parse_server_reply(_reader(_server_hello(b"\x01" * 32, exts)))
    assert (r.status, r.group) == ("supported", "X25519MLKEM768")


def test_hello_retry_request_selecting_other_hybrid_group():
    exts = _ext(0x002B, b"\x03\x04") + _ext(0x0033, b"\x11\xeb")
    r = parse_server_reply(_reader(_server_hello(_HRR_RANDOM, exts)))
    assert (r.status, r.group) == ("supported", "SecP256r1MLKEM768")
    assert "HelloRetryRequest" in r.detail


def test_tls12_server_hello_is_negative():
    r = parse_server_reply(_reader(_server_hello(b"\x02" * 32, b"")))
    assert r.status == "not_negotiated" and r.tls13 is False


@pytest.mark.parametrize("desc,status", [(40, "not_negotiated"), (70, "not_negotiated"), (50, "inconclusive"), (80, "inconclusive")])
def test_alerts(desc, status):
    assert parse_server_reply(_reader(_record(21, bytes([2, desc])))).status == status


def test_fragmented_server_hello():
    exts = _ext(0x002B, b"\x03\x04") + _ext(0x0033, b"\x11\xec" + struct.pack(">H", 2) + b"xy")
    rec = _server_hello(b"\x03" * 32, exts)
    hs = rec[5:]
    frag = _record(22, hs[:10]) + _record(22, hs[10:])
    assert parse_server_reply(_reader(frag)).status == "supported"


# --- Live, against real local servers -----------------------------------------------

def _tls_server(tmp_path, configure):
    import shutil
    import subprocess

    if not shutil.which("openssl"):
        pytest.skip("openssl CLI needed to mint a test certificate")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    configure(ctx)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1)
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=run, daemon=True).start()
    return srv


@pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="needs a Python linked to OpenSSL 3.5+ to act as a hybrid server")
def test_live_openssl35_server_negotiates_hybrid(tmp_path):
    srv = _tls_server(tmp_path, lambda ctx: None)
    try:
        r = probe_hybrid("localhost", srv.getsockname()[1], timeout=5)
    finally:
        srv.close()
    assert (r.status, r.group) == ("supported", "X25519MLKEM768")


def test_live_classical_only_server_rejects(tmp_path):
    srv = _tls_server(tmp_path, lambda ctx: ctx.set_ecdh_curve("prime256v1"))
    try:
        r = probe_hybrid("localhost", srv.getsockname()[1], timeout=5)
    finally:
        srv.close()
    assert r.status == "not_negotiated"


def test_live_tls12_only_server_rejects(tmp_path):
    def cfg(ctx):
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    srv = _tls_server(tmp_path, cfg)
    try:
        r = probe_hybrid("localhost", srv.getsockname()[1], timeout=5)
    finally:
        srv.close()
    assert r.status == "not_negotiated"


def test_unreachable():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert probe_hybrid("127.0.0.1", port, timeout=2).status == "unreachable"
