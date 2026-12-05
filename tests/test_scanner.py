import shutil
import socket
import ssl
import struct
import subprocess
import threading

import pytest

from pqc_assess.models import ScanResult
from pqc_assess.scanner import (
    classify_s_client_output,
    parse_kexinit,
    parse_target,
    scan_ssh,
    scan_targets,
    scan_tls,
)
from pqc_assess.x509lite import parse_certificate

from conftest import FIXTURES


# --- target parsing ---------------------------------------------------------

@pytest.mark.parametrize(
    "raw,host,port,proto",
    [
        ("example.com", "example.com", 443, "tls"),
        ("example.com:8443", "example.com", 8443, "tls"),  # regression: v0.1 kept ":8443" in the host
        ("https://Example.com/path?q=1", "example.com", 443, "tls"),
        ("ssh://bastion.example", "bastion.example", 22, "ssh"),
        ("ssh://bastion.example:2222", "bastion.example", 2222, "ssh"),
        ("[2001:db8::1]:443", "2001:db8::1", 443, "tls"),
    ],
)
def test_parse_target(raw, host, port, proto):
    t = parse_target(raw)
    assert (t.host, t.port, t.protocol) == (host, port, proto)


def test_scan_result_defaults_are_neutral():
    r = ScanResult(host="example.com")
    assert r.port == 443 and r.reachable is False
    assert r.quantum_vulnerable_cert is None and r.hybrid_pqc_supported is None


# --- openssl s_client output ------------------------------------------------

def test_openssl_30_error_is_upgrade_needed_not_negative():
    """Regression: OpenSSL 3.0's wording was not recognised, so servers were
    wrongly reported as NOT supporting hybrid PQC."""
    out = (
        "Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed\n"
        "4017D0ED567F0000:error:0A080106:SSL routines:gid_cb:passed invalid argument:"
        "../ssl/t1_lib.c:750:group 'X25519MLKEM768' cannot be set\n"
    )
    assert classify_s_client_output(out) == (None, "openssl_upgrade_needed")


def test_openssl_35_negotiated_hybrid():
    out = "CONNECTED(00000003)\n---\nNegotiated TLS1.3 group: X25519MLKEM768\n---\nProtocol: TLSv1.3\n"
    assert classify_s_client_output(out) == ("X25519MLKEM768", "supported")


def test_openssl_35_handshake_failure_is_conclusive_negative():
    out = "CONNECTED(00000003)\nerror:0A000410:SSL routines::ssl/tls alert handshake failure\n"
    assert classify_s_client_output(out) == (None, "not_negotiated")


def test_unrecognised_output_is_inconclusive():
    assert classify_s_client_output("something odd") == (None, "inconclusive")


# --- certificates -------------------------------------------------------------

@pytest.mark.parametrize(
    "name,ktype,bits,validity",
    [("rsa2048", "RSA", 2048, 90), ("ecp256", "EC P-256", 256, 397), ("ed25519", "Ed25519", 256, 30)],
)
def test_parse_certificate_fixtures(name, ktype, bits, validity):
    info = parse_certificate((FIXTURES / f"{name}.der").read_bytes())
    assert info["key_type"] == ktype
    assert info["key_bits"] == bits
    assert info["validity_days"] == validity
    assert info["key_quantum_class"] == "quantum_vulnerable"


def _tlv(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b + content


def _oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(chunk)
    return _tlv(0x06, body)


def test_parse_ml_dsa_certificate():
    mldsa = _oid("2.16.840.1.101.3.4.3.18")
    name = _tlv(0x30, _tlv(0x31, _tlv(0x30, _oid("2.5.4.3") + _tlv(0x0C, b"PQ CA"))))
    validity = _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"260411000000Z"))
    spki = _tlv(0x30, _tlv(0x30, mldsa) + _tlv(0x03, b"\x00" + b"\x01" * 64))
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + _tlv(0x30, mldsa) + name + validity + name + spki)
    cert = _tlv(0x30, tbs + _tlv(0x30, mldsa) + _tlv(0x03, b"\x00" + b"\x02" * 64))
    info = parse_certificate(cert)
    assert info["key_type"] == "ML-DSA-65"
    assert info["key_quantum_class"] == "pqc"
    assert info["sig_algorithm"] == "ML-DSA-65"
    assert info["issuer"] == "CN=PQ CA"
    assert info["validity_days"] == 100


# --- SSH ----------------------------------------------------------------------

def _name_list(items):
    b = ",".join(items).encode()
    return struct.pack(">I", len(b)) + b


def _kexinit(kex, hostkeys=("ssh-ed25519",)):
    return bytes([20]) + b"\0" * 16 + _name_list(kex) + _name_list(hostkeys) + b"".join(_name_list([]) for _ in range(8)) + b"\0" * 5


def test_parse_kexinit():
    kex, hk = parse_kexinit(_kexinit(["mlkem768x25519-sha256", "curve25519-sha256"]))
    assert kex == ["mlkem768x25519-sha256", "curve25519-sha256"]
    assert hk == ["ssh-ed25519"]


def _fake_ssh_server(kex):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                c.sendall(b"Welcome banner line\r\nSSH-2.0-OpenSSH_10.0 test\r\n")
                c.recv(256)
                payload = _kexinit(kex)
                pad = 8 - ((len(payload) + 5) % 8)
                pad += 8 if pad < 4 else 0
                c.sendall(struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad)

    threading.Thread(target=run, daemon=True).start()
    return srv


@pytest.mark.parametrize(
    "kex,supported",
    [(["mlkem768x25519-sha256", "curve25519-sha256"], True), (["curve25519-sha256"], False)],
)
def test_scan_ssh_against_local_server(kex, supported):
    srv = _fake_ssh_server(kex)
    try:
        r = scan_ssh("127.0.0.1", srv.getsockname()[1], timeout=5)
    finally:
        srv.close()
    assert r.reachable and r.ssh_banner.startswith("SSH-2.0-OpenSSH_10.0")
    assert r.hybrid_pqc_supported is supported


def test_unreachable_endpoint():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    r = scan_tls("127.0.0.1", port, timeout=2, probe_hybrid=False)
    assert r.reachable is False and r.error


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI needed to mint a test certificate")
def test_scan_tls_against_local_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(crt), "-days", "60", "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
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
    try:
        scan_set = scan_targets([parse_target(f"localhost:{srv.getsockname()[1]}")], timeout=5)
    finally:
        srv.close()
    r = scan_set.results[0]
    assert r.reachable and r.tls13_supported
    assert r.cert_verified is False  # self-signed: probed without verification
    assert (r.cert_key_type, r.cert_key_bits, r.cert_validity_days) == ("RSA", 2048, 60)
    assert r.quantum_vulnerable_cert is True
    assert r.hybrid_probe_status in {"supported", "not_negotiated", "openssl_upgrade_needed", "inconclusive", "openssl_not_found"}
