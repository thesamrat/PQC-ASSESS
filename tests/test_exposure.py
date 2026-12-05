import json
import shutil
import socket
import ssl
import subprocess
import threading
from datetime import datetime, timezone

import pytest

from pqc_assess.discovery import DnsProfile, dns_profile, normalise_domain, parse_crtsh, select_hosts
from pqc_assess.exposure import assess_exposure, benchmark_rows, compute_exposure
from pqc_assess.models import ScanResult
from pqc_assess.scanner import scan_smtp, scan_tls

from conftest import FIXTURES

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
HYBRID_SERVER = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def fake_fetch(url, headers):
    if "crt.sh" in url:
        return (FIXTURES / "crtsh_acme.json").read_bytes()
    doh = json.loads((FIXTURES / "doh_acme.json").read_text())
    rtype = url.rsplit("type=", 1)[1]
    return json.dumps(doh.get(rtype, {"Status": 3})).encode()


# --- discovery --------------------------------------------------------------------

def test_parse_crtsh_filters_expired_foreign_and_wildcards():
    names = parse_crtsh((FIXTURES / "crtsh_acme.json").read_bytes(), "acme.example", now=NOW)
    assert names == ["acme.example", "api.acme.example", "intranet.acme.example", "legacy.acme.example",
                     "portal.acme.example", "www.acme.example"]


def test_select_hosts_prioritises_customer_facing_names():
    hosts = select_hosts("acme.example", ["zz.acme.example", "api.acme.example", "a.b.c.acme.example"], 4)
    assert hosts == ["acme.example", "www.acme.example", "api.acme.example", "zz.acme.example"]


def test_dns_profile_from_doh():
    p = dns_profile("acme.example", fake_fetch)
    assert p.mx_hosts == ["mail.acme.example", "backup-mx.acme.example"]  # sorted by preference
    assert p.dnssec_algorithms == ["ECDSA P-256"] and p.dnssec_validated
    assert p.caa_issuers == ["letsencrypt.org"]
    assert p.mta_sts is False


@pytest.mark.parametrize("raw,expected", [
    ("https://www.Example.com/path", "example.com"), ("example.co.in", "example.co.in"), ("sub.example.com:443", "sub.example.com"),
])
def test_normalise_domain(raw, expected):
    assert normalise_domain(raw) == expected


def test_normalise_domain_rejects_garbage():
    with pytest.raises(ValueError):
        normalise_domain("not a domain")


# --- scoring (deterministic) ---------------------------------------------------------

def r(host, hybrid, tls13=True, days=90, role="web", verified=True, port=443):
    return ScanResult(host=host, port=port, role=role, reachable=True, tls13_supported=tls13,
                      tls_version="TLSv1.3" if tls13 else "TLSv1.2", hybrid_pqc_supported=hybrid,
                      hybrid_pqc_group="X25519MLKEM768" if hybrid else None, cert_validity_days=days,
                      cert_days_remaining=days // 2, cert_verified=verified, quantum_vulnerable_cert=True,
                      cert_key_type="EC P-256", cert_key_bits=256, cert_issuer="CN=R1, O=Let's Encrypt")


def test_fully_modern_firm_scores_A():
    dns = DnsProfile(caa_issuers=["letsencrypt.org"])
    comps, score, grade, _, findings, _ = compute_exposure("x", [r("a", True), r("b", True)], dns)
    assert score == 100.0 and grade == "A"
    assert findings[0].severity in ("good", "info")


def test_classical_only_firm_is_critical():
    comps, score, grade, _, findings, m = compute_exposure("x", [r("a", False), r("b", False, tls13=False, days=397)],
                                                          DnsProfile())
    assert grade in ("D", "F")
    assert findings[0].severity == "critical" and "Harvest-Now-Decrypt-Later" in findings[0].title
    titles = " ".join(f.title for f in findings)
    assert "cannot negotiate TLS 1.3" in titles and "more than 200 days" in titles and "No CAA" in titles
    assert m["web_hybrid_pct"] == 0.0


def test_inconclusive_probes_are_excluded_not_penalised():
    _, score_a, *_ = compute_exposure("x", [r("a", True)], DnsProfile(caa_issuers=["x"]))
    _, score_b, *_ = compute_exposure("x", [r("a", True), r("b", None)], DnsProfile(caa_issuers=["x"]))
    assert score_a == score_b == 100.0


def test_mail_weight_only_counts_when_checked():
    web = [r("a", True)]
    _, s1, *_ = compute_exposure("x", web, DnsProfile(caa_issuers=["x"]), mail_checked=False)
    _, s2, *_ = compute_exposure("x", web + [r("mx", False, role="mail", port=25)], DnsProfile(caa_issuers=["x"]),
                                 mail_checked=True)
    assert s1 == 100.0 and s2 < s1


def test_unreachable_mail_is_reported_not_scored():
    mail = ScanResult(host="mx", port=25, role="mail", reachable=False, error="timeout")
    comps, score, _, _, findings, _ = compute_exposure("x", [r("a", True), mail], DnsProfile(caa_issuers=["x"]),
                                                       mail_checked=True)
    assert score == 100.0
    assert any("port 25" in f.title for f in findings)


def test_no_endpoints_gives_no_grade():
    _, score, grade, *_ = compute_exposure("x", [], DnsProfile())
    assert score is None and grade == "N/A"


# --- end to end against real local servers ----------------------------------------------

def _cert(tmp_path, name, days):
    key, crt = tmp_path / f"{name}.key", tmp_path / f"{name}.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", str(days), "-subj", f"/CN={name}"],
                   check=True, capture_output=True)
    return crt, key


def _serve(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def _tls_handler(ctx):
    def h(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as s:
                s.recv(1)
        except (ssl.SSLError, OSError):
            pass
    return h


def _smtp_handler(ctx, starttls=True):
    def h(c):
        try:
            c.sendall(b"220 mail.acme.example ESMTP\r\n")
            f = c.makefile("rb")
            while True:
                line = f.readline()
                if not line:
                    return
                cmd = line.strip().upper()
                if cmd.startswith(b"EHLO"):
                    c.sendall(b"250-mail.acme.example\r\n" + (b"250-STARTTLS\r\n" if starttls else b"") + b"250 8BITMIME\r\n")
                elif cmd == b"STARTTLS":
                    c.sendall(b"220 go ahead\r\n")
                    with ctx.wrap_socket(c, server_side=True) as s:
                        s.recv(1)
                    return
                else:
                    c.sendall(b"221 bye\r\n")
                    return
        except (ssl.SSLError, OSError):
            pass
    return h


@pytest.fixture
def acme(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI needed to mint test certificates")

    def ctx(days, classic=False, tls12=False):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(*_cert(tmp_path, f"c{days}{classic}{tls12}", days))
        if classic:
            c.set_ecdh_curve("prime256v1")
        if tls12:
            c.maximum_version = ssl.TLSVersion.TLSv1_2
        return c

    servers = {
        "acme.example": _serve(_tls_handler(ctx(90))),
        "www.acme.example": _serve(_tls_handler(ctx(90))),
        "portal.acme.example": _serve(_tls_handler(ctx(60))),
        "api.acme.example": _serve(_tls_handler(ctx(90, classic=True))),
        "legacy.acme.example": _serve(_tls_handler(ctx(397, tls12=True))),
        "mail.acme.example": _serve(_smtp_handler(ctx(90))),
        "backup-mx.acme.example": _serve(_smtp_handler(ctx(90), starttls=False)),
    }
    ports = {h: s.getsockname()[1] for h, s in servers.items()}
    yield ports
    for s in servers.values():
        s.close()


def test_smtp_starttls_probe(acme):
    res = scan_smtp("localhost", acme["mail.acme.example"], timeout=5)
    assert res.reachable and res.role == "mail" and res.tls13_supported
    assert res.hybrid_pqc_supported is HYBRID_SERVER
    plain = scan_smtp("localhost", acme["backup-mx.acme.example"], timeout=5)
    assert plain.hybrid_pqc_supported is False and any("No STARTTLS" in n for n in plain.notes)


def test_end_to_end_exposure_of_simulated_firm(acme):
    from pqc_assess.models import ScanSet

    def resolver(host, allow_private):
        if host.startswith("intranet."):
            return None, "resolves only to non-public addresses (10.1.2.3); skipped"
        return "127.0.0.1", None

    def scanner(targets, timeout, workers):
        out = []
        for t in targets:
            port = acme.get(t.host)
            if port is None:
                out.append(ScanResult(host=t.host, port=t.port, error="refused"))
                continue
            res = scan_smtp("localhost", port, timeout=5) if t.protocol == "smtp" else scan_tls("localhost", port, timeout=5)
            res.host, res.port = t.host, t.port
            out.append(res)
        return ScanSet(results=out)

    rep = assess_exposure("https://www.acme.example", max_hosts=10, check_mail=True, fetch=fake_fetch,
                          resolver=resolver, scanner=scanner)
    assert rep.domain == "acme.example"
    assert ("intranet.acme.example", "resolves only to non-public addresses (10.1.2.3); skipped") in rep.hosts_skipped
    assert set(rep.hosts_selected) == {"acme.example", "www.acme.example", "api.acme.example",
                                       "portal.acme.example", "legacy.acme.example"}
    by_host = {(x.host, x.role): x for x in rep.results}
    assert by_host[("api.acme.example", "web")].hybrid_pqc_supported is False
    assert by_host[("legacy.acme.example", "web")].tls13_supported is False
    assert by_host[("legacy.acme.example", "web")].cert_validity_days == 397
    assert by_host[("www.acme.example", "web")].hybrid_pqc_supported is HYBRID_SERVER
    titles = [f.title for f in rep.findings]
    assert any("Mail servers accept email without any encryption" in t for t in titles)
    assert any("cannot negotiate TLS 1.3" in t for t in titles)
    assert any("No MTA-STS" in t for t in titles)
    assert rep.grade in "ABCDF" and rep.score is not None
    if HYBRID_SERVER:
        assert rep.metrics["web_hybrid_pct"] == 60.0  # apex, www, portal of 5
    # Exposure scans feed straight into the PORI assessment as evidence.
    assert len(rep.scan_set().results) == len(rep.results)
    rows = benchmark_rows([rep])
    assert rows[0]["domain"] == "acme.example" and rows[0]["critical_findings"] >= 1


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_empty_report_renders(fmt):
    """Regression: a report with no reachable endpoints (no metrics) crashed the HTML template."""
    from pqc_assess.exposure import ExposureReport
    from pqc_assess.reporter import render_exposure

    out = render_exposure(ExposureReport(domain="nothing.example"), fmt)
    assert "nothing.example" in out


def test_report_escapes_hostile_names():
    from pqc_assess.reporter import render_exposure

    _, _, _, _, findings, metrics = compute_exposure("x", [r("<img src=x onerror=alert(1)>.x", False)], DnsProfile())
    from pqc_assess.exposure import ExposureReport

    rep = ExposureReport(domain="x.example", results=[r("<img src=x onerror=alert(1)>.x", False)],
                         findings=findings, metrics=metrics)
    html = render_exposure(rep, "html")
    assert "<img src=x" not in html and "&lt;img" in html
