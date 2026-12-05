import json

from typer.testing import CliRunner

from pqc_assess.cli import app

from conftest import EXAMPLES

runner = CliRunner()


def test_version():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "PORI instrument" in r.output


def test_assess_with_all_evidence_types(tmp_path):
    out, saved = tmp_path / "r.json", tmp_path / "saved.json"
    r = runner.invoke(app, [
        "assess", "-i", str(EXAMPLES / "sample_t1.json"),
        "-e", str(EXAMPLES / "sample_scan.json"), "-e", str(EXAMPLES / "sample_cbom.json"),
        "-e", str(EXAMPLES / "sample_inventory.csv"), "-o", str(out), "--save-json", str(saved),
    ])
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text())
    assert data["evidence_adjusted_score"] < data["overall_score"]
    assert json.loads(saved.read_text())["instrument_version"] == "1.1.0-provisional"


def test_fail_under_gate(tmp_path):
    r = runner.invoke(app, ["assess", "-i", str(EXAMPLES / "sample_t1.json"), "--fail-under", "90"])
    assert r.exit_code == 3


def test_invalid_input_exit_code(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"instrument_version": "1.1.0-provisional", "responses": {"XYZ_1": {"score": 1}}}))
    r = runner.invoke(app, ["assess", "-i", str(bad)])
    assert r.exit_code == 2 and "XYZ_1" in r.output


def test_diff_writes_report(tmp_path):
    out = tmp_path / "p.md"
    r = runner.invoke(app, ["diff", "--t1", str(EXAMPLES / "sample_t1.json"), "--t2", str(EXAMPLES / "sample_t2.json"), "-o", str(out)])
    assert r.exit_code == 0, r.output
    assert "Longitudinal Comparison" in out.read_text()


def test_template_then_assess(tmp_path):
    blank = tmp_path / "blank.json"
    assert runner.invoke(app, ["template", "--full", "-o", str(blank)]).exit_code == 0
    r = runner.invoke(app, ["assess", "-i", str(blank)])
    assert r.exit_code == 0, r.output


def test_items_lists_instrument():
    r = runner.invoke(app, ["items"])
    assert r.exit_code == 0 and "AGI_7" in r.output


def test_export_research_strips_identifiers(tmp_path):
    out = tmp_path / "anon.json"
    r = runner.invoke(app, ["export-research", "-i", str(EXAMPLES / "sample_t1.json"), "-o", str(out)])
    assert r.exit_code == 0
    text = out.read_text()
    for secret in ("Apex Global", "apexglobal.example", "org-sample-2026-001", "2026-12-05", "board minutes"):
        assert secret not in text


def test_scan_requires_targets():
    assert runner.invoke(app, ["scan"]).exit_code == 2


def _fake_report(domain="acme.example", score=61.8, grade="C"):
    from pqc_assess.exposure import compute_exposure, ExposureReport
    from pqc_assess.discovery import DnsProfile
    from pqc_assess.models import ScanResult

    results = [
        ScanResult(host=f"www.{domain}", reachable=True, tls13_supported=True, tls_version="TLSv1.3",
                   hybrid_pqc_supported=True, hybrid_pqc_group="X25519MLKEM768", cert_validity_days=90),
        ScanResult(host=f"api.{domain}", reachable=True, tls13_supported=False, tls_version="TLSv1.2",
                   hybrid_pqc_supported=False, cert_validity_days=397),
    ]
    rep = ExposureReport(domain=domain, results=results)
    rep.components, rep.score, rep.grade, rep.grade_label, rep.findings, rep.metrics = compute_exposure(
        domain, results, DnsProfile())
    return rep


def test_exposure_command_writes_report_and_evidence(tmp_path, monkeypatch):
    import pqc_assess.exposure as ex

    monkeypatch.setattr(ex, "assess_exposure", lambda domain, **kw: _fake_report())
    html, ev = tmp_path / "x.html", tmp_path / "ev.json"
    r = runner.invoke(app, ["exposure", "acme.example", "-o", str(html), "--evidence-out", str(ev)])
    assert r.exit_code == 0, r.output
    assert "External Quantum Exposure Report" in html.read_text()
    # The evidence file is accepted by `assess -e`.
    r2 = runner.invoke(app, ["assess", "-i", str(EXAMPLES / "sample_t1.json"), "-e", str(ev)])
    assert r2.exit_code == 0, r2.output


def test_benchmark_command(tmp_path, monkeypatch):
    import pqc_assess.exposure as ex

    monkeypatch.setattr(ex, "assess_exposure", lambda domain, **kw: _fake_report(domain))
    firms = tmp_path / "firms.txt"
    firms.write_text("# sector list\nacme.example\nglobex.example  # comment\n\nacme.example\n")
    out = tmp_path / "bench.csv"
    r = runner.invoke(app, ["benchmark", "-f", str(firms), "-o", str(out), "--reports-dir", str(tmp_path / "rep")])
    assert r.exit_code == 0, r.output
    lines = out.read_text().strip().splitlines()
    assert lines[0].startswith("domain,score,grade") and len(lines) == 3
    assert (tmp_path / "rep" / "globex.example.html").exists()


def test_exposure_rejects_bad_domain():
    assert runner.invoke(app, ["exposure", "not a domain"]).exit_code == 2
