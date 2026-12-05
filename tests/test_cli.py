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
