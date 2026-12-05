from pqc_assess.comparison import compare_inputs
from pqc_assess.models import FirmContext
from pqc_assess.reporter import render_report
from pqc_assess.scoring import score_assessment


def test_render_markdown_and_html(t1):
    res = score_assessment(t1)
    md = render_report(res, fmt="md")
    html = render_report(res, fmt="html")
    assert "PORI Post-Quantum Cryptography Readiness Report" in md
    assert "Regulatory Clock" in md and "CNSA 2.0" in md
    assert "Apex Global IT Services" in html
    assert "Provisional assessment aid" in html
    assert "<svg" in html  # self-contained radar, no external chart library
    assert "http://" not in html.split("<h2>Sources</h2>")[0].replace("http://www.w3.org/2000/svg", "")


def test_html_report_escapes_user_input(t1):
    """Regression: v0.1 autoescape never matched 'report.html.j2', allowing script injection."""
    evil = t1.model_copy(update={"context": FirmContext(organisation_label="<script>alert(1)</script>")})
    html = render_report(score_assessment(evil), fmt="html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_markdown_escapes_table_pipes(t1):
    md = render_report(score_assessment(t1), fmt="md")
    for line in md.splitlines():
        if line.startswith("| GOV_1"):
            assert line.count("|") == 7


def test_comparison_section(t1, t2):
    _, r2, comp = compare_inputs(t1, t2)
    md = render_report(r2, fmt="md", comparison=comp)
    html = render_report(r2, fmt="html", comparison=comp)
    assert "Longitudinal Comparison" in md and "lite-projection" in md
    assert "Progress since" in html
