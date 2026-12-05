import json
from pathlib import Path

from pqc_assess.models import AssessmentInput
from pqc_assess.reporter import render_report
from pqc_assess.scoring import score_assessment


def test_render_markdown_and_html():
    a1 = AssessmentInput.model_validate(json.loads(Path("examples/sample_t1.json").read_text(encoding="utf-8")))
    res = score_assessment(a1)

    md = render_report(res, fmt="md")
    html = render_report(res, fmt="html")

    assert "PORI Post-Quantum Cryptography Readiness Report" in md
    assert "NSA PP-26-4956" in md
    assert "Apex Global IT Services" in html
    assert "Provisional Assessment Aid" in html
