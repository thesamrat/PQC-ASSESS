from __future__ import annotations

from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from pqc_assess.models import AssessmentResult, ComparisonResult

DEFAULT_TEMPLATE_DIR = Path(__file__).resolve().parents[2] / "templates"


def render_report(
    result: AssessmentResult,
    fmt: str = "md",
    template_dir: Optional[Path] = None,
    comparison: Optional[ComparisonResult] = None,
) -> str:
    tdir = template_dir or DEFAULT_TEMPLATE_DIR
    env = Environment(
        loader=FileSystemLoader(str(tdir)),
        autoescape=select_autoescape(["html"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template_name = "report.html.j2" if fmt == "html" else "report.md.j2"
    template = env.get_template(template_name)
    return template.render(result=result, comparison=comparison)
