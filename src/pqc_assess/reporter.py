from __future__ import annotations

import math
from html import escape
from pathlib import Path
from typing import List, Optional, Tuple

from jinja2 import ChoiceLoader, Environment, FileSystemLoader, PackageLoader, select_autoescape
from markupsafe import Markup

from pqc_assess import __version__
from pqc_assess.instrument import load_config
from pqc_assess.models import AssessmentResult, ComparisonResult


def _md_cell(value: object) -> str:
    """Make text safe inside a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def _fmt_value(value: object) -> str:
    """Human-friendly rendering of evidence metric values."""
    if isinstance(value, dict):
        return ", ".join(f"{str(k).replace('_', ' ')}: {v}" for k, v in value.items())
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(v) for v in value)
    return str(value)


def radar_svg(result: AssessmentResult, size: int = 320) -> Markup:
    """Self-contained SVG radar of self-reported vs evidence-adjusted scores."""
    dims = result.dimensions
    n = len(dims)
    cx = cy = size / 2
    r = size / 2 - 58

    def pt(i: int, v: float) -> Tuple[float, float]:
        a = -math.pi / 2 + 2 * math.pi * i / n
        return cx + r * v / 100 * math.cos(a), cy + r * v / 100 * math.sin(a)

    def poly(vals: List[float]) -> str:
        return " ".join(f"{x:.1f},{y:.1f}" for x, y in (pt(i, v) for i, v in enumerate(vals)))

    parts = [f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
             f'aria-label="Radar chart of PORI dimension scores" xmlns="http://www.w3.org/2000/svg">']
    for ring in (25, 50, 75, 100):
        parts.append(f'<polygon points="{poly([ring] * n)}" fill="none" stroke="#cbd5e1" stroke-width="1"/>')
    for i, d in enumerate(dims):
        x, y = pt(i, 100)
        lx, ly = pt(i, 122)
        anchor = "middle" if abs(lx - cx) < 10 else ("start" if lx > cx else "end")
        parts.append(f'<line x1="{cx}" y1="{cy}" x2="{x:.1f}" y2="{y:.1f}" stroke="#e2e8f0"/>')
        parts.append(f'<text x="{lx:.1f}" y="{ly:.1f}" font-size="11" text-anchor="{anchor}" '
                     f'dominant-baseline="middle" fill="#334155">{escape(d.code)} {d.score:.0f}</text>')
    if any(d.adjusted_score < d.score for d in dims):
        parts.append(f'<polygon points="{poly([d.adjusted_score for d in dims])}" fill="rgba(220,38,38,0.12)" '
                     'stroke="#dc2626" stroke-width="1.5" stroke-dasharray="4 3"/>')
    parts.append(f'<polygon points="{poly([d.score for d in dims])}" fill="rgba(8,145,178,0.22)" '
                 'stroke="#0891b2" stroke-width="2"/>')
    parts.append("</svg>")
    return Markup("".join(parts))


def render_report(
    result: AssessmentResult,
    fmt: str = "md",
    template_dir: Optional[Path] = None,
    comparison: Optional[ComparisonResult] = None,
) -> str:
    loaders = [PackageLoader("pqc_assess", "templates")]
    if template_dir:
        loaders.insert(0, FileSystemLoader(str(template_dir)))
    env = Environment(
        loader=ChoiceLoader(loaders),
        autoescape=select_autoescape(["html", "html.j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["mdcell"] = _md_cell
    env.filters["fmtval"] = _fmt_value
    template = env.get_template("report.html.j2" if fmt == "html" else "report.md.j2")
    crosswalk = load_config("crosswalk.yaml")
    return template.render(
        result=result,
        comparison=comparison,
        frameworks=crosswalk.get("frameworks", {}),
        tool_version=__version__,
        radar=radar_svg(result) if fmt == "html" else "",
    )


def _env(template_dir: Optional[Path] = None) -> Environment:
    loaders = [PackageLoader("pqc_assess", "templates")]
    if template_dir:
        loaders.insert(0, FileSystemLoader(str(template_dir)))
    env = Environment(
        loader=ChoiceLoader(loaders),
        autoescape=select_autoescape(["html", "html.j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["mdcell"] = _md_cell
    env.filters["fmtval"] = _fmt_value
    return env


def render_exposure(report, fmt: str = "html") -> str:
    """Render an ExposureReport as html, md or json."""
    if fmt == "json":
        return report.model_dump_json(indent=2)
    return _env().get_template("exposure.html.j2" if fmt == "html" else "exposure.md.j2").render(r=report)


def render_benchmark(rows, fmt: str = "html", generated_at: str = "") -> str:
    """Render benchmark rows as html, csv, md or json."""
    import csv
    import io
    import json

    if fmt == "json":
        return json.dumps(rows, indent=2)
    if fmt in ("csv", "md"):
        cols = list(rows[0].keys()) if rows else ["domain"]
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
            return buf.getvalue()
        lines = ["| " + " | ".join(cols) + " |", "|" + " --- |" * len(cols)]
        lines += ["| " + " | ".join("" if row[c] is None else str(row[c]) for c in cols) + " |" for row in rows]
        return "\n".join(lines) + "\n"
    return _env().get_template("benchmark.html.j2").render(rows=rows, generated_at=generated_at, tool_version=__version__)
