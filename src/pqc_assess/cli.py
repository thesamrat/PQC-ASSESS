from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from pqc_assess.comparison import compare_assessments
from pqc_assess.evidence import ingest_evidence_files
from pqc_assess.models import (
    AssessmentInput,
    EvidenceLevel,
    FirmContext,
    FirmSize,
    IndicatorResponse,
    Subsector,
    TOEAntecedents,
)
from pqc_assess.reporter import render_report
from pqc_assess.scanner import scan_domain
from pqc_assess.scoring import DEFAULT_CONFIG_DIR, load_yaml, score_assessment

app = typer.Typer(
    name="pqc-assess",
    help="Organisational Post-Quantum Cryptography Readiness Assessment (PORI Framework) + TLS/ML-KEM probe.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(
    host: str = typer.Argument(..., help="Target domain or hostname (e.g., cloudflare.com)"),
    port: int = typer.Option(443, "--port", "-p", help="TLS port"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Save scan evidence JSON"),
) -> None:
    """Run a 5-second live TLS 1.3 and hybrid ML-KEM probe against a domain."""
    console.print(f"[bold cyan]Probing {host}:{port} for TLS 1.3 and hybrid PQC key exchange...[/bold cyan]")
    res = scan_domain(host, port=port)

    table = Table(title=f"PQC-ASSESS TLS Probe: {res.host}:{res.port}")
    table.add_column("Check", style="bold")
    table.add_column("Result")
    table.add_column("NSA PP-26-4956 Relevance")

    if not res.reachable:
        table.add_row("Connectivity", f"[red]Unreachable ({res.error})[/red]", "Verify host/port")
        console.print(table)
        raise typer.Exit(code=1)

    tls_status = "[green]PASS (TLSv1.3)[/green]" if res.tls13_supported else f"[red]FAIL ({res.tls_version})[/red]"
    if res.hybrid_pqc_supported:
        pqc_status = f"[green]PASS ({res.hybrid_pqc_group})[/green]"
    elif res.hybrid_probe_status == "openssl_upgrade_needed":
        pqc_status = "[yellow]WARN (Local OpenSSL < 3.5; cannot probe ML-KEM)[/yellow]"
    else:
        pqc_status = f"[red]NOT NEGOTIATED ({res.hybrid_probe_status})[/red]"

    cert_label = f"{res.cert_key_type or 'Unknown'} {res.cert_key_bits or ''} bit".strip()
    cert_status = f"[yellow]{cert_label} (Quantum-vulnerable public key)[/yellow]" if res.quantum_vulnerable_cert else f"[green]{cert_label}[/green]"

    table.add_row("TLS 1.3 Support", tls_status, "Step 2 Prerequisite")
    table.add_row("Hybrid PQC Key Exchange", pqc_status, "Step 2 Hybrid ML-KEM")
    table.add_row("Leaf Certificate Key", cert_status, "Step 3-4 PQC PKI Roadmap")
    if res.cert_issuer:
        table.add_row("Certificate Issuer", res.cert_issuer, "CA PQC Roadmap Dependency")

    console.print(table)
    if out:
        out.write_text(res.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved scan evidence to {out}[/green]")


@app.command()
def assess(
    input_file: Optional[Path] = typer.Option(None, "--input", "-i", help="Existing assessment JSON file"),
    evidence: List[Path] = typer.Option([], "--evidence", "-e", help="Optional evidence JSON/CSV files"),
    full: bool = typer.Option(False, "--full", help="Use full 22-indicator PORI instrument"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write rendered report (.md or .html)"),
    save_json: Optional[Path] = typer.Option(None, "--save-json", help="Save raw assessment JSON for T2 diff"),
) -> None:
    """Score organisational PQC readiness interactively or from a JSON response file."""
    if input_file:
        data = json.loads(input_file.read_text(encoding="utf-8"))
        assessment = AssessmentInput.model_validate(data)
    else:
        mode = "full" if full else "lite"
        console.print(
            Panel.fit(
                "[bold]PQC-ASSESS Interactive Assessment[/bold]\n"
                "Provisional equal weights (Pandey & Navle, 2026). Local-only, zero telemetry.\n"
                "Output is an assessment aid, not a compliance certification.",
                border_style="cyan",
            )
        )
        org = Prompt.ask("Organisation label (local only)", default="My Organisation")
        is_large = Confirm.ask("Does the organisation have >= 2,000 employees?", default=False)
        sub_choices = [s.value for s in Subsector]
        for idx, val in enumerate(sub_choices, 1):
            console.print(f"  {idx}. {val}")
        sub_idx = IntPrompt.ask("Select subsector number", default=1)
        subsector = list(Subsector)[max(0, min(sub_idx - 1, len(sub_choices) - 1))]
        iso = Confirm.ask("ISO/IEC 27001 certified?", default=True)
        mnc = Confirm.ask("Part of a multinational parent group?", default=False)

        inst_cfg = load_yaml(DEFAULT_CONFIG_DIR / ("pori_full.yaml" if full else "pori_lite.yaml"))
        responses = {}
        console.print("\n[bold]Rate each capability from 0 (Not started) to 4 (Institutionalised):[/bold]")
        for dim_code, dim_meta in inst_cfg["dimensions"].items():
            console.print(f"\n[bold cyan]--- {dim_meta['name']} ({dim_code}) ---[/bold cyan]")
            for item in dim_meta["items"]:
                val = IntPrompt.ask(f"[{item['id']}] {item['prompt']} (0-4)", default=1)
                val = max(0, min(4, val))
                responses[item["id"]] = IndicatorResponse(score=val, evidence_level=EvidenceLevel.E0)

        assessment = AssessmentInput(
            mode=mode,
            context=FirmContext(
                organisation_label=org,
                firm_size=FirmSize.LARGE if is_large else FirmSize.SMALL_MID,
                subsector=subsector,
                iso27001_certified=iso,
                mnc_parent=mnc,
            ),
            toe=TOEAntecedents(),
            responses=responses,
        )

    ev_summaries, ev_warnings = ingest_evidence_files(evidence, assessment)
    result = score_assessment(assessment, evidence_summaries=ev_summaries, evidence_warnings=ev_warnings)

    if save_json:
        save_json.write_text(assessment.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved assessment state to {save_json}[/green]")

    # Terminal scorecard
    summary_table = Table(title=f"PORI Readiness Scorecard ({result.weight_version})")
    summary_table.add_column("Dimension", style="bold")
    summary_table.add_column("Score (0-100)", justify="right")
    summary_table.add_column("Status")
    summary_table.add_column("Highest Evidence", justify="center")
    for d in result.dimensions:
        summary_table.add_row(f"{d.name} ({d.code})", f"{d.score:.1f}", d.status, d.highest_evidence)
    console.print(summary_table)
    console.print(
        Panel.fit(
            f"[bold]Overall PORI Score:[/bold] {result.overall_score:.1f} / 100\n"
            f"[bold]Readiness Tier:[/bold] {result.tier_name}\n"
            f"[bold]Verification Confidence:[/bold] {result.verification_confidence:.1f}%",
            border_style="green" if result.overall_score >= 50 else "yellow",
        )
    )

    if out:
        fmt = "html" if out.suffix.lower() == ".html" else "md"
        rendered = render_report(result, fmt=fmt)
        out.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Report written to {out}[/green]")


@app.command()
def diff(
    t1: Path = typer.Option(..., "--t1", help="Baseline T1 assessment JSON"),
    t2: Path = typer.Option(..., "--t2", help="Follow-up T2 assessment JSON (e.g., +6 months)"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write T2 report with comparison"),
) -> None:
    """Compare T1 baseline readiness against a T2 six-month follow-up assessment."""
    a1 = AssessmentInput.model_validate(json.loads(t1.read_text(encoding="utf-8")))
    a2 = AssessmentInput.model_validate(json.loads(t2.read_text(encoding="utf-8")))
    r1 = score_assessment(a1)
    r2 = score_assessment(a2)
    comp = compare_assessments(r1, r2)

    table = Table(title=f"PORI Longitudinal Progress ({comp.t1_date} -> {comp.t2_date})")
    table.add_column("Metric", style="bold")
    table.add_column("Baseline (T1)", justify="right")
    table.add_column("Follow-Up (T2)", justify="right")
    table.add_column("Delta", justify="right")
    table.add_row("Overall PORI", f"{comp.t1_score:.1f}", f"{comp.t2_score:.1f}", f"{comp.delta_score:+.1f}")
    for code, delta in comp.dimension_deltas.items():
        d1 = next(d.score for d in r1.dimensions if d.code == code)
        d2 = next(d.score for d in r2.dimensions if d.code == code)
        table.add_row(f"Dimension: {code}", f"{d1:.1f}", f"{d2:.1f}", f"{delta:+.1f}")
    table.add_row("Completed Actions (of 8)", str(comp.t1_actions_count), str(comp.t2_actions_count), f"+{len(comp.net_new_actions)}")
    console.print(table)

    if out:
        fmt = "html" if out.suffix.lower() == ".html" else "md"
        rendered = render_report(r2, fmt=fmt, comparison=comp)
        out.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Longitudinal report written to {out}[/green]")


@app.command("export-research")
def export_research(
    input_file: Path = typer.Option(..., "--input", "-i", help="Assessment JSON to anonymise"),
    out: Path = typer.Option(..., "--out", "-o", help="Output anonymised JSON for research"),
) -> None:
    """Strip organisational identifiers and notes for opt-in empirical research calibration."""
    data = json.loads(input_file.read_text(encoding="utf-8"))
    assessment = AssessmentInput.model_validate(data)
    anon = {
        "schema_version": "1.0.0-provisional",
        "mode": assessment.mode,
        "firm_size": assessment.context.firm_size.value,
        "subsector": assessment.context.subsector.value,
        "iso27001_certified": assessment.context.iso27001_certified,
        "mnc_parent": assessment.context.mnc_parent,
        "informant_competence_mean": assessment.context.informant_competence_mean,
        "toe": assessment.toe.model_dump(),
        "scores": {
            k: None if v.is_na else v.score for k, v in assessment.responses.items()
        },
        "dimension_globals": assessment.dimension_globals,
        "pori_global": assessment.pori_global,
        "completed_actions": assessment.completed_actions,
    }
    out.write_text(json.dumps(anon, indent=2), encoding="utf-8")
    console.print(f"[green]Anonymised research export written to {out} (zero identifiers included).[/green]")
