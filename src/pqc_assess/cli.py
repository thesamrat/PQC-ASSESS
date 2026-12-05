from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, FloatPrompt, IntPrompt, Prompt
from rich.table import Table

from pqc_assess import __version__
from pqc_assess.comparison import compare_inputs
from pqc_assess.evidence import ingest_evidence_files
from pqc_assess.instrument import (
    InstrumentError,
    blank_assessment,
    instrument,
    items_for_mode,
    normalise_assessment,
)
from pqc_assess.models import (
    INSTRUMENT_VERSION,
    AssessmentInput,
    AssessmentResult,
    EvidenceLevel,
    FirmContext,
    FirmSize,
    IndicatorResponse,
    MoscaInputs,
    Subsector,
    TOEAntecedents,
)
from pqc_assess.reporter import render_benchmark, render_exposure, render_report
from pqc_assess.scanner import parse_target, scan_targets
from pqc_assess.scoring import score_assessment

app = typer.Typer(
    name="pqc-assess",
    help="Organisational Post-Quantum Cryptography Readiness Assessment (PORI Framework) + TLS/SSH ML-KEM probe.",
    no_args_is_help=True,
)
console = Console()


def _version_cb(value: bool) -> None:
    if value:
        console.print(f"pqc-assess {__version__} (PORI instrument {INSTRUMENT_VERSION})")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version_cb, is_eager=True, help="Show version."),
) -> None:
    """PQC-ASSESS: local-first PQC readiness assessment. Zero telemetry."""


def _load_input(path: Path) -> AssessmentInput:
    try:
        return AssessmentInput.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        console.print(f"[red]Cannot read assessment {path}: {exc}[/red]")
        raise typer.Exit(code=2)


def _fmt_for(path: Path) -> str:
    return {".html": "html", ".htm": "html", ".json": "json"}.get(path.suffix.lower(), "md")


def _write_report(result: AssessmentResult, out: Path, comparison=None) -> None:
    fmt = _fmt_for(out)
    if fmt == "json":
        payload = result.model_dump(mode="json")
        if comparison is not None:
            payload["comparison"] = comparison.model_dump(mode="json")
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        out.write_text(render_report(result, fmt=fmt, comparison=comparison), encoding="utf-8")
    console.print(f"[green]Report written to {out}[/green]")


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


@app.command()
def scan(
    targets: List[str] = typer.Argument(None, help="Hosts, host:port, https://host or ssh://host targets"),
    targets_file: Optional[Path] = typer.Option(None, "--targets-file", "-f", help="File with one target per line"),
    ssh: bool = typer.Option(False, "--ssh", help="Also probe SSH (port 22) on every TLS host"),
    timeout: float = typer.Option(8.0, "--timeout", help="Per-connection timeout in seconds"),
    workers: int = typer.Option(8, "--workers", help="Parallel probes"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Save scan evidence JSON (use with assess --evidence)"),
) -> None:
    """Probe TLS (TLS 1.3, hybrid ML-KEM, certificate) and SSH (hybrid KEX) endpoints you own."""
    raw = list(targets or [])
    if targets_file:
        raw += [ln.strip() for ln in targets_file.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    if not raw:
        console.print("[red]Give at least one target or --targets-file.[/red]")
        raise typer.Exit(code=2)
    try:
        parsed = [parse_target(t) for t in raw]
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)
    if ssh:
        parsed += [parse_target(f"ssh://{t.host}") for t in parsed if t.protocol == "tls"]

    console.print(f"[bold cyan]Probing {len(parsed)} endpoint(s)... (only scan systems you are authorised to test)[/bold cyan]")
    scan_set = scan_targets(parsed, timeout=timeout, workers=workers)

    table = Table(title="PQC-ASSESS Endpoint Probe")
    for col in ("Endpoint", "Protocol", "Hybrid PQC key exchange", "Certificate / host keys", "Notes"):
        table.add_column(col)
    for r in scan_set.results:
        ep = f"{r.host}:{r.port}"
        if not r.reachable:
            table.add_row(ep, r.protocol.upper(), "[red]unreachable[/red]", "", r.error or "")
            continue
        if r.hybrid_pqc_supported:
            hyb = f"[green]YES ({r.hybrid_pqc_group})[/green]"
        elif r.hybrid_pqc_supported is False:
            hyb = "[red]NO[/red]"
        else:
            hyb = f"[yellow]INCONCLUSIVE ({r.hybrid_probe_status})[/yellow]"
        if r.protocol == "tls":
            proto = "[green]TLS 1.3[/green]" if r.tls13_supported else f"[red]{r.tls_version}[/red]"
            cert = f"{r.cert_key_type or '?'} {r.cert_key_bits or ''}".strip()
            if r.cert_validity_days is not None:
                cert += f", {r.cert_validity_days}d validity"
            if r.quantum_vulnerable_cert:
                cert = f"[yellow]{cert} (quantum-vulnerable)[/yellow]"
        else:
            proto = "SSH"
            cert = ", ".join(r.ssh_host_key_algorithms[:3])
        table.add_row(ep, proto, hyb, cert, " ".join(r.notes)[:160])
    console.print(table)

    s = scan_set.summary()
    lines = [f"Reachable: {s.reachable}/{s.endpoints}"]
    if s.tls13_coverage is not None:
        lines.append(f"TLS 1.3 coverage: {s.tls13_endpoints}/{s.tls_endpoints}")
    if s.hybrid_coverage is not None:
        lines.append(f"Hybrid PQC coverage: {s.hybrid_endpoints}/{s.hybrid_conclusive} conclusive endpoints")
    if scan_set.tool_openssl:
        lines.append(f"Local tool: {scan_set.tool_openssl}")
    console.print(Panel.fit("\n".join(lines), title="Summary", border_style="cyan"))

    if out:
        out.write_text(scan_set.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
        console.print(f"[green]Saved scan evidence to {out}[/green]")
    if s.reachable == 0:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# assess
# ---------------------------------------------------------------------------


def _interactive(full: bool, ask_evidence: bool) -> AssessmentInput:
    mode = "full" if full else "lite"
    console.print(
        Panel.fit(
            "[bold]PQC-ASSESS Interactive Assessment[/bold]\n"
            "Provisional equal weights (Pandey & Navle, 2026). Local-only, zero telemetry.\n"
            "Output is an assessment aid, not a compliance certification.",
            border_style="cyan",
        )
    )
    org = Prompt.ask("Organisation label (stays on this machine)", default="My Organisation")
    is_large = Confirm.ask("Does the organisation have >= 2,000 employees?", default=False)
    subs = list(Subsector)
    for idx, s in enumerate(subs, 1):
        console.print(f"  {idx}. {s.value}")
    sub_idx = IntPrompt.ask("Select subsector number", default=1)
    subsector = subs[max(0, min(sub_idx - 1, len(subs) - 1))]
    iso = Confirm.ask("ISO/IEC 27001 certified?", default=True)
    mnc = Confirm.ask("Part of a multinational parent group?", default=False)
    domains = Prompt.ask("Domains you own, comma-separated (scan evidence for other hosts is ignored)", default="")

    console.print("\n[bold]Mosca's inequality (Harvest Now, Decrypt Later)[/bold]")
    x = FloatPrompt.ask("X: years your most sensitive data must stay confidential", default=10.0)
    y = FloatPrompt.ask("Y: years a full cryptographic migration would take you", default=5.0)
    z = FloatPrompt.ask("Z: years until you assume a cryptographically relevant quantum computer", default=10.0)

    responses = {}
    console.print("\n[bold]Rate each capability from 0 (Not started) to 4 (Institutionalised):[/bold]")
    for dim_code, items in items_for_mode(mode).items():
        console.print(f"\n[bold cyan]--- {instrument()['dimensions'][dim_code]['name']} ({dim_code}) ---[/bold cyan]")
        for item in items:
            na_hint = " or -1 for N/A" if item.get("allow_na") else ""
            val = IntPrompt.ask(f"[{item['id']}] {item['prompt']} (0-4{na_hint})", default=1)
            if val < 0 and item.get("allow_na"):
                responses[item["id"]] = IndicatorResponse(score=None, is_na=True)
                continue
            ev = EvidenceLevel.E0
            if ask_evidence:
                ev = EvidenceLevel(Prompt.ask(
                    "  Evidence (E0 self-report, E1 policy, E2 operational record, E3 automated artefact)",
                    choices=["E0", "E1", "E2", "E3"], default="E0",
                ))
            responses[item["id"]] = IndicatorResponse(score=max(0, min(4, val)), evidence_level=ev)

    return AssessmentInput(
        instrument_version=INSTRUMENT_VERSION,
        mode=mode,
        context=FirmContext(
            organisation_label=org,
            firm_size=FirmSize.LARGE if is_large else FirmSize.SMALL_MID,
            subsector=subsector,
            iso27001_certified=iso,
            mnc_parent=mnc,
            owned_domains=[d.strip() for d in domains.split(",") if d.strip()],
        ),
        toe=TOEAntecedents(),
        mosca=MoscaInputs(data_shelf_life_years=x, migration_years=y, crqc_horizon_years=z),
        responses=responses,
    )


def _print_result(result: AssessmentResult) -> None:
    for note in result.input_notes:
        console.print(f"[yellow]Note:[/yellow] {note}")
    table = Table(title=f"PORI Readiness Scorecard ({result.mode}, weights {result.weight_version})")
    table.add_column("Dimension", style="bold")
    table.add_column("Self-reported", justify="right")
    table.add_column("Evidence-adjusted", justify="right")
    table.add_column("Status")
    table.add_column("Best evidence", justify="center")
    for d in result.dimensions:
        adj = f"{d.adjusted_score:.1f}"
        if d.adjusted_score < d.score:
            adj = f"[red]{adj}[/red]"
        table.add_row(f"{d.name} ({d.code})", f"{d.score:.1f}", adj, d.status, d.highest_evidence)
    console.print(table)

    lines = [
        f"[bold]Overall PORI Score:[/bold] {result.overall_score:.1f} / 100",
        f"[bold]Readiness Tier:[/bold] {result.tier_name}",
    ]
    if result.claim_gap > 0:
        lines.append(f"[bold]Evidence-adjusted:[/bold] {result.evidence_adjusted_score:.1f} ({result.adjusted_tier_name})")
    lines.append(f"[bold]Verification Confidence:[/bold] {result.verification_confidence:.1f}%")
    if result.mosca:
        colour = "red" if result.mosca.exposed else "green"
        lines.append(f"[bold]Mosca:[/bold] [{colour}]{result.mosca.summary}[/{colour}]")
    console.print(Panel.fit("\n".join(lines), border_style="green" if result.overall_score >= 50 else "yellow"))

    for w in result.evidence_warnings:
        console.print(f"[red]Evidence:[/red] {w}")
    acts = Table(title="Top priorities")
    acts.add_column("Horizon")
    acts.add_column("Action")
    for a in result.pending_actions[:5]:
        acts.add_row(a.horizon, f"{a.title} ({a.action_id})")
    console.print(acts)


@app.command()
def assess(
    input_file: Optional[Path] = typer.Option(None, "--input", "-i", help="Existing assessment JSON file"),
    evidence: List[Path] = typer.Option([], "--evidence", "-e", help="Evidence files: scan JSON, CycloneDX CBOM JSON, CSV inventory"),
    full: bool = typer.Option(False, "--full", help="Interactive: use the full 24-indicator instrument"),
    ask_evidence: bool = typer.Option(False, "--ask-evidence", help="Interactive: also ask the evidence level per item"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write report (.md, .html or .json)"),
    save_json: Optional[Path] = typer.Option(None, "--save-json", help="Save the assessment input for a later T2 diff"),
    fail_under: Optional[float] = typer.Option(
        None, "--fail-under", help="Exit with code 3 if the evidence-adjusted score is below this (for CI gates)"
    ),
) -> None:
    """Score organisational PQC readiness interactively or from a JSON response file."""
    assessment = _load_input(input_file) if input_file else _interactive(full, ask_evidence)
    try:
        normalised, notes = normalise_assessment(assessment)
        ev_summaries, ev_warnings = ingest_evidence_files(evidence, normalised)
        result = score_assessment(normalised, evidence_summaries=ev_summaries, evidence_warnings=ev_warnings)
        result.input_notes = notes + result.input_notes
    except InstrumentError as exc:
        console.print(f"[red]Invalid assessment: {exc}[/red]")
        raise typer.Exit(code=2)

    if save_json:
        save_json.write_text(normalised.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved assessment input to {save_json}[/green]")
    _print_result(result)
    if out:
        _write_report(result, out)
    if fail_under is not None and result.evidence_adjusted_score < fail_under:
        console.print(f"[red]Evidence-adjusted score {result.evidence_adjusted_score:.1f} is below {fail_under:.1f}.[/red]")
        raise typer.Exit(code=3)


# ---------------------------------------------------------------------------
# diff / template / items / export-research
# ---------------------------------------------------------------------------


@app.command()
def diff(
    t1: Path = typer.Option(..., "--t1", help="Baseline T1 assessment JSON"),
    t2: Path = typer.Option(..., "--t2", help="Follow-up T2 assessment JSON (e.g. +6 months)"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write T2 report with comparison (.md/.html/.json)"),
) -> None:
    """Compare a T1 baseline with a T2 follow-up (like-for-like even across Lite/Full)."""
    try:
        r1, r2, comp = compare_inputs(_load_input(t1), _load_input(t2))
    except InstrumentError as exc:
        console.print(f"[red]Invalid assessment: {exc}[/red]")
        raise typer.Exit(code=2)

    table = Table(title=f"PORI Longitudinal Progress ({comp.t1_date} -> {comp.t2_date}, {comp.basis})")
    table.add_column("Metric", style="bold")
    table.add_column("Baseline (T1)", justify="right")
    table.add_column("Follow-Up (T2)", justify="right")
    table.add_column("Delta", justify="right")
    table.add_row("Overall PORI", f"{comp.t1_score:.1f}", f"{comp.t2_score:.1f}", f"{comp.delta_score:+.1f}")
    for code, delta in comp.dimension_deltas.items():
        d1 = next(d.score for d in r1.dimensions if d.code == code)
        d2 = next(d.score for d in r2.dimensions if d.code == code)
        table.add_row(f"Dimension: {code}", f"{d1:.1f}", f"{d2:.1f}", f"{delta:+.1f}")
    table.add_row(
        f"Completed actions (of {comp.total_actions})", str(comp.t1_actions_count), str(comp.t2_actions_count),
        f"{comp.t2_actions_count - comp.t1_actions_count:+d}",
    )
    console.print(table)
    for n in comp.notes:
        console.print(f"[yellow]Note:[/yellow] {n}")
    if comp.stalled_priority_actions:
        console.print("[red]Stalled immediate priorities:[/red] " + "; ".join(comp.stalled_priority_actions))
    if out:
        _write_report(r2, out, comparison=comp)


@app.command()
def template(
    full: bool = typer.Option(False, "--full", help="Full 24-indicator instrument"),
    out: Path = typer.Option(Path("assessment.json"), "--out", "-o", help="Where to write the blank assessment"),
) -> None:
    """Write a blank assessment JSON to fill in offline (e.g. in a workshop)."""
    out.write_text(json.dumps(blank_assessment("full" if full else "lite"), indent=2), encoding="utf-8")
    console.print(f"[green]Blank {'full' if full else 'lite'} assessment written to {out}[/green]")


@app.command()
def items(full: bool = typer.Option(True, "--full/--lite", help="Show Full (default) or Lite items")) -> None:
    """List the PORI indicators, marking which ones are in PORI-Lite."""
    t = Table(title=f"PORI {INSTRUMENT_VERSION} indicators")
    t.add_column("ID", style="cyan")
    t.add_column("Lite", justify="center")
    t.add_column("Indicator")
    t.add_column("Action")
    for _dim, its in items_for_mode("full" if full else "lite").items():
        for it in its:
            t.add_row(it["id"], "yes" if it.get("lite") else "", it["prompt"], it["action_id"])
    console.print(t)


@app.command("export-research")
def export_research(
    input_file: Path = typer.Option(..., "--input", "-i", help="Assessment JSON to anonymise"),
    out: Path = typer.Option(..., "--out", "-o", help="Output anonymised JSON for research"),
) -> None:
    """Strip identifiers, domains and notes for opt-in empirical calibration."""
    try:
        assessment, _ = normalise_assessment(_load_input(input_file))
    except InstrumentError as exc:
        console.print(f"[red]Invalid assessment: {exc}[/red]")
        raise typer.Exit(code=2)
    anon = {
        "schema_version": INSTRUMENT_VERSION,
        "mode": assessment.mode,
        "assessment_year": assessment.assessment_date[:4],
        "firm_size": assessment.context.firm_size.value,
        "subsector": assessment.context.subsector.value,
        "iso27001_certified": assessment.context.iso27001_certified,
        "mnc_parent": assessment.context.mnc_parent,
        "informant_competence_mean": assessment.context.informant_competence_mean,
        "toe": assessment.toe.model_dump(),
        "mosca": assessment.mosca.model_dump() if assessment.mosca else None,
        "scores": {k: None if v.is_na else v.score for k, v in sorted(assessment.responses.items())},
        "evidence_levels": {k: v.evidence_level.value for k, v in sorted(assessment.responses.items())},
        "dimension_globals": assessment.dimension_globals,
        "pori_global": assessment.pori_global,
        "completed_actions": assessment.completed_actions,
    }
    out.write_text(json.dumps(anon, indent=2), encoding="utf-8")
    console.print(
        f"[green]Anonymised research export written to {out}.[/green] Excluded: organisation label, UUID, exact date, "
        "owned domains, regulated client sectors, evidence notes."
    )


# ---------------------------------------------------------------------------
# exposure / benchmark (external view of any organisation)
# ---------------------------------------------------------------------------

_SEV_STYLE = {"critical": "bold white on red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim", "good": "green"}
_GRADE_STYLE = {"A": "green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}


def _print_exposure(rep) -> None:
    t = Table(title=f"Endpoints of {rep.domain}")
    for col in ("Endpoint", "Role", "TLS", "Hybrid PQC", "Certificate", "Validity"):
        t.add_column(col)
    for e in rep.results:
        hyb = ("[green]yes[/green] " + (e.hybrid_pqc_group or "")) if e.hybrid_pqc_supported else (
            "[red]no[/red]" if e.hybrid_pqc_supported is False else "[yellow]inconclusive[/yellow]")
        tls = "unreachable" if not e.reachable else ("[green]1.3[/green]" if e.tls13_supported else f"[red]{e.tls_version}[/red]")
        t.add_row(f"{e.host}:{e.port}", e.role, tls, hyb, f"{e.cert_key_type or ''} {e.cert_key_bits or ''}".strip(),
                  f"{e.cert_validity_days}d" if e.cert_validity_days is not None else "")
    console.print(t)
    comp = Table(title="Score breakdown")
    comp.add_column("Component")
    comp.add_column("Weight", justify="right")
    comp.add_column("Score", justify="right")
    comp.add_column("Detail")
    for c in rep.components:
        comp.add_row(c.label, f"{c.weight:g}", "n/a" if c.score is None else f"{c.score:.0f}", c.detail)
    console.print(comp)
    for f in rep.findings:
        style = _SEV_STYLE.get(f.severity, "")
        hosts = f" [dim]({', '.join(f.hosts[:6])}{' ...' if len(f.hosts) > 6 else ''})[/dim]" if f.hosts else ""
        console.print(f"[{style}]{f.severity.upper():>8}[/{style}] {f.title}{hosts}")
    score = "no score" if rep.score is None else f"{rep.score:.0f} / 100"
    gs = _GRADE_STYLE.get(rep.grade, "white")
    console.print(Panel.fit(f"[bold {gs}]Grade {rep.grade}[/bold {gs}]  {score}  {rep.grade_label}",
                            title=f"External Quantum Exposure: {rep.domain}", border_style=gs))


@app.command()
def exposure(
    domain: str = typer.Argument(..., help="Organisation's primary domain, e.g. example.com"),
    max_hosts: int = typer.Option(15, "--max-hosts", help="Maximum web hosts to probe"),
    host: List[str] = typer.Option([], "--host", help="Extra host names to include"),
    no_ct: bool = typer.Option(False, "--no-ct", help="Skip Certificate Transparency discovery"),
    no_dns: bool = typer.Option(False, "--no-dns", help="Skip DNS-over-HTTPS lookups"),
    mail: bool = typer.Option(False, "--mail", help="Also probe the domain's mail servers (SMTP STARTTLS, port 25)"),
    allow_private: bool = typer.Option(False, "--allow-private", help="Probe hosts resolving to private IPs (your own network only)"),
    timeout: float = typer.Option(8.0, "--timeout", help="Per-connection timeout in seconds"),
    workers: int = typer.Option(4, "--workers", help="Parallel connections (kept low to be polite)"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Report file (.html, .md or .json)"),
    evidence_out: Optional[Path] = typer.Option(None, "--evidence-out", help="Save probes as evidence for `assess -e`"),
) -> None:
    """External quantum-exposure view of any organisation, from public records and normal connections only."""
    from pqc_assess.exposure import assess_exposure

    console.print(
        "[dim]Observing only what any visitor can: public CT logs and DNS, plus one standard TLS handshake and one "
        "hybrid-only ClientHello per public host. No port scanning.[/dim]"
    )
    try:
        rep = assess_exposure(
            domain, max_hosts=max_hosts, use_ct=not no_ct, use_dns=not no_dns, extra_hosts=host,
            check_mail=mail, allow_private=allow_private, timeout=timeout, workers=workers,
            progress=lambda m: console.print(f"[cyan]{m}[/cyan]"),
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)
    _print_exposure(rep)
    if out:
        fmt = {".html": "html", ".htm": "html", ".json": "json"}.get(out.suffix.lower(), "md")
        out.write_text(render_exposure(rep, fmt), encoding="utf-8")
        console.print(f"[green]Report written to {out}[/green]")
    if evidence_out:
        evidence_out.write_text(rep.scan_set().model_dump_json(indent=2, by_alias=True), encoding="utf-8")
        console.print(f"[green]Evidence written to {evidence_out}[/green] (use with: pqc-assess assess -e {evidence_out})")
    if rep.score is None:
        raise typer.Exit(code=1)


@app.command()
def benchmark(
    file: Path = typer.Option(..., "--file", "-f", help="File with one domain per line (# comments allowed)"),
    out: Path = typer.Option(Path("benchmark.html"), "--out", "-o", help="Summary (.html, .csv, .md or .json)"),
    reports_dir: Optional[Path] = typer.Option(None, "--reports-dir", help="Also write one HTML report per domain here"),
    max_hosts: int = typer.Option(8, "--max-hosts", help="Maximum web hosts per domain"),
    mail: bool = typer.Option(False, "--mail", help="Also probe mail servers"),
    timeout: float = typer.Option(8.0, "--timeout"),
    workers: int = typer.Option(4, "--workers"),
) -> None:
    """Compare the external quantum exposure of many organisations (e.g. a sector)."""
    from datetime import datetime, timezone

    from pqc_assess.exposure import assess_exposure, benchmark_rows

    domains = [ln.split("#")[0].strip() for ln in file.read_text(encoding="utf-8").splitlines()]
    domains = list(dict.fromkeys(d for d in domains if d))
    if not domains:
        console.print("[red]No domains in file.[/red]")
        raise typer.Exit(code=2)
    if reports_dir:
        reports_dir.mkdir(parents=True, exist_ok=True)
    reports = []
    for i, d in enumerate(domains, 1):
        console.print(f"[cyan][{i}/{len(domains)}] {d}[/cyan]")
        try:
            rep = assess_exposure(d, max_hosts=max_hosts, check_mail=mail, timeout=timeout, workers=workers)
        except ValueError as exc:
            console.print(f"[red]  skipped: {exc}[/red]")
            continue
        reports.append(rep)
        console.print(f"  grade {rep.grade}" + ("" if rep.score is None else f" ({rep.score:.0f})"))
        if reports_dir:
            (reports_dir / f"{rep.domain}.html").write_text(render_exposure(rep, "html"), encoding="utf-8")

    rows = benchmark_rows(reports)
    t = Table(title="External Quantum Exposure Benchmark")
    for col in ("#", "Domain", "Grade", "Score", "Web hybrid", "TLS 1.3", "Cert auto", "Critical"):
        t.add_column(col)
    for n, row in enumerate(rows, 1):
        pct = lambda v: "-" if v is None else f"{v:.0f}%"  # noqa: E731
        t.add_row(str(n), row["domain"], row["grade"], "-" if row["score"] is None else f"{row['score']:.0f}",
                  pct(row["web_hybrid_pct"]), pct(row["tls13_pct"]), pct(row["cert_automated_pct"]),
                  str(row["critical_findings"]))
    console.print(t)
    fmt = {".html": "html", ".htm": "html", ".json": "json", ".csv": "csv"}.get(out.suffix.lower(), "md")
    out.write_text(render_benchmark(rows, fmt, datetime.now(timezone.utc).isoformat(timespec="seconds")), encoding="utf-8")
    console.print(f"[green]Benchmark written to {out}[/green]")
