"""Evidence ingestion: turn technical artefacts into item-level verdicts.

Evidence never mutates the assessment. Each parser returns an EvidenceSummary
saying which items the artefact *corroborates* (effective evidence E3) and
which self-ratings it *contradicts* (a cap on the score the evidence supports).
Evidence that is absent or inconclusive changes nothing, so an unreachable
host can no longer raise verification confidence.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pqc_assess.algorithms import QUANTUM_SAFE, QuantumClass, classify_cyclonedx, classify_name
from pqc_assess.models import (
    AssessmentInput,
    EvidenceSummary,
    ScanResult,
    ScanSet,
    summarise_scans,
)


def _claim(assessment: AssessmentInput, item_id: str) -> Optional[int]:
    resp = assessment.responses.get(item_id)
    if resp is None or resp.is_na:
        return None
    return resp.score or 0


def _contradict(summary: EvidenceSummary, item_id: str, claim: int, cap: int, why: str) -> None:
    summary.score_caps[item_id] = min(cap, summary.score_caps.get(item_id, 4))
    summary.warnings.append(
        f"Evidence contradicts {item_id}: self-rated {claim}/4, but {why}. "
        f"Evidence-adjusted score capped at {cap}/4."
    )


def _corroborate(summary: EvidenceSummary, item_id: str) -> None:
    if item_id not in summary.corroborated_items:
        summary.corroborated_items.append(item_id)


def _host_owned(host: str, owned: List[str]) -> bool:
    h = host.lower().rstrip(".")
    for d in owned:
        d = d.lower().strip().lstrip("*.").rstrip(".")
        if d and (h == d or h.endswith("." + d)):
            return True
    return False


# ---------------------------------------------------------------------------
# TLS / SSH scan evidence
# ---------------------------------------------------------------------------


def load_scan_file(path: Path) -> ScanSet:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "results" in raw:
        return ScanSet.model_validate(raw)
    if isinstance(raw, list):
        return ScanSet(results=[ScanResult.model_validate(r) for r in raw])
    # Legacy v0.1 single-result file
    return ScanSet(results=[ScanResult.model_validate(raw)])


def parse_scan_evidence(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    scan_set = load_scan_file(path)
    summary = EvidenceSummary(source_type="tls_scan", source_path=str(path))
    owned = assessment.context.owned_domains

    results: List[ScanResult] = []
    for r in scan_set.results:
        if owned and not _host_owned(r.host, owned):
            summary.warnings.append(
                f"Ignored scan of {r.host}: not under the organisation's owned_domains ({', '.join(owned)})."
            )
            continue
        results.append(r)
    if results and not owned:
        summary.observations.append(
            "Tip: set context.owned_domains so scans of third-party hosts are never counted as your evidence."
        )

    s = summarise_scans(results)
    summary.metrics = {
        "hosts": sorted({r.host for r in results}),
        "endpoints": s.endpoints,
        "reachable": s.reachable,
        "tls_endpoints": s.tls_endpoints,
        "tls13_endpoints": s.tls13_endpoints,
        "ssh_endpoints": s.ssh_endpoints,
        "hybrid_endpoints": s.hybrid_endpoints,
        "hybrid_conclusive": s.hybrid_conclusive,
        "quantum_vulnerable_certs": s.quantum_vulnerable_certs,
        "max_cert_validity_days": s.max_cert_validity_days,
    }
    for r in results:
        if not r.reachable:
            summary.warnings.append(f"{r.host}:{r.port} ({r.protocol}) unreachable: {r.error}. No evidence applied.")
        elif r.hybrid_pqc_supported is None and r.hybrid_probe_status not in ("not_run",):
            summary.warnings.append(
                f"Hybrid PQC probe of {r.host}:{r.port} inconclusive ({r.hybrid_probe_status}); "
                "it neither supports nor refutes AGI_6."
            )
    if s.reachable == 0:
        return summary

    # AGI_2: TLS 1.3 enforced
    cov = s.tls13_coverage
    claim = _claim(assessment, "AGI_2")
    if cov is not None and claim is not None:
        pct = f"{s.tls13_endpoints}/{s.tls_endpoints} scanned TLS endpoints negotiate TLS 1.3"
        if claim >= 3 and cov < 1.0:
            _contradict(summary, "AGI_2", claim, 2 if cov >= 0.5 else 1, pct)
        elif claim == 2 and cov < 0.5:
            _contradict(summary, "AGI_2", claim, 1, pct)
        else:
            _corroborate(summary, "AGI_2")
            if claim <= 1 and cov == 1.0:
                summary.observations.append(f"AGI_2 may be under-rated: {pct}.")

    # AGI_6: hybrid ML-KEM key exchange (TLS or SSH)
    hcov = s.hybrid_coverage
    claim = _claim(assessment, "AGI_6")
    if hcov is not None and claim is not None:
        pct = f"{s.hybrid_endpoints}/{s.hybrid_conclusive} conclusively probed endpoints offer hybrid ML-KEM key exchange"
        if claim == 4 and hcov < 0.5:
            _contradict(summary, "AGI_6", claim, 3, pct + " (Institutionalised implies production-wide use)")
        elif claim == 3 and hcov == 0.0:
            _contradict(summary, "AGI_6", claim, 2, pct + " (Operational implies critical production services)")
        elif hcov > 0.0:
            _corroborate(summary, "AGI_6")
            if claim <= 1:
                summary.observations.append(f"AGI_6 may be under-rated: {pct}.")
        else:
            summary.observations.append(
                f"No hybrid key exchange seen on scanned production endpoints ({pct}); "
                "a self-rating of 2 or less may still reflect lab/staging testing."
            )

    # AGI_5: certificate automation (short validity implies automated rotation)
    claim = _claim(assessment, "AGI_5")
    if s.max_cert_validity_days is not None and claim is not None:
        mv = s.max_cert_validity_days
        if claim >= 3 and mv > 200:
            _contradict(
                summary, "AGI_5", claim, 2,
                f"a scanned certificate has a {mv}-day validity period (automation typically yields <= 100 days)",
            )
        elif mv <= 100 and claim >= 1:
            _corroborate(summary, "AGI_5")
    if s.max_cert_validity_days and s.max_cert_validity_days > 100:
        summary.observations.append(
            f"Longest scanned certificate validity is {s.max_cert_validity_days} days. Public TLS "
            "certificates are capped at 100 days from 15 Mar 2027 and 47 days from 15 Mar 2029 (CA/B SC-081)."
        )
    if s.quantum_vulnerable_certs:
        summary.observations.append(
            f"{s.quantum_vulnerable_certs} scanned certificate(s) use quantum-vulnerable keys (RSA/ECC). Expected "
            "today: PQC certificates are not yet issued by public CAs, but plan PKI agility now."
        )
    return summary


# ---------------------------------------------------------------------------
# CycloneDX CBOM evidence
# ---------------------------------------------------------------------------


def _walk_components(components: list) -> List[dict]:
    out = []
    for c in components or []:
        out.append(c)
        out.extend(_walk_components(c.get("components") or []))
    return out


def parse_cyclonedx_cbom(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    data = json.loads(path.read_text(encoding="utf-8"))
    comps = _walk_components(data.get("components", []))
    counts: Counter = Counter()
    vulnerable_names: List[str] = []
    total = 0
    for comp in comps:
        if not (comp.get("cryptoProperties") or comp.get("type") == "cryptographic-asset"):
            continue
        total += 1
        cls = classify_cyclonedx(comp)
        counts[cls.value] += 1
        if cls is QuantumClass.VULNERABLE:
            vulnerable_names.append(str(comp.get("name", "unnamed")))

    asym = counts[QuantumClass.VULNERABLE.value] + sum(counts[c.value] for c in QUANTUM_SAFE)
    metrics: Dict[str, object] = {
        "total_crypto_assets": total,
        "quantum_vulnerable_assets": counts[QuantumClass.VULNERABLE.value],
        "pqc_assets": counts[QuantumClass.PQC.value] + counts[QuantumClass.HYBRID.value],
        "hybrid_assets": counts[QuantumClass.HYBRID.value],
        "symmetric_assets": counts[QuantumClass.SYMMETRIC.value],
        "unclassified_assets": counts[QuantumClass.UNKNOWN.value],
        "pqc_share_of_public_key_pct": round(
            100.0 * (asym - counts[QuantumClass.VULNERABLE.value]) / asym, 1
        ) if asym else None,
        "quantum_vulnerable_examples": vulnerable_names[:10],
    }
    summary = EvidenceSummary(source_type="cbom_cyclonedx", source_path=str(path), metrics=metrics)
    if total == 0:
        summary.warnings.append(f"{path.name} contains no cryptographic assets; no evidence applied.")
        return summary

    claim = _claim(assessment, "VIS_1")
    if claim is not None:
        if claim >= 3 and total < 3:
            _contradict(summary, "VIS_1", claim, 2, f"the supplied CBOM lists only {total} cryptographic asset(s)")
        elif claim >= 1:
            _corroborate(summary, "VIS_1")
        else:
            summary.observations.append(f"VIS_1 may be under-rated: a CBOM with {total} assets exists.")

    tools = (data.get("metadata") or {}).get("tools")
    if tools and (_claim(assessment, "VIS_2") or 0) >= 1:
        _corroborate(summary, "VIS_2")
        summary.observations.append("CBOM metadata names a generating tool: counts as automated discovery (VIS_2).")

    if counts[QuantumClass.UNKNOWN.value]:
        summary.observations.append(
            f"{counts[QuantumClass.UNKNOWN.value]} asset(s) could not be classified; add OIDs or "
            "nistQuantumSecurityLevel to the CBOM for precise results."
        )
    return summary


# ---------------------------------------------------------------------------
# CSV inventory evidence
# ---------------------------------------------------------------------------

_TRUE = {"true", "yes", "y", "1"}


def parse_csv_inventory(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    """CSV columns (all optional except a header row): system, algorithm,
    key_size, data_retention_years, auto_rotation."""
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = [{(k or "").strip().lower(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]

    total = len(rows)
    summary = EvidenceSummary(source_type="csv_inventory", source_path=str(path))
    if total == 0:
        summary.warnings.append(f"{path.name} has no rows; no evidence applied.")
        return summary

    retention: List[float] = []
    for r in rows:
        try:
            retention.append(float(r.get("data_retention_years", "")))
        except ValueError:
            pass
    classified_pct = round(100.0 * len(retention) / total, 1)
    has_rot = any("auto_rotation" in r for r in rows)
    auto_rot = sum(1 for r in rows if r.get("auto_rotation", "").lower() in _TRUE)
    auto_pct = round(100.0 * auto_rot / total, 1)
    classes = Counter(classify_name(r.get("algorithm", "")).value for r in rows if r.get("algorithm"))

    summary.metrics = {
        "total_systems": total,
        "classified_by_retention_pct": classified_pct,
        "auto_rotation_pct": auto_pct if has_rot else None,
        "algorithm_classes": dict(classes),
    }

    if assessment.mosca and retention:
        m = assessment.mosca
        exposed = sum(1 for y in retention if y + m.migration_years > m.crqc_horizon_years)
        summary.metrics["hndl_exposed_systems"] = exposed
        if exposed:
            summary.observations.append(
                f"{exposed} of {len(retention)} classified systems fail Mosca's inequality "
                f"(retention + {m.migration_years:g}y migration > {m.crqc_horizon_years:g}y CRQC horizon): "
                "prioritise hybrid key exchange for their data flows."
            )

    if (_claim(assessment, "VIS_1") or 0) >= 1:
        _corroborate(summary, "VIS_1")

    claim = _claim(assessment, "VIS_3")
    if claim is not None:
        if claim >= 3 and classified_pct < 50.0:
            _contradict(
                summary, "VIS_3", claim, 2,
                f"only {classified_pct}% of rows in {path.name} carry data_retention_years",
            )
        elif classified_pct >= 50.0:
            if claim >= 1:
                _corroborate(summary, "VIS_3")
            else:
                summary.observations.append(
                    f"VIS_3 may be under-rated: {classified_pct}% of inventoried systems already carry a retention period."
                )

    claim = _claim(assessment, "AGI_5")
    if has_rot and claim is not None:
        if claim >= 3 and auto_pct < 50.0:
            _contradict(summary, "AGI_5", claim, 2, f"only {auto_pct}% of inventoried systems have auto_rotation")
        elif auto_pct >= 50.0:
            if claim >= 1:
                _corroborate(summary, "AGI_5")
            else:
                summary.observations.append(f"AGI_5 may be under-rated: {auto_pct}% of systems rotate automatically.")
    return summary


# ---------------------------------------------------------------------------


def detect_kind(path: Path) -> Optional[str]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix != ".json":
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and (raw.get("bomFormat") == "CycloneDX" or "components" in raw):
        return "cbom"
    if isinstance(raw, list) or (isinstance(raw, dict) and (
        "results" in raw or "tls13_supported" in raw or "hybrid_pqc_supported" in raw
    )):
        return "scan"
    return None


def ingest_evidence_files(
    evidence_paths: List[Path], assessment: AssessmentInput
) -> Tuple[List[EvidenceSummary], List[str]]:
    summaries: List[EvidenceSummary] = []
    warnings: List[str] = []
    parsers = {"csv": parse_csv_inventory, "cbom": parse_cyclonedx_cbom, "scan": parse_scan_evidence}
    for path in evidence_paths:
        path = Path(path)
        if not path.exists():
            warnings.append(f"Evidence file not found: {path}")
            continue
        try:
            kind = detect_kind(path)
            if kind is None:
                warnings.append(f"Unrecognised evidence format: {path.name}")
                continue
            s = parsers[kind](path, assessment)
        except (ValueError, KeyError, TypeError) as exc:
            warnings.append(f"Could not parse evidence file {path.name}: {exc}")
            continue
        summaries.append(s)
        warnings.extend(s.warnings)
    return summaries, warnings
