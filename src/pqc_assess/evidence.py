from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Tuple

from pqc_assess.models import AssessmentInput, EvidenceLevel, EvidenceSummary

VULNERABLE_ALGOS = ("rsa", "ecdsa", "ecdh", "dh", "dsa", "ed25519", "x25519")
PQC_ALGOS = ("ml-kem", "ml-dsa", "slh-dsa", "kyber", "dilithium", "sphincs", "x25519mlkem")


def parse_tls_scan_evidence(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    data = json.loads(path.read_text(encoding="utf-8"))
    summary = EvidenceSummary(source_type="tls_scan", source_path=str(path))
    tls13 = bool(data.get("tls13_supported", False))
    hybrid = bool(data.get("hybrid_pqc_supported", False))
    host = data.get("host", "unknown")

    summary.metrics = {
        "host": host,
        "tls13_supported": tls13,
        "hybrid_pqc_supported": hybrid,
        "hybrid_pqc_group": data.get("hybrid_pqc_group"),
        "cert_key_type": data.get("cert_key_type"),
    }

    if "AGI_2" in assessment.responses:
        resp = assessment.responses["AGI_2"]
        resp.evidence_level = EvidenceLevel.E3
        summary.upgraded_items.append("AGI_2")
        if (resp.score or 0) >= 3 and (not tls13 or not hybrid):
            summary.warnings.append(
                f"Evidence mismatch on AGI_2: self-rated {resp.score}/4, but TLS scan of {host} "
                f"reported tls13_supported={tls13}, hybrid_pqc_supported={hybrid}."
            )
    return summary


def parse_cyclonedx_cbom(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    data = json.loads(path.read_text(encoding="utf-8"))
    components = data.get("components", [])
    crypto_assets = []
    vulnerable_count = 0
    pqc_count = 0

    for comp in components:
        cprops = comp.get("cryptoProperties") or {}
        if cprops or comp.get("type") == "cryptographic-asset":
            name = str(comp.get("name", "")).lower()
            algo_props = cprops.get("algorithmProperties") or {}
            primitive = str(algo_props.get("primitive", "")).lower()
            combined = f"{name} {primitive}"
            crypto_assets.append(name or "unnamed")
            if any(p in combined for p in PQC_ALGOS):
                pqc_count += 1
            elif any(v in combined for v in VULNERABLE_ALGOS):
                vulnerable_count += 1

    summary = EvidenceSummary(
        source_type="cbom_cyclonedx",
        source_path=str(path),
        metrics={
            "total_crypto_assets": len(crypto_assets),
            "quantum_vulnerable_assets": vulnerable_count,
            "pqc_assets": pqc_count,
        },
    )

    for item_id in ("VIS_1", "VIS_2", "VIS_4", "ECO_1", "ECO_2"):
        if item_id in assessment.responses:
            assessment.responses[item_id].evidence_level = EvidenceLevel.E3
            summary.upgraded_items.append(item_id)

    if "VIS_1" in assessment.responses:
        v_score = assessment.responses["VIS_1"].score or 0
        if v_score >= 3 and len(crypto_assets) < 3:
            summary.warnings.append(
                f"Evidence mismatch on VIS_1: self-rated {v_score}/4, but supplied CBOM lists only "
                f"{len(crypto_assets)} cryptographic asset(s)."
            )
    return summary


def parse_csv_inventory(path: Path, assessment: AssessmentInput) -> EvidenceSummary:
    rows: List[Dict[str, str]] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)

    total = len(rows)
    classified = sum(1 for r in rows if str(r.get("data_retention_years", "")).strip() != "")
    auto_rot = sum(1 for r in rows if str(r.get("auto_rotation", "")).strip().lower() in ("true", "yes", "1"))
    pct_classified = round((classified / total) * 100.0, 1) if total else 0.0

    summary = EvidenceSummary(
        source_type="csv_inventory",
        source_path=str(path),
        metrics={
            "total_systems": total,
            "classified_by_retention_pct": pct_classified,
            "auto_rotation_count": auto_rot,
        },
    )

    for item_id in ("VIS_1", "VIS_2", "VIS_3", "AGI_5"):
        if item_id in assessment.responses:
            assessment.responses[item_id].evidence_level = EvidenceLevel.E3
            summary.upgraded_items.append(item_id)

    if "VIS_3" in assessment.responses:
        score = assessment.responses["VIS_3"].score or 0
        if score >= 3 and pct_classified < 50.0:
            summary.warnings.append(
                f"Evidence mismatch on VIS_3: self-rated {score}/4, but only {pct_classified}% of rows "
                f"in {path.name} include data_retention_years."
            )
    return summary


def ingest_evidence_files(
    evidence_paths: List[Path], assessment: AssessmentInput
) -> Tuple[List[EvidenceSummary], List[str]]:
    summaries: List[EvidenceSummary] = []
    warnings: List[str] = []

    for path in evidence_paths:
        if not path.exists():
            warnings.append(f"Evidence file not found: {path}")
            continue
        suffix = path.suffix.lower()
        if suffix == ".csv":
            s = parse_csv_inventory(path, assessment)
        elif suffix == ".json":
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("bomFormat") == "CycloneDX" or "components" in raw:
                s = parse_cyclonedx_cbom(path, assessment)
            elif "tls13_supported" in raw or "hybrid_pqc_supported" in raw:
                s = parse_tls_scan_evidence(path, assessment)
            else:
                warnings.append(f"Unrecognised JSON evidence format in {path.name}")
                continue
        else:
            warnings.append(f"Unsupported evidence file type: {path.name}")
            continue
        summaries.append(s)
        warnings.extend(s.warnings)

    return summaries, warnings
