import json
from pathlib import Path

from pqc_assess.evidence import ingest_evidence_files
from pqc_assess.models import AssessmentInput, EvidenceLevel, IndicatorResponse


def test_cbom_ingestion_upgrades_evidence(tmp_path):
    inp = AssessmentInput(
        mode="lite",
        responses={
            "VIS_1": IndicatorResponse(score=3, evidence_level=EvidenceLevel.E0),
            "ECO_1": IndicatorResponse(score=2, evidence_level=EvidenceLevel.E0),
        },
    )
    summaries, warnings = ingest_evidence_files([Path("examples/sample_cbom.json")], inp)
    assert len(summaries) == 1
    assert summaries[0].metrics["total_crypto_assets"] == 4
    assert summaries[0].metrics["pqc_assets"] == 1
    assert inp.responses["VIS_1"].evidence_level == EvidenceLevel.E3
    assert warnings == []


def test_tls_evidence_mismatch_warning(tmp_path):
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(
        json.dumps({"host": "legacy.example", "tls13_supported": False, "hybrid_pqc_supported": False}),
        encoding="utf-8",
    )
    inp = AssessmentInput(
        mode="lite",
        responses={"AGI_2": IndicatorResponse(score=4, evidence_level=EvidenceLevel.E0)},
    )
    _, warnings = ingest_evidence_files([scan_file], inp)
    assert inp.responses["AGI_2"].evidence_level == EvidenceLevel.E3
    assert len(warnings) == 1
    assert "Evidence mismatch on AGI_2" in warnings[0]
