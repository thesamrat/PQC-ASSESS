import json
from pathlib import Path

from pqc_assess.models import AssessmentInput, EvidenceLevel, IndicatorResponse
from pqc_assess.scoring import score_assessment


def test_equal_weight_lite_scoring_and_floor_rule():
    sample = json.loads(Path("examples/sample_t1.json").read_text(encoding="utf-8"))
    inp = AssessmentInput.model_validate(sample)
    res = score_assessment(inp)

    assert 0.0 <= res.overall_score <= 100.0
    # VIS has VIS_1=1, VIS_2=0 -> (0.5*0.25 + 0.5*0)*100 = 12.5 (<25 triggers floor constraint)
    vis_dim = next(d for d in res.dimensions if d.code == "VIS")
    assert vis_dim.score == 12.5
    assert res.tier_constrained is True
    assert "Cryptographic Visibility Gap" in res.tier_name


def test_na_weight_redistribution_in_full_mode():
    responses = {
        "ECO_1": IndicatorResponse(score=4, evidence_level=EvidenceLevel.E2),
        "ECO_2": IndicatorResponse(score=4, evidence_level=EvidenceLevel.E2),
        "ECO_3": IndicatorResponse(score=4, evidence_level=EvidenceLevel.E2),
        "ECO_4": IndicatorResponse(score=None, is_na=True, evidence_level=EvidenceLevel.E0),
        "ECO_5": IndicatorResponse(score=4, evidence_level=EvidenceLevel.E2),
    }
    inp = AssessmentInput(mode="full", responses=responses)
    res = score_assessment(inp)
    eco = next(d for d in res.dimensions if d.code == "ECO")
    assert eco.active_items == 4
    assert eco.score == 100.0
