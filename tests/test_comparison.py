import json
from pathlib import Path

from pqc_assess.comparison import compare_assessments
from pqc_assess.models import AssessmentInput
from pqc_assess.scoring import score_assessment


def test_t1_t2_comparison():
    a1 = AssessmentInput.model_validate(json.loads(Path("examples/sample_t1.json").read_text(encoding="utf-8")))
    a2 = AssessmentInput.model_validate(json.loads(Path("examples/sample_t2.json").read_text(encoding="utf-8")))
    r1 = score_assessment(a1)
    r2 = score_assessment(a2)
    comp = compare_assessments(r1, r2)

    assert comp.delta_score > 0
    assert comp.t1_actions_count == 1
    assert comp.t2_actions_count == 5
    assert len(comp.net_new_actions) == 4
