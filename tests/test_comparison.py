from pqc_assess.comparison import compare_assessments, compare_inputs
from pqc_assess.scoring import score_assessment

from conftest import load


def test_cross_mode_comparison_is_like_for_like(t1, t2):
    r1, r2, comp = compare_inputs(t1, t2)
    assert comp.basis == "lite-projection"
    assert r1.mode == r2.mode == "lite"
    assert comp.delta_score > 0
    assert comp.t1_actions_count == 1 and comp.t2_actions_count == 5
    assert comp.total_actions == 11
    assert len(comp.net_new_actions) == 4
    assert comp.item_changes["VIS_3"] == [0, 2]


def test_legacy_files_compare_after_migration():
    r1, r2, comp = compare_inputs(load("legacy_v1.0_lite.json"), load("legacy_v1.0_lite_t2.json"))
    assert comp.basis == "same-mode"
    assert comp.delta_score > 0
    assert "ECO_2" in comp.item_changes  # v1.0 ECO_1 (CBOMs) now lives at ECO_2


def test_mixed_mode_direct_compare_warns(t1, t2):
    comp = compare_assessments(score_assessment(t1), score_assessment(t2))
    assert comp.basis == "mixed-mode" and comp.notes


def test_regressed_actions_detected(t1):
    later = t1.model_copy(update={"completed_actions": {}, "assessment_date": "2027-06-01"})
    _, _, comp = compare_inputs(t1, later)
    assert comp.regressed_actions and comp.regressed_actions[0].startswith("ACT_OWN")
