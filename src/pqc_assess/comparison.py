from __future__ import annotations

from pqc_assess.models import AssessmentResult, ComparisonResult
from pqc_assess.scoring import ACTION_CATALOG


def compare_assessments(t1: AssessmentResult, t2: AssessmentResult) -> ComparisonResult:
    t1_dims = {d.code: d.score for d in t1.dimensions}
    t2_dims = {d.code: d.score for d in t2.dimensions}
    dim_deltas = {code: round(t2_dims.get(code, 0.0) - t1_dims.get(code, 0.0), 2) for code in t1_dims}

    t1_done = {k for k, v in t1.completed_actions.items() if v}
    t2_done = {k for k, v in t2.completed_actions.items() if v}
    net_new_ids = sorted(t2_done - t1_done)
    net_new = [f"{aid}: {ACTION_CATALOG[aid][0]}" for aid in net_new_ids if aid in ACTION_CATALOG]

    stalled = []
    for act in t1.prioritised_actions:
        if act.horizon.startswith("Immediate") and not act.completed and act.action_id not in t2_done:
            stalled.append(f"{act.action_id}: {act.title}")

    return ComparisonResult(
        t1_date=t1.assessment_date,
        t2_date=t2.assessment_date,
        t1_score=t1.overall_score,
        t2_score=t2.overall_score,
        delta_score=round(t2.overall_score - t1.overall_score, 2),
        t1_tier=t1.tier_name,
        t2_tier=t2.tier_name,
        dimension_deltas=dim_deltas,
        t1_actions_count=len(t1_done),
        t2_actions_count=len(t2_done),
        net_new_actions=net_new,
        stalled_priority_actions=stalled,
    )
