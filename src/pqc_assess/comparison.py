from __future__ import annotations

from typing import List, Optional

from pqc_assess.instrument import load_config
from pqc_assess.models import AssessmentInput, AssessmentResult, ComparisonResult
from pqc_assess.scoring import score_assessment


def compare_assessments(t1: AssessmentResult, t2: AssessmentResult) -> ComparisonResult:
    """Compare two scored assessments (ideally in the same mode).

    Use :func:`compare_inputs` when the modes may differ: it re-scores both
    on the shared Lite item set so the comparison is like-for-like.
    """
    notes: List[str] = []
    if t1.mode != t2.mode:
        notes.append(
            f"T1 is {t1.mode} and T2 is {t2.mode}: dimension scores rest on different item sets. "
            "Use compare_inputs() / `pqc-assess diff` for a like-for-like Lite comparison."
        )
    actions = load_config("crosswalk.yaml")["actions"]
    t1_dims = {d.code: d.score for d in t1.dimensions}
    t2_dims = {d.code: d.score for d in t2.dimensions}
    dim_deltas = {c: round(t2_dims.get(c, 0.0) - t1_dims.get(c, 0.0), 2) for c in t1_dims}

    t1_items = {i.item_id: i.self_score for d in t1.dimensions for i in d.items if not i.is_na}
    t2_items = {i.item_id: i.self_score for d in t2.dimensions for i in d.items if not i.is_na}
    item_changes = {
        k: [t1_items[k], t2_items[k]] for k in sorted(set(t1_items) & set(t2_items)) if t1_items[k] != t2_items[k]
    }

    t1_done = {k for k, v in t1.completed_actions.items() if v}
    t2_done = {k for k, v in t2.completed_actions.items() if v}

    def label(aid: str) -> str:
        return f"{aid}: {actions[aid]['title']}" if aid in actions else aid

    stalled = [
        f"{a.action_id}: {a.title}"
        for a in t1.prioritised_actions
        if a.horizon.startswith("Immediate") and not a.completed and a.action_id not in t2_done
    ]
    return ComparisonResult(
        t1_date=t1.assessment_date,
        t2_date=t2.assessment_date,
        t1_score=t1.overall_score,
        t2_score=t2.overall_score,
        delta_score=round(t2.overall_score - t1.overall_score, 2),
        t1_tier=t1.tier_name,
        t2_tier=t2.tier_name,
        dimension_deltas=dim_deltas,
        item_changes=item_changes,
        t1_actions_count=len(t1_done),
        t2_actions_count=len(t2_done),
        total_actions=len(actions),
        net_new_actions=[label(a) for a in sorted(t2_done - t1_done)],
        regressed_actions=[label(a) for a in sorted(t1_done - t2_done)],
        stalled_priority_actions=stalled,
        basis="same-mode" if t1.mode == t2.mode else "mixed-mode",
        notes=notes,
    )


def compare_inputs(
    a1: AssessmentInput, a2: AssessmentInput
) -> tuple[AssessmentResult, AssessmentResult, ComparisonResult]:
    """Score and compare two assessments, projecting onto Lite if modes differ."""
    override: Optional[str] = None
    if a1.mode != a2.mode:
        override = "lite"
    r1 = score_assessment(a1, mode_override=override)
    r2 = score_assessment(a2, mode_override=override)
    comp = compare_assessments(r1, r2)
    if override:
        comp.basis = "lite-projection"
        comp.notes = [
            f"T1 ({a1.mode}) and T2 ({a2.mode}) used different modes; both were re-scored on the 10 shared "
            "PORI-Lite items so the change is like-for-like."
        ]
    return r1, r2, comp
