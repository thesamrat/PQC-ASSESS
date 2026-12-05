from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from pqc_assess.models import (
    AssessmentInput,
    AssessmentResult,
    DimensionScore,
    EvidenceSummary,
    PrioritisedAction,
    Subsector,
)

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"

ACTION_CATALOG = {
    "ACT_INV": (
        "Take a cryptographic inventory and classify data by confidentiality lifetime",
        "NSA PP-26-4956 Step 1 (Inventory) & Step 6 (Legacy Triage)",
    ),
    "ACT_OWN": (
        "Assign a formally named PQC owner and publish a phased roadmap",
        "DST Task Force 2026 Governance Milestone",
    ),
    "ACT_BUD": (
        "Approve a dedicated budget line for PQC discovery and migration testing",
        "Enterprise Resource Commitment (PORI Governance)",
    ),
    "ACT_PRO": (
        "Add PQC readiness and crypto-agility clauses to procurement templates",
        "NSA CNSA 2.0 2027 Acquisition Readiness",
    ),
    "ACT_CBM": (
        "Request Cryptographic Bills of Materials (CBOMs) and roadmaps from key vendors",
        "NSA PP-26-4956 Step 5 (Vendor Upgrades) & DST 2026",
    ),
    "ACT_TLS": (
        "Enable TLS 1.3 and test hybrid/PQC TLS (X25519MLKEM768) in lab or staging",
        "NSA PP-26-4956 Step 2 (Move to TLS 1.3 + PQC Profiles)",
    ),
    "ACT_TRN": (
        "Train security, architecture, and DevOps staff on NIST FIPS 203, 204, and 205",
        "PORI Human Capital Readiness",
    ),
    "ACT_CLI": (
        "Plan client migration engagements and build an intermediary advisory playbook",
        "IT Services Intermediary Readiness (PORI H7)",
    ),
}


def load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _status_label(score: float) -> str:
    if score < 25.0:
        return "Critical Gap"
    if score < 50.0:
        return "Exploratory"
    if score < 75.0:
        return "Developing"
    return "Transition-Ready"


def _resolve_tier(
    overall: float, vis_score: float, gov_score: float, tiers_cfg: dict
) -> Tuple[str, bool, Optional[str]]:
    tier_name = tiers_cfg["tiers"][0]["name"]
    for t in tiers_cfg["tiers"]:
        if t["min_score"] <= overall <= t["max_score"] + 0.01:
            tier_name = t["name"]
            break

    floor = tiers_cfg.get("floor_rules", {})
    min_vis = float(floor.get("min_vis", 25.0))
    min_gov = float(floor.get("min_gov", 25.0))

    reasons = []
    if vis_score < min_vis:
        reasons.append("Cryptographic Visibility Gap (<25)")
    if gov_score < min_gov:
        reasons.append("Governance Gap (<25)")

    if reasons and overall >= 25.0:
        reason_str = "; ".join(reasons)
        return f"{tier_name}* (Constrained by {reason_str})", True, reason_str
    return tier_name, False, None


def _build_contextual_insights(
    assessment: AssessmentInput, dim_map: Dict[str, float]
) -> List[str]:
    insights: List[str] = []
    ctx = assessment.context
    toe = assessment.toe

    if ctx.subsector == Subsector.IT_SERVICES:
        if toe.client_pressure >= 5.0:
            insights.append(
                "IT Services Intermediary Alert: High client pressure combined with your IT Services profile "
                "indicates client contracts will likely accelerate your PQC timeline faster than domestic mandates."
            )
        else:
            insights.append(
                "IT Services Intermediary Role: Prepare both internal cryptographic estates and repeatable "
                "client migration playbooks ahead of enterprise BFSI and government procurement cycles."
            )
    elif ctx.subsector == Subsector.PRODUCT_PLATFORM:
        insights.append(
            "Product & Platform Focus: Prioritise crypto-agility inside core software releases, third-party "
            "SDK dependencies, and customer-facing CBOM generation."
        )

    if toe.managerial_threat_appraisal >= 5.0 and dim_map.get("GOV", 0.0) < 50.0:
        insights.append(
            "Commitment Gap: Leadership recognises quantum/AI cryptographic risk, but formal governance "
            "(ownership, roadmap, or budget) lags behind threat awareness."
        )

    if toe.top_management_support >= 5.0 and dim_map.get("VIS", 0.0) < 35.0:
        insights.append(
            "Visibility Bottleneck: Executive support is present, but Cryptographic Visibility is too low "
            "to scope migration effort reliably. Start with automated discovery."
        )

    if toe.perceived_migration_complexity >= 5.0 and dim_map.get("AGI", 0.0) < 50.0:
        insights.append(
            "Complexity Risk: High perceived migration complexity paired with low Technical Agility calls "
            "for a staged TLS 1.3 and centralised PKI upgrade before application rewrites."
        )

    if ctx.iso27001_certified:
        insights.append(
            "ISO/IEC 27001 Leverage: Integrate PQC asset inventory and vendor CBOM requirements directly "
            "into your existing ISMS risk register and supplier security reviews."
        )

    if ctx.mnc_parent:
        insights.append(
            "Multinational Alignment: Coordinate local transition milestones with global headquarters "
            "requirements (NIST IR 8547, NSA CNSA 2.0, UK NCSC 2031) alongside India's DST 2026 roadmap."
        )

    return insights


def _build_prioritised_actions(
    assessment: AssessmentInput, dim_map: Dict[str, float]
) -> List[PrioritisedAction]:
    # Base priority urgency inversely tied to relevant dimension scores
    urgency = {
        "ACT_INV": 100.0 - dim_map.get("VIS", 0.0) + 15.0,  # Inventory-first bias
        "ACT_OWN": 100.0 - dim_map.get("GOV", 0.0) + 10.0,
        "ACT_BUD": 100.0 - dim_map.get("GOV", 0.0) + 5.0,
        "ACT_PRO": 100.0 - dim_map.get("ECO", 0.0),
        "ACT_CBM": 100.0 - dim_map.get("ECO", 0.0) + 6.0,
        "ACT_TLS": 100.0 - dim_map.get("AGI", 0.0) + 4.0,
        "ACT_TRN": 100.0 - dim_map.get("HUM", 0.0),
        "ACT_CLI": 100.0 - dim_map.get("ECO", 0.0) - 5.0,
    }

    # Contextual conditioning
    if assessment.context.subsector == Subsector.IT_SERVICES:
        urgency["ACT_CLI"] += 18.0
        urgency["ACT_CBM"] += 8.0
    if assessment.toe.client_pressure >= 5.0:
        urgency["ACT_CLI"] += 10.0
        urgency["ACT_CBM"] += 8.0
    if assessment.toe.top_management_support < 3.5:
        urgency["ACT_OWN"] += 12.0
        urgency["ACT_BUD"] += 10.0

    ranked = sorted(urgency.items(), key=lambda kv: kv[1], reverse=True)
    actions: List[PrioritisedAction] = []
    for idx, (act_id, score) in enumerate(ranked):
        title, nsa_map = ACTION_CATALOG[act_id]
        completed = bool(assessment.completed_actions.get(act_id, False))
        if completed:
            horizon = "Completed (Maintain)"
        elif idx < 3:
            horizon = "Immediate (0-90 days)"
        elif idx < 6:
            horizon = "Near-Term (3-6 months)"
        else:
            horizon = "Medium-Term (6-12 months)"

        rationale = f"Driven by readiness gap and organisational context (urgency index: {score:.1f})."
        actions.append(
            PrioritisedAction(
                action_id=act_id,
                title=title,
                horizon=horizon,
                priority_score=round(score, 1),
                rationale=rationale,
                nsa_mapping=nsa_map,
                completed=completed,
            )
        )
    return actions


def score_assessment(
    assessment: AssessmentInput,
    config_dir: Optional[Path] = None,
    evidence_summaries: Optional[List[EvidenceSummary]] = None,
    evidence_warnings: Optional[List[str]] = None,
) -> AssessmentResult:
    cfg_dir = config_dir or DEFAULT_CONFIG_DIR
    weights_cfg = load_yaml(cfg_dir / "weights_provisional.yaml")
    tiers_cfg = load_yaml(cfg_dir / "tiers.yaml")
    inst_file = "pori_full.yaml" if assessment.mode == "full" else "pori_lite.yaml"
    inst_cfg = load_yaml(cfg_dir / inst_file)

    ind_weights_key = "indicator_weights_full" if assessment.mode == "full" else "indicator_weights_lite"
    ind_weights_all = weights_cfg[ind_weights_key]
    dim_weights = weights_cfg["dimension_weights"]
    ev_mults = weights_cfg["evidence_multipliers"]

    dim_scores: List[DimensionScore] = []
    dim_map: Dict[str, float] = {}
    consistency_warnings: List[str] = []
    total_ev_weight = 0.0
    total_active_items = 0

    for dim_code, dim_meta in inst_cfg["dimensions"].items():
        items = dim_meta["items"]
        raw_weights = ind_weights_all[dim_code]

        active_pairs = []
        strengths: List[str] = []
        gaps: List[str] = []
        ev_ranks = {"E0": 0, "E1": 1, "E2": 2, "E3": 3}
        best_ev = "E0"

        for item in items:
            iid = item["id"]
            resp = assessment.responses.get(iid)
            if resp is None:
                # Default missing item to 0 (not started)
                score_val = 0
                ev_str = "E0"
                is_na = False
            else:
                is_na = bool(resp.is_na and item.get("allow_na", False))
                score_val = 0 if resp.score is None else int(resp.score)
                ev_str = resp.evidence_level.value

            if is_na:
                continue

            active_pairs.append((iid, score_val, float(raw_weights[iid])))
            total_ev_weight += float(ev_mults.get(ev_str, 0.25))
            total_active_items += 1
            if ev_ranks[ev_str] > ev_ranks[best_ev]:
                best_ev = ev_str

            if score_val >= 3:
                strengths.append(f"{iid}: {item['prompt']}")
            elif score_val <= 1:
                gaps.append(f"{iid}: {item['prompt']}")

        weight_sum = sum(w for _, _, w in active_pairs)
        if weight_sum > 0:
            s_d = 100.0 * sum((w / weight_sum) * (val / 4.0) for _, val, w in active_pairs)
        else:
            s_d = 0.0
        s_d = round(s_d, 2)
        dim_map[dim_code] = s_d

        # Single-firm consistency check against dimension global (1-7)
        if dim_code in assessment.dimension_globals:
            g_val = float(assessment.dimension_globals[dim_code])
            rescaled_dim = 1.0 + (s_d / 100.0) * 6.0
            if abs(g_val - rescaled_dim) > 2.0:
                consistency_warnings.append(
                    f"Perception vs. Capability Gap in {dim_code}: global self-rating is {g_val:.1f}/7, "
                    f"but indicator-based score equates to {rescaled_dim:.1f}/7."
                )

        dim_scores.append(
            DimensionScore(
                code=dim_code,
                name=dim_meta["name"],
                score=s_d,
                status=_status_label(s_d),
                highest_evidence=best_ev,
                active_items=len(active_pairs),
                strengths=strengths,
                gaps=gaps,
            )
        )

    # Stage 2 composite score
    dim_w_sum = sum(float(dim_weights[d]) for d in dim_map)
    overall = round(sum((float(dim_weights[d]) / dim_w_sum) * s for d, s in dim_map.items()), 2)

    if assessment.pori_global is not None:
        rescaled_overall = 1.0 + (overall / 100.0) * 6.0
        if abs(assessment.pori_global - rescaled_overall) > 2.0:
            consistency_warnings.append(
                f"Overall Perception vs. Capability Gap: global readiness rating is {assessment.pori_global:.1f}/7, "
                f"while composite PORI equates to {rescaled_overall:.1f}/7."
            )

    tier_name, constrained, constraint_reason = _resolve_tier(
        overall, dim_map.get("VIS", 0.0), dim_map.get("GOV", 0.0), tiers_cfg
    )

    verification_conf = (
        round((total_ev_weight / total_active_items) * 100.0, 1) if total_active_items else 0.0
    )

    return AssessmentResult(
        assessment_uuid=assessment.assessment_uuid,
        assessment_date=assessment.assessment_date,
        mode=assessment.mode,
        weight_version=weights_cfg["version"],
        weight_status=weights_cfg["status"],
        overall_score=overall,
        tier_name=tier_name,
        tier_constrained=constrained,
        tier_constraint_reason=constraint_reason,
        verification_confidence=verification_conf,
        informant_low_confidence=assessment.context.informant_competence_mean < 3.0,
        dimensions=dim_scores,
        context=assessment.context,
        toe=assessment.toe,
        contextual_insights=_build_contextual_insights(assessment, dim_map),
        consistency_warnings=consistency_warnings,
        evidence_warnings=evidence_warnings or [],
        evidence_summaries=evidence_summaries or [],
        prioritised_actions=_build_prioritised_actions(assessment, dim_map),
        completed_actions=assessment.completed_actions,
    )
