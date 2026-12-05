from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pqc_assess.instrument import items_for_mode, load_config, normalise_assessment
from pqc_assess.models import (
    EVIDENCE_RANK,
    AssessmentInput,
    AssessmentResult,
    DeadlineStatus,
    DimensionScore,
    EvidenceSummary,
    ItemResult,
    MoscaResult,
    PrioritisedAction,
    Subsector,
)

# Kept for backward compatibility with v0.1 imports.
ACTION_CATALOG = {
    k: (v["title"], "; ".join(v.get("crosswalk", [])))
    for k, v in load_config("crosswalk.yaml")["actions"].items()
}

# Inventory-first and ownership-first bias, per NSA/NCSC sequencing.
_ACTION_BIAS = {
    "ACT_INV": 15.0, "ACT_OWN": 10.0, "ACT_CBM": 6.0, "ACT_BUD": 5.0, "ACT_TLS": 4.0,
    "ACT_AGL": 0.0, "ACT_CRT": 0.0, "ACT_PRO": 0.0, "ACT_TRN": 0.0, "ACT_SIG": -3.0, "ACT_CLI": -5.0,
}


def load_yaml(path: Path) -> dict:  # backward-compatible helper
    import yaml

    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _status_label(score: float) -> str:
    if score < 25.0:
        return "Critical Gap"
    if score < 50.0:
        return "Exploratory"
    if score < 75.0:
        return "Developing"
    return "Transition-Ready"


def _tier_for(score: float, tiers_cfg: dict) -> dict:
    tiers = sorted(tiers_cfg["tiers"], key=lambda t: t["min_score"])
    chosen = tiers[0]
    for t in tiers:
        if score >= t["min_score"]:
            chosen = t
    return chosen


def _resolve_tier(
    overall: float, vis_score: float, gov_score: float, tiers_cfg: dict
) -> Tuple[dict, str, bool, Optional[str]]:
    tier = _tier_for(overall, tiers_cfg)
    floor = tiers_cfg.get("floor_rules", {})
    cap_id = int(floor.get("cap_tier_id", 2))
    reasons = []
    if vis_score < float(floor.get("min_vis", 25.0)):
        reasons.append(f"Cryptographic Visibility Gap (<{floor.get('min_vis', 25.0):g})")
    if gov_score < float(floor.get("min_gov", 25.0)):
        reasons.append(f"Governance Gap (<{floor.get('min_gov', 25.0):g})")
    if not reasons or tier["id"] < cap_id:
        return tier, tier["name"], False, None
    reason = "; ".join(reasons)
    if tier["id"] > cap_id:
        capped = next(t for t in tiers_cfg["tiers"] if t["id"] == cap_id)
        return capped, f"{capped['name']}* (capped from Tier {tier['id']} by {reason})", True, reason
    return tier, f"{tier['name']}* (Constrained by {reason})", True, reason


def _merge_evidence(summaries: List[EvidenceSummary]) -> Tuple[set, Dict[str, int]]:
    corroborated: set = set()
    caps: Dict[str, int] = {}
    for s in summaries:
        corroborated.update(s.corroborated_items)
        for k, v in s.score_caps.items():
            caps[k] = min(v, caps.get(k, 4))
    return corroborated - set(caps), caps


def _weighted(pairs: List[Tuple[int, float]]) -> float:
    wsum = sum(w for _, w in pairs)
    if wsum <= 0:
        return 0.0
    return round(100.0 * sum((w / wsum) * (v / 4.0) for v, w in pairs), 2)


def _mosca_result(assessment: AssessmentInput) -> Optional[MoscaResult]:
    m = assessment.mosca
    if m is None:
        return None
    if m.exposed:
        text = (
            f"Exposed: data must stay confidential for {m.data_shelf_life_years:g} years and migration takes "
            f"~{m.migration_years:g} years, {m.margin_years:g} year(s) beyond the assumed "
            f"{m.crqc_horizon_years:g}-year CRQC horizon. Traffic captured today is at risk (HNDL)."
        )
    else:
        text = (
            f"Within margin by {-m.margin_years:g} year(s) under the assumed {m.crqc_horizon_years:g}-year "
            "CRQC horizon. The margin shrinks every year migration is deferred."
        )
    return MoscaResult(
        data_shelf_life_years=m.data_shelf_life_years,
        migration_years=m.migration_years,
        crqc_horizon_years=m.crqc_horizon_years,
        margin_years=m.margin_years,
        exposed=m.exposed,
        summary=text,
    )


def _build_contextual_insights(
    assessment: AssessmentInput, dim_map: Dict[str, float], item_scores: Dict[str, int],
    claim_gap: float,
) -> List[str]:
    insights: List[str] = []
    ctx = assessment.context
    toe = assessment.toe

    if ctx.subsector == Subsector.IT_SERVICES:
        if toe.client_pressure >= 5.0:
            insights.append(
                "IT Services Intermediary Alert: high client pressure plus an IT services profile means client "
                "contracts will likely set your PQC timeline faster than domestic mandates."
            )
        else:
            insights.append(
                "IT Services Intermediary Role: prepare both your own cryptographic estate and a repeatable client "
                "migration playbook ahead of BFSI and government procurement cycles."
            )
    elif ctx.subsector == Subsector.PRODUCT_PLATFORM:
        insights.append(
            "Product & Platform Focus: prioritise crypto-agility inside core releases, third-party SDK "
            "dependencies, and customer-facing CBOM generation."
        )
    elif ctx.subsector == Subsector.FINTECH:
        insights.append(
            "Fintech Focus: long-retention financial records and payment keys are prime Harvest-Now-Decrypt-Later "
            "targets; expect regulators and banking partners to ask for your PQC roadmap."
        )
    elif ctx.subsector == Subsector.CLOUD_INFRA:
        insights.append(
            "Cloud & Infrastructure Focus: customers inherit your key exchange; offering hybrid ML-KEM on load "
            "balancers, KMS and VPN endpoints is a direct differentiator."
        )

    if toe.managerial_threat_appraisal >= 5.0 and dim_map.get("GOV", 0.0) < 50.0:
        insights.append(
            "Commitment Gap: leadership recognises quantum cryptographic risk, but formal governance "
            "(ownership, roadmap, budget) lags behind that awareness."
        )
    if toe.top_management_support >= 5.0 and dim_map.get("VIS", 0.0) < 35.0:
        insights.append(
            "Visibility Bottleneck: executive support is present, but Cryptographic Visibility is too low to scope "
            "migration effort reliably. Start with automated discovery and a CBOM."
        )
    if toe.perceived_migration_complexity >= 5.0 and dim_map.get("AGI", 0.0) < 50.0:
        insights.append(
            "Complexity Risk: high perceived complexity with low Technical Agility calls for a staged path: "
            "TLS 1.3 and hybrid key exchange at the edge, centralised PKI/KMS, then application changes."
        )
    if assessment.mosca and assessment.mosca.exposed and item_scores.get("AGI_6", 0) <= 1:
        insights.append(
            "HNDL Exposure: Mosca's inequality fails and hybrid key exchange is not yet in place. Hybrid ML-KEM on "
            "external TLS/SSH/VPN is the fastest control that protects data captured from today onwards."
        )
    if claim_gap >= 5.0:
        insights.append(
            f"Claims Outpace Evidence: supplied technical evidence lowers the score by {claim_gap:.1f} points. "
            "Resolve the contradictions below before presenting readiness to the board or clients."
        )
    if ctx.iso27001_certified:
        insights.append(
            "ISO/IEC 27001 Leverage: fold the PQC inventory and vendor CBOM requirements into your existing ISMS "
            "risk register and supplier security reviews."
        )
    if ctx.mnc_parent:
        insights.append(
            "Multinational Alignment: coordinate local milestones with group requirements (NIST IR 8547, NSA "
            "CNSA 2.0, UK NCSC 2028/2031/2035, EU 2030/2035) alongside India's DST roadmap."
        )
    return insights


def _build_prioritised_actions(
    assessment: AssessmentInput,
    dim_adjusted: Dict[str, float],
    items_in_mode: Dict[str, List[dict]],
    item_scores: Dict[str, int],
    na_items: set,
    crosswalk: dict,
) -> List[PrioritisedAction]:
    by_action: Dict[str, List[str]] = {}
    for items in items_in_mode.values():
        for it in items:
            if it["id"] not in na_items:
                by_action.setdefault(it["action_id"], []).append(it["id"])

    toe = assessment.toe
    rows = []
    for act_id, meta in crosswalk["actions"].items():
        item_ids = by_action.get(act_id, [])
        reasons: List[str] = []
        if item_ids:
            gap = 100.0 * sum(1.0 - item_scores.get(i, 0) / 4.0 for i in item_ids) / len(item_ids)
            reasons.append(f"{gap:.0f}% gap across {', '.join(item_ids)}")
        else:
            gap = 100.0 - dim_adjusted.get(meta["dimension"], 0.0) - 10.0
            reasons.append(f"not measured directly in {assessment.mode} mode; inferred from {meta['dimension']}")
        urgency = gap + _ACTION_BIAS.get(act_id, 0.0)

        if assessment.context.subsector == Subsector.IT_SERVICES and act_id in ("ACT_CLI", "ACT_CBM"):
            urgency += 18.0 if act_id == "ACT_CLI" else 8.0
            reasons.append("IT services intermediary role")
        if toe.client_pressure >= 5.0 and act_id in ("ACT_CLI", "ACT_CBM"):
            urgency += 10.0 if act_id == "ACT_CLI" else 8.0
            reasons.append("high client pressure")
        if toe.top_management_support < 3.5 and act_id in ("ACT_OWN", "ACT_BUD"):
            urgency += 12.0 if act_id == "ACT_OWN" else 10.0
            reasons.append("low top-management support")
        if toe.regulatory_pressure >= 5.0 and act_id in ("ACT_PRO", "ACT_SIG"):
            urgency += 6.0
            reasons.append("high regulatory pressure")
        if assessment.mosca and assessment.mosca.exposed and act_id in ("ACT_TLS", "ACT_INV"):
            boost = min(15.0, 5.0 + assessment.mosca.margin_years)
            urgency += boost
            reasons.append(f"Mosca exposure ({assessment.mosca.margin_years:g}y)")

        drivers = [i for i in item_ids if item_scores.get(i, 0) <= 1]
        rows.append((act_id, meta, urgency, reasons, drivers))

    completed = {k for k, v in assessment.completed_actions.items() if v}
    pending = sorted((r for r in rows if r[0] not in completed), key=lambda r: r[2], reverse=True)
    done = sorted((r for r in rows if r[0] in completed), key=lambda r: r[2], reverse=True)

    actions: List[PrioritisedAction] = []
    for rank, (act_id, meta, urgency, reasons, drivers) in enumerate(pending):
        horizon = (
            "Immediate (0-90 days)" if rank < 3
            else "Near-Term (3-6 months)" if rank < 6
            else "Medium-Term (6-12 months)"
        )
        actions.append(_action(act_id, meta, horizon, urgency, reasons, drivers, completed=False))
    for act_id, meta, urgency, reasons, drivers in done:
        actions.append(_action(act_id, meta, "Completed (Maintain)", urgency, reasons, drivers, completed=True))
    return actions


def _action(act_id, meta, horizon, urgency, reasons, drivers, completed) -> PrioritisedAction:
    cw = list(meta.get("crosswalk", []))
    return PrioritisedAction(
        action_id=act_id,
        title=meta["title"],
        why=meta.get("why", ""),
        horizon=horizon,
        priority_score=round(urgency, 1),
        rationale="; ".join(reasons) + f" (urgency index {urgency:.1f})",
        nsa_mapping="; ".join(cw),
        crosswalk=cw,
        driver_items=drivers,
        completed=completed,
    )


def build_regulatory_clock(assessment_date: str, crosswalk: dict) -> List[DeadlineStatus]:
    today = date.fromisoformat(assessment_date)
    fw = crosswalk.get("frameworks", {})
    out = []
    for d in crosswalk.get("deadlines", []):
        when = date.fromisoformat(d["date"])
        days = (when - today).days
        status = "passed" if days < 0 else "imminent" if days <= 365 else "approaching" if days <= 3 * 365 else "future"
        meta = fw.get(d["framework"], {})
        out.append(
            DeadlineStatus(
                id=d["id"],
                framework=meta.get("name", d["framework"]),
                framework_url=meta.get("url"),
                date=d["date"],
                milestone=d["milestone"],
                days_remaining=days,
                status=status,
            )
        )
    return sorted(out, key=lambda x: x.date)


def score_assessment(
    assessment: AssessmentInput,
    config_dir: Optional[Path] = None,
    evidence_summaries: Optional[List[EvidenceSummary]] = None,
    evidence_warnings: Optional[List[str]] = None,
    mode_override: Optional[str] = None,
) -> AssessmentResult:
    """Score an assessment. The input is never mutated.

    ``mode_override="lite"`` scores a Full assessment on the Lite subset only,
    which is how T1/T2 comparisons across modes stay like-for-like.
    """
    data, notes = normalise_assessment(assessment, config_dir)
    if mode_override:
        data = data.model_copy(update={"mode": mode_override})
        data, more = normalise_assessment(data, config_dir)
        notes += more

    weights_cfg = load_config("weights_provisional.yaml", config_dir)
    tiers_cfg = load_config("tiers.yaml", config_dir)
    crosswalk = load_config("crosswalk.yaml", config_dir)
    inst = load_config("pori_instrument.yaml", config_dir)
    items_in_mode = items_for_mode(data.mode, config_dir)
    ind_weights = weights_cfg.get("indicator_weights") or {}
    dim_weights = weights_cfg["dimension_weights"]
    ev_mults = weights_cfg["evidence_multipliers"]

    summaries = evidence_summaries or []
    corroborated, caps = _merge_evidence(summaries)

    dim_scores: List[DimensionScore] = []
    dim_self: Dict[str, float] = {}
    dim_adj: Dict[str, float] = {}
    item_adj: Dict[str, int] = {}
    na_items: set = set()
    missing: List[str] = []
    consistency_warnings: List[str] = []
    ev_total, ev_n = 0.0, 0

    for dim_code, items in items_in_mode.items():
        dim_meta = inst["dimensions"][dim_code]
        self_pairs, adj_pairs = [], []
        results: List[ItemResult] = []
        best_ev = "E0"
        strengths, gaps = [], []
        for it in items:
            iid = it["id"]
            resp = data.responses.get(iid)
            answered = resp is not None
            if not answered:
                missing.append(iid)
            is_na = bool(resp and resp.is_na)
            self_score = 0 if (resp is None or resp.score is None) else int(resp.score)
            ev = resp.evidence_level.value if resp else "E0"
            status = "self_reported"
            adj = self_score
            if iid in caps and self_score > caps[iid]:
                adj, ev, status = caps[iid], "E0", "contradicted"
            elif iid in corroborated or (iid in caps and self_score <= caps[iid]):
                ev, status = "E3", "corroborated"
            results.append(
                ItemResult(
                    item_id=iid, short=it.get("short", iid), prompt=it["prompt"], action_id=it["action_id"],
                    is_na=is_na, answered=answered, self_score=self_score, adjusted_score=adj,
                    evidence_level=ev, evidence_status=status,
                )
            )
            if is_na:
                na_items.add(iid)
                continue
            w = float(ind_weights.get(iid, 1.0))
            self_pairs.append((self_score, w))
            adj_pairs.append((adj, w))
            item_adj[iid] = adj
            ev_total += float(ev_mults.get(ev, 0.25))
            ev_n += 1
            if EVIDENCE_RANK[ev] > EVIDENCE_RANK[best_ev]:
                best_ev = ev
            label = f"{iid}: {it.get('short', it['prompt'])}"
            if self_score >= 3:
                strengths.append(label)
            elif self_score <= 1:
                gaps.append(label)

        s_self, s_adj = _weighted(self_pairs), _weighted(adj_pairs)
        dim_self[dim_code], dim_adj[dim_code] = s_self, s_adj

        if dim_code in data.dimension_globals:
            g_val = float(data.dimension_globals[dim_code])
            rescaled = 1.0 + (s_self / 100.0) * 6.0
            if abs(g_val - rescaled) > 2.0:
                consistency_warnings.append(
                    f"Perception vs. Capability Gap in {dim_code}: global self-rating is {g_val:.1f}/7, "
                    f"but indicator-based score equates to {rescaled:.1f}/7."
                )

        dim_scores.append(
            DimensionScore(
                code=dim_code, name=dim_meta["name"], score=s_self, adjusted_score=s_adj,
                status=_status_label(s_self), highest_evidence=best_ev, active_items=len(self_pairs),
                items=results, strengths=strengths, gaps=gaps,
            )
        )

    w_sum = sum(float(dim_weights[d]) for d in dim_self)
    overall = round(sum(float(dim_weights[d]) / w_sum * s for d, s in dim_self.items()), 2)
    adjusted = round(sum(float(dim_weights[d]) / w_sum * s for d, s in dim_adj.items()), 2)

    if data.pori_global is not None:
        rescaled = 1.0 + (overall / 100.0) * 6.0
        if abs(data.pori_global - rescaled) > 2.0:
            consistency_warnings.append(
                f"Overall Perception vs. Capability Gap: global readiness rating is {data.pori_global:.1f}/7, "
                f"while composite PORI equates to {rescaled:.1f}/7."
            )

    tier, tier_name, constrained, reason = _resolve_tier(overall, dim_self["VIS"], dim_self["GOV"], tiers_cfg)
    _, adj_tier_name, _, _ = _resolve_tier(adjusted, dim_adj["VIS"], dim_adj["GOV"], tiers_cfg)

    if missing:
        notes.append(f"{len(missing)} item(s) unanswered and scored as 0 (Not started): " + ", ".join(missing))

    claim_gap = round(overall - adjusted, 2)
    return AssessmentResult(
        assessment_uuid=data.assessment_uuid,
        assessment_date=data.assessment_date,
        instrument_version=data.instrument_version,
        mode=data.mode,
        weight_version=weights_cfg["version"],
        weight_status=weights_cfg["status"],
        overall_score=overall,
        evidence_adjusted_score=adjusted,
        tier_id=tier["id"],
        tier_name=tier_name,
        tier_summary=tier.get("summary", ""),
        tier_constrained=constrained,
        tier_constraint_reason=reason,
        adjusted_tier_name=adj_tier_name,
        verification_confidence=round(ev_total / ev_n * 100.0, 1) if ev_n else 0.0,
        informant_low_confidence=data.context.informant_competence_mean < 3.0,
        dimensions=dim_scores,
        context=data.context,
        toe=data.toe,
        mosca=_mosca_result(data),
        contextual_insights=_build_contextual_insights(data, dim_self, item_adj, claim_gap),
        consistency_warnings=consistency_warnings,
        evidence_warnings=list(evidence_warnings or []),
        evidence_summaries=summaries,
        input_notes=notes,
        missing_items=missing,
        prioritised_actions=_build_prioritised_actions(
            data, dim_adj, items_in_mode, item_adj, na_items, crosswalk
        ),
        completed_actions=data.completed_actions,
        regulatory_clock=build_regulatory_clock(data.assessment_date, crosswalk),
    )
