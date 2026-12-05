from pqc_assess.models import AssessmentInput, EvidenceSummary, IndicatorResponse, MoscaInputs
from pqc_assess.scoring import score_assessment

V = "1.1.0-provisional"


def mk(mode="lite", **scores):
    return AssessmentInput(instrument_version=V, mode=mode,
                           responses={k: IndicatorResponse(score=v) for k, v in scores.items()})


def test_sample_t1_scores_and_floor_rule(t1):
    res = score_assessment(t1)
    vis = next(d for d in res.dimensions if d.code == "VIS")
    assert vis.score == 12.5  # VIS_1=1, VIS_3=0
    assert res.tier_constrained is True
    assert "Cryptographic Visibility Gap" in res.tier_name
    assert res.overall_score == res.evidence_adjusted_score  # no evidence supplied


def test_floor_rule_caps_tier_not_just_annotates():
    # Strong everywhere except visibility: overall >= 50 would be Tier 3.
    a = mk(GOV_1=4, GOV_2=4, VIS_1=0, VIS_3=0, AGI_1=4, AGI_6=4, HUM_1=4, HUM_3=4, ECO_1=4, ECO_2=4)
    res = score_assessment(a)
    assert res.overall_score == 80.0
    assert res.tier_id == 2
    assert "capped from Tier 4" in res.tier_name


def test_input_is_not_mutated(t1):
    before = t1.model_dump()
    score_assessment(t1, evidence_summaries=[EvidenceSummary(source_type="x", source_path="x", score_caps={"AGI_6": 1})])
    assert t1.model_dump() == before


def test_missing_items_are_reported_not_silent():
    res = score_assessment(mk(GOV_1=4))
    assert len(res.missing_items) == 9
    assert any("unanswered" in n for n in res.input_notes)


def test_na_redistributes_weight_in_full_mode():
    responses = {k: IndicatorResponse(score=4) for k in ("ECO_1", "ECO_2", "ECO_3", "ECO_5")}
    responses["ECO_4"] = IndicatorResponse(score=None, is_na=True)
    res = score_assessment(AssessmentInput(instrument_version=V, mode="full", responses=responses))
    eco = next(d for d in res.dimensions if d.code == "ECO")
    assert eco.active_items == 4
    assert eco.score == 100.0
    assert "ACT_CLI" in {a.action_id for a in res.prioritised_actions}


def test_contradicting_evidence_lowers_adjusted_score_and_confidence():
    a = mk(GOV_1=2, GOV_2=2, VIS_1=2, VIS_3=2, AGI_1=2, AGI_6=4, HUM_1=2, HUM_3=2, ECO_1=2, ECO_2=2)
    base = score_assessment(a)
    ev = EvidenceSummary(source_type="tls_scan", source_path="s", score_caps={"AGI_6": 1})
    res = score_assessment(a, evidence_summaries=[ev])
    assert res.overall_score == base.overall_score
    assert res.evidence_adjusted_score < res.overall_score
    item = next(i for d in res.dimensions for i in d.items if i.item_id == "AGI_6")
    assert (item.self_score, item.adjusted_score, item.evidence_status) == (4, 1, "contradicted")
    assert res.verification_confidence <= base.verification_confidence


def test_corroborated_items_raise_confidence():
    a = mk(VIS_1=2)
    base = score_assessment(a)
    res = score_assessment(a, evidence_summaries=[EvidenceSummary(source_type="c", source_path="c", corroborated_items=["VIS_1"])])
    assert res.verification_confidence > base.verification_confidence


def test_completed_actions_do_not_consume_priority_slots():
    a = mk(GOV_1=0, GOV_2=0, VIS_1=0, VIS_3=0)
    a.completed_actions = {"ACT_INV": True, "ACT_OWN": True}
    res = score_assessment(a)
    immediate = [x for x in res.prioritised_actions if x.horizon.startswith("Immediate")]
    assert len(immediate) == 3
    assert all(not x.completed for x in immediate)
    assert {x.action_id for x in res.done_actions} == {"ACT_INV", "ACT_OWN"}


def test_mosca_exposure_boosts_hybrid_kex_priority():
    a = mk()
    calm = score_assessment(a.model_copy(update={"mosca": MoscaInputs(data_shelf_life_years=1, migration_years=1, crqc_horizon_years=20)}))
    hot = score_assessment(a.model_copy(update={"mosca": MoscaInputs(data_shelf_life_years=15, migration_years=5, crqc_horizon_years=8)}))
    p = lambda r: next(x.priority_score for x in r.prioritised_actions if x.action_id == "ACT_TLS")
    assert hot.mosca.exposed and not calm.mosca.exposed
    assert p(hot) > p(calm)
    assert any("HNDL" in i for i in hot.contextual_insights)


def test_regulatory_clock_counts_from_assessment_date(t1):
    res = score_assessment(t1)
    cnsa = next(c for c in res.regulatory_clock if c.id == "CNSA2_ACQ")
    assert cnsa.days_remaining == 27 and cnsa.status == "imminent"
    assert next(c for c in res.regulatory_clock if c.id == "CABF_200").status == "passed"


def test_full_mode_scored_on_lite_projection(t2):
    full = score_assessment(t2)
    lite = score_assessment(t2, mode_override="lite")
    assert full.mode == "full" and lite.mode == "lite"
    assert sum(d.active_items for d in lite.dimensions) == 10
