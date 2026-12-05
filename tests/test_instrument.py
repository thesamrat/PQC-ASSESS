import pytest

from pqc_assess.instrument import (
    InstrumentError,
    all_item_ids,
    blank_assessment,
    items_for_mode,
    normalise_assessment,
)
from pqc_assess.models import AssessmentInput, IndicatorResponse

from conftest import load


def test_lite_is_strict_subset_of_full_with_two_items_per_dimension():
    lite = items_for_mode("lite")
    full = items_for_mode("full")
    full_ids = {i["id"] for its in full.values() for i in its}
    assert sum(len(v) for v in full.values()) == 24
    for dim, its in lite.items():
        assert len(its) == 2, dim
        assert {i["id"] for i in its} <= full_ids


def test_legacy_lite_ids_are_migrated_to_stable_meanings():
    legacy = load("legacy_v1.0_lite.json")
    data, notes = normalise_assessment(legacy)
    assert data.instrument_version == "1.1.0-provisional"
    # v1.0 Lite VIS_2 was the HNDL question, now VIS_3; v1.0 Lite ECO_1 was CBOMs, now ECO_2.
    assert data.responses["VIS_3"].score == legacy.responses["VIS_2"].score
    assert data.responses["ECO_2"].score == legacy.responses["ECO_1"].score
    assert data.responses["AGI_6"].score == legacy.responses["AGI_2"].score
    assert "VIS_2" not in data.responses
    assert any("Migrated" in n for n in notes)
    # Input must not be mutated.
    assert "VIS_2" in legacy.responses


def test_unknown_item_ids_are_rejected():
    a = AssessmentInput(instrument_version="1.1.0-provisional", responses={"GOV_9": IndicatorResponse(score=1)})
    with pytest.raises(InstrumentError, match="GOV_9"):
        normalise_assessment(a)


def test_mode_and_ids_are_case_insensitive():
    a = AssessmentInput.model_validate(
        {"mode": "FULL", "instrument_version": "1.1.0-provisional", "responses": {"gov_1": {"score": 2}}}
    )
    assert a.mode == "full"
    assert "GOV_1" in a.responses


def test_invalid_mode_rejected():
    with pytest.raises(ValueError):
        AssessmentInput.model_validate({"mode": "medium"})


def test_na_only_where_allowed():
    a = AssessmentInput(instrument_version="1.1.0-provisional", mode="full",
                        responses={"GOV_1": IndicatorResponse(score=None, is_na=True)})
    with pytest.raises(InstrumentError, match="N/A"):
        normalise_assessment(a)


def test_unknown_completed_action_rejected():
    a = AssessmentInput(instrument_version="1.1.0-provisional", completed_actions={"ACT_NOPE": True})
    with pytest.raises(InstrumentError, match="ACT_NOPE"):
        normalise_assessment(a)


def test_blank_template_round_trips():
    for mode in ("lite", "full"):
        blank = blank_assessment(mode)
        a = AssessmentInput.model_validate(blank)
        data, _ = normalise_assessment(a)
        assert set(data.responses) <= set(all_item_ids())
