import json

from pqc_assess.evidence import ingest_evidence_files
from pqc_assess.instrument import normalise_assessment
from pqc_assess.models import AssessmentInput, FirmContext, IndicatorResponse, MoscaInputs
from pqc_assess.scoring import score_assessment

from conftest import EXAMPLES

V = "1.1.0-provisional"


def mk(owned=None, mode="lite", **scores):
    return AssessmentInput(
        instrument_version=V, mode=mode, context=FirmContext(owned_domains=owned or []),
        responses={k: IndicatorResponse(score=v) for k, v in scores.items()},
    )


def write(tmp_path, obj, name="scan.json"):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def test_unreachable_scan_changes_nothing(tmp_path):
    """Regression: v0.1 upgraded AGI_2 to E3 even when the host was unreachable."""
    a = mk(AGI_6=1)
    p = write(tmp_path, {"host": "x.example", "reachable": False, "tls13_supported": False, "hybrid_pqc_supported": False})
    summaries, warnings = ingest_evidence_files([p], a)
    assert summaries[0].corroborated_items == [] and summaries[0].score_caps == {}
    assert any("unreachable" in w for w in warnings)
    assert score_assessment(a, evidence_summaries=summaries).verification_confidence == score_assessment(a).verification_confidence


def test_third_party_scan_ignored_when_owned_domains_set(tmp_path):
    a = mk(owned=["mycorp.example"], AGI_6=3)
    p = write(tmp_path, {"host": "cloudflare.com", "reachable": True, "tls13_supported": True,
                         "hybrid_pqc_supported": True, "hybrid_probe_status": "supported"})
    summaries, warnings = ingest_evidence_files([p], a)
    assert summaries[0].corroborated_items == []
    assert any("not under the organisation's owned_domains" in w for w in warnings)


def test_subdomains_of_owned_domains_count(tmp_path):
    a = mk(owned=["mycorp.example"], AGI_6=3)
    p = write(tmp_path, {"host": "api.mycorp.example", "reachable": True, "tls13_supported": True,
                         "hybrid_pqc_supported": True, "hybrid_probe_status": "supported"})
    summaries, _ = ingest_evidence_files([p], a)
    assert "AGI_6" in summaries[0].corroborated_items


def test_inconclusive_hybrid_probe_is_neutral(tmp_path):
    """Regression: old local OpenSSL used to be reported as 'server does not support PQC'."""
    a = mk(AGI_6=3)
    p = write(tmp_path, {"host": "a.example", "reachable": True, "tls13_supported": True,
                         "hybrid_pqc_supported": None, "hybrid_probe_status": "openssl_upgrade_needed"})
    summaries, warnings = ingest_evidence_files([p], a)
    assert "AGI_6" not in summaries[0].score_caps
    assert any("inconclusive" in w for w in warnings)


def test_sample_scan_contradicts_overclaimed_hybrid(t1):
    data, _ = normalise_assessment(t1)
    summaries, warnings = ingest_evidence_files([EXAMPLES / "sample_scan.json"], data)
    s = summaries[0]
    assert s.score_caps == {"AGI_6": 2}
    assert s.metrics["endpoints"] == 3  # third-party host excluded
    assert any("thirdparty" in w for w in warnings)


def test_tls13_coverage_caps_agi2_in_full_mode(tmp_path):
    a = mk(mode="full", AGI_2=4)
    p = write(tmp_path, {"results": [
        {"host": "a.example", "reachable": True, "tls13_supported": True},
        {"host": "b.example", "reachable": True, "tls13_supported": False, "tls_version": "TLSv1.2"},
    ]})
    summaries, _ = ingest_evidence_files([p], a)
    assert summaries[0].score_caps["AGI_2"] == 2


def test_cbom_classification_and_item_mapping():
    a = mk(VIS_1=2, ECO_2=1)
    summaries, warnings = ingest_evidence_files([EXAMPLES / "sample_cbom.json"], a)
    m = summaries[0].metrics
    assert m["total_crypto_assets"] == 8
    assert m["quantum_vulnerable_assets"] == 3
    assert m["pqc_assets"] == 3  # X25519MLKEM768, ML-DSA-65, FN-DSA-512
    assert summaries[0].corroborated_items == ["VIS_1"]
    # A CBOM proves inventory, not that vendors were asked for CBOMs (ECO_2),
    # and never touches the HNDL classification item (VIS_3).
    assert "ECO_2" not in summaries[0].corroborated_items
    assert warnings == []


def test_cbom_contradicts_overstated_inventory(tmp_path):
    a = mk(VIS_1=4)
    p = write(tmp_path, {"bomFormat": "CycloneDX", "components": [
        {"type": "cryptographic-asset", "name": "RSA-2048"}]}, "cbom.json")
    summaries, _ = ingest_evidence_files([p], a)
    assert summaries[0].score_caps == {"VIS_1": 2}


def test_csv_inventory_mosca_and_retention():
    a = mk(VIS_1=1, VIS_3=3)
    a.mosca = MoscaInputs(data_shelf_life_years=10, migration_years=5, crqc_horizon_years=10)
    summaries, _ = ingest_evidence_files([EXAMPLES / "sample_inventory.csv"], a)
    s = summaries[0]
    assert s.metrics["total_systems"] == 6
    assert s.metrics["hndl_exposed_systems"] == 4
    assert "VIS_3" in s.corroborated_items


def test_low_claims_are_not_corroborated_by_better_evidence():
    a = mk(VIS_1=1, VIS_3=0)
    summaries, _ = ingest_evidence_files([EXAMPLES / "sample_inventory.csv"], a)
    assert "VIS_3" not in summaries[0].corroborated_items
    assert any("under-rated" in o for o in summaries[0].observations)


def test_bad_files_are_reported_not_fatal(tmp_path):
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    other = write(tmp_path, {"hello": 1}, "other.json")
    summaries, warnings = ingest_evidence_files([bad, other, tmp_path / "missing.json"], mk())
    assert summaries == []
    assert len(warnings) == 3
