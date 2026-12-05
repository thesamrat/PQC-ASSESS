"""The browser (docs/scoring.js) and the CLI must produce identical results."""

import json
import random
import shutil
import subprocess
import sys

import pytest

from pqc_assess.instrument import normalise_assessment
from pqc_assess.models import AssessmentInput
from pqc_assess.scoring import score_assessment

from conftest import EXAMPLES, ROOT

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")

RUNNER = """
global.window = {};
require(process.argv[2]);
const S = require(process.argv[3]);
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const r = S.computeResult(input, window.PORI_DATA, input.assessment_date);
console.log(JSON.stringify({overall: r.overall, dims: r.dimScores, tier: r.tier.name, conf: r.confidence,
  actions: r.actions.map(a => [a.id, a.horizon, a.urgency]), clock: r.clock.map(c => [c.id, c.days, c.status])}));
"""


def js_result(tmp_path, payload: dict) -> dict:
    runner = tmp_path / "run.js"
    runner.write_text(RUNNER)
    out = subprocess.run(
        ["node", str(runner), str(ROOT / "docs" / "pori-data.js"), str(ROOT / "docs" / "scoring.js")],
        input=json.dumps(payload), capture_output=True, text=True, check=True,
    )
    return json.loads(out.stdout)


def assert_parity(tmp_path, a: AssessmentInput):
    data, _ = normalise_assessment(a)
    py = score_assessment(data)
    js = js_result(tmp_path, json.loads(data.model_dump_json()))
    assert js["overall"] == pytest.approx(py.overall_score, abs=0.01)
    assert js["dims"] == pytest.approx({d.code: d.score for d in py.dimensions}, abs=0.01)
    assert js["tier"] == py.tier_name
    assert js["conf"] == pytest.approx(py.verification_confidence, abs=0.05)
    assert [a[:2] for a in js["actions"]] == [[a.action_id, a.horizon] for a in py.prioritised_actions]
    assert js["clock"] == [[c.id, c.days_remaining, c.status] for c in py.regulatory_clock]


def test_web_data_is_current():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_web.py"), "--check"], capture_output=True)
    assert r.returncode == 0, r.stderr.decode()


@pytest.mark.parametrize("name", ["sample_t1.json", "sample_t2.json"])
def test_samples_match(tmp_path, name):
    assert_parity(tmp_path, AssessmentInput.model_validate(json.loads((EXAMPLES / name).read_text())))


@pytest.mark.parametrize("seed", range(12))
def test_random_assessments_match(tmp_path, seed):
    rng = random.Random(seed)
    base = json.loads((EXAMPLES / "sample_t2.json").read_text())
    base["mode"] = rng.choice(["lite", "full"])
    from pqc_assess.instrument import items_for_mode

    ids = [i["id"] for its in items_for_mode(base["mode"]).values() for i in its]
    base["responses"] = {
        i: {"score": rng.randint(0, 4), "evidence_level": rng.choice(["E0", "E1", "E2", "E3"])}
        for i in ids if rng.random() > 0.1
    }
    if "ECO_4" in base["responses"] and rng.random() > 0.5:
        base["responses"]["ECO_4"] = {"score": None, "is_na": True}
    base["completed_actions"] = {a: rng.random() > 0.7 for a in base["completed_actions"]}
    base["toe"] = {k: round(rng.uniform(1, 7), 1) for k in base["toe"]}
    base["mosca"] = {"data_shelf_life_years": rng.randint(0, 25), "migration_years": rng.randint(1, 10),
                     "crqc_horizon_years": rng.randint(3, 20)}
    base["context"]["subsector"] = rng.choice(["IT Services & Outsourcing", "Fintech", "Other"])
    assert_parity(tmp_path, AssessmentInput.model_validate(base))
