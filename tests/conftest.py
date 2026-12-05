import json
from pathlib import Path

import pytest

from pqc_assess.models import AssessmentInput

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> AssessmentInput:
    return AssessmentInput.model_validate(json.loads((EXAMPLES / name).read_text(encoding="utf-8")))


@pytest.fixture
def t1() -> AssessmentInput:
    return load("sample_t1.json")


@pytest.fixture
def t2() -> AssessmentInput:
    return load("sample_t2.json")
