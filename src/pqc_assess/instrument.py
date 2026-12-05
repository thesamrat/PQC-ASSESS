"""Loading of packaged configuration and normalisation of assessment input."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from pqc_assess.models import (
    INSTRUMENT_VERSION,
    AssessmentInput,
    IndicatorResponse,
)

CONFIG_PACKAGE = "pqc_assess.config"


class InstrumentError(ValueError):
    """Raised when assessment input does not match the PORI instrument."""


def _read_text(name: str, config_dir: Optional[Path]) -> str:
    if config_dir is not None:
        return (Path(config_dir) / name).read_text(encoding="utf-8")
    return resources.files(CONFIG_PACKAGE).joinpath(name).read_text(encoding="utf-8")


@lru_cache(maxsize=32)
def _load_cached(name: str, config_dir: Optional[str]) -> dict:
    return yaml.safe_load(_read_text(name, Path(config_dir) if config_dir else None))


def load_config(name: str, config_dir: Optional[Path] = None) -> dict:
    """Load a YAML file from the packaged config (or an override directory)."""
    return _load_cached(name, str(config_dir) if config_dir else None)


def instrument(config_dir: Optional[Path] = None) -> dict:
    return load_config("pori_instrument.yaml", config_dir)


def items_for_mode(mode: str, config_dir: Optional[Path] = None) -> Dict[str, List[dict]]:
    """Return {dimension_code: [item, ...]} for the given mode."""
    inst = instrument(config_dir)
    out: Dict[str, List[dict]] = {}
    for code, meta in inst["dimensions"].items():
        out[code] = [it for it in meta["items"] if mode == "full" or it.get("lite")]
    return out


def all_item_ids(config_dir: Optional[Path] = None) -> List[str]:
    inst = instrument(config_dir)
    return [it["id"] for meta in inst["dimensions"].values() for it in meta["items"]]


def item_index(config_dir: Optional[Path] = None) -> Dict[str, dict]:
    inst = instrument(config_dir)
    idx = {}
    for code, meta in inst["dimensions"].items():
        for it in meta["items"]:
            idx[it["id"]] = {**it, "dimension": code}
    return idx


def normalise_assessment(
    assessment: AssessmentInput, config_dir: Optional[Path] = None
) -> Tuple[AssessmentInput, List[str]]:
    """Migrate legacy item IDs and validate responses against the instrument.

    Returns a *new* AssessmentInput (the input is never mutated) plus notes
    describing anything that was migrated. Raises InstrumentError for unknown
    item IDs or items that do not belong to the chosen mode.
    """
    notes: List[str] = []
    inst = instrument(config_dir)
    data = assessment.model_copy(deep=True)

    if data.instrument_version != INSTRUMENT_VERSION:
        migrations = (inst.get("legacy_migrations") or {}).get(data.instrument_version)
        if migrations is None:
            raise InstrumentError(
                f"Unsupported instrument_version '{data.instrument_version}'. "
                f"Expected '{INSTRUMENT_VERSION}'."
            )
        mapping: Dict[str, List[str]] = migrations.get(data.mode) or {}
        if mapping:
            migrated: Dict[str, IndicatorResponse] = {}
            for old_id, resp in data.responses.items():
                for new_id in mapping.get(old_id, [old_id]):
                    if new_id in migrated:
                        continue
                    migrated[new_id] = resp.model_copy()
            changed = sorted(
                f"{o}->{'+'.join(n)}" for o, n in mapping.items() if n != [o] and o in data.responses
            )
            data.responses = migrated
            if changed:
                notes.append(
                    f"Migrated {data.mode} responses from instrument {data.instrument_version} "
                    f"to {INSTRUMENT_VERSION} (item IDs now mean the same in Lite and Full): "
                    + ", ".join(changed)
                )
        data.instrument_version = INSTRUMENT_VERSION

    known = set(all_item_ids(config_dir))
    in_mode = {it["id"] for items in items_for_mode(data.mode, config_dir).values() for it in items}
    unknown = sorted(k for k in data.responses if k not in known)
    if unknown:
        raise InstrumentError(
            "Unknown item ID(s): " + ", ".join(unknown) + ". Valid IDs: " + ", ".join(sorted(known))
        )
    wrong_mode = sorted(k for k in data.responses if k not in in_mode)
    if wrong_mode:
        notes.append(
            f"Ignored {len(wrong_mode)} Full-only item(s) in a Lite assessment: " + ", ".join(wrong_mode)
        )
        data.responses = {k: v for k, v in data.responses.items() if k in in_mode}

    idx = item_index(config_dir)
    for iid, resp in data.responses.items():
        if resp.is_na and not idx[iid].get("allow_na", False):
            raise InstrumentError(f"{iid} does not allow N/A.")

    dims = set(inst["dimensions"].keys())
    bad_globals = sorted(k for k in data.dimension_globals if k not in dims)
    if bad_globals:
        raise InstrumentError("Unknown dimension(s) in dimension_globals: " + ", ".join(bad_globals))
    for k, v in data.dimension_globals.items():
        if not 1.0 <= float(v) <= 7.0:
            raise InstrumentError(f"dimension_globals[{k}] must be between 1 and 7.")

    actions = set(load_config("crosswalk.yaml", config_dir)["actions"].keys())
    bad_actions = sorted(k for k in data.completed_actions if k not in actions)
    if bad_actions:
        raise InstrumentError(
            "Unknown action ID(s) in completed_actions: " + ", ".join(bad_actions)
            + ". Valid IDs: " + ", ".join(sorted(actions))
        )
    return data, notes


def blank_assessment(mode: str = "lite", config_dir: Optional[Path] = None) -> dict:
    """A fill-in-the-blanks assessment file (for offline completion)."""
    inst = instrument(config_dir)
    responses = {}
    for items in items_for_mode(mode, config_dir).values():
        for it in items:
            responses[it["id"]] = {
                "score": 0,
                "evidence_level": "E0",
                "evidence_note": "",
                "_prompt": it["prompt"],
            }
    return {
        "instrument_version": inst["version"],
        "mode": mode,
        "context": {
            "organisation_label": "My Organisation",
            "firm_size": "< 2,000 employees",
            "subsector": "IT Services & Outsourcing",
            "iso27001_certified": False,
            "mnc_parent": False,
            "regulated_client_sectors": [],
            "owned_domains": [],
            "informant_competence_1": 4,
            "informant_competence_2": 4,
        },
        "toe": {
            "managerial_threat_appraisal": 4.0,
            "top_management_support": 4.0,
            "perceived_migration_complexity": 4.0,
            "client_pressure": 4.0,
            "regulatory_pressure": 4.0,
        },
        "mosca": {"data_shelf_life_years": 10, "migration_years": 5, "crqc_horizon_years": 10},
        "responses": responses,
        "completed_actions": {a: False for a in load_config("crosswalk.yaml", config_dir)["actions"]},
    }
