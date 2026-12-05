from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

INSTRUMENT_VERSION = "1.1.0-provisional"
LEGACY_INSTRUMENT_VERSION = "1.0.0-provisional"


class EvidenceLevel(str, Enum):
    E0 = "E0"  # Self-report only
    E1 = "E1"  # Documented policy or plan
    E2 = "E2"  # Operational record
    E3 = "E3"  # Automated / technical artefact


EVIDENCE_RANK = {"E0": 0, "E1": 1, "E2": 2, "E3": 3}


class Subsector(str, Enum):
    IT_SERVICES = "IT Services & Outsourcing"
    PRODUCT_PLATFORM = "Software Products & Platforms"
    CLOUD_INFRA = "Cloud & Infrastructure"
    CYBERSECURITY = "Cybersecurity"
    FINTECH = "Fintech"
    OTHER = "Other"


class FirmSize(str, Enum):
    SMALL_MID = "< 2,000 employees"
    LARGE = ">= 2,000 employees"


class FirmContext(BaseModel):
    organisation_label: str = Field(default="Anonymous Organisation")
    firm_size: FirmSize = Field(default=FirmSize.SMALL_MID)
    subsector: Subsector = Field(default=Subsector.IT_SERVICES)
    iso27001_certified: bool = Field(default=False)
    mnc_parent: bool = Field(default=False)
    regulated_client_sectors: List[str] = Field(default_factory=list)
    # Domains the organisation owns. When set, scan evidence for any other host
    # is ignored, so probing a third party cannot inflate your own score.
    owned_domains: List[str] = Field(default_factory=list)
    informant_competence_1: int = Field(default=4, ge=1, le=5)
    informant_competence_2: int = Field(default=4, ge=1, le=5)

    @property
    def informant_competence_mean(self) -> float:
        return round((self.informant_competence_1 + self.informant_competence_2) / 2.0, 2)


class TOEAntecedents(BaseModel):
    managerial_threat_appraisal: float = Field(default=4.0, ge=1.0, le=7.0)
    top_management_support: float = Field(default=4.0, ge=1.0, le=7.0)
    perceived_migration_complexity: float = Field(default=4.0, ge=1.0, le=7.0)
    client_pressure: float = Field(default=4.0, ge=1.0, le=7.0)
    regulatory_pressure: float = Field(default=4.0, ge=1.0, le=7.0)


class MoscaInputs(BaseModel):
    """Mosca's inequality: act now if X (shelf life) + Y (migration) > Z (CRQC arrival)."""

    data_shelf_life_years: float = Field(default=10.0, ge=0.0, le=100.0)
    migration_years: float = Field(default=5.0, ge=0.0, le=50.0)
    crqc_horizon_years: float = Field(default=10.0, ge=0.0, le=100.0)

    @property
    def margin_years(self) -> float:
        """Positive = years of exposure (data still sensitive after a CRQC exists)."""
        return round(self.data_shelf_life_years + self.migration_years - self.crqc_horizon_years, 1)

    @property
    def exposed(self) -> bool:
        return self.margin_years > 0


class IndicatorResponse(BaseModel):
    score: Optional[int] = Field(default=0, ge=0, le=4)
    is_na: bool = Field(default=False)
    evidence_level: EvidenceLevel = Field(default=EvidenceLevel.E0)
    evidence_note: str = Field(default="")


class AssessmentInput(BaseModel):
    assessment_uuid: str = Field(default_factory=lambda: str(uuid4()))
    assessment_date: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d")
    )
    # Files written before v1.1 have no instrument_version; they are migrated
    # automatically (see legacy_migrations in pori_instrument.yaml).
    instrument_version: str = Field(default=LEGACY_INSTRUMENT_VERSION)
    mode: Literal["lite", "full"] = Field(default="lite")
    context: FirmContext = Field(default_factory=FirmContext)
    toe: TOEAntecedents = Field(default_factory=TOEAntecedents)
    mosca: Optional[MoscaInputs] = None
    responses: Dict[str, IndicatorResponse] = Field(default_factory=dict)
    dimension_globals: Dict[str, float] = Field(default_factory=dict)
    pori_global: Optional[float] = Field(default=None, ge=1.0, le=7.0)
    completed_actions: Dict[str, bool] = Field(default_factory=dict)

    @field_validator("mode", mode="before")
    @classmethod
    def _normalise_mode(cls, v: object) -> object:
        return v.strip().lower() if isinstance(v, str) else v

    @field_validator("assessment_date")
    @classmethod
    def _check_date(cls, v: str) -> str:
        datetime.strptime(v, "%Y-%m-%d")
        return v

    @field_validator("responses", mode="before")
    @classmethod
    def _normalise_ids(cls, v: object) -> object:
        if isinstance(v, dict):
            return {str(k).strip().upper(): val for k, val in v.items()}
        return v


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------


class ScanResult(BaseModel):
    host: str
    port: int = 443
    protocol: Literal["tls", "ssh"] = "tls"
    role: Literal["web", "mail", "ssh", "other"] = "web"
    scanned_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reachable: bool = False
    # TLS
    tls_version: Optional[str] = None
    tls13_supported: bool = False
    cert_verified: Optional[bool] = None
    cert_key_type: Optional[str] = None
    cert_key_bits: Optional[int] = None
    cert_sig_algorithm: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_not_before: Optional[str] = None
    cert_not_after: Optional[str] = None
    cert_validity_days: Optional[int] = None
    cert_days_remaining: Optional[int] = None
    quantum_vulnerable_cert: Optional[bool] = None
    # Hybrid key exchange (TLS group or SSH KEX). None = inconclusive.
    hybrid_pqc_group: Optional[str] = None
    hybrid_pqc_supported: Optional[bool] = None
    hybrid_probe_status: str = "not_run"
    # SSH
    ssh_banner: Optional[str] = None
    ssh_kex_algorithms: List[str] = Field(default_factory=list)
    ssh_host_key_algorithms: List[str] = Field(default_factory=list)
    error: Optional[str] = None
    notes: List[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    endpoints: int = 0
    reachable: int = 0
    tls_endpoints: int = 0
    tls13_endpoints: int = 0
    ssh_endpoints: int = 0
    hybrid_conclusive: int = 0
    hybrid_endpoints: int = 0
    quantum_vulnerable_certs: int = 0
    max_cert_validity_days: Optional[int] = None

    @property
    def tls13_coverage(self) -> Optional[float]:
        return self.tls13_endpoints / self.tls_endpoints if self.tls_endpoints else None

    @property
    def hybrid_coverage(self) -> Optional[float]:
        return self.hybrid_endpoints / self.hybrid_conclusive if self.hybrid_conclusive else None


class ScanSet(BaseModel):
    schema_id: str = Field(default="pqc-assess/scan-set@1", alias="schema")
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tool_openssl: Optional[str] = None
    results: List[ScanResult] = Field(default_factory=list)
    model_config = ConfigDict(populate_by_name=True)

    def summary(self) -> ScanSummary:
        return summarise_scans(self.results)


def summarise_scans(results: List[ScanResult]) -> ScanSummary:
    s = ScanSummary(endpoints=len(results))
    validities: List[int] = []
    for r in results:
        if not r.reachable:
            continue
        s.reachable += 1
        if r.protocol == "tls":
            s.tls_endpoints += 1
            s.tls13_endpoints += int(r.tls13_supported)
            if r.quantum_vulnerable_cert:
                s.quantum_vulnerable_certs += 1
            if r.cert_validity_days is not None:
                validities.append(r.cert_validity_days)
        else:
            s.ssh_endpoints += 1
        if r.hybrid_pqc_supported is not None:
            s.hybrid_conclusive += 1
            s.hybrid_endpoints += int(r.hybrid_pqc_supported)
    s.max_cert_validity_days = max(validities) if validities else None
    return s


# --------------------------------------------------------------------------
# Evidence and results
# --------------------------------------------------------------------------


class EvidenceSummary(BaseModel):
    source_type: str  # "tls_scan", "cbom_cyclonedx", "csv_inventory"
    source_path: str
    corroborated_items: List[str] = Field(default_factory=list)
    # item -> highest score the evidence supports
    score_caps: Dict[str, int] = Field(default_factory=dict)
    metrics: Dict[str, object] = Field(default_factory=dict)
    observations: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class ItemResult(BaseModel):
    item_id: str
    short: str
    prompt: str
    action_id: str
    is_na: bool = False
    answered: bool = True
    self_score: int = 0
    adjusted_score: int = 0
    evidence_level: str = "E0"
    evidence_status: Literal["self_reported", "corroborated", "contradicted"] = "self_reported"


class DimensionScore(BaseModel):
    code: str
    name: str
    score: float
    adjusted_score: float
    status: str
    highest_evidence: str
    active_items: int
    items: List[ItemResult] = Field(default_factory=list)
    strengths: List[str] = Field(default_factory=list)
    gaps: List[str] = Field(default_factory=list)


class PrioritisedAction(BaseModel):
    action_id: str
    title: str
    why: str = ""
    horizon: str
    priority_score: float
    rationale: str
    nsa_mapping: str  # kept for backward compatibility: joined crosswalk
    crosswalk: List[str] = Field(default_factory=list)
    driver_items: List[str] = Field(default_factory=list)
    completed: bool = False


class DeadlineStatus(BaseModel):
    id: str
    framework: str
    framework_url: Optional[str] = None
    date: str
    milestone: str
    days_remaining: int
    status: Literal["passed", "imminent", "approaching", "future"]


class MoscaResult(BaseModel):
    data_shelf_life_years: float
    migration_years: float
    crqc_horizon_years: float
    margin_years: float
    exposed: bool
    summary: str


class AssessmentResult(BaseModel):
    assessment_uuid: str
    assessment_date: str
    instrument_version: str = INSTRUMENT_VERSION
    mode: str
    weight_version: str
    weight_status: str
    overall_score: float
    evidence_adjusted_score: float
    tier_id: int = 1
    tier_name: str
    tier_summary: str = ""
    tier_constrained: bool = False
    tier_constraint_reason: Optional[str] = None
    adjusted_tier_name: str = ""
    verification_confidence: float
    informant_low_confidence: bool = False
    dimensions: List[DimensionScore]
    context: FirmContext
    toe: TOEAntecedents
    mosca: Optional[MoscaResult] = None
    contextual_insights: List[str] = Field(default_factory=list)
    consistency_warnings: List[str] = Field(default_factory=list)
    evidence_warnings: List[str] = Field(default_factory=list)
    evidence_summaries: List[EvidenceSummary] = Field(default_factory=list)
    input_notes: List[str] = Field(default_factory=list)
    missing_items: List[str] = Field(default_factory=list)
    prioritised_actions: List[PrioritisedAction] = Field(default_factory=list)
    completed_actions: Dict[str, bool] = Field(default_factory=dict)
    regulatory_clock: List[DeadlineStatus] = Field(default_factory=list)

    @property
    def pending_actions(self) -> List[PrioritisedAction]:
        return [a for a in self.prioritised_actions if not a.completed]

    @property
    def done_actions(self) -> List[PrioritisedAction]:
        return [a for a in self.prioritised_actions if a.completed]

    @property
    def claim_gap(self) -> float:
        return round(self.overall_score - self.evidence_adjusted_score, 2)


class ComparisonResult(BaseModel):
    t1_date: str
    t2_date: str
    t1_score: float
    t2_score: float
    delta_score: float
    t1_tier: str
    t2_tier: str
    dimension_deltas: Dict[str, float]
    item_changes: Dict[str, List[int]] = Field(default_factory=dict)
    t1_actions_count: int
    t2_actions_count: int
    total_actions: int = 0
    net_new_actions: List[str]
    regressed_actions: List[str] = Field(default_factory=list)
    stalled_priority_actions: List[str]
    basis: str = "same-mode"
    notes: List[str] = Field(default_factory=list)
