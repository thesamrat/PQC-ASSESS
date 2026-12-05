from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class EvidenceLevel(str, Enum):
    E0 = "E0"  # Self-report only
    E1 = "E1"  # Documented policy or plan
    E2 = "E2"  # Operational record
    E3 = "E3"  # Automated / technical artefact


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


class IndicatorResponse(BaseModel):
    score: Optional[int] = Field(default=0, ge=0, le=4)
    is_na: bool = Field(default=False)
    evidence_level: EvidenceLevel = Field(default=EvidenceLevel.E0)
    evidence_note: str = Field(default="")

    @field_validator("score")
    @classmethod
    def check_score_range(cls, v: Optional[int]) -> Optional[int]:
        if v is not None and not (0 <= v <= 4):
            raise ValueError("Indicator score must be between 0 and 4.")
        return v


class AssessmentInput(BaseModel):
    assessment_uuid: str = Field(default_factory=lambda: str(uuid4()))
    assessment_date: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d")
    )
    mode: str = Field(default="lite")  # "lite" or "full"
    context: FirmContext = Field(default_factory=FirmContext)
    toe: TOEAntecedents = Field(default_factory=TOEAntecedents)
    responses: Dict[str, IndicatorResponse] = Field(default_factory=dict)
    dimension_globals: Dict[str, float] = Field(default_factory=dict)
    pori_global: Optional[float] = Field(default=None, ge=1.0, le=7.0)
    completed_actions: Dict[str, bool] = Field(default_factory=dict)


class ScanResult(BaseModel):
    host: str
    port: int = 443
    scanned_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    reachable: bool = False
    tls_version: Optional[str] = None
    tls13_supported: bool = False
    hybrid_pqc_group: Optional[str] = None
    hybrid_pqc_supported: bool = False
    hybrid_probe_status: str = "not_run"
    cert_key_type: Optional[str] = None
    cert_key_bits: Optional[int] = None
    cert_issuer: Optional[str] = None
    cert_not_after: Optional[str] = None
    quantum_vulnerable_cert: bool = True
    error: Optional[str] = None


class EvidenceSummary(BaseModel):
    source_type: str  # "tls_scan", "cbom_cyclonedx", "csv_inventory"
    source_path: str
    upgraded_items: List[str] = Field(default_factory=list)
    metrics: Dict[str, object] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)


class DimensionScore(BaseModel):
    code: str
    name: str
    score: float
    status: str
    highest_evidence: str
    active_items: int
    strengths: List[str] = Field(default_factory=list)
    gaps: List[str] = Field(default_factory=list)


class PrioritisedAction(BaseModel):
    action_id: str
    title: str
    horizon: str  # "Immediate (0-90 days)", "Near-Term (3-6 months)", "Medium-Term (6-12 months)"
    priority_score: float
    rationale: str
    nsa_mapping: str
    completed: bool = False


class AssessmentResult(BaseModel):
    assessment_uuid: str
    assessment_date: str
    mode: str
    weight_version: str
    weight_status: str
    overall_score: float
    tier_name: str
    tier_constrained: bool = False
    tier_constraint_reason: Optional[str] = None
    verification_confidence: float
    informant_low_confidence: bool = False
    dimensions: List[DimensionScore]
    context: FirmContext
    toe: TOEAntecedents
    contextual_insights: List[str] = Field(default_factory=list)
    consistency_warnings: List[str] = Field(default_factory=list)
    evidence_warnings: List[str] = Field(default_factory=list)
    evidence_summaries: List[EvidenceSummary] = Field(default_factory=list)
    prioritised_actions: List[PrioritisedAction] = Field(default_factory=list)
    completed_actions: Dict[str, bool] = Field(default_factory=dict)


class ComparisonResult(BaseModel):
    t1_date: str
    t2_date: str
    t1_score: float
    t2_score: float
    delta_score: float
    t1_tier: str
    t2_tier: str
    dimension_deltas: Dict[str, float]
    t1_actions_count: int
    t2_actions_count: int
    net_new_actions: List[str]
    stalled_priority_actions: List[str]
