from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import ScanProfile, ScanStatus


class ScanCreateRequest(BaseModel):
    asset_id: str
    profile: ScanProfile = ScanProfile.PASSIVE
    confirm_authorization: bool = False


class ScanJobResponse(BaseModel):
    id: str
    org_id: str
    asset_id: str
    profile: ScanProfile
    status: ScanStatus
    scope_snapshot: dict
    stats: dict
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class WorkerFindingInput(BaseModel):
    title: str
    location: str
    scanner_name: str
    scanner_version: str = "1.0.0"
    severity: str
    confidence: str
    exploitability: float = 5.0
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe_id: str | None = None
    owasp_category: str | None = None
    evidence: dict = Field(default_factory=dict)
    explanation: str = ""
    reproduction_safe: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)


class WorkerResultsPayload(BaseModel):
    worker_id: str
    status: ScanStatus = ScanStatus.COMPLETED
    error_message: str | None = None
    findings: list[WorkerFindingInput] = Field(default_factory=list)


class ScheduleCreateRequest(BaseModel):
    asset_id: str
    profile: ScanProfile = ScanProfile.STANDARD
    cron_expr: str = Field(min_length=5, max_length=64)


class ScheduleResponse(BaseModel):
    id: str
    org_id: str
    asset_id: str
    profile: ScanProfile
    cron_expr: str
    enabled: bool
    last_run_at: datetime | None
    created_at: datetime
