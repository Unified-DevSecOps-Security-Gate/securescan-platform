from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import Confidence, FindingStatus, Severity, SuppressionType


class FindingResponse(BaseModel):
    id: str
    org_id: str
    asset_id: str
    title: str
    location: str
    scanner_name: str
    scanner_version: str
    severity: Severity
    confidence: Confidence
    risk_score: float
    cvss_score: float | None
    cwe_id: str | None
    owasp_category: str | None
    evidence_redacted: dict
    explanation: str
    reproduction_safe: str
    remediation: str
    references: list[str]
    status: FindingStatus
    assigned_to: str | None
    labels: list[str]
    due_date: datetime | None
    first_seen_at: datetime
    last_seen_at: datetime


class FindingUpdateRequest(BaseModel):
    status: FindingStatus | None = None
    assigned_to: str | None = None
    labels: list[str] | None = None
    due_date: datetime | None = None


class FindingSuppressRequest(BaseModel):
    suppression_type: SuppressionType
    reason: str = Field(min_length=10, max_length=1000)
    expires_at: datetime


class FindingCommentRequest(BaseModel):
    body: str = Field(min_length=1, max_length=2000)


class FindingCommentResponse(BaseModel):
    id: str
    finding_id: str
    author_id: str | None
    body: str
    created_at: datetime
