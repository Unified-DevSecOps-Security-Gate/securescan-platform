from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import AssetType, VerificationMethod, VerificationStatus


class ScopeConfig(BaseModel):
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    excluded_paths: list[str] = Field(
        default_factory=lambda: ["/logout", "/admin/delete"]
    )
    max_requests: int = Field(default=200, ge=1, le=500)
    max_rps: int = Field(default=3, ge=1, le=10)
    scan_window_utc: str | None = None


class AssetCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    asset_type: AssetType
    target_uri: str = Field(min_length=3, max_length=512)
    criticality: str = Field(default="medium", pattern="^(critical|high|medium|low)$")
    internet_exposed: bool = True
    data_sensitivity: str = Field(
        default="internal", pattern="^(public|internal|confidential|restricted)$"
    )
    scope_config: ScopeConfig = Field(default_factory=ScopeConfig)


class AssetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    criticality: str | None = Field(
        default=None, pattern="^(critical|high|medium|low)$"
    )
    internet_exposed: bool | None = None
    data_sensitivity: str | None = Field(
        default=None, pattern="^(public|internal|confidential|restricted)$"
    )
    scope_config: ScopeConfig | None = None


class AssetResponse(BaseModel):
    id: str
    org_id: str
    name: str
    asset_type: AssetType
    target_uri: str
    criticality: str
    internet_exposed: bool
    data_sensitivity: str
    scope_config: dict
    verification_status: VerificationStatus
    verified_at: datetime | None
    authorization_confirmed_at: datetime | None
    created_at: datetime


class VerificationChallengeRequest(BaseModel):
    method: VerificationMethod


class VerificationChallengeResponse(BaseModel):
    verification_id: str
    asset_id: str
    method: VerificationMethod
    challenge_token: str
    expected_location: str
    instructions: str


class VerificationCheckResponse(BaseModel):
    asset_id: str
    verification_status: VerificationStatus
    method: VerificationMethod
    checked_at: datetime
    evidence: dict


class AuthorizeScanRequest(BaseModel):
    confirmed: bool = True
    authorization_note: str = Field(min_length=5, max_length=500)


class ScanCredentialCreateRequest(BaseModel):
    label: str = Field(min_length=2, max_length=100)
    auth_type: str = Field(pattern="^(bearer|api_key|basic|oauth_test|cookie)$")
    secret_value: str = Field(min_length=1, max_length=2048)
