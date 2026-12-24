from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.models.enums import Role


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)
    organization_name: str = Field(min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    mfa_code: str | None = Field(default=None, min_length=6, max_length=8)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    org_id: str | None = None
    role: Role | None = None
    mfa_required: bool = False


class MfaSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


class MfaVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class OrgCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class OrgResponse(BaseModel):
    id: str
    name: str
    slug: str
    plan: str
    retention_days: int
    require_mfa_for_privileged: bool
    allow_passive_unverified: bool
    created_at: datetime


class InviteMemberRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    role: Role


class UpdateMemberRoleRequest(BaseModel):
    role: Role


class MemberResponse(BaseModel):
    user_id: str
    email: EmailStr
    full_name: str
    role: Role
    mfa_enabled: bool
    created_at: datetime


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: list[str] = Field(
        default_factory=lambda: ["scans:read", "scans:write", "ci:evaluate"]
    )
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class ApiKeyCreateResponse(BaseModel):
    id: str
    name: str
    key_prefix: str
    raw_key: str
    scopes: list[str]
    expires_at: datetime | None


class SecuritySettingsUpdate(BaseModel):
    retention_days: int | None = Field(default=None, ge=30, le=3650)
    require_mfa_for_privileged: bool | None = None
    allow_passive_unverified: bool | None = None


class AuditLogResponse(BaseModel):
    id: str
    org_id: str | None
    actor_id: str | None
    actor_type: str
    action: str
    resource_type: str
    resource_id: str | None
    metadata_redacted: dict
    ip_address: str | None
    prev_hash: str
    record_hash: str
    created_at: datetime
