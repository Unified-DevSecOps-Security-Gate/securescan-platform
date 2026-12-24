import enum


class Role(str, enum.Enum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "security_analyst"
    DEVELOPER = "developer"
    VIEWER = "viewer"
    SERVICE_ACCOUNT = "service_account"


class AssetType(str, enum.Enum):
    WEBSITE = "website"
    API = "api"
    MOBILE = "mobile"
    DESKTOP = "desktop"
    REPO = "repo"
    CONTAINER = "container"
    IAC = "iac"


class VerificationStatus(str, enum.Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"
    REVOKED = "revoked"


class VerificationMethod(str, enum.Enum):
    DNS_TXT = "dns_txt"
    HTTP_FILE = "http_file"
    ACCOUNT_UPLOAD = "account_upload"


class ScanProfile(str, enum.Enum):
    PASSIVE = "passive"
    STANDARD = "standard"
    AUTHENTICATED = "authenticated"
    API = "api"
    MOBILE_STATIC = "mobile_static"
    DEEP = "deep"


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"


class Confidence(str, enum.Enum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    RETEST_REQUESTED = "retest_requested"
    CLOSED = "closed"


class SuppressionType(str, enum.Enum):
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class IntegrationType(str, enum.Enum):
    GITHUB = "github"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"
    JIRA = "jira"
    LINEAR = "linear"
    SLACK = "slack"
    TEAMS = "teams"
    EMAIL = "email"
    WEBHOOK = "webhook"
