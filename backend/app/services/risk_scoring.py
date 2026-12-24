import hashlib

from app.models.enums import Confidence, Severity

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 30.0,
    Severity.MEDIUM: 20.0,
    Severity.LOW: 10.0,
    Severity.INFO: 2.0,
}

CONFIDENCE_WEIGHTS = {
    Confidence.CONFIRMED: 15.0,
    Confidence.HIGH: 12.0,
    Confidence.MEDIUM: 8.0,
    Confidence.LOW: 4.0,
}

CRITICALITY_WEIGHTS = {
    "critical": 15.0,
    "high": 11.0,
    "medium": 7.0,
    "low": 3.0,
}

SENSITIVITY_WEIGHTS = {
    "restricted": 10.0,
    "confidential": 8.0,
    "internal": 4.0,
    "public": 1.0,
}


def compute_risk_score(
    *,
    severity: Severity,
    confidence: Confidence,
    exploitability: float = 5.0,
    internet_exposed: bool = True,
    asset_criticality: str = "medium",
    data_sensitivity: str = "internal",
) -> float:
    """
    Compute prioritized risk score (0-100):
    risk = severity + confidence + exploitability + internet_exposure + asset_criticality + sensitive_data_impact
    """
    score = (
        SEVERITY_WEIGHTS.get(severity, 10.0)
        + CONFIDENCE_WEIGHTS.get(confidence, 8.0)
        + min(max(exploitability, 0.0), 10.0)
        + (10.0 if internet_exposed else 2.0)
        + CRITICALITY_WEIGHTS.get(asset_criticality, 7.0)
        + SENSITIVITY_WEIGHTS.get(data_sensitivity, 4.0)
    )
    return round(min(score, 100.0), 2)


def compute_finding_fingerprint(
    asset_id: str, scanner_name: str, title: str, location: str
) -> str:
    raw = (
        f"{asset_id}|{scanner_name}|{title.strip().lower()}|{location.strip().lower()}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
