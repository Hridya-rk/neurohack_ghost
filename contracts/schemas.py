"""SENTRA frozen contracts. Do not modify without integrator sign-off."""
from __future__ import annotations
from typing import TypedDict, Literal, Any

Decision = Literal["ALLOW", "MONITOR", "THROTTLE", "CHALLENGE", "BLOCK"]

THREAT_LABELS = [
    "BOLA", "BFLA", "EXCESSIVE_DATA_EXPOSURE", "TOKEN_ANOMALY",
    "CREDENTIAL_ABUSE", "RATE_ABUSE", "SCRAPING", "ENUMERATION",
    "MASS_ASSIGNMENT", "SEQUENCE_ANOMALY", "UNAUTHENTICATED", "RECON",
]

OWASP = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}


class Identity(TypedDict, total=False):
    sub: str | None
    roles: list[str]
    scopes: list[str]
    tenant: str | None
    token_id: str | None
    token_valid: bool
    token_error: str | None
    auth_method: str


class Upstream(TypedDict, total=False):
    status: int
    latency_ms: float
    resp_size: int
    resp_record_count: int
    resp_field_count: int


class ApiEvent(TypedDict, total=False):
    event_id: str
    ts: float
    method: str
    path: str
    route_template: str
    path_params: dict[str, str]
    query: dict[str, str]
    resource_ids: list[str]
    client_ip: str
    user_agent: str
    session_id: str | None
    body_size: int
    body_keys: list[str]
    identity: Identity
    upstream: Upstream
    label: str | None


class Reason(TypedDict):
    detector: str
    score: float
    weight: float
    contribution: float
    detail: str


class Verdict(TypedDict, total=False):
    event_id: str
    risk_score: float
    decision: Decision
    labels: list[str]
    reasons: list[Reason]
    owasp: list[str]
    mitre: list[str]
    explanation: str
    trust_tier: str
    inference_ms: float
    policy_matched: str | None


class Incident(TypedDict, total=False):
    incident_id: str
    first_seen: float
    last_seen: float
    actor: dict[str, Any]
    category: str
    severity: str
    risk_score: float
    event_count: int
    event_ids: list[str]
    owasp: list[str]
    mitre: list[str]
    narrative: str
    evidence: list[Reason]
    recommended_action: str
    status: str


RISK_BANDS = [
    (0.85, "BLOCK"),
    (0.70, "CHALLENGE"),
    (0.55, "THROTTLE"),
    (0.30, "MONITOR"),
    (0.00, "ALLOW"),
]

SENSITIVITY = {
    "/api/v1/admin/{rest:path}": 5,
    "/api/v1/payments": 5,
    "/api/v1/accounts/{account_id}/transactions": 4,
    "/api/v1/cards/{card_id}": 4,
    "/api/v1/users/{user_id}/profile": 3,
    "/api/v1/accounts/{account_id}": 3,
    "/api/v1/accounts": 2,
    "/api/v1/auth/login": 2,
}
