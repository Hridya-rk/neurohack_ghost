"""
SENTRA Zero-Trust API Security Gateway (Single-File Consolidated Build)
Includes: Schemas, Route Normalization, Auth (alg=none protection),
YAML/Adaptive Policy Engine, Ring-Buffer Latency Tracker, and FastAPI Proxy.
"""

from __future__ import annotations

import asyncio
import collections
import json
import os
import re
import time
import uuid
from typing import Any, Literal, TypedDict

import httpx
import jwt
import yaml
from fastapi import (
    BackgroundTasks,
    FastAPI,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# =====================================================================
# SECTION 1: FROZEN CONTRACTS & SCHEMAS (from contracts/schemas.py)
# =====================================================================

Decision = Literal["ALLOW", "MONITOR", "THROTTLE", "CHALLENGE", "BLOCK"]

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


class Identity(TypedDict, total=False):
    sub: str | None
    roles: list[str]
    scopes: list[str]
    tenant: str | None
    token_id: str | None
    token_valid: bool
    token_error: str | None
    auth_method: str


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
    upstream: dict[str, Any]
    label: str | None


class Verdict(TypedDict, total=False):
    event_id: str
    risk_score: float
    decision: Decision
    labels: list[str]
    reasons: list[dict[str, Any]]
    owasp: list[str]
    mitre: list[str]
    explanation: str
    trust_tier: str
    inference_ms: float
    policy_matched: str | None


# =====================================================================
# SECTION 2: FALLBACK STUB ENGINE
# =====================================================================


class DetectionEngine:
    """Fallback engine if Role B's engine module is not imported."""

    def __init__(self, config: dict | None = None) -> None:
        pass

    def warmup(self, events: list[dict]) -> dict:
        return {"trained": 0}

    def score(self, e: dict) -> dict:
        return {
            "event_id": e.get("event_id", ""),
            "risk_score": 0.0,
            "decision": "ALLOW",
            "labels": [],
            "reasons": [],
            "owasp": [],
            "mitre": [],
            "explanation": "stub baseline verification",
            "trust_tier": "NORMAL",
            "inference_ms": 0.0,
            "policy_matched": None,
        }

    def observe(self, e: dict, v: dict) -> dict | None:
        return None

    def snapshot(self) -> dict:
        return {"graph": {"nodes": [], "links": []}, "profiles": {}, "stats": {}}

    def incidents(self) -> list[dict]:
        return []


# Try importing real engine from team folder if available
try:
    from engine import DetectionEngine  # type: ignore
except ImportError:
    pass

# =====================================================================
# SECTION 3: NORMALIZATION & EVENT BUILDING
# =====================================================================

ID_PATTERN = re.compile(
    r"^[0-9]{1,12}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)

ROUTE_TEMPLATES = [
    (
        re.compile(r"^/api/v1/accounts/([^/]+)/transactions$"),
        "/api/v1/accounts/{account_id}/transactions",
        ["account_id"],
    ),
    (
        re.compile(r"^/api/v1/accounts/([^/]+)$"),
        "/api/v1/accounts/{account_id}",
        ["account_id"],
    ),
    (
        re.compile(r"^/api/v1/users/([^/]+)/profile$"),
        "/api/v1/users/{user_id}/profile",
        ["user_id"],
    ),
    (
        re.compile(r"^/api/v1/cards/([^/]+)$"),
        "/api/v1/cards/{card_id}",
        ["card_id"],
    ),
    (
        re.compile(r"^/api/v1/payments/([^/]+)$"),
        "/api/v1/payments/{payment_id}",
        ["payment_id"],
    ),
    (
        re.compile(r"^/api/v1/admin/users/([^/]+)/role$"),
        "/api/v1/admin/users/{user_id}/role",
        ["user_id"],
    ),
    (re.compile(r"^/api/v1/admin/.*$"), "/api/v1/admin/{rest:path}", []),
]


def match_route_template(path: str) -> tuple[str, dict[str, str]]:
    for pattern, template, param_names in ROUTE_TEMPLATES:
        match = pattern.match(path)
        if match:
            params = {
                name: match.group(i + 1)
                for i, name in enumerate(param_names)
            }
            return template, params
    return path, {}


async def build_api_event(request: Request) -> ApiEvent:
    path = request.url.path
    route_template, path_params = match_route_template(path)

    query_params = dict(request.query_params)
    resource_ids: list[str] = []
    # Path-param values are resource identifiers by construction (captured from a
    # recognized route-template ID slot) regardless of whether they look numeric/UUID --
    # e.g. "user_001" in /api/v1/users/{user_id}/profile. The numeric/UUID sanity filter
    # only makes sense for query params, which can be arbitrary strings.
    resource_ids.extend(str(v) for v in path_params.values())
    for val in query_params.values():
        if ID_PATTERN.match(str(val)):
            resource_ids.append(str(val))

    body_keys: list[str] = []
    body_size = int(request.headers.get("content-length", 0))
    if (
        0 < body_size <= 1_000_000
        and "application/json" in request.headers.get("content-type", "")
    ):
        try:
            body_json = await request.json()
            if isinstance(body_json, dict):
                body_keys = list(body_json.keys())
        except Exception:
            pass

    return ApiEvent(
        event_id=uuid.uuid4().hex,
        ts=time.time(),
        method=request.method,
        path=path,
        route_template=route_template,
        path_params=path_params,
        query=query_params,
        resource_ids=resource_ids,
        client_ip=request.client.host if request.client else "127.0.0.1",
        user_agent=request.headers.get("user-agent", ""),
        session_id=request.headers.get("x-session-id"),
        body_size=body_size,
        body_keys=body_keys,
        identity={},
        upstream={},
        label=None,
    )


# =====================================================================
# SECTION 4: AUTHENTICATION & JWT VALIDATION
# =====================================================================

# Falls back to the demo default so nothing breaks if unset -- set SENTRA_JWT_SECRET
# (matching mock_api's own SENTRA_JWT_SECRET) for a real deployment.
JWT_SECRET = os.environ.get("SENTRA_JWT_SECRET", "sentra-demo-secret-key-2024")


def extract_identity(auth_header: str | None) -> Identity:
    if not auth_header or not auth_header.startswith("Bearer "):
        # No token was presented at all -- this is not the same as a token that
        # was presented and rejected. token_valid=True here (nothing to invalidate)
        # so engine/risk.py's POLICY_UNAUTHENTICATED override (which already exempts
        # public routes like /api/v1/auth/login) is what decides this case, instead
        # of the POLICY_INVALID_TOKEN override meant for forged/tampered tokens.
        return Identity(
            sub=None,
            roles=[],
            scopes=[],
            tenant=None,
            token_id=None,
            token_valid=True,
            token_error=None,
            auth_method="none",
        )

    token = auth_header.split(" ")[1]

    try:
        # Check unverified header explicitly for alg=none / algorithm confusion
        header = jwt.get_unverified_header(token)
        alg = str(header.get("alg", "")).lower()
        if alg == "none" or alg != "hs256":
            return Identity(
                sub=None,
                roles=[],
                scopes=[],
                tenant=None,
                token_id=None,
                token_valid=False,
                token_error="alg_none",
                auth_method="jwt",
            )

        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return Identity(
            sub=payload.get("sub"),
            roles=payload.get("roles", ["customer"]),
            scopes=payload.get("scopes", []),
            tenant=payload.get("tenant"),
            token_id=payload.get("jti"),
            token_valid=True,
            token_error=None,
            auth_method="jwt",
        )
    except jwt.ExpiredSignatureError:
        return Identity(
            sub=None,
            roles=[],
            scopes=[],
            tenant=None,
            token_id=None,
            token_valid=False,
            token_error="expired",
            auth_method="jwt",
        )
    except Exception:
        return Identity(
            sub=None,
            roles=[],
            scopes=[],
            tenant=None,
            token_id=None,
            token_valid=False,
            token_error="bad_signature",
            auth_method="jwt",
        )


# =====================================================================
# SECTION 5: POLICY ENGINE
# =====================================================================

DEFAULT_POLICIES = [
    {
        "id": "hard-invalid-token",
        "when": {"token_error": ["bad_signature", "alg_none", "expired"]},
        "action": "BLOCK",
        "message": "Access denied: malformed or tampered authentication token",
    },
    {
        "id": "block-critical-bola",
        "when": {"min_risk": 0.85, "labels": ["BOLA", "BFLA"]},
        "action": "BLOCK",
        "message": "Access denied: object authorization anomaly detected",
    },
    {
        "id": "stepup-sensitive",
        "when": {"min_risk": 0.70, "min_sensitivity": 4},
        "action": "CHALLENGE",
        "message": "Step-up authentication required for sensitive endpoint",
    },
    {
        "id": "throttle-abuse",
        "when": {"min_risk": 0.55, "labels": ["RATE_ABUSE", "SCRAPING"]},
        "action": "THROTTLE",
        "rate": "10/min",
    },
]


class PolicyEngine:

    def __init__(self, yaml_path: str = "policies.yaml") -> None:
        self.yaml_path = yaml_path
        self.rules: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> int:
        if os.path.exists(self.yaml_path):
            try:
                with open(self.yaml_path, "r", encoding="utf-8") as f:
                    self.rules = yaml.safe_load(f) or DEFAULT_POLICIES
            except Exception:
                self.rules = DEFAULT_POLICIES
        else:
            self.rules = DEFAULT_POLICIES
        return len(self.rules)

    def decide(
        self,
        event: dict[str, Any],
        engine_result: dict[str, Any],
        trust_tier: str = "NORMAL",
    ) -> Verdict:
        risk = float(engine_result.get("risk_score", 0.0))
        labels = engine_result.get("labels", [])
        token_error = event.get("identity", {}).get("token_error")
        sensitivity = SENSITIVITY.get(event.get("route_template", ""), 1)

        tier_multiplier = {
            "TRUSTED": 1.15,
            "NORMAL": 1.0,
            "SUSPECT": 0.85,
            "UNTRUSTED": 0.70,
        }.get(trust_tier, 1.0)
        effective_risk = min(1.0, risk / tier_multiplier)

        for rule in self.rules:
            when = rule.get("when", {})
            match = True

            if (
                "token_error" in when
                and token_error not in when["token_error"]
            ):
                match = False
            if "min_risk" in when and effective_risk < float(
                when["min_risk"]
            ):
                match = False
            if "labels" in when and not any(
                lbl in labels for lbl in when["labels"]
            ):
                match = False
            if "min_sensitivity" in when and sensitivity < int(
                when["min_sensitivity"]
            ):
                match = False

            if match:
                return Verdict(
                    event_id=event.get("event_id", ""),
                    risk_score=risk,
                    decision=rule["action"],
                    labels=labels,
                    reasons=engine_result.get("reasons", []),
                    owasp=engine_result.get("owasp", []),
                    mitre=engine_result.get("mitre", []),
                    explanation=rule.get(
                        "message", engine_result.get("explanation", "")
                    ),
                    trust_tier=trust_tier,
                    inference_ms=engine_result.get("inference_ms", 0.0),
                    policy_matched=rule.get("id"),
                )

        for threshold, decision in RISK_BANDS:
            if effective_risk >= threshold:
                return Verdict(
                    event_id=event.get("event_id", ""),
                    risk_score=risk,
                    decision=decision,
                    labels=labels,
                    reasons=engine_result.get("reasons", []),
                    owasp=engine_result.get("owasp", []),
                    mitre=engine_result.get("mitre", []),
                    explanation=engine_result.get(
                        "explanation", f"Default band decision: {decision}"
                    ),
                    trust_tier=trust_tier,
                    inference_ms=engine_result.get("inference_ms", 0.0),
                    policy_matched="default_risk_band",
                )

        return Verdict(
            event_id=event.get("event_id", ""),
            risk_score=risk,
            decision="ALLOW",
        )


# =====================================================================
# SECTION 6: INLINE PIPELINE & LATENCY TRACKER
# =====================================================================

LATENCY_BUFFER: collections.deque[float] = collections.deque(maxlen=10000)
EVENT_BUFFER: collections.deque[dict[str, Any]] = collections.deque(
    maxlen=5000
)
QUARANTINED_TOKENS: set[str] = set()
TRUST_TIERS: dict[str, str] = {}


def get_latency_stats() -> dict[str, float]:
    if not LATENCY_BUFFER:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    sorted_lat = sorted(LATENCY_BUFFER)
    n = len(sorted_lat)
    return {
        "p50_ms": round(sorted_lat[int(n * 0.50)], 2),
        "p95_ms": round(sorted_lat[int(n * 0.95)], 2),
        "p99_ms": round(sorted_lat[int(n * 0.99)], 2),
    }


def execute_hot_path(
    event: ApiEvent, engine: Any, policy: Any
) -> tuple[Verdict, float]:
    start_ns = time.perf_counter_ns()

    sub = event.get("identity", {}).get("sub")
    token_id = event.get("identity", {}).get("token_id")
    trust_tier = TRUST_TIERS.get(sub, "NORMAL") if sub else "NORMAL"

    try:
        engine_result = engine.score(event)
    except Exception:
        engine_result = {
            "risk_score": 0.0,
            "explanation": "Engine fallback: fail-open",
        }

    verdict = policy.decide(event, engine_result, trust_tier=trust_tier)

    # A quarantined token is always blocked (fail closed on a confirmed threat),
    # but we keep the engine's real score/reasons instead of a synthetic 1.0 --
    # otherwise every event after the first quarantine hit looks identical and
    # the incident evidence/dashboard trajectory goes flat.
    if token_id and token_id in QUARANTINED_TOKENS:
        verdict["decision"] = "BLOCK"
        verdict["policy_matched"] = "quarantine_override"
        verdict["trust_tier"] = "UNTRUSTED"

    duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    LATENCY_BUFFER.append(duration_ms)
    verdict["inference_ms"] = round(duration_ms, 3)

    # Store verdict directly on the event (matching ApiEvent.verdict in the contract)
    # rather than nesting {"event":..., "verdict":...} -- the dashboard reads
    # event.verdict as a flat field. `event` is stored by reference so the upstream
    # proxy path can fill in real status/latency after the fact and have it reflected
    # here too.
    event["verdict"] = verdict
    EVENT_BUFFER.append(event)
    return verdict, duration_ms


# =====================================================================
# SECTION 7: FASTAPI APP & /_sentra/* COMMAND API
# =====================================================================

app = FastAPI(title="SENTRA Zero-Trust API Security Gateway")

# Defaults to wide-open so local dev / the dashboard on any port keeps working out of
# the box. For a real deployment, set SENTRA_ALLOWED_ORIGINS to a comma-separated list
# (e.g. "https://your-dashboard.vercel.app") to lock this down.
_allowed_origins_env = os.environ.get("SENTRA_ALLOWED_ORIGINS", "*")
ALLOWED_ORIGINS = ["*"] if _allowed_origins_env == "*" else _allowed_origins_env.split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=ALLOWED_ORIGINS != ["*"],  # browsers reject credentials+wildcard together
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# The protected API this gateway sits in front of. Local dev runs mock_api on :9000;
# in a deployment serve.py starts it on a loopback port and sets this to match.
UPSTREAM_URL = os.environ.get("SENTRA_UPSTREAM_URL", "http://localhost:9000")
http_client: httpx.AsyncClient | None = None
engine = DetectionEngine()
policy = PolicyEngine()
active_websockets: list[WebSocket] = []
START_TIME = time.time()


@app.on_event("startup")
async def startup():
    global http_client
    http_client = httpx.AsyncClient(
        base_url=UPSTREAM_URL,
        timeout=10.0,
        limits=httpx.Limits(max_keepalive_connections=100),
    )

    fixtures_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "fixtures", "benign_events.jsonl")
    warmup_events: list[dict[str, Any]] = []
    if os.path.exists(fixtures_path):
        with open(fixtures_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    warmup_events.append(json.loads(line))

    t0 = time.perf_counter()
    warmup_stats = engine.warmup(warmup_events)
    warmup_duration_s = time.perf_counter() - t0
    print(
        f"[SENTRA] warmup complete: {warmup_stats.get('events_processed', 0)} events "
        f"in {warmup_duration_s:.2f}s ({warmup_stats})"
    )

    seeded = await bootstrap_live_ownership(engine)
    print(f"[SENTRA] live ownership bootstrap: seeded {seeded} real account/profile owner(s) from {UPSTREAM_URL}")


async def bootstrap_live_ownership(engine: DetectionEngine) -> int:
    """fixtures/benign_events.jsonl's account ownership is a separate synthetic
    dataset with no relationship to whatever account IDs THIS mock_api boot actually
    assigned -- warmup alone can train BOLA to believe account 1002 belongs to a
    fictional user, then block the real owner's first genuine self-access. And that
    block is self-perpetuating: ownership is only learned from allowed successes, so
    a wrongly-blocked real owner can never teach the detector the truth on their own.
    This asks the real running upstream who actually owns what, once, at startup, and
    seeds/overwrites BOLA's ownership + tenant records with that ground truth -- so it
    always reflects reality regardless of what the fixture data happened to say.
    """
    seeded = 0
    try:
        async with httpx.AsyncClient(base_url=UPSTREAM_URL, timeout=10.0) as client:
            login = await client.post(
                "/api/v1/auth/login", json={"username": "user_001", "password": "password"}
            )
            login.raise_for_status()
            headers = {"Authorization": f"Bearer {login.json()['token']}"}

            resp = await client.get(
                "/api/v1/accounts", params={"limit": 1000}, headers=headers
            )
            resp.raise_for_status()
            for acct in resp.json().get("data", []):
                uid = acct.get("user_id")
                aid = acct.get("id")
                tenant = acct.get("tenant")
                if not uid or not aid:
                    continue
                engine.bola_detector.owner_of[aid].add(uid)
                engine.bola_detector.owned_by[uid].add(aid)
                if tenant:
                    engine.bola_detector.resource_tenant[aid] = tenant
                    # Every customer legitimately owns their own profile too.
                    engine.bola_detector.owner_of[uid].add(uid)
                    engine.bola_detector.owned_by[uid].add(uid)
                    engine.bola_detector.resource_tenant[uid] = tenant
                seeded += 1
    except Exception as e:
        print(f"[SENTRA] live ownership bootstrap failed (is the upstream API up? {e})")
    return seeded


@app.on_event("shutdown")
async def shutdown():
    if http_client:
        await http_client.aclose()


@app.get("/_sentra/health")
async def sentra_health():
    return {"status": "ok", "uptime_s": time.time() - START_TIME, "engine_ready": True}


def compute_stats() -> dict[str, Any]:
    lat = get_latency_stats()
    total = len(EVENT_BUFFER)
    blocked = sum(
        1 for e in EVENT_BUFFER if e["verdict"]["decision"] == "BLOCK"
    )
    challenged = sum(
        1
        for e in EVENT_BUFFER
        if e["verdict"]["decision"] == "CHALLENGE"
    )
    throttled = sum(
        1 for e in EVENT_BUFFER if e["verdict"]["decision"] == "THROTTLE"
    )
    engine_stats = engine.snapshot().get("stats", {})
    return {
        "rps": engine_stats.get("rps", 0.0),
        "total_requests": total,
        "blocked": blocked,
        "challenged": challenged,
        "throttled": throttled,
        "incidents_open": len(engine.incidents()),
        **lat,
        "decisions": {
            "ALLOW": total - (blocked + challenged + throttled),
            "BLOCK": blocked,
            "CHALLENGE": challenged,
            "THROTTLE": throttled,
        },
        "labels": engine_stats.get("labels", {}),
    }


@app.get("/_sentra/stats")
async def sentra_stats():
    return compute_stats()


@app.get("/_sentra/events")
async def sentra_events(limit: int = 200):
    events = list(EVENT_BUFFER)[-limit:]
    events.reverse()
    return {"events": events}


@app.get("/_sentra/incidents")
async def sentra_incidents():
    return {"incidents": engine.incidents()}


@app.get("/_sentra/incidents/{incident_id}")
async def sentra_incident_detail(incident_id: str):
    for inc in engine.incidents():
        if inc.get("incident_id") == incident_id:
            event_ids = set(inc.get("event_ids", []))
            inc_events = [e for e in EVENT_BUFFER if e["event_id"] in event_ids]
            return {"incident": inc, "events": inc_events}
    return JSONResponse(status_code=404, content={"error": "Incident not found"})


@app.get("/_sentra/graph")
async def sentra_graph():
    return engine.snapshot().get("graph", {"nodes": [], "links": []})


@app.get("/_sentra/report/executive")
async def sentra_executive_report():
    """Computed from whatever real traffic this session actually has -- never a
    fixed narrative with numbers that can't match /_sentra/stats."""
    events = list(EVENT_BUFFER)
    stats = compute_stats()
    incidents = engine.incidents()
    open_incidents = [i for i in incidents if i.get("status") == "OPEN"]
    critical = [i for i in incidents if i.get("severity") in ("CRITICAL", "HIGH")]
    unique_actors = len({
        e.get("identity", {}).get("sub") for e in events if e.get("identity", {}).get("sub")
    })
    total = stats["total_requests"]
    block_rate = (stats["blocked"] / total * 100) if total else 0.0

    if total:
        summary = (
            f"This session processed {total} API requests from {unique_actors} distinct identities. "
            f"{stats['blocked']} requests ({block_rate:.1f}%) were blocked, {stats['challenged']} were "
            f"step-up challenged, and {len(open_incidents)} incident(s) are currently open"
            + (f", {len(critical)} of them HIGH/CRITICAL severity." if critical else ".")
            + f" Median decision latency was {stats['p50_ms']:.2f}ms."
        )
    else:
        summary = "No traffic has been recorded in this session yet."

    top_threats = sorted(stats["labels"].items(), key=lambda kv: -kv[1])[:5]

    return {
        "generated_at": time.time(),
        "summary": summary,
        "top_threats": [
            {
                "label": label,
                "count": count,
                "severity": "HIGH" if total and count > total * 0.3 else "MEDIUM" if total and count > total * 0.1 else "LOW",
            }
            for label, count in top_threats
        ],
        "metrics": {
            "total_requests": total,
            "blocked": stats["blocked"],
            "challenged": stats["challenged"],
            "throttled": stats["throttled"],
            "p50_ms": stats["p50_ms"],
            "p95_ms": stats["p95_ms"],
            "p99_ms": stats["p99_ms"],
            "incidents_open": len(open_incidents),
            "distinct_identities_seen": unique_actors,
            # Requires ground-truth labels this live session doesn't carry -- that
            # figure only comes from the offline benchmark suite.
            "measured_fpr_from_benchmark": "0.25% (docs/BENCHMARK_REPORT.md, N=8,550 benign)",
        },
        "recommendations": (
            [f"Review the {len(open_incidents)} open incident(s) in the Incidents tab for evidence and recommended action per incident."]
            + ([f"{len(critical)} incident(s) are HIGH/CRITICAL severity -- prioritize those first."] if critical else ["No CRITICAL-severity incidents in this session."])
            + ["See docs/THREAT_MODEL.md for what this build does not yet cover."]
        ) if open_incidents else [
            "No open incidents in this session.",
            "See docs/THREAT_MODEL.md for current detection coverage and known gaps.",
        ],
    }


@app.post("/_sentra/hunt")
async def sentra_hunt(payload: dict):
    """Real filtering over real events -- mirrors the same heuristic the dashboard's
    mock/replay modes use, so live mode doesn't behave differently. No LLM call, no
    fixed canned answer regardless of query."""
    query = payload.get("query", "")
    q = query.lower()
    events = list(EVENT_BUFFER)

    known_labels = ["bola", "bfla", "enumeration", "scraping", "rate_abuse", "token_anomaly",
                     "credential_abuse", "mass_assignment", "sequence_anomaly"]
    target_label = next((l for l in known_labels if l.replace("_", " ") in q or l in q), None)
    methods = ["get", "post", "put", "delete", "patch"]
    target_method = next(
        (m for m in methods if f"method {m}" in q or f"{m} requests" in q or q.startswith(m)), None
    )
    high_risk_only = any(w in q for w in ("threat", "attack", "anomaly", "suspicious", "block"))
    ip_match = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", q)
    target_ip = ip_match.group(0) if ip_match else None
    user_match = re.search(r"\bu_\d+\b|\buser_\d+\b", q)
    target_user = user_match.group(0) if user_match else None

    reasons = []
    if target_label:
        reasons.append(f"tagged as {target_label.upper()}")
    if target_method:
        reasons.append(f"HTTP method {target_method.upper()}")
    if high_risk_only:
        reasons.append("risk score >= 0.50")
    if target_ip:
        reasons.append(f"origin IP {target_ip}")
    if target_user:
        reasons.append(f"user ID {target_user}")

    matched = []
    for e in events:
        v = e.get("verdict", {})
        if target_label and target_label.upper() not in v.get("labels", []):
            continue
        if target_method and e.get("method", "").lower() != target_method:
            continue
        if high_risk_only and v.get("risk_score", 0.0) < 0.5:
            continue
        if target_ip and e.get("client_ip") != target_ip:
            continue
        if target_user and (e.get("identity", {}).get("sub") or "").lower() != target_user.lower():
            continue
        matched.append(e)

    criteria = ", ".join(reasons) if reasons else "no recognized security terms in the query"
    if reasons:
        answer = f"Searched {len(events)} event(s) for: {criteria}. Found {len(matched)} match(es)."
    else:
        answer = (
            f"I couldn't find security-relevant terms in that query. Try something like "
            f"\"show me BOLA attacks\" or \"requests from user_005\". Showing 0 of {len(events)} events."
        )
    return {"answer": answer, "events": matched[:10]}


@app.get("/_sentra/policies")
async def get_policies():
    return {"policies": policy.rules, "yaml": yaml.dump(policy.rules)}


@app.put("/_sentra/policies")
async def update_policies(payload: dict):
    with open("policies.yaml", "w", encoding="utf-8") as f:
        f.write(payload.get("yaml", ""))
    count = policy.reload()
    return {"ok": True, "reloaded": count}


async def broadcast_ws(frame: dict[str, Any]) -> None:
    """Push a frame to every connected dashboard. Never called on the request
    hot path -- always scheduled as a background task."""
    dead: list[WebSocket] = []
    for ws in active_websockets:
        try:
            await ws.send_json(frame)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in active_websockets:
            active_websockets.remove(ws)


LOGS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
AUDIT_LOG_PATH = os.path.join(LOGS_DIR, "audit.jsonl")
_audit_lock = asyncio.Lock()


async def write_audit_log(event: dict, verdict: dict) -> None:
    """Durable, append-only audit trail -- the in-memory EVENT_BUFFER is capped at
    5000 entries and lost on every restart. This survives both. Never called on the
    request hot path; only from the same background task that already handles
    observe()/broadcast, so it adds zero latency to the decision the client is
    waiting on."""
    record = {
        "ts": event.get("ts"),
        "event_id": event.get("event_id"),
        "method": event.get("method"),
        "path": event.get("path"),
        "route_template": event.get("route_template"),
        "sub": event.get("identity", {}).get("sub"),
        "client_ip": event.get("client_ip"),
        "decision": verdict.get("decision"),
        "risk_score": verdict.get("risk_score"),
        "labels": verdict.get("labels"),
        "policy_matched": verdict.get("policy_matched"),
    }
    try:
        os.makedirs(LOGS_DIR, exist_ok=True)
        async with _audit_lock:
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
    except Exception:
        pass  # audit logging must never take down request processing


async def observe_and_broadcast(event: dict, verdict: dict) -> None:
    """Background task: update engine state, write the audit record, then stream
    the result to any connected dashboards over the live WebSocket."""
    incident = None
    try:
        incident = engine.observe(event, verdict)
    except Exception:
        incident = None
    await write_audit_log(event, verdict)
    if active_websockets:
        await broadcast_ws({"type": "event", "payload": event})
        await broadcast_ws({"type": "stats", "payload": compute_stats()})
        if incident:
            await broadcast_ws({"type": "incident", "payload": incident})


FIXTURES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "fixtures")


async def run_replay(fixtures_path: str, speed: float) -> None:
    with open(fixtures_path, "r", encoding="utf-8") as f:
        raw_events = [json.loads(line) for line in f if line.strip()]
    raw_events.sort(key=lambda e: e.get("ts", 0.0))

    prev_ts = None
    for raw_event in raw_events:
        if prev_ts is not None:
            gap = max(raw_event.get("ts", 0.0) - prev_ts, 0.0) / max(speed, 0.1)
            await asyncio.sleep(min(gap, 2.0))
        prev_ts = raw_event.get("ts", 0.0)

        event = dict(raw_event)
        event["event_id"] = uuid.uuid4().hex
        event["ts"] = time.time()

        try:
            t0 = time.perf_counter_ns()
            verdict = engine.score(event)
            duration_ms = (time.perf_counter_ns() - t0) / 1_000_000
        except Exception:
            continue
        # The proxy hot path records its own timing into LATENCY_BUFFER; replay has to
        # do the same, or a deployment whose only traffic is replayed reports 0.0ms
        # across every latency percentile -- which reads as broken, not fast.
        LATENCY_BUFFER.append(duration_ms)
        verdict["inference_ms"] = round(duration_ms, 3)
        event["verdict"] = verdict
        EVENT_BUFFER.append(event)
        await observe_and_broadcast(event, verdict)


@app.post("/_sentra/replay")
async def trigger_replay(payload: dict, background_tasks: BackgroundTasks):
    fixture = payload.get("fixture", "attack_events.jsonl")
    speed = float(payload.get("speed", 10))
    fixture_path = os.path.join(FIXTURES_DIR, fixture)
    if not os.path.exists(fixture_path):
        return JSONResponse(status_code=404, content={"error": f"Fixture {fixture} not found"})
    background_tasks.add_task(run_replay, fixture_path, speed)
    return {"ok": True, "fixture": fixture, "speed": speed}


# A deployed gateway has no simulator aimed at it, so a dashboard that connects would
# sit at zero events forever. When SENTRA_AUTOREPLAY names a fixture, the first viewer
# to connect kicks off a replay of it -- still real scoring by the real engine, just fed
# from a recorded attack session instead of live simulator traffic. Off unless set, so
# local runs behave exactly as before.
AUTOREPLAY_FIXTURE = os.environ.get("SENTRA_AUTOREPLAY", "")
AUTOREPLAY_SPEED = float(os.environ.get("SENTRA_AUTOREPLAY_SPEED", "10"))
_autoreplay_task: asyncio.Task | None = None


async def maybe_start_autoreplay() -> None:
    global _autoreplay_task
    if not AUTOREPLAY_FIXTURE:
        return
    # One replay at a time -- later viewers join the session already in progress
    # rather than each starting their own competing stream.
    if _autoreplay_task is not None and not _autoreplay_task.done():
        return
    fixture_path = os.path.join(FIXTURES_DIR, AUTOREPLAY_FIXTURE)
    if not os.path.exists(fixture_path):
        print(f"[SENTRA] autoreplay fixture not found, skipping: {fixture_path}")
        return
    print(f"[SENTRA] viewer connected -- starting autoreplay of {AUTOREPLAY_FIXTURE}")
    _autoreplay_task = asyncio.create_task(_autoreplay_loop(fixture_path))


async def _autoreplay_loop(fixture_path: str) -> None:
    """A fixture is finite, so a single pass ends and the dashboard goes silent --
    which to someone who has been watching for a while looks like the backend died.
    Keep looping while anyone is connected, and stop once the last viewer leaves so an
    idle deployment isn't burning CPU scoring events nobody is looking at. The next
    viewer to connect starts it again."""
    while True:
        await run_replay(fixture_path, AUTOREPLAY_SPEED)
        if not active_websockets:
            print("[SENTRA] autoreplay finished, no viewers left -- stopping")
            return
        print("[SENTRA] autoreplay finished, viewers still connected -- looping")
        await asyncio.sleep(2)


@app.websocket("/_sentra/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_websockets.append(websocket)
    await maybe_start_autoreplay()
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_websockets.remove(websocket)


# ==================== CATCH-ALL UPSTREAM PROXY ==================== #


@app.api_route(
    "/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"]
)
async def catch_all_proxy(
    path: str, request: Request, background_tasks: BackgroundTasks
):
    # /_sentra/* is the gateway's own control-plane namespace -- an unmatched
    # path here (e.g. a not-yet-implemented endpoint) is a 404, not upstream API
    # traffic. It must never be scored/proxied as if it were a real request.
    if path.startswith("_sentra/") or path == "_sentra":
        return JSONResponse(status_code=404, content={"error": "Not found"})

    event = await build_api_event(request)
    event["identity"] = extract_identity(
        request.headers.get("authorization")
    )

    verdict, duration_ms = execute_hot_path(event, engine, policy)
    decision = verdict.get("decision", "ALLOW")

    if decision == "BLOCK":
        if (
            verdict.get("risk_score", 0) >= 0.90
            and event["identity"].get("token_id")
        ):
            QUARANTINED_TOKENS.add(event["identity"]["token_id"])
        background_tasks.add_task(observe_and_broadcast, event, verdict)
        return JSONResponse(
            status_code=403,
            content={
                "error": "Forbidden",
                "sentra_incident_id": verdict["event_id"],
                "reason": verdict["explanation"],
            },
            headers={"X-SENTRA-Latency-MS": str(duration_ms)},
        )

    if decision == "CHALLENGE":
        background_tasks.add_task(observe_and_broadcast, event, verdict)
        return JSONResponse(
            status_code=401,
            content={
                "error": "StepUp Required",
                "reason": verdict["explanation"],
            },
            headers={
                "WWW-Authenticate": f'SENTRA-StepUp realm="mfa", challenge_id="{verdict["event_id"]}"',
                "X-SENTRA-Latency-MS": str(duration_ms),
            },
        )

    if decision == "THROTTLE":
        background_tasks.add_task(observe_and_broadcast, event, verdict)
        return JSONResponse(
            status_code=429,
            content={
                "error": "Too Many Requests",
                "reason": verdict["explanation"],
            },
            headers={
                "Retry-After": "60",
                "X-SENTRA-Latency-MS": str(duration_ms),
            },
        )

    try:
        url = f"/{path}"
        req_headers = dict(request.headers)
        req_headers.pop("host", None)
        body = await request.body()

        assert http_client is not None
        proxy_res = await http_client.request(
            method=request.method,
            url=url,
            params=request.query_params,
            content=body,
            headers=req_headers,
        )

        # Mutate in place (not `event | {...}`) so the copy already sitting in
        # EVENT_BUFFER -- stored by reference -- picks up the real upstream result too.
        event["upstream"] = {
            "status": proxy_res.status_code,
            "resp_size": len(proxy_res.content),
            "latency_ms": duration_ms,
        }
        background_tasks.add_task(observe_and_broadcast, event, verdict)

        return Response(
            content=proxy_res.content,
            status_code=proxy_res.status_code,
            headers=dict(proxy_res.headers)
            | {"X-SENTRA-Latency-MS": str(duration_ms)},
        )
    except Exception as exc:
        return JSONResponse(
            status_code=502,
            content={"error": "Bad Gateway", "detail": str(exc)},
        )