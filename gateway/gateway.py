import time
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Zero-Trust API Security Gateway")

# Enable CORS so our Dashboard can talk to the Gateway easily
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 1. GRAPH OWNERSHIP BASELINE (Who owns which Object ID)
USER_OWNERSHIP_GRAPH = {
    "user_101": {"order_1001", "order_1002"},
    "user_102": {"order_2001", "order_2002"},
    "admin_999": {"order_1001", "order_1002", "order_2001", "order_2002"}
}

# 2. ROLE PERMISSIONS BASELINE (Who can call which Endpoint)
ROLE_PERMISSIONS = {
    "user": ["/api/orders"],
    "admin": ["/api/orders", "/api/admin/config", "/api/admin/users"]
}

# 3. THREAT MEMORY LOGS (Stores real-time traffic for the UI Dashboard)
THREAT_LOGS = []

def analyze_security(user_id: str, role: str, path: str, object_id: str = None):
    risk_score = 5
    explanations = []
    attack_type = "Normal Traffic"

    # RULE 1: BFLA Check (Function Authorization)
    allowed_paths = ROLE_PERMISSIONS.get(role, [])
    if not any(path.startswith(allowed) for allowed in allowed_paths):
        risk_score += 85
        explanations.append(f"Role '{role}' attempted unauthorized privilege escalation to '{path}'")
        attack_type = "OWASP API5: BFLA (Privilege Escalation)"

    # RULE 2: BOLA Check (Object Authorization)
    if object_id and user_id in USER_OWNERSHIP_GRAPH:
        if object_id not in USER_OWNERSHIP_GRAPH[user_id] and role != "admin":
            risk_score += 90
            explanations.append(f"Graph Anomaly: '{user_id}' has no ownership edge to Object '{object_id}'")
            attack_type = "OWASP API1: BOLA (ID Enumeration)"

    is_allowed = risk_score < 70
    explanation_str = " | ".join(explanations) if explanations else "Behavioral baseline and ownership graph verified."
    return is_allowed, min(risk_score, 100), explanation_str, attack_type

@app.middleware("http")
async def zero_trust_middleware(request: Request, call_next):
    start_time = time.time()
    path = request.url.path
    
    # Ignore system routes
    if path in ["/", "/docs", "/openapi.json", "/api/threat-metrics"]:
        return await call_next(request)

    # Read incoming identity headers
    user_id = request.headers.get("X-User-ID", "user_101")
    role = request.headers.get("X-Role", "user")
    
    # Extract Object ID if present in the URL (e.g. /api/orders/order_2001)
    target_object_id = None
    parts = path.strip("/").split("/")
    if len(parts) >= 3 and parts[0] == "api" and parts[1] == "orders":
        target_object_id = parts[2]

    # Evaluate Request
    is_allowed, risk_score, explanation, attack_type = analyze_security(
        user_id, role, path, target_object_id
    )
    
    latency_ms = round((time.time() - start_time) * 1000, 2)

    # Save to Threat Logs for dashboard
    THREAT_LOGS.append({
        "timestamp": time.strftime("%H:%M:%S"),
        "user_id": user_id,
        "path": path,
        "risk_score": risk_score,
        "allowed": is_allowed,
        "explanation": explanation,
        "attack_type": attack_type,
        "latency_ms": latency_ms
    })

    # BLOCK High-Risk Requests immediately
    if not is_allowed:
        return JSONResponse(
            status_code=403,
            content={
                "status": "BLOCKED_BY_ZERO_TRUST_GATEWAY",
                "risk_score": risk_score,
                "attack_type": attack_type,
                "explainability": explanation,
                "latency_ms": latency_ms
            }
        )

    # Allow normal requests
    return await call_next(request)

# ------------ DUMMY ENDPOINTS ------------ #

@app.get("/api/orders/{order_id}")
async def get_order(order_id: str):
    return {"status": "200 OK", "data": f"Secret data for {order_id}"}

@app.delete("/api/admin/users/{user_id}")
async def delete_user(user_id: str):
    return {"status": "200 OK", "message": f"User {user_id} deleted."}

@app.get("/api/threat-metrics")
async def get_metrics():
    """Endpoint that our Streamlit Dashboard calls to fetch live logs."""
    return {"logs": THREAT_LOGS[-50:]}