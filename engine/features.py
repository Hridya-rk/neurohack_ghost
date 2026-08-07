"""Feature Extraction Engine."""
import math
import datetime
import re
from typing import List, Any
from contracts.schemas import SENSITIVITY

def extract_features(event: dict, engine: Any) -> List[float]:
    """Turn an ApiEvent into a 30-dimensional float feature vector.
    
    Dimensions:
    0: hour_of_day_sin
    1: hour_of_day_cos
    2: day_of_week_sin
    3: day_of_week_cos
    4: time_since_last_req
    5: req_rate_10s
    6: req_rate_60s
    7: req_rate_300s
    8: distinct_routes_60s
    9: distinct_resources_60s
    10: max_consecutive_ids_run
    11: is_new_endpoint_role
    12: is_new_endpoint_subject
    13: endpoint_sensitivity
    14: method_get
    15: method_post
    16: method_put
    17: method_delete
    18: method_patch
    19: body_size_zscore
    20: error_ratio_20
    21: forbidden_ratio_20
    22: distinct_ips_300s
    23: distinct_tokens_300s
    24: ua_changed
    25: sequence_surprisal
    26: bola_violation
    27: bfla_violation
    28: token_invalid
    29: unauthenticated
    """
    ts = event.get("ts", 0.0)
    identity = event.get("identity", {})
    sub = identity.get("sub")
    token_id = identity.get("token_id")
    client_ip = event.get("client_ip", "unknown")
    session_id = event.get("session_id")
    route_template = event.get("route_template", "")
    method = event.get("method", "").upper()
    body_size = event.get("body_size", 0)
    resource_ids = event.get("resource_ids", [])
    
    # Resolve subject key for user state lookup
    sub_key = sub if sub else f"ip:{client_ip}"

    # --- 1. Time-based features ---
    dt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    hour = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
    hour_sin = math.sin(2 * math.pi * hour / 24.0)
    hour_cos = math.cos(2 * math.pi * hour / 24.0)
    
    day_of_week = dt.weekday() + hour / 24.0
    day_sin = math.sin(2 * math.pi * day_of_week / 7.0)
    day_cos = math.cos(2 * math.pi * day_of_week / 7.0)

    # --- 2. Rate and latency baseline features ---
    last_ts = engine.sub_last_ts.get(sub_key)
    time_since_last_req = ts - last_ts if last_ts else 3600.0
    
    # Request rates from sliding deques
    ts_deque = engine.sub_requests[sub_key]
    req_rate_10s = sum(1 for t in ts_deque if ts - t <= 10.0)
    req_rate_60s = sum(1 for t in ts_deque if ts - t <= 60.0)
    req_rate_300s = sum(1 for t in ts_deque if ts - t <= 300.0)

    # --- 3. Distinct counts (routes and resources) ---
    routes_deque = engine.sub_routes[sub_key]
    distinct_routes_60s = len(set(r for t, r in routes_deque if ts - t <= 60.0))
    
    resources_deque = engine.sub_resources[sub_key]
    distinct_resources_60s = len(set(r for t, r in resources_deque if ts - t <= 60.0))

    # --- 4. Max consecutive integer run (including current request) ---
    history = list(engine.bola_detector.sub_resource_history.get(sub_key, []))
    for r_id in resource_ids:
        if r_id:
            history.append(r_id)
            
    ints = []
    for r_id in history:
        matches = re.findall(r'\d+', r_id)
        for m in matches:
            ints.append(int(m))
            
    if ints:
        unique_ints = sorted(list(set(ints)))
        max_run = 1
        current_run = 1
        for i in range(1, len(unique_ints)):
            if unique_ints[i] == unique_ints[i - 1] + 1:
                current_run += 1
            else:
                max_run = max(max_run, current_run)
                current_run = 1
        max_run = max(max_run, current_run)
        max_consecutive_ids_run = float(max_run)
    else:
        max_consecutive_ids_run = 0.0

    # --- 5. New Endpoint Flags ---
    roles = identity.get("roles", [])
    if not roles:
        roles = ["unauthenticated"]

    is_new_endpoint_role = 1.0
    for r in roles:
        if route_template in engine.role_endpoints[r]:
            is_new_endpoint_role = 0.0
            break
            
    is_new_endpoint_subject = 0.0 if route_template in engine.sub_endpoints[sub_key] else 1.0

    # --- 6. Sensitivity and Method ---
    endpoint_sensitivity = SENSITIVITY.get(route_template, 1) / 5.0
    
    method_get = 1.0 if method == "GET" else 0.0
    method_post = 1.0 if method == "POST" else 0.0
    method_put = 1.0 if method == "PUT" else 0.0
    method_delete = 1.0 if method == "DELETE" else 0.0
    method_patch = 1.0 if method == "PATCH" else 0.0

    # --- 7. Baseline and Status history z-scores ---
    body_size_zscore = engine.baselines.z_score("body_size", "route", route_template, float(body_size))
    
    # Error ratios (last 20)
    status_hist = engine.sub_status_history[sub_key]
    error_ratio_20 = sum(1 for s in status_hist if s >= 400) / len(status_hist) if status_hist else 0.0
    forbidden_ratio_20 = sum(1 for s in status_hist if s in (403, 404)) / len(status_hist) if status_hist else 0.0

    # --- 8. Distinct IPs & Tokens ---
    distinct_ips_300s = 0.0
    if token_id:
        ip_deque = engine.token_ips[token_id]
        distinct_ips_300s = float(len(set(ip for t, ip in ip_deque if ts - t <= 300.0)))
        
    distinct_tokens_300s = float(len(set(tok for t, tok in engine.ip_tokens[client_ip] if ts - t <= 300.0)))

    # --- 9. User Agent Changes ---
    ua_changed = 0.0
    if session_id:
        last_ua = engine.session_last_ua.get(session_id)
        current_ua = event.get("user_agent")
        if last_ua and current_ua and last_ua != current_ua:
            ua_changed = 1.0

    # --- 10. Deep Detectors Integration ---
    sequence_surprisal = engine.sequence_detector.score(event)["score"]
    
    # Pass forbidden ratio to BOLA for probing escalation
    bola_violation = engine.bola_detector.score(event, forbidden_ratio_20)["score"]
    
    bfla_violation = engine.bfla_detector.score(event)["score"]

    # --- 11. Auth and Token Validation Overrides ---
    token_valid = identity.get("token_valid", True)
    token_error = identity.get("token_error")
    token_invalid = 1.0 if (not token_valid) or (token_error is not None) else 0.0
    
    unauthenticated = 1.0 if (not sub) or (identity.get("auth_method") == "none") else 0.0

    # Compile the 30-dimensional float vector
    features = [
        float(hour_sin),
        float(hour_cos),
        float(day_sin),
        float(day_cos),
        float(time_since_last_req),
        float(req_rate_10s),
        float(req_rate_60s),
        float(req_rate_300s),
        float(distinct_routes_60s),
        float(distinct_resources_60s),
        float(max_consecutive_ids_run),
        float(is_new_endpoint_role),
        float(is_new_endpoint_subject),
        float(endpoint_sensitivity),
        float(method_get),
        float(method_post),
        float(method_put),
        float(method_delete),
        float(method_patch),
        float(body_size_zscore),
        float(error_ratio_20),
        float(forbidden_ratio_20),
        float(distinct_ips_300s),
        float(distinct_tokens_300s),
        float(ua_changed),
        float(sequence_surprisal),
        float(bola_violation),
        float(bfla_violation),
        float(token_invalid),
        float(unauthenticated)
    ]
    
    return features
