import os
import json
import uuid
import random
from pathlib import Path
from collections import defaultdict
import datetime

def generate_all():
    rng = random.Random(42)
    
    def get_uuid():
        return uuid.UUID(bytes=rng.randbytes(16)).hex

    ROOT_DIR = Path(__file__).parent.parent
    FIXTURES_DIR = ROOT_DIR / "fixtures"
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    
    # Base Data
    base_time = 1704067200.0  # Jan 1, 2024 00:00 UTC
    users = []
    
    for i in range(1, 61):
        uid = f"user_{i:03d}"
        role = "customer"
        if i > 45 and i <= 55: role = "support"
        if i > 55: role = "admin"
        tenant = "tenant_a" if i % 2 == 0 else "tenant_b"
        users.append({"id": uid, "role": role, "tenant": tenant})
        
    accounts = []
    account_owners = {}
    for i in range(1000, 1200):
        acc = str(i)
        accounts.append(acc)
        # assign to a user
        u = rng.choice([u for u in users if u["role"] == "customer"])
        account_owners[acc] = u["id"]
        
    def user_accounts(uid):
        return [a for a, u in account_owners.items() if u == uid]

    user_ips = {u["id"]: f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}" for u in users}
    user_uas = {
        "customer": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/110.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15"],
        "support": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/110.0"],
        "admin": ["Mozilla/5.0 (X11; Linux x86_64) Firefox/110.0"],
        "mobile": ["SENTRA-Mobile/1.0.0 (iOS)"],
        "batch": ["python-requests/2.28.1"]
    }
    
    # Event builder
    def build_event(ts, u, method, path, route, params, q, res_ids, label=None, ip=None, ua=None, auth="jwt", valid=True, t_err=None, upstream_status=200):
        ev_id = get_uuid()
        sess_id = get_uuid() if valid else None
        
        identity = {
            "sub": u["id"] if u else None,
            "roles": [u["role"]] if u else [],
            "scopes": ["read", "write"] if u and u["role"] == "admin" else ["read"],
            "tenant": u["tenant"] if u else None,
            "token_id": get_uuid() if valid else None,
            "token_valid": valid,
            "token_error": t_err,
            "auth_method": auth
        }
        if auth == "none":
            identity["sub"] = None
            identity["token_id"] = None
            # token_valid keeps whatever `valid` the caller passed -- a benign
            # anonymous hit on a public route (e.g. login) is not the same as a
            # failed/forged auth attempt (e.g. credential stuffing), and only the
            # latter should read as token_valid=False.
        
        up_size = rng.randint(100, 5000)
        req_body = 0
        req_keys = []
        if method in ("POST", "PATCH"):
            req_body = rng.randint(50, 1000)
            req_keys = ["data", "type"]
            
        return {
            "event_id": ev_id,
            "ts": ts,
            "method": method,
            "path": path,
            "route_template": route,
            "path_params": params,
            "query": q,
            "resource_ids": res_ids,
            "client_ip": ip or (user_ips[u["id"]] if u else "1.2.3.4"),
            "user_agent": ua or (rng.choice(user_uas[u["role"]]) if u else "Unknown"),
            "session_id": sess_id,
            "body_size": req_body,
            "body_keys": req_keys,
            "identity": identity,
            "upstream": {
                "status": upstream_status,
                "latency_ms": round(rng.uniform(2, 30), 2),
                "resp_size": up_size,
                "resp_record_count": rng.randint(1, 10),
                "resp_field_count": rng.randint(5, 20)
            },
            "label": label
        }

    benign_events = []
    
    # 1. Benign Generation
    current_time = base_time
    # 30 retail
    retail = users[0:30]
    # 10 power
    power = users[30:40]
    # 5 mobile
    mobile = users[40:45]
    # 10 support
    support = users[45:55]
    # 5 admin
    admins = users[55:60]
    batch = admins[0:2]
    
    while len(benign_events) < 8500:
        # random persona
        p = rng.choice(["retail", "power", "support", "mobile", "batch"])
        u = None
        ts = current_time + rng.randint(0, 86400) # within 1 day
        
        if p == "retail":
            u = rng.choice(retail)
            sess_events = rng.randint(3, 8)
            ua = rng.choice(user_uas["customer"])
            accs = user_accounts(u["id"])
            if not accs: continue
            a = rng.choice(accs)
            
            # login -> list -> detail -> tx
            evs = []
            ts_sess = ts
            evs.append(build_event(ts_sess, u, "POST", "/api/v1/auth/login", "/api/v1/auth/login", {}, {}, [], auth="none", valid=True, ip=user_ips[u["id"]], ua=ua))
            ts_sess += rng.randint(1, 5)
            evs.append(build_event(ts_sess, u, "GET", "/api/v1/accounts", "/api/v1/accounts", {}, {}, [], ip=user_ips[u["id"]], ua=ua))
            ts_sess += rng.randint(1, 5)
            evs.append(build_event(ts_sess, u, "GET", f"/api/v1/accounts/{a}", "/api/v1/accounts/{{account_id}}", {"account_id": a}, {}, [a], ip=user_ips[u["id"]], ua=ua))
            ts_sess += rng.randint(2, 10)
            evs.append(build_event(ts_sess, u, "GET", f"/api/v1/accounts/{a}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": a}, {}, [a], ip=user_ips[u["id"]], ua=ua))
            
            for _ in range(sess_events - 4):
                ts_sess += rng.randint(2, 10)
                evs.append(build_event(ts_sess, u, "GET", f"/api/v1/users/{u['id']}/profile", "/api/v1/users/{{user_id}}/profile", {"user_id": u["id"]}, {}, [u["id"]], ip=user_ips[u["id"]], ua=ua))
            benign_events.extend(evs)
            
        elif p == "power":
            u = rng.choice(power)
            sess_events = rng.randint(20, 40)
            ua = rng.choice(user_uas["customer"])
            accs = user_accounts(u["id"])
            if not accs: continue
            ts_sess = ts
            evs = []
            evs.append(build_event(ts_sess, u, "POST", "/api/v1/auth/login", "/api/v1/auth/login", {}, {}, [], auth="none", valid=True, ip=user_ips[u["id"]], ua=ua))
            for _ in range(sess_events - 1):
                ts_sess += rng.randint(1, 3)
                a = rng.choice(accs)
                evs.append(build_event(ts_sess, u, "GET", f"/api/v1/accounts/{a}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": a}, {}, [a], ip=user_ips[u["id"]], ua=ua))
            benign_events.extend(evs)
            
        elif p == "support":
            u = rng.choice(support)
            sess_events = rng.randint(20, 40)
            ua = rng.choice(user_uas["support"])
            ts_sess = ts
            evs = []
            for _ in range(sess_events):
                ts_sess += rng.randint(5, 15)
                # handle different customer
                cust = rng.choice(retail)
                cust_accs = user_accounts(cust["id"])
                if not cust_accs: continue
                a = rng.choice(cust_accs)
                evs.append(build_event(ts_sess, u, "GET", f"/api/v1/users/{cust['id']}/profile", "/api/v1/users/{{user_id}}/profile", {"user_id": cust["id"]}, {}, [cust["id"]], ip=user_ips[u["id"]], ua=ua))
                ts_sess += rng.randint(1, 5)
                evs.append(build_event(ts_sess, u, "GET", f"/api/v1/accounts/{a}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": a}, {}, [a], ip=user_ips[u["id"]], ua=ua))
            benign_events.extend(evs)
            
        elif p == "mobile":
            u = rng.choice(mobile)
            ua = rng.choice(user_uas["mobile"])
            accs = user_accounts(u["id"])
            if not accs: continue
            a = rng.choice(accs)
            ts_sess = ts
            evs = []
            for _ in range(5):
                ts_sess += 30
                evs.append(build_event(ts_sess, u, "GET", f"/api/v1/accounts/{a}", "/api/v1/accounts/{{account_id}}", {"account_id": a}, {}, [a], ip=user_ips[u["id"]], ua=ua))
            benign_events.extend(evs)
            
        elif p == "batch":
            u = rng.choice(batch)
            ua = rng.choice(user_uas["batch"])
            ts_sess = ts
            evs = []
            evs.append(build_event(ts_sess, u, "GET", "/api/v1/accounts", "/api/v1/accounts", {}, {"limit": "100"}, [], ip=user_ips[u["id"]], ua=ua))
            ts_sess += 2
            evs.append(build_event(ts_sess, u, "GET", "/api/v1/admin/users", "/api/v1/admin/users", {}, {"limit": "100"}, [], ip=user_ips[u["id"]], ua=ua))
            benign_events.extend(evs)
            
    benign_events.sort(key=lambda x: x["ts"])
    
    # 2. Attack Generation
    attack_events = []
    
    # BOLA (~400)
    u_bola = users[10]
    ts_bola = base_time + 1000
    for acc in range(1000, 1400):
        a = str(acc)
        ts_bola += rng.randint(1, 5)
        attack_events.append(build_event(ts_bola, u_bola, "GET", f"/api/v1/accounts/{a}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": a}, {}, [a], label="BOLA", upstream_status=200))
        
    # BFLA (~100)
    u_bfla = users[15]
    ts_bfla = base_time + 5000
    for _ in range(100):
        ts_bfla += rng.randint(2, 10)
        attack_events.append(build_event(ts_bfla, u_bfla, "GET", "/api/v1/admin/users", "/api/v1/admin/users", {}, {}, [], label="BFLA", upstream_status=403))
        
    # TOKEN_ANOMALY (~150)
    ts_tok = base_time + 10000
    for _ in range(150):
        ts_tok += rng.randint(1, 5)
        u_tok = rng.choice(retail)
        a = rng.choice(accounts)
        attack_events.append(build_event(ts_tok, u_tok, "GET", f"/api/v1/accounts/{a}", "/api/v1/accounts/{{account_id}}", {"account_id": a}, {}, [a], label="TOKEN_ANOMALY", valid=False, t_err="expired", upstream_status=401))

    # CREDENTIAL_ABUSE (~200)
    ts_cred = base_time + 15000
    ip_cred = "192.168.1.100"
    for _ in range(200):
        ts_cred += 1
        attack_events.append(build_event(ts_cred, None, "POST", "/api/v1/auth/login", "/api/v1/auth/login", {}, {}, [], label="CREDENTIAL_ABUSE", auth="none", valid=False, ip=ip_cred, ua="python-requests", upstream_status=401))

    # RATE_ABUSE (~100)
    u_rate = users[20]
    ts_rate = base_time + 20000
    a_rate = str(rng.choice(accounts))
    for _ in range(100):
        ts_rate += 0.1
        attack_events.append(build_event(ts_rate, u_rate, "GET", f"/api/v1/accounts/{a_rate}", "/api/v1/accounts/{{account_id}}", {"account_id": a_rate}, {}, [a_rate], label="RATE_ABUSE", upstream_status=429))

    # EXCESSIVE_DATA_EXPOSURE (~150)
    u_exc = users[25]
    ts_exc = base_time + 25000
    for _ in range(150):
        ts_exc += 5
        ev = build_event(ts_exc, u_exc, "GET", "/api/v1/accounts", "/api/v1/accounts", {}, {"limit": "10000", "fields": "*"}, [], label="EXCESSIVE_DATA_EXPOSURE")
        ev["upstream"]["resp_record_count"] = 5000
        ev["upstream"]["resp_size"] = 5000000
        attack_events.append(ev)

    # SCRAPING (~150)
    u_scrap = users[28]
    ts_scrap = base_time + 30000
    for acc in accounts[:150]:
        ts_scrap += rng.randint(2, 5)
        attack_events.append(build_event(ts_scrap, u_scrap, "GET", f"/api/v1/accounts/{acc}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": acc}, {}, [acc], label="SCRAPING", ua="curl/7.68.0"))

    # ENUMERATION (~100)
    u_enum = users[29]
    ts_enum = base_time + 35000
    for uid_num in range(1, 101):
        ts_enum += rng.randint(1, 3)
        tgt = f"user_{uid_num:03d}"
        attack_events.append(build_event(ts_enum, u_enum, "GET", f"/api/v1/users/{tgt}/profile", "/api/v1/users/{{user_id}}/profile", {"user_id": tgt}, {}, [tgt], label="ENUMERATION", upstream_status=404 if uid_num > 60 else 200))

    # MASS_ASSIGNMENT (~50)
    u_mass = users[30]
    ts_mass = base_time + 40000
    for _ in range(50):
        ts_mass += 10
        ev = build_event(ts_mass, u_mass, "PATCH", f"/api/v1/users/{u_mass['id']}/profile", "/api/v1/users/{{user_id}}/profile", {"user_id": u_mass["id"]}, {}, [u_mass["id"]], label="MASS_ASSIGNMENT")
        ev["body_keys"].extend(["role", "balance", "admin"])
        attack_events.append(ev)

    # SEQUENCE_ANOMALY (~100)
    u_seq = users[35]
    ts_seq = base_time + 45000
    a_seq = str(rng.choice(accounts))
    for _ in range(100):
        ts_seq += 5
        attack_events.append(build_event(ts_seq, u_seq, "GET", f"/api/v1/accounts/{a_seq}/transactions", "/api/v1/accounts/{{account_id}}/transactions", {"account_id": a_seq}, {}, [a_seq], label="SEQUENCE_ANOMALY", auth="none", valid=False, upstream_status=401))

    attack_events.sort(key=lambda x: x["ts"])
    
    # 3. Mixed Events
    mixed = benign_events + attack_events
    mixed.sort(key=lambda x: x["ts"])
    
    # 4. Save JSONLs
    def write_jsonl(path, events):
        with open(path, "w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
                
    write_jsonl(FIXTURES_DIR / "benign_events.jsonl", benign_events)
    write_jsonl(FIXTURES_DIR / "attack_events.jsonl", attack_events)
    write_jsonl(FIXTURES_DIR / "mixed_events.jsonl", mixed)
    
    # 5. Verdicts, Incidents, Graph, Stats, Labels
    # sample_verdicts.json
    verdicts = []
    labels = ["BOLA", "BFLA", "TOKEN_ANOMALY", "CREDENTIAL_ABUSE", "RATE_ABUSE", "EXCESSIVE_DATA_EXPOSURE", "SCRAPING", "ENUMERATION", "MASS_ASSIGNMENT", "SEQUENCE_ANOMALY", "UNAUTHENTICATED", "RECON"]
    for i in range(30):
        label = labels[i % len(labels)]
        verdicts.append({
            "event_id": get_uuid(),
            "risk_score": rng.uniform(0.1, 0.99),
            "decision": rng.choice(["ALLOW", "MONITOR", "THROTTLE", "CHALLENGE", "BLOCK"]),
            "labels": [label],
            "reasons": [{"detector": f"{label.lower()}_detector", "score": 0.9, "weight": 1.0, "contribution": 0.9, "detail": "Detected pattern"}],
            "owasp": ["API1"],
            "mitre": ["T1000"],
            "explanation": f"Pattern matched {label}",
            "trust_tier": "low",
            "inference_ms": 2.5,
            "policy_matched": "block_all_bola" if "BOLA" in label else None
        })
    with open(FIXTURES_DIR / "sample_verdicts.json", "w", encoding="utf-8") as f:
        json.dump(verdicts, f, indent=2)

    # incidents.json
    incidents = []
    severities = ["CRITICAL"]*3 + ["HIGH"]*4 + ["MEDIUM"]*3 + ["LOW"]*2
    for i, sev in enumerate(severities):
        incidents.append({
            "incident_id": get_uuid(),
            "first_seen": base_time,
            "last_seen": base_time + 3600,
            "actor": {"ip": "1.2.3.4", "user_id": "user_001"},
            "category": labels[i % len(labels)],
            "severity": sev,
            "risk_score": rng.uniform(0.5, 1.0),
            "event_count": 100,
            "event_ids": [get_uuid() for _ in range(5)],
            "owasp": ["API1"],
            "mitre": ["T1000"],
            "narrative": "Attack detected over 1 hour.",
            "evidence": [],
            "recommended_action": "Block user",
            "status": "OPEN"
        })
    with open(FIXTURES_DIR / "incidents.json", "w", encoding="utf-8") as f:
        json.dump(incidents, f, indent=2)
        
    # graph_snapshot.json
    graph = {"nodes": [], "links": []}
    for i in range(60):
        graph["nodes"].append({"id": f"user_{i}", "type": "user", "risk_score": rng.random()})
    for i in range(100):
        graph["nodes"].append({"id": f"res_{i}", "type": "resource", "risk_score": rng.random()})
        graph["links"].append({"source": f"user_{i%60}", "target": f"res_{i}", "type": "accessed"})
    with open(FIXTURES_DIR / "graph_snapshot.json", "w", encoding="utf-8") as f:
        json.dump(graph, f, indent=2)

    # stats.json
    stats = {
      "rps": 47.3,
      "total_requests": 9500,
      "blocked": 89,
      "challenged": 34,
      "throttled": 67,
      "incidents_open": 8,
      "p50_ms": 1.2,
      "p95_ms": 3.8,
      "p99_ms": 6.1,
      "decisions": {"ALLOW": 8847, "MONITOR": 312, "THROTTLE": 67, "CHALLENGE": 34, "BLOCK": 89},
      "labels": {"BOLA": 412, "BFLA": 88, "TOKEN_ANOMALY": 67}
    }
    with open(FIXTURES_DIR / "stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)
        
    # labels.csv
    with open(FIXTURES_DIR / "labels.csv", "w", encoding="utf-8") as f:
        f.write("event_id,label\n")
        for ev in mixed:
            lbl = ev["label"] or ""
            f.write(f"{ev['event_id']},{lbl}\n")

if __name__ == "__main__":
    generate_all()
    print("Fixtures generated successfully.")
