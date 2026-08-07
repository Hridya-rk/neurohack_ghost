"""SENTRA Detection Engine. Exposes DetectionEngine class."""
import time
from collections import defaultdict, deque
from typing import List, Dict, Any, Optional

from engine.baseline import BaselineTracker
from engine.detectors.bola import BolaDetector
from engine.detectors.bfla import BflaDetector
from engine.detectors.exposure import ExposureDetector
from engine.detectors.mass_assignment import MassAssignmentDetector
from engine.detectors.credential_abuse import CredentialAbuseDetector
from engine.sequence import SequenceDetector
from engine.anomaly import IsolationForestScorer
from engine.graph import AccessGraph
from engine.risk import RiskEngine
from engine.incidents import IncidentManager
from engine.llm_hunter import LlmHunter
from engine.features import extract_features

class DetectionEngine:
    def __init__(self, config: Optional[dict] = None) -> None:
        self.config = config or {}
        
        # Instantiate detectors and utility modules
        self.baselines = BaselineTracker(alpha=0.05)
        self.bola_detector = BolaDetector()
        self.bfla_detector = BflaDetector()
        self.exposure_detector = ExposureDetector(alpha=0.05)
        self.mass_assignment_detector = MassAssignmentDetector()
        self.credential_abuse_detector = CredentialAbuseDetector()
        self.sequence_detector = SequenceDetector()
        self.anomaly_scorer = IsolationForestScorer(
            n_estimators=self.config.get("anomaly_estimators", 10),
            contamination=self.config.get("anomaly_contamination", 0.02)
        )
        self.graph = AccessGraph()
        self.risk_engine = RiskEngine(config=self.config)
        self.incident_manager = IncidentManager()
        self.llm_hunter = LlmHunter()

        # In-memory session and profiling maps
        self.sub_requests = defaultdict(lambda: deque(maxlen=100))
        self.sub_routes = defaultdict(lambda: deque(maxlen=100))
        self.sub_resources = defaultdict(lambda: deque(maxlen=100))
        self.sub_last_ts: Dict[str, float] = {}
        self.role_endpoints = defaultdict(set)
        self.sub_endpoints = defaultdict(set)
        self.token_ips = defaultdict(lambda: deque(maxlen=100))
        self.ip_tokens = defaultdict(lambda: deque(maxlen=100))
        self.session_last_ua: Dict[str, str] = {}
        self.sub_status_history = defaultdict(lambda: deque(maxlen=20))

        # Circular buffer for hunt query logs
        self.events_buffer: deque = deque(maxlen=1000)

        # Performance monitoring metrics
        self.total_requests = 0
        self.decisions_count: Dict[str, int] = defaultdict(int)
        self.labels_count: Dict[str, int] = defaultdict(int)
        self.total_latency_ns = 0
        self.latency_history: deque = deque(maxlen=1000)
        self.start_time = time.time()

    def warmup(self, events: List[dict]) -> dict:
        """Train baselines/models from benign ApiEvents. Returns training stats."""
        # Warmup receives a list of benign ApiEvents. Sort them chronologically.
        events_sorted = sorted(events, key=lambda e: e.get("ts", 0.0))
        
        X_train = []
        for ev in events_sorted:
            # 1. Extract features based on state *before* this event
            fv = extract_features(ev, self)
            X_train.append(fv)
            
            # 2. Update engine state (since these are benign, we mock a safe ALLOW verdict)
            mock_verdict = {"risk_score": 0.0, "decision": "ALLOW", "labels": []}
            self._internal_observe(ev, mock_verdict, learn_baselines=True)

        # Fit Isolation Forest anomaly model
        fit_stats = self.anomaly_scorer.fit(X_train)
        
        return {
            "status": "warmup_completed",
            "events_processed": len(events_sorted),
            "anomaly_model": fit_stats,
            "unique_users": len(self.sub_last_ts),
            "unique_endpoints": len(self.role_endpoints)
        }

    def score(self, event: dict) -> dict:
        """PRE-FLIGHT. Takes ApiEvent (upstream == {}), returns Verdict."""
        # Pure CPU, no IO, no locks held > 1ms. Fail open on errors.
        start_ns = time.perf_counter_ns()
        try:
            # 1. Extract features (incorporates sequence, BOLA, and BFLA scores)
            fv = extract_features(event, self)
            
            # 2. Get individual detector values for risk engine fusion
            sub = event.get("identity", {}).get("sub")
            client_ip = event.get("client_ip", "unknown")
            sub_key = sub if sub else f"ip:{client_ip}"
            
            forbidden_ratio = 0.0
            status_hist = self.sub_status_history[sub_key]
            if status_hist:
                forbidden_ratio = sum(1 for s in status_hist if s in (403, 404)) / len(status_hist)

            bola_res = self.bola_detector.score(event, forbidden_ratio)
            bfla_res = self.bfla_detector.score(event)
            seq_res = self.sequence_detector.score(event)
            anomaly_score = self.anomaly_scorer.score(fv)
            exposure_res = self.exposure_detector.score(event)
            mass_assignment_res = self.mass_assignment_detector.score(event)
            credential_abuse_res = self.credential_abuse_detector.score(event)

            # Inter-arrival rate baseline z-score
            route_template = event.get("route_template", "")
            ts = event.get("ts", 0.0)
            last_ts = self.sub_last_ts.get(sub_key)
            time_since_last_req = ts - last_ts if last_ts else 3600.0
            rate_z = self.baselines.z_score("inter_arrival_time", "sub_route", f"{sub_key}:{route_template}", time_since_last_req)
            rate_score = min(max(abs(rate_z) - 2.0, 0.0) * 0.25, 0.95) if rate_z != 0.0 else 0.0

            scores = {
                "bola": bola_res,
                "bfla": bfla_res,
                "sequence": seq_res,
                "anomaly": {"score": anomaly_score, "detail": f"Isolation forest statistical anomaly: {anomaly_score:.2f}"},
                "rate": {"score": rate_score, "detail": f"Inter-arrival rate deviation (z-score: {rate_z:.2f})"},
                "exposure": exposure_res,
                "mass_assignment": mass_assignment_res,
                "credential_abuse": credential_abuse_res,
            }

            # 3. Aggregation and Fusion
            verdict = self.risk_engine.score(event, scores)

        except Exception as e:
            # Robust fail-open mechanism
            verdict = {
                "event_id": event.get("event_id"),
                "risk_score": 0.0,
                "decision": "ALLOW",
                "labels": [],
                "reasons": [{"detector": "system", "score": 0.0, "weight": 0.0, "contribution": 0.0, "detail": f"System error: {str(e)}"}],
                "owasp": [],
                "mitre": [],
                "explanation": "Engine error occurred. Allowed request.",
                "trust_tier": "NORMAL",
                "inference_ms": 0.0,
                "policy_matched": "POLICY_FAIL_OPEN"
            }

        duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        verdict["inference_ms"] = duration_ms
        
        # Track statistics
        self.total_requests += 1
        self.decisions_count[verdict["decision"]] += 1
        for l in verdict.get("labels", []):
            self.labels_count[l] += 1
        self.latency_history.append(duration_ms)
        self.total_latency_ns += (time.perf_counter_ns() - start_ns)

        return verdict

    def observe(self, event: dict, verdict: dict) -> Optional[dict]:
        """POST-FLIGHT. Called in a background task after the upstream responds."""
        try:
            return self._internal_observe(event, verdict, learn_baselines=True)
        except Exception:
            # Never raise on background logging tasks
            return None

    def _internal_observe(self, event: dict, verdict: dict, learn_baselines: bool) -> Optional[dict]:
        """Updates internal behavioral profiles and correlates incident logs."""
        sub = event.get("identity", {}).get("sub")
        client_ip = event.get("client_ip", "unknown")
        token_id = event.get("identity", {}).get("token_id")
        session_id = event.get("session_id")
        route_template = event.get("route_template", "")
        ts = event.get("ts", 0.0)

        sub_key = sub if sub else f"ip:{client_ip}"

        # 1. Update sliding request deques
        self.sub_requests[sub_key].append(ts)
        if route_template:
            self.sub_routes[sub_key].append((ts, route_template))
            self.sub_endpoints[sub_key].add(route_template)
            for role in event.get("identity", {}).get("roles", []):
                self.role_endpoints[role].add(route_template)

        for r_id in event.get("resource_ids", []):
            if r_id:
                self.sub_resources[sub_key].append((ts, r_id))

        # 2. Update tokens and client IPs
        if token_id:
            self.token_ips[token_id].append((ts, client_ip))
        if client_ip:
            self.ip_tokens[client_ip].append((ts, token_id or "none"))

        # 3. User agent validation
        if session_id and event.get("user_agent"):
            self.session_last_ua[session_id] = event.get("user_agent")

        # 4. Extract upstream response statistics
        upstream = event.get("upstream", {})
        status = upstream.get("status")
        if status is not None:
            self.sub_status_history[sub_key].append(status)

        # Track login outcomes by IP for the credential-abuse detector
        if route_template == "/api/v1/auth/login" and status is not None:
            self.credential_abuse_detector.observe_attempt(
                client_ip, ts, success=(200 <= status < 300)
            )

        # 5. Inform detectors of observed request results
        is_allowed = verdict.get("decision") in ("ALLOW", "MONITOR")
        
        # Record request resource accesses (for consecutive runs)
        self.bola_detector.observe_request(sub_key, event.get("resource_ids", []))
        
        if is_allowed:
            # Seed BOLA only with verified successful mappings
            if status is not None and 200 <= status < 300:
                roles = event.get("identity", {}).get("roles", [])
                # A resource's recorded tenant should reflect who it belongs to, not
                # whoever happens to be accessing it. A support/admin agent legitimately
                # servicing another tenant's resource must not overwrite that resource's
                # tenant with their own -- doing so manufactures a false "tenant mismatch"
                # against the real owner the next time they access their own resource.
                is_self_service_role = not roles or all(r.lower() == "customer" for r in roles)
                observed_tenant = event.get("identity", {}).get("tenant") if is_self_service_role else None
                self.bola_detector.observe_success(
                    sub, event.get("resource_ids", []), observed_tenant
                )
            # Seed BFLA with valid mappings
            for role in event.get("identity", {}).get("roles", []):
                if route_template and event.get("method"):
                    self.bfla_detector.learn(role, route_template, event.get("method"))

        # Record route execution sequence
        self.sequence_detector.observe(event, is_allowed)

        # Update excessive data exposure baseline
        if status is not None and 200 <= status < 300:
            self.exposure_detector.update(
                route_template,
                upstream.get("resp_size", 0),
                upstream.get("resp_record_count", 0)
            )

        # 6. Keep baselines updated
        if learn_baselines:
            last_ts = self.sub_last_ts.get(sub_key)
            if last_ts:
                time_since_last_req = ts - last_ts
                self.baselines.update("inter_arrival_time", "sub_route", f"{sub_key}:{route_template}", time_since_last_req)
            self.baselines.update("body_size", "route", route_template, float(event.get("body_size", 0)))

        # Update user timestamp marker
        self.sub_last_ts[sub_key] = ts

        # 7. Update structural access graph representation
        self.graph.observe(event, verdict)

        # Cache event into circular buffer
        event_entry = dict(event)
        event_entry["verdict"] = verdict
        self.events_buffer.append(event_entry)

        # 8. Update or correlate incident logs
        incident = self.incident_manager.correlate(event, verdict)
        return incident

    def get_percentile(self, p: float) -> float:
        if not self.latency_history:
            return 0.0
        sorted_lat = sorted(list(self.latency_history))
        idx = int(len(sorted_lat) * p)
        idx = min(max(idx, 0), len(sorted_lat) - 1)
        return sorted_lat[idx]

    def snapshot(self) -> dict:
        """{"graph": {"nodes":[...], "links":[...]}, "profiles": {...}, "stats": {...}}"""
        p50 = self.get_percentile(0.50)
        p95 = self.get_percentile(0.95)
        p99 = self.get_percentile(0.99)
        
        uptime_s = time.time() - self.start_time
        avg_latency = (self.total_latency_ns / 1_000_000.0) / max(self.total_requests, 1)
        
        # Calculate RPS
        rps = self.total_requests / max(uptime_s, 1.0)

        snapshot_data = {
            "graph": self.graph.snapshot(max_nodes=200),
            "profiles": {
                "users": len(self.sub_last_ts),
                "tokens": len(self.token_ips),
                "ips": len(self.ip_tokens),
                "endpoints": len(self.role_endpoints),
                "active_sessions": len(self.session_last_ua)
            },
            "stats": {
                "rps": float(rps),
                "total_requests": int(self.total_requests),
                "blocked": int(self.decisions_count["BLOCK"]),
                "challenged": int(self.decisions_count["CHALLENGE"]),
                "throttled": int(self.decisions_count["THROTTLE"]),
                "incidents_open": int(sum(1 for inc in self.incident_manager.get_incidents_list() if inc["status"] == "OPEN")),
                "p50_ms": float(p50 or avg_latency),
                "p95_ms": float(p95),
                "p99_ms": float(p99),
                "decisions": dict(self.decisions_count),
                "labels": dict(self.labels_count)
            }
        }
        return snapshot_data

    def incidents(self) -> List[dict]:
        """Return all correlated incidents."""
        return self.incident_manager.get_incidents_list()
