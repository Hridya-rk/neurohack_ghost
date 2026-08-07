"""Credential Abuse / Login Brute-Force Detector."""
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple


class CredentialAbuseDetector:
    def __init__(self, window_s: float = 45.0) -> None:
        self.window_s = window_s
        # client_ip -> deque of (ts, success)
        self.attempts: Dict[str, Deque[Tuple[float, bool]]] = defaultdict(lambda: deque(maxlen=200))

    def observe_attempt(self, client_ip: str, ts: float, success: bool) -> None:
        if not client_ip:
            return
        self.attempts[client_ip].append((ts, success))

    def score(self, event: dict) -> dict:
        """Only meaningful on the login route -- flags high-volume, high-failure-rate
        login activity from a single IP (credential stuffing / brute force, OWASP API2).
        """
        route = event.get("route_template", "")
        if route != "/api/v1/auth/login":
            return {"score": 0.0, "detail": "Not a login request."}

        client_ip = event.get("client_ip", "")
        ts = event.get("ts", 0.0)
        history = self.attempts.get(client_ip)
        if not history:
            return {"score": 0.0, "detail": "No prior login history for this IP."}

        recent = [(t, s) for t, s in history if ts - t <= self.window_s]
        total = len(recent)
        if total < 5:
            return {
                "score": 0.0,
                "detail": f"Only {total} recent login attempt(s) from this IP -- below brute-force threshold.",
            }

        failures = sum(1 for _, s in recent if not s)
        failure_ratio = failures / total

        if failure_ratio < 0.5:
            return {
                "score": 0.0,
                "detail": f"{total} recent login attempts, {failure_ratio * 100:.0f}% failure rate -- within normal range.",
            }

        # Scale with both volume and failure ratio; cap at 0.95.
        score_val = min(0.3 + failure_ratio * 0.5 + min(total, 50) / 50 * 0.15, 0.95)
        detail = (
            f"{total} login attempts from IP {client_ip} in the last {self.window_s:.0f}s, "
            f"{failure_ratio * 100:.0f}% failed -- consistent with credential stuffing."
        )
        return {"score": score_val, "detail": detail}
