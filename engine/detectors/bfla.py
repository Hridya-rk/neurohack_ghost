"""Bfla Detector."""
from collections import defaultdict
from typing import Dict, List, Set, Optional
from contracts.schemas import SENSITIVITY

class BflaDetector:
    def __init__(self) -> None:
        # Permission matrix: role -> route_template -> method -> count
        self.permissions: Dict[str, Dict[str, Dict[str, int]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(int))
        )
        # Record of routes seen for roles
        self.role_routes: Dict[str, Set[str]] = defaultdict(set)

    def learn(self, role: str, route_template: str, method: str) -> None:
        """Record a valid access transition to build the role-route matrix."""
        if not role or not route_template or not method:
            return
        self.permissions[role][route_template][method] += 1
        self.role_routes[role].add(route_template)

    def score(self, event: dict) -> dict:
        """Calculate BFLA risk score for the event.
        Returns a dict with:
          - 'score': float (0.0 - 1.0)
          - 'detail': str (evidence description)
        """
        identity = event.get("identity", {})
        roles = identity.get("roles", [])
        route_template = event.get("route_template", "")
        method = event.get("method", "").upper()

        if not route_template:
            return {"score": 0.0, "detail": "Missing route template."}

        # Handle missing roles - treat as empty list
        if not roles:
            roles = []

        # 1. Hard Override for Admin Routes
        # Any non-admin role (or if user has no roles) hitting admin endpoints
        is_admin_route = route_template.startswith("/api/v1/admin/") or "/api/v1/admin" in route_template
        has_admin_role = "admin" in [r.lower() for r in roles]

        if is_admin_route and not has_admin_role:
            return {
                "score": 0.95,
                "detail": f"Access violation: User roles {roles} are not authorized to access admin endpoint {route_template}."
            }

        if not roles:
            # Unauthenticated or role-less access to non-admin endpoint
            # Let risk.py handle general unauthenticated overrides, but BFLA flags it slightly
            return {"score": 0.1, "detail": "No roles associated with request."}

        # 2. BFLA / Function Level Check
        # Check permissions across all user roles
        max_bfla_score = 0.0
        reasons = []

        # Look up endpoint sensitivity
        sensitivity_val = SENSITIVITY.get(route_template, 1)

        # Check if the endpoint has ever been seen for these roles
        route_never_seen_for_roles = True
        method_never_seen_for_roles = True

        for role in roles:
            if route_template in self.role_routes[role]:
                route_never_seen_for_roles = False
                if method in self.permissions[role][route_template]:
                    method_never_seen_for_roles = False
                    break

        if route_never_seen_for_roles:
            # Scaled by endpoint sensitivity (1-5)
            # sensitivity 5 -> score 0.90, sensitivity 1 -> score 0.20
            score_val = 0.15 + (sensitivity_val / 5.0) * 0.75
            max_bfla_score = max(max_bfla_score, score_val)
            reasons.append(f"Role(s) {roles} have never accessed endpoint {route_template} (sensitivity tier {sensitivity_val}).")
        
        elif method_never_seen_for_roles:
            # Method escalation check (e.g. role has accessed route, but never with DELETE/PATCH/PUT/POST)
            is_write_method = method in ("POST", "PUT", "DELETE", "PATCH")
            if is_write_method:
                score_val = 0.85
                max_bfla_score = max(max_bfla_score, score_val)
                reasons.append(f"Method escalation: Role(s) {roles} attempting write operation {method} on endpoint {route_template} but have only performed read actions previously.")
            else:
                score_val = 0.40
                max_bfla_score = max(max_bfla_score, score_val)
                reasons.append(f"Role(s) {roles} attempting method {method} on endpoint {route_template} for the first time.")

        if max_bfla_score > 0.0:
            detail = "; ".join(reasons)
        else:
            detail = "Endpoint and method are consistent with role permissions."

        return {"score": max_bfla_score, "detail": detail}
