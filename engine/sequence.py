"""Markov Sequence Transition Detector."""
import math
from collections import defaultdict
from typing import Dict, Set, List, Optional

class SequenceDetector:
    def __init__(self, lambda_smooth: float = 0.1) -> None:
        self.lambda_smooth = lambda_smooth
        # Unique route templates seen
        self.unique_routes: Set[str] = set()
        # Transition counts: role -> prev_route -> current_route -> count
        self.transition_counts: Dict[str, Dict[str, Dict[str, int]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(int))
        )
        # Outgoing counts: role -> prev_route -> total_count
        self.outgoing_counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: defaultdict(int)
        )
        # Session state: session_key -> last_route
        self.session_last_route: Dict[str, str] = {}

    def get_session_key(self, event: dict) -> str:
        identity = event.get("identity", {})
        sub = identity.get("sub")
        session_id = event.get("session_id")
        client_ip = event.get("client_ip", "unknown")
        
        # Priority: session_id > sub > client_ip
        if session_id:
            return f"session:{session_id}"
        if sub:
            return f"sub:{sub}"
        return f"ip:{client_ip}"

    def learn(self, role: str, prev_route: str, current_route: str) -> None:
        """Increment count for role-specific transition."""
        self.unique_routes.add(prev_route)
        self.unique_routes.add(current_route)
        self.transition_counts[role][prev_route][current_route] += 1
        self.outgoing_counts[role][prev_route] += 1

    def score(self, event: dict) -> dict:
        """Calculate transition surprisal risk score.
        Returns a dict with:
          - 'score': float (0.0 - 1.0)
          - 'detail': str (evidence description)
        """
        route = event.get("route_template")
        if not route:
            return {"score": 0.0, "detail": "No route template."}

        identity = event.get("identity", {})
        roles = identity.get("roles", [])
        if not roles:
            roles = ["unauthenticated"]

        session_key = self.get_session_key(event)
        prev_route = self.session_last_route.get(session_key, "^START")

        max_surprisal = 0.0
        max_surprisal_role = "unauthenticated"
        
        # N = number of states (routes + start token)
        N = len(self.unique_routes) + 1 
        
        for role in roles:
            # Transition count
            transition_c = self.transition_counts[role][prev_route].get(route, 0)
            total_outgoing = self.outgoing_counts[role].get(prev_route, 0)
            
            # Laplace smoothed probability
            p = (transition_c + self.lambda_smooth) / (total_outgoing + self.lambda_smooth * N)
            
            # Surprisal -log P
            surprisal = -math.log(p)
            
            # Max possible surprisal for this state
            p_min = self.lambda_smooth / (total_outgoing + self.lambda_smooth * N)
            surprisal_max = -math.log(p_min)
            
            # Normalise surprisal to 0-1
            norm_surprisal = surprisal / max(surprisal_max, 1e-5) if surprisal_max > 0 else 0.0
            
            if norm_surprisal > max_surprisal:
                max_surprisal = norm_surprisal
                max_surprisal_role = role

        # A transition is only anomalous if there is some baseline knowledge
        # (if we have never seen the previous route, it's a cold start, so we don't penalize heavily)
        has_baseline = False
        for role in roles:
            if self.outgoing_counts[role].get(prev_route, 0) > 0:
                has_baseline = True
                break

        score_val = 0.0
        detail = "Normal transition sequence."
        
        if has_baseline and max_surprisal > 0.65:
            # Scale score so that surprisal of 0.65 maps to low risk, and 0.95+ maps to high risk
            score_val = (max_surprisal - 0.65) / 0.35 * 0.85
            score_val = min(max(score_val, 0.0), 0.95)
            detail = (
                f"Anomalous transition sequence for role {max_surprisal_role}: "
                f"transition {prev_route} -> {route} has high surprisal (normalized -log P = {max_surprisal:.2f})."
            )

        return {"score": score_val, "detail": detail}

    def observe(self, event: dict, is_allowed: bool) -> None:
        """Update session last route and optionally learn transition."""
        route = event.get("route_template")
        if not route:
            return
            
        session_key = self.get_session_key(event)
        prev_route = self.session_last_route.get(session_key, "^START")
        
        # Update session state
        self.session_last_route[session_key] = route
        
        # Only learn transitions if the request is deemed benign/allowed
        if is_allowed:
            identity = event.get("identity", {})
            roles = identity.get("roles", [])
            if not roles:
                roles = ["unauthenticated"]
            for role in roles:
                self.learn(role, prev_route, route)
