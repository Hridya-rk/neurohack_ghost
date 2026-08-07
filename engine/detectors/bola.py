"""Bola Detector."""
from collections import defaultdict, deque
import re
from typing import Dict, Set, List, Optional

class BolaDetector:
    def __init__(self) -> None:
        # Resource ownership maps
        self.owner_of: Dict[str, Set[str]] = defaultdict(set)
        self.owned_by: Dict[str, Set[str]] = defaultdict(set)
        # Resource tenant tracking
        self.resource_tenant: Dict[str, str] = {}
        # Subject resource history for enumeration tracking
        self.sub_resource_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=20))

    def observe_success(self, sub: Optional[str], resource_ids: List[str], tenant: Optional[str]) -> None:
        """Record successful (2xx) access to resources to learn ownership and tenant relationships."""
        if not sub:
            return
        for r_id in resource_ids:
            if r_id:
                self.owner_of[r_id].add(sub)
                self.owned_by[sub].add(r_id)
                if tenant:
                    self.resource_tenant[r_id] = tenant

    def observe_request(self, sub: Optional[str], resource_ids: List[str]) -> None:
        """Record all requested resources to check for consecutive sequential runs."""
        if not sub:
            return
        for r_id in resource_ids:
            if r_id:
                self.sub_resource_history[sub].append(r_id)

    def compute_consecutive_run(self, sub: str) -> int:
        """Find the length of the longest consecutive integer run in the subject's resource history."""
        history = self.sub_resource_history.get(sub, [])
        if not history:
            return 0
        
        # Extract all integer parts from recent resource IDs
        ints = []
        for r_id in history:
            matches = re.findall(r'\d+', r_id)
            for m in matches:
                ints.append(int(m))
        
        if not ints:
            return 0
            
        unique_ints = sorted(list(set(ints)))
        if not unique_ints:
            return 0

        max_run = 1
        current_run = 1
        for i in range(1, len(unique_ints)):
            if unique_ints[i] == unique_ints[i - 1] + 1:
                current_run += 1
            else:
                max_run = max(max_run, current_run)
                current_run = 1
        max_run = max(max_run, current_run)
        return max_run

    def score(self, event: dict, forbidden_ratio: float = 0.0) -> dict:
        """Calculate BOLA risk score for the event.
        Returns a dict with:
          - 'score': float (0.0 - 1.0)
          - 'detail': str (evidence description)
        """
        identity = event.get("identity", {})
        sub = identity.get("sub")
        tenant = identity.get("tenant")
        resource_ids = event.get("resource_ids", [])

        if not sub or not resource_ids:
            return {"score": 0.0, "detail": "No authentication subject or resource IDs present."}

        max_bola_score = 0.0
        reasons = []

        # Resource cardinality: how many distinct resources this subject has legitimately
        # touched before. Used to scale BOTH checks below -- a low-history actor crossing
        # a tenant/ownership boundary is far more suspicious than a busy support/admin
        # account that legitimately services many tenants' resources over time.
        cardinality = len(self.owned_by.get(sub, set()))

        def cardinality_scaled_score() -> float:
            if cardinality <= 3:
                return 0.95
            elif cardinality <= 10:
                return 0.80
            elif cardinality <= 50:
                return 0.40
            else:
                return 0.15

        # 1. Tenant Mismatch Check
        tenant_mismatch = False
        if tenant:
            for r_id in resource_ids:
                known_tenant = self.resource_tenant.get(r_id)
                if known_tenant and known_tenant != tenant:
                    tenant_mismatch = True
                    reasons.append(f"Resource {r_id} belongs to tenant {known_tenant}, but user belongs to tenant {tenant}.")
        if tenant_mismatch:
            max_bola_score = max(max_bola_score, cardinality_scaled_score())

        # 2. Ownership Violation Check
        ownership_violation = False

        for r_id in resource_ids:
            owners = self.owner_of.get(r_id, set())
            if owners and sub not in owners:
                ownership_violation = True
                max_bola_score = max(max_bola_score, cardinality_scaled_score())
                owners_list = ", ".join(list(owners)[:2])
                reasons.append(f"User requested resource {r_id} owned by {owners_list} (user owns {cardinality} resource(s) in total).")

        # 3. Enumeration Check
        consecutive_run = self.compute_consecutive_run(sub)
        if consecutive_run >= 4:
            enum_score = min(0.3 + (consecutive_run - 4) * 0.1, 0.95)
            max_bola_score = max(max_bola_score, enum_score)
            reasons.append(f"Detected sequential resource access pattern with consecutive run length of {consecutive_run}.")

        # 4. Probing / Forbidden rate escalation
        if forbidden_ratio > 0.3 and (ownership_violation or consecutive_run >= 3):
            max_bola_score = min(max_bola_score + 0.15, 0.98)
            reasons.append(f"High 403/404 error rate ({forbidden_ratio * 100:.1f}%) observed during resource requests.")

        if max_bola_score > 0.0:
            detail = "; ".join(reasons)
        else:
            detail = "No authorization anomalies detected."

        return {"score": max_bola_score, "detail": detail}
