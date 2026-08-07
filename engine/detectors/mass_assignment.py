"""Mass Assignment Detector."""
from typing import List

FORBIDDEN_FIELDS = {
    "role", "roles", "is_admin", "admin", "permissions", "scopes",
    "tenant", "balance", "credit_limit", "account_type", "fee_waiver",
    "password_hash", "mfa_enabled", "verified", "kyc_status",
}

WRITE_METHODS = {"POST", "PUT", "PATCH"}


class MassAssignmentDetector:
    def score(self, event: dict) -> dict:
        """Flag write requests whose body injects privileged/sensitive fields
        the client should never be able to set directly (OWASP API3).
        """
        method = event.get("method", "").upper()
        body_keys: List[str] = event.get("body_keys", []) or []

        if method not in WRITE_METHODS or not body_keys:
            return {"score": 0.0, "detail": "No write body to inspect."}

        hits = [k for k in body_keys if k.lower() in FORBIDDEN_FIELDS]
        if not hits:
            return {"score": 0.0, "detail": "No forbidden fields present in request body."}

        # A single forbidden field (role/balance/etc.) is already a strong signal;
        # more of them present at once raises confidence further.
        score_val = min(0.75 + 0.08 * (len(hits) - 1), 0.95)
        detail = f"Request body on {method} injects client-controlled privileged field(s): {hits}."
        return {"score": score_val, "detail": detail}
