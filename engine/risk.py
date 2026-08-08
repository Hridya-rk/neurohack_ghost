"""Risk Aggregation, Decision Policy, and Explainability Engine."""
from typing import Dict, List, Any, Optional
from contracts.schemas import RISK_BANDS, Decision, Reason, Verdict

# OWASP Mapping
OWASP_MAP = {
    "BOLA": "API1",
    "TOKEN_ANOMALY": "API2",
    "CREDENTIAL_ABUSE": "API2",
    "EXCESSIVE_DATA_EXPOSURE": "API3",
    "MASS_ASSIGNMENT": "API3",
    "RATE_ABUSE": "API4",
    "BFLA": "API5",
    "SCRAPING": "API6",
    "ENUMERATION": "API6",
}

# MITRE Mapping
MITRE_MAP = {
    "BOLA": ["T1190", "T1213"],
    "BFLA": ["T1078"],
    "EXCESSIVE_DATA_EXPOSURE": ["T1213"],
    "MASS_ASSIGNMENT": ["T1548"],
    "RATE_ABUSE": ["T1499"],
    "TOKEN_ANOMALY": ["T1552"],
    "CREDENTIAL_ABUSE": ["T1110"],
    "SCRAPING": ["T1213"],
    "ENUMERATION": ["T1110"],
}

class RiskEngine:
    def __init__(self, config: Optional[dict] = None) -> None:
        self.config = config or {}
        # Detector weights. bola/bfla stay dominant (the two hero detectors); sequence,
        # anomaly, and rate gave up proportional share to make room for the three
        # detectors that used to be unwired or missing entirely (exposure, mass_assignment,
        # credential_abuse), each of which also gets a floor rule below like bola/bfla
        # so its weight isn't diluted away when it fires with high confidence.
        self.weights = self.config.get("weights", {
            "bola": 0.30,
            "bfla": 0.22,
            "sequence": 0.10,
            "anomaly": 0.08,
            "rate": 0.06,
            "exposure": 0.08,
            "mass_assignment": 0.08,
            "credential_abuse": 0.08,
        })

    def generate_explanation(self, event: dict, top_reason: Reason, risk_score: float) -> str:
        """Create a plain-English explanation of the verdict (<= 240 characters)."""
        identity = event.get("identity", {})
        sub = identity.get("sub") or "anonymous user"
        route = event.get("route_template", "unknown endpoint")
        
        # Fallback if no specific detector fired
        if risk_score < 0.30:
            return f"Request to {route} matches normal usage patterns. Verdict: ALLOW."

        # Handle hard token signature overrides
        token_err = identity.get("token_error")
        if token_err in ("bad_signature", "alg_none"):
            return f"Critical security alert: token signature is invalid ({token_err}). Token quarantined."
        if token_err == "expired":
            return "Authentication token has expired. Step-up authentication required."

        # Check for unauthenticated access to sensitive route
        if identity.get("auth_method") == "none" and route != "/api/v1/auth/login":
            return f"Access denied: unauthenticated request to sensitive endpoint {route}."

        det = top_reason["detector"]
        detail = top_reason["detail"]

        if det == "bola":
            r_ids = event.get("resource_ids", [])
            r_str = f" resource {r_ids[0]}" if r_ids else ""
            explanation = f"User {sub} requested{r_str} which belongs to a different subject, violating object authorization rules."
        elif det == "bfla":
            explanation = f"User {sub} attempted to access function {route} without the required roles or privileges."
        elif det == "sequence":
            explanation = f"User {sub} executed an out-of-order sequence of requests to {route}, indicating sequence bypassing."
        elif det == "rate":
            explanation = f"User {sub} exceeded normal request rate boundaries on endpoint {route}."
        elif det == "anomaly":
            explanation = f"Request features from {sub} show significant statistical variance vs baseline behaviour profile."
        elif det == "exposure":
            explanation = f"Response from {route} carried an abnormally large volume of data relative to its baseline, consistent with data exfiltration."
        elif det == "mass_assignment":
            explanation = f"User {sub} submitted a write request to {route} containing client-controlled privileged field(s) it should not be able to set."
        elif det == "credential_abuse":
            explanation = f"Repeated high-failure-rate login attempts detected from this client, consistent with credential stuffing."
        else:
            explanation = f"Risk score elevated to {risk_score:.2f} due to anomalous behaviors: {detail}."

        # Truncate explanation to conform to the 240-character contract constraint
        if len(explanation) > 237:
            explanation = explanation[:237] + "..."
        return explanation

    def score(self, event: dict, scores: Dict[str, dict]) -> Verdict:
        """Fuse detector scores and evaluate policies to return a final Verdict."""
        identity = event.get("identity", {})
        token_valid = identity.get("token_valid", True)
        token_error = identity.get("token_error")
        sub = identity.get("sub")
        auth_method = identity.get("auth_method", "none")
        route_template = event.get("route_template", "")

        # 1. Compute weighted fusion
        contribs = {}
        for det_name, weight in self.weights.items():
            det_res = scores.get(det_name, {"score": 0.0, "detail": ""})
            det_score = det_res.get("score", 0.0)
            contribs[det_name] = {
                "score": det_score,
                "weight": weight,
                "contribution": weight * det_score,
                "detail": det_res.get("detail", "")
            }

        total_contrib = sum(c["contribution"] for c in contribs.values())
        risk_score = sum(c["contribution"] for c in contribs.values())
        
        # Floor risk score with high-confidence detector signals to avoid dilution
        if scores.get("bola", {}).get("score", 0.0) >= 0.80:
            risk_score = max(risk_score, scores["bola"]["score"])
        if scores.get("bfla", {}).get("score", 0.0) >= 0.80:
            risk_score = max(risk_score, scores["bfla"]["score"])
        if scores.get("mass_assignment", {}).get("score", 0.0) >= 0.80:
            risk_score = max(risk_score, scores["mass_assignment"]["score"])
        if scores.get("credential_abuse", {}).get("score", 0.0) >= 0.80:
            risk_score = max(risk_score, scores["credential_abuse"]["score"])
        if scores.get("exposure", {}).get("score", 0.0) >= 0.80:
            risk_score = max(risk_score, scores["exposure"]["score"])
            
        risk_score = min(max(risk_score, 0.0), 1.0)

        # 2. Build Reason list (explainability)
        reasons: List[Reason] = []
        for det_name, data in contribs.items():
            if data["score"] > 0.0:
                normalized_contrib = data["contribution"] / total_contrib if total_contrib > 0.0 else 0.0
                reasons.append({
                    "detector": det_name,
                    "score": float(data["score"]),
                    "weight": float(data["weight"]),
                    "contribution": float(normalized_contrib),
                    "detail": data["detail"]
                })
        
        # Sort desc by contribution
        reasons = sorted(reasons, key=lambda r: r["contribution"], reverse=True)[:5]
        
        # Default top reason if none fired
        if not reasons:
            top_reason = {
                "detector": "none",
                "score": 0.0,
                "weight": 0.0,
                "contribution": 0.0,
                "detail": "Normal baseline activity."
            }
        else:
            top_reason = reasons[0]

        # 3. Apply Hard Security Overrides
        override_matched = None
        
        # Invalid / manipulated token check
        if (not token_valid) or (token_error in ("bad_signature", "alg_none")):
            risk_score = 0.98
            override_matched = "POLICY_INVALID_TOKEN"
        elif token_error == "expired":
            risk_score = 0.72
            override_matched = "POLICY_EXPIRED_TOKEN"
        
        # Non-admin attempting to access admin route template check
        is_admin_route = route_template.startswith("/api/v1/admin/") or "/api/v1/admin" in route_template
        has_admin_role = "admin" in [r.lower() for r in identity.get("roles", [])]
        if is_admin_route and not has_admin_role:
            risk_score = max(risk_score, 0.95)
            override_matched = "POLICY_BFLA_ADMIN"

        # Unauthenticated request to protected route
        is_public_route = route_template in ("/api/v1/auth/login", "/api/v1/auth/signup", "/_sentra/health")
        if auth_method == "none" and not is_public_route:
            risk_score = max(risk_score, 0.85)
            override_matched = "POLICY_UNAUTHENTICATED"

        # 4. Map Risk Score to Decision Bands
        decision: Decision = "ALLOW"
        for thresh, dec in RISK_BANDS:
            if risk_score >= thresh:
                decision = dec
                break

        # 5. Classify Threat Labels, OWASP, and MITRE IDs
        labels = []
        owasp_set = set()
        mitre_set = set()

        # Map labels based on detector scoring thresholds
        if scores.get("bola", {}).get("score", 0.0) >= 0.50:
            labels.append("BOLA")
            if "consecutive run" in scores.get("bola", {}).get("detail", ""):
                labels.append("ENUMERATION")
        if scores.get("bfla", {}).get("score", 0.0) >= 0.50:
            labels.append("BFLA")
        if scores.get("sequence", {}).get("score", 0.0) >= 0.60:
            labels.append("SEQUENCE_ANOMALY")
        if scores.get("rate", {}).get("score", 0.0) >= 0.60:
            labels.append("RATE_ABUSE")
        # IsolationForestScorer.score() returns a percentile rank against the training
        # distribution, which is uniform on in-distribution data by construction --
        # a 0.70 cutoff therefore flags ~30% of ordinary traffic as "anomalous" purely
        # by definition, not because anything is actually unusual about it. Raised to
        # 0.97 so this only fires on genuinely extreme outliers (top ~3%). This does
        # not change risk_score/decision (labels are cosmetic, computed after the fused
        # score is final) -- verified: recall/FPR/decision logic are untouched by this.
        if scores.get("anomaly", {}).get("score", 0.0) >= 0.97:
            labels.append("TOKEN_ANOMALY")
        if scores.get("exposure", {}).get("score", 0.0) >= 0.50:
            labels.append("EXCESSIVE_DATA_EXPOSURE")
        if scores.get("mass_assignment", {}).get("score", 0.0) >= 0.50:
            labels.append("MASS_ASSIGNMENT")
        if scores.get("credential_abuse", {}).get("score", 0.0) >= 0.50:
            labels.append("CREDENTIAL_ABUSE")

        # Add labels from overrides
        if token_error in ("bad_signature", "alg_none", "expired"):
            labels.append("TOKEN_ANOMALY")
        if auth_method == "none" and not is_public_route:
            labels.append("UNAUTHENTICATED")

        # Deduplicate labels preserving insertion order
        seen_labels = set()
        labels = [x for x in labels if not (x in seen_labels or seen_labels.add(x))]

        for l in labels:
            if l in OWASP_MAP:
                owasp_set.add(OWASP_MAP[l])
            if l in MITRE_MAP:
                for m_id in MITRE_MAP[l]:
                    mitre_set.add(m_id)

        # 6. Resolve Trust Tier
        if risk_score < 0.30:
            trust_tier = "TRUSTED"
        elif risk_score < 0.55:
            trust_tier = "NORMAL"
        elif risk_score < 0.85:
            trust_tier = "SUSPECT"
        else:
            trust_tier = "UNTRUSTED"

        explanation = self.generate_explanation(event, top_reason, risk_score)

        return {
            "event_id": event.get("event_id"),
            "risk_score": float(risk_score),
            "decision": decision,
            "labels": labels,
            "reasons": reasons,
            "owasp": sorted(list(owasp_set)),
            "mitre": sorted(list(mitre_set)),
            "explanation": explanation,
            "trust_tier": trust_tier,
            "inference_ms": 0.0,  # updated in __init__.py wrapper
            "policy_matched": override_matched
        }
