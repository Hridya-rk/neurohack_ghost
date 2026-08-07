"""Incident Correlation and Tracking Engine."""
import uuid
from typing import Dict, List, Set, Any, Optional
from contracts.schemas import Incident, SENSITIVITY

class IncidentManager:
    def __init__(self) -> None:
        # All incidents tracked in memory
        self.all_incidents: Dict[str, Incident] = {}
        # Mapping from actor key to incident_id: "sub:u_1" -> incident_id
        self.actor_to_incident: Dict[str, str] = {}

    def get_actor_keys(self, event: dict) -> List[str]:
        """Generate lookups for actor entities."""
        identity = event.get("identity", {})
        sub = identity.get("sub")
        token_id = identity.get("token_id")
        client_ip = event.get("client_ip")
        
        keys = []
        if sub:
            keys.append(f"sub:{sub}")
        if token_id:
            keys.append(f"token:{token_id}")
        if client_ip:
            keys.append(f"ip:{client_ip}")
        return keys

    def get_recommended_action(self, category: str, severity: str) -> str:
        if severity == "CRITICAL":
            return "Block actor IP at edge firewall and quarantine token immediately. Notify security operations team."
        if severity == "HIGH":
            return "Quarantine auth token, force session termination, and prompt for MFA/step-up verification on next sign-in."
        if severity == "MEDIUM":
            return "Throttle request rate and enable step-up authentication challenge for sensitive operations."
        return "Monitor user activity closely. Log details for analytical reference."

    def generate_narrative(self, actor_desc: str, category: str, count: int, severity: str, routes: Set[str]) -> str:
        routes_str = ", ".join(list(routes)[:2])
        if len(routes) > 2:
            routes_str += f" and {len(routes) - 2} other route(s)"

        narrative = (
            f"Anomalous security behavior detected for {actor_desc}. "
            f"The actor initiated {count} event(s) tagged as {category} on endpoints like {routes_str}. "
            f"The activity has been classified as {severity} severity based on target endpoint sensitivities and risk profile."
        )
        return narrative

    def correlate(self, event: dict, verdict: dict) -> Optional[Incident]:
        """Correlate a post-flight event into an active or new Incident.
        Returns the Incident dict if this event opened or escalated an incident, else None.
        """
        risk_score = verdict.get("risk_score", 0.0)
        
        # Only correlate events with moderate-to-high risk scores
        if risk_score < 0.50:
            return None

        event_id = event.get("event_id")
        event_ts = event.get("ts", 0.0)
        route_template = event.get("route_template", "")
        labels = verdict.get("labels", [])
        
        # Determine category - prioritize high-fidelity threats over general anomalies
        if "BOLA" in labels:
            category = "BOLA"
        elif "BFLA" in labels:
            category = "BFLA"
        elif "ENUMERATION" in labels:
            category = "ENUMERATION"
        elif labels:
            category = labels[0]
        else:
            category = "API_ANOMALY"

        actor_keys = self.get_actor_keys(event)
        if not actor_keys:
            return None

        # Try to find an existing active incident for this actor
        matching_incident_id = None
        for key in actor_keys:
            inc_id = self.actor_to_incident.get(key)
            if inc_id and inc_id in self.all_incidents:
                incident = self.all_incidents[inc_id]
                # Check 5-minute sliding window (300 seconds)
                if incident["status"] == "OPEN" and (event_ts - incident["last_seen"]) < 300.0:
                    matching_incident_id = inc_id
                    break

        identity = event.get("identity", {})
        sub = identity.get("sub")
        client_ip = event.get("client_ip")
        token_id = identity.get("token_id")

        sensitivity_val = SENSITIVITY.get(route_template, 1)

        if matching_incident_id:
            # 1. Update Existing Incident
            incident = self.all_incidents[matching_incident_id]
            
            # Avoid duplicate events
            if event_id in incident["event_ids"]:
                return None

            incident["event_ids"].append(event_id)
            incident["event_count"] = len(incident["event_ids"])
            incident["last_seen"] = max(incident["last_seen"], event_ts)
            
            # Update risk score (take max across constituent events)
            new_risk = max(incident["risk_score"], risk_score)
            incident["risk_score"] = new_risk

            # Merge OWASP & MITRE classifications
            owasp_set = set(incident.get("owasp", [])) | set(verdict.get("owasp", []))
            mitre_set = set(incident.get("mitre", [])) | set(verdict.get("mitre", []))
            incident["owasp"] = sorted(list(owasp_set))
            incident["mitre"] = sorted(list(mitre_set))

            # Merge evidence reasons (keep top 5 by contribution)
            merged_evidence = incident.get("evidence", []) + verdict.get("reasons", [])
            seen_dets = set()
            deduped_evidence = []
            for r in sorted(merged_evidence, key=lambda x: x["contribution"], reverse=True):
                if r["detector"] not in seen_dets:
                    seen_dets.add(r["detector"])
                    deduped_evidence.append(r)
            incident["evidence"] = deduped_evidence[:5]

            # Re-evaluate severity
            max_severity_score = new_risk * max(sensitivity_val, 2)
            if max_severity_score >= 4.0:
                severity = "CRITICAL"
            elif max_severity_score >= 2.5:
                severity = "HIGH"
            elif max_severity_score >= 1.5:
                severity = "MEDIUM"
            else:
                severity = "LOW"
            incident["severity"] = severity

            # Re-generate narrative
            # Track unique routes hit in this incident
            # For simplicity, we assume we can build this from narrative or keep a separate route set (we can reconstruct it)
            routes = {route_template}
            # Re-generate action
            incident["recommended_action"] = self.get_recommended_action(incident["category"], severity)
            
            actor_desc = f"user {sub}" if sub else f"IP {client_ip}"
            incident["narrative"] = self.generate_narrative(
                actor_desc, incident["category"], incident["event_count"], severity, routes
            )
            
            # Bind any new actor keys that now associate with this incident
            for key in actor_keys:
                self.actor_to_incident[key] = matching_incident_id

            return incident

        else:
            # 2. Create New Incident
            incident_id = uuid.uuid4().hex
            
            # Severity mapping: risk * endpoint sensitivity
            severity_score = risk_score * sensitivity_val
            if severity_score >= 4.0:
                severity = "CRITICAL"
            elif severity_score >= 2.5:
                severity = "HIGH"
            elif severity_score >= 1.5:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            actor_desc = f"user {sub}" if sub else f"IP {client_ip}"
            narrative = self.generate_narrative(
                actor_desc, category, 1, severity, {route_template}
            )
            rec_action = self.get_recommended_action(category, severity)

            new_incident: Incident = {
                "incident_id": incident_id,
                "first_seen": event_ts,
                "last_seen": event_ts,
                "actor": {"sub": sub, "ip": client_ip, "token_id": token_id},
                "category": category,
                "severity": severity,
                "risk_score": float(risk_score),
                "event_count": 1,
                "event_ids": [event_id],
                "owasp": verdict.get("owasp", []),
                "mitre": verdict.get("mitre", []),
                "narrative": narrative,
                "evidence": verdict.get("reasons", []),
                "recommended_action": rec_action,
                "status": "OPEN"
            }

            self.all_incidents[incident_id] = new_incident
            
            # Map all actor keys to this incident
            for key in actor_keys:
                self.actor_to_incident[key] = incident_id

            return new_incident

    def get_incidents_list(self) -> List[dict]:
        return list(self.all_incidents.values())
