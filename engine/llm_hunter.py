"""LLM threat hunter and incident explanation engine."""
import os
import re
import json
from typing import List, Dict, Any, Optional

class LlmHunter:
    def __init__(self) -> None:
        self.api_key = os.environ.get("ANTHROPIC_API_KEY")
        self.client = None
        
        # Aggressive caching to avoid redundant API hits and latency
        self.explain_cache: Dict[str, str] = {}
        self.hunt_cache: Dict[str, Dict[str, Any]] = {}

        if self.api_key and not self.api_key.startswith("mock_"):
            try:
                import anthropic
                self.client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                # Fallback to local rule engine if anthropic sdk is not available
                self.client = None

    def explain_incident(self, incident: dict, events: list[dict]) -> str:
        """Produce analyst-grade narrative explanation of the incident and its events."""
        incident_id = incident.get("incident_id", "")
        if incident_id in self.explain_cache:
            return self.explain_cache[incident_id]

        # 1. Fallback to high-quality deterministic narrative if Claude API is offline/not configured
        if not self.client:
            explanation = self._local_explain_incident(incident, events)
            self.explain_cache[incident_id] = explanation
            return explanation

        # 2. Call Claude API if available
        try:
            # Prepare minimal representation of incident and events to minimize prompt size and cost
            prompt_data = {
                "incident": {
                    "incident_id": incident.get("incident_id"),
                    "category": incident.get("category"),
                    "severity": incident.get("severity"),
                    "risk_score": incident.get("risk_score"),
                    "actor": incident.get("actor"),
                    "owasp": incident.get("owasp"),
                    "mitre": incident.get("mitre"),
                    "recommended_action": incident.get("recommended_action")
                },
                "events_summary": [
                    {
                        "event_id": ev.get("event_id"),
                        "method": ev.get("method"),
                        "path": ev.get("path"),
                        "status": ev.get("upstream", {}).get("status"),
                        "risk_score": ev.get("verdict", {}).get("risk_score"),
                        "explanation": ev.get("verdict", {}).get("explanation")
                    }
                    for ev in events[:10]  # cap at 10 events to avoid context bloat
                ]
            }

            system_msg = (
                "You are SENTRA's elite AI Security Analyst. Explain the given incident in a highly professional, "
                "analytical, and concise narrative. Detail the exact attacker progression, the indicators of BOLA/BFLA, "
                "why this is a threat, and the recommended response action. Keep it under 4 sentences."
            )

            response = self.client.messages.create(
                model="claude-3-5-sonnet-20240620",
                max_tokens=300,
                system=system_msg,
                messages=[
                    {"role": "user", "content": f"Analyze this incident data:\n{json.dumps(prompt_data, indent=2)}"}
                ]
            )
            narrative = response.content[0].text.strip()
            self.explain_cache[incident_id] = narrative
            return narrative
        except Exception as e:
            # Safe fail open to local analysis on error
            explanation = self._local_explain_incident(incident, events)
            self.explain_cache[incident_id] = explanation
            return explanation

    def _local_explain_incident(self, incident: dict, events: list[dict]) -> str:
        """High-fidelity local template narrative for offline mode."""
        actor = incident.get("actor", {})
        sub = actor.get("sub") or "unknown subject"
        ip = actor.get("ip") or "unknown IP"
        category = incident.get("category", "API abuse")
        severity = incident.get("severity", "MEDIUM")
        event_count = len(events)
        
        # Deduplicate paths
        paths = list(set(ev.get("path", "") for ev in events if ev.get("path")))
        paths_str = ", ".join(paths[:3])
        if len(paths) > 3:
            paths_str += f" and {len(paths)-3} other(s)"

        reasons_summary = []
        for r in incident.get("evidence", []):
            reasons_summary.append(f"{r['detector']}: {r['detail']}")
        reasons_str = " | ".join(reasons_summary[:2])

        explanation = (
            f"Analyst Report: Incident {incident.get('incident_id', '')[:8]} represents a {severity} severity "
            f"{category} attack path from actor '{sub}' (IP: {ip}). Over a short window, the actor generated "
            f"{event_count} anomalous request(s) targeting sensitive endpoints [{paths_str}]. "
            f"Key triggers include: {reasons_str or 'anomaly threshold exceeded'}. "
            f"Recommended resolution: {incident.get('recommended_action', 'Restrict token access.')}"
        )
        return explanation

    def hunt(self, nl_query: str, recent_events: list[dict]) -> dict:
        """Parse natural language query and filter the event buffer.
        Returns a dict with 'answer' (str) and 'event_ids' (list of str).
        """
        # Cache key based on query + number of recent events
        cache_key = f"{nl_query}:{len(recent_events)}"
        if cache_key in self.hunt_cache:
            return self.hunt_cache[cache_key]

        # 1. Fallback to local regex/heuristics filter if Anthropic API is offline
        if not self.client:
            result = self._local_hunt(nl_query, recent_events)
            self.hunt_cache[cache_key] = result
            return result

        # 2. Call Claude API to compile structured filters
        try:
            # We ask Claude to output a JSON block describing the filter criteria
            schema = {
                "filters": {
                    "method": "GET | POST | etc. or null",
                    "path_contains": "string or null",
                    "sub": "string or null",
                    "ip": "string or null",
                    "risk_min": "float (0.0 to 1.0) or null",
                    "threat_label": "BOLA | BFLA | etc. or null",
                    "min_latency_ms": "float or null"
                },
                "explanation": "short answer explaining what was found"
            }

            system_msg = (
                "You are an API Security filter compiler. Translate the user's natural language security hunt query "
                "into a structured filter JSON object matching the provided schema. Do not output anything other than JSON."
                f"\nSchema:\n{json.dumps(schema, indent=2)}"
            )

            response = self.client.messages.create(
                model="claude-3-5-sonnet-20240620",
                max_tokens=250,
                system=system_msg,
                messages=[
                    {"role": "user", "content": f"Query: \"{nl_query}\""}
                ]
            )
            
            # Extract JSON block
            resp_text = response.content[0].text.strip()
            match = re.search(r'\{.*\}', resp_text, re.DOTALL)
            if match:
                filter_data = json.loads(match.group(0))
                result = self._apply_hunt_filter(filter_data, recent_events)
                self.hunt_cache[cache_key] = result
                return result
            else:
                raise ValueError("JSON block not found in response")

        except Exception as e:
            # Safe fail open to local heuristics
            result = self._local_hunt(nl_query, recent_events)
            self.hunt_cache[cache_key] = result
            return result

    def _apply_hunt_filter(self, filter_data: dict, recent_events: list[dict]) -> dict:
        """Apply structured filter compiled by LLM on events."""
        filters = filter_data.get("filters", {})
        explanation = filter_data.get("explanation", "Filtered security events based on query criteria.")

        matched_ids = []
        for ev in recent_events:
            identity = ev.get("identity", {})
            verdict = ev.get("verdict", {})
            upstream = ev.get("upstream", {})

            # Method filter
            if filters.get("method") and ev.get("method", "").upper() != filters["method"].upper():
                continue
            # Path contains filter
            if filters.get("path_contains") and filters["path_contains"].lower() not in ev.get("path", "").lower():
                continue
            # Sub filter
            if filters.get("sub") and filters["sub"].lower() not in (identity.get("sub") or "").lower():
                continue
            # IP filter
            if filters.get("ip") and filters["ip"] != ev.get("client_ip"):
                continue
            # Risk minimum
            if filters.get("risk_min") is not None and verdict.get("risk_score", 0.0) < float(filters["risk_min"]):
                continue
            # Threat Label
            if filters.get("threat_label") and filters["threat_label"] not in verdict.get("labels", []):
                continue
            # Latency check
            if filters.get("min_latency_ms") is not None and upstream.get("latency_ms", 0.0) < float(filters["min_latency_ms"]):
                continue

            matched_ids.append(ev.get("event_id"))

        return {
            "answer": f"{explanation} (Found {len(matched_ids)} match(es)).",
            "event_ids": matched_ids
        }

    def _local_hunt(self, nl_query: str, recent_events: list[dict]) -> dict:
        """Local heuristic parser for natural language query execution."""
        q = nl_query.lower()
        matched_ids = []
        reasons = []

        # Guess parameters from query string
        target_label = None
        for lbl in ["bola", "bfla", "enumeration", "scraping", "rate_abuse", "token_anomaly"]:
            if lbl.replace("_", " ") in q or lbl in q:
                target_label = lbl.upper()
                reasons.append(f"tagged as {target_label}")
                break

        target_method = None
        for m in ["get", "post", "put", "delete", "patch"]:
            if f"method {m}" in q or f" {m} requests" in q or q.startswith(m):
                target_method = m.upper()
                reasons.append(f"HTTP method {target_method}")
                break

        high_risk_only = "threat" in q or "attack" in q or "anomaly" in q or "suspicious" in q or "block" in q
        if high_risk_only:
            reasons.append("risk score >= 0.50")

        # Check for specific IP patterns
        ip_match = re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', q)
        target_ip = ip_match.group(0) if ip_match else None
        if target_ip:
            reasons.append(f"origin IP {target_ip}")

        # Check for user ID patterns (e.g. "u_8842" or "user_8842")
        user_match = re.search(r'\bu_\d+\b|\buser_\d+\b', q)
        target_user = user_match.group(0) if user_match else None
        if target_user:
            reasons.append(f"user ID {target_user}")

        for ev in recent_events:
            identity = ev.get("identity", {})
            verdict = ev.get("verdict", {})
            
            if target_label and target_label not in verdict.get("labels", []):
                continue
            if target_method and ev.get("method", "").upper() != target_method:
                continue
            if high_risk_only and verdict.get("risk_score", 0.0) < 0.50:
                continue
            if target_ip and ev.get("client_ip") != target_ip:
                continue
            if target_user and (identity.get("sub") or "").lower() != target_user.lower():
                continue

            matched_ids.append(ev.get("event_id"))

        criteria = ", ".join(reasons) or "general heuristics"
        answer = f"Hunt results matching query criteria ({criteria}): {len(matched_ids)} event(s) matched."
        
        return {
            "answer": answer,
            "event_ids": matched_ids
        }
