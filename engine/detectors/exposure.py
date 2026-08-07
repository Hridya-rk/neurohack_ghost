"""Excessive Data Exposure Detector."""
from typing import Dict, Tuple, Optional
from engine.baseline import EWMAWelford

class ExposureDetector:
    def __init__(self, alpha: float = 0.05) -> None:
        self.alpha = alpha
        # Baselines: route_template -> {metric: EWMAWelford}
        self.baselines: Dict[str, Dict[str, EWMAWelford]] = {}

    def _get_tracker(self, route_template: str, metric: str) -> EWMAWelford:
        if route_template not in self.baselines:
            self.baselines[route_template] = {}
        if metric not in self.baselines[route_template]:
            self.baselines[route_template][metric] = EWMAWelford(alpha=self.alpha)
        return self.baselines[route_template][metric]

    def update(self, route_template: str, resp_size: int, resp_record_count: int) -> None:
        """Update endpoint baselines with observed response statistics."""
        if not route_template:
            return
        self._get_tracker(route_template, "resp_size").update(float(resp_size))
        self._get_tracker(route_template, "resp_record_count").update(float(resp_record_count))

    def score(self, event: dict) -> dict:
        """Calculate Excessive Data Exposure score for the event.
        Called post-flight or during scoring if past user behavior suggests data scraping.
        Returns a dict with:
          - 'score': float (0.0 - 1.0)
          - 'detail': str (evidence description)
        """
        upstream = event.get("upstream", {})
        route_template = event.get("route_template", "")
        
        if not route_template or not upstream:
            return {"score": 0.0, "detail": "Missing endpoint or response metrics."}

        resp_size = upstream.get("resp_size", 0)
        resp_record_count = upstream.get("resp_record_count", 0)

        size_tracker = self._get_tracker(route_template, "resp_size")
        record_tracker = self._get_tracker(route_template, "resp_record_count")

        size_z = size_tracker.z_score(float(resp_size))
        record_z = record_tracker.z_score(float(resp_record_count))

        max_z = max(size_z, record_z)
        score_val = 0.0
        reasons = []

        if record_tracker.count >= 5 and record_z > 3.0:
            # High record count anomaly
            score_val = max(score_val, min(0.5 + (record_z - 3.0) * 0.1, 0.95))
            reasons.append(
                f"Endpoint returned {resp_record_count} records (z-score {record_z:.2f}) "
                f"vs baseline mean of {record_tracker.mean:.1f} records."
            )

        if size_tracker.count >= 5 and size_z > 3.0:
            # High response size anomaly
            score_val = max(score_val, min(0.5 + (size_z - 3.0) * 0.1, 0.95))
            reasons.append(
                f"Response body size is {resp_size} bytes (z-score {size_z:.2f}) "
                f"vs baseline mean of {size_tracker.mean:.1f} bytes."
            )

        if score_val > 0.0:
            detail = "; ".join(reasons)
        else:
            detail = "Response metrics are within normal baseline ranges."

        return {"score": score_val, "detail": detail}
