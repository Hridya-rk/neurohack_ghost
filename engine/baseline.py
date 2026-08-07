"""EWMA Welford-style running mean and variance tracker."""
import math
from typing import Dict

class EWMAWelford:
    def __init__(self, alpha: float = 0.05) -> None:
        self.alpha = alpha
        self.mean = 0.0
        self.var = 0.0
        self.count = 0

    def update(self, val: float) -> None:
        self.count += 1
        if self.count == 1:
            self.mean = val
            self.var = 0.0
        else:
            diff = val - self.mean
            # EWMA updates for mean and variance
            self.mean += self.alpha * diff
            self.var = (1.0 - self.alpha) * (self.var + self.alpha * diff * diff)

    def z_score(self, val: float) -> float:
        if self.count == 0:
            return 0.0
        std = math.sqrt(max(self.var, 0.0) + 1e-5)
        return (val - self.mean) / std


class BaselineTracker:
    def __init__(self, alpha: float = 0.05) -> None:
        self.alpha = alpha
        # Key format: "metric:dimension:key" -> EWMAWelford
        self.stats: Dict[str, EWMAWelford] = {}

    def _get_tracker(self, key: str) -> EWMAWelford:
        if key not in self.stats:
            self.stats[key] = EWMAWelford(alpha=self.alpha)
        return self.stats[key]

    def update(self, metric: str, dimension: str, key: str, val: float) -> None:
        full_key = f"{metric}:{dimension}:{key}"
        self._get_tracker(full_key).update(val)

    def z_score(self, metric: str, dimension: str, key: str, val: float) -> float:
        full_key = f"{metric}:{dimension}:{key}"
        return self._get_tracker(full_key).z_score(val)
