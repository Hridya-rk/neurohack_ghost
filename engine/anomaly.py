"""Isolation Forest Anomaly Scorer."""
import bisect
import numpy as np
from typing import List, Optional
from sklearn.ensemble import IsolationForest

class IsolationForestScorer:
    def __init__(self, n_estimators: int = 100, contamination: float = 0.02, seed: int = 42) -> None:
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.seed = seed
        self.clf: Optional[IsolationForest] = None
        self.train_scores_sorted: List[float] = []

    def fit(self, X: List[List[float]]) -> dict:
        """Fit Isolation Forest model on benign feature vectors.
        Returns training stats.
        """
        if not X:
            return {"status": "empty_training_data", "samples": 0}
            
        X_arr = np.array(X)
        self.clf = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.seed,
            n_jobs=1  # keep CPU utilization bound and avoid thread overhead on hot path
        )
        self.clf.fit(X_arr)
        
        # Calculate raw anomaly scores (-score_samples) for training data
        # score_samples returns negative values (lower is more anomalous), so we negate it
        raw_scores = -self.clf.score_samples(X_arr)
        self.train_scores_sorted = sorted(raw_scores.tolist())
        
        return {
            "status": "success",
            "samples": len(X),
            "features_dim": X_arr.shape[1],
            "min_score": self.train_scores_sorted[0],
            "max_score": self.train_scores_sorted[-1]
        }

    def score(self, x: List[float]) -> float:
        """Calculate anomaly score for a single sample using percentile mapping.
        Returns score between 0.0 and 1.0.
        """
        if self.clf is None or not self.train_scores_sorted:
            return 0.0
            
        # Convert to 2D array for single sample prediction
        x_arr = np.array([x])
        raw_score = -self.clf.score_samples(x_arr)[0]
        
        # Calculate percentile rank
        idx = bisect.bisect_left(self.train_scores_sorted, raw_score)
        percentile = idx / len(self.train_scores_sorted)
        
        return percentile
