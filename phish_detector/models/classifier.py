"""Scikit-learn based phishing classifier with threat scoring."""

from __future__ import annotations

import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


MODEL_DIR = Path(__file__).resolve().parent.parent.parent / "models"
DEFAULT_URL_MODEL = MODEL_DIR / "url_model.joblib"
DEFAULT_EMAIL_MODEL = MODEL_DIR / "email_model.joblib"


class PhishClassifier:
    """Wraps a scikit-learn pipeline for phishing classification + scoring."""

    def __init__(self, model_path: str | Path | None = None):
        self.pipeline: Pipeline | None = None
        if model_path and Path(model_path).exists():
            self.load(model_path)

    def build(self, algorithm: str = "random_forest") -> Pipeline:
        """Construct a fresh classification pipeline."""
        if algorithm == "gradient_boosting":
            base = GradientBoostingClassifier(
                n_estimators=200,
                max_depth=5,
                learning_rate=0.1,
                random_state=42,
            )
        else:
            base = RandomForestClassifier(
                n_estimators=200,
                max_depth=15,
                min_samples_split=5,
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            )

        self.pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", CalibratedClassifierCV(base, cv=3)),
        ])
        return self.pipeline

    def train(self, X: np.ndarray, y: np.ndarray) -> dict:
        """Train the pipeline and return basic metrics."""
        if self.pipeline is None:
            self.build()

        self.pipeline.fit(X, y)

        predictions = self.pipeline.predict(X)
        accuracy = float(np.mean(predictions == y))
        return {"train_accuracy": accuracy, "samples": len(y)}

    def predict(self, features: np.ndarray) -> np.ndarray:
        """Return class predictions (0 = safe, 1 = phishing)."""
        self._assert_fitted()
        return self.pipeline.predict(features)

    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        """Return probability estimates [P(safe), P(phishing)]."""
        self._assert_fitted()
        return self.pipeline.predict_proba(features)

    def threat_score(self, features: np.ndarray) -> list[float]:
        """Return a 0-100 threat score for each sample (100 = max phishing risk)."""
        proba = self.predict_proba(features)
        return [round(float(p[1]) * 100, 1) for p in proba]

    def save(self, path: str | Path) -> None:
        """Serialize the trained pipeline to disk."""
        self._assert_fitted()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.pipeline, path)

    def load(self, path: str | Path) -> None:
        """Load a previously saved pipeline."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Model not found: {path}")
        self.pipeline = joblib.load(path)

    def _assert_fitted(self) -> None:
        if self.pipeline is None:
            raise RuntimeError(
                "Model not fitted. Call train() or load() first."
            )
