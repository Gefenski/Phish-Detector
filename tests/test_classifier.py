"""Tests for the PhishClassifier model."""

import tempfile
from pathlib import Path

import numpy as np
import pytest

from phish_detector.models.classifier import PhishClassifier
from phish_detector.data_generator import generate_url_dataset


class TestPhishClassifier:
    def test_build_creates_pipeline(self):
        clf = PhishClassifier()
        pipeline = clf.build()
        assert pipeline is not None

    def test_train_returns_metrics(self):
        df = generate_url_dataset(n_samples=200, seed=0)
        X = df.drop(columns=["label"]).values
        y = df["label"].values

        clf = PhishClassifier()
        clf.build()
        metrics = clf.train(X, y)
        assert "train_accuracy" in metrics
        assert metrics["train_accuracy"] > 0.7

    def test_predict_shape(self):
        df = generate_url_dataset(n_samples=200, seed=0)
        X = df.drop(columns=["label"]).values
        y = df["label"].values

        clf = PhishClassifier()
        clf.build()
        clf.train(X, y)

        preds = clf.predict(X[:5])
        assert preds.shape == (5,)
        assert all(p in (0, 1) for p in preds)

    def test_predict_proba_shape(self):
        df = generate_url_dataset(n_samples=200, seed=0)
        X = df.drop(columns=["label"]).values
        y = df["label"].values

        clf = PhishClassifier()
        clf.build()
        clf.train(X, y)

        proba = clf.predict_proba(X[:5])
        assert proba.shape == (5, 2)
        assert all(0 <= p <= 1 for row in proba for p in row)

    def test_threat_score_range(self):
        df = generate_url_dataset(n_samples=200, seed=0)
        X = df.drop(columns=["label"]).values
        y = df["label"].values

        clf = PhishClassifier()
        clf.build()
        clf.train(X, y)

        scores = clf.threat_score(X[:10])
        assert all(0 <= s <= 100 for s in scores)

    def test_save_and_load(self, tmp_path):
        df = generate_url_dataset(n_samples=200, seed=0)
        X = df.drop(columns=["label"]).values
        y = df["label"].values

        clf = PhishClassifier()
        clf.build()
        clf.train(X, y)

        model_path = tmp_path / "test_model.joblib"
        clf.save(model_path)
        assert model_path.exists()

        clf2 = PhishClassifier(model_path)
        preds_original = clf.predict(X[:5])
        preds_loaded = clf2.predict(X[:5])
        np.testing.assert_array_equal(preds_original, preds_loaded)

    def test_unfitted_raises_error(self):
        clf = PhishClassifier()
        with pytest.raises(RuntimeError, match="not fitted"):
            clf.predict(np.array([[1, 2, 3]]))

    def test_gradient_boosting_algorithm(self):
        clf = PhishClassifier()
        clf.build("gradient_boosting")
        assert clf.pipeline is not None
