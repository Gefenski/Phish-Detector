"""Integration tests for the PhishDetector high-level API."""

import pytest
import numpy as np

from phish_detector.detector import PhishDetector, ScanResult, _risk_level
from phish_detector.data_generator import generate_url_dataset, generate_email_dataset
from phish_detector.models.classifier import PhishClassifier


@pytest.fixture(scope="module")
def trained_detector(tmp_path_factory):
    """Create a detector with freshly trained models for testing."""
    tmp = tmp_path_factory.mktemp("models")
    url_model_path = tmp / "url_model.joblib"
    email_model_path = tmp / "email_model.joblib"

    url_df = generate_url_dataset(n_samples=500, seed=99)
    url_clf = PhishClassifier()
    url_clf.build()
    url_clf.train(
        url_df.drop(columns=["label"]).values,
        url_df["label"].values,
    )
    url_clf.save(url_model_path)

    email_df = generate_email_dataset(n_samples=500, seed=99)
    email_clf = PhishClassifier()
    email_clf.build()
    email_clf.train(
        email_df.drop(columns=["label"]).values,
        email_df["label"].values,
    )
    email_clf.save(email_model_path)

    return PhishDetector(
        url_model_path=url_model_path,
        email_model_path=email_model_path,
    )


class TestScanResult:
    def test_to_dict(self):
        r = ScanResult("url", True, 85.0, "critical", {"url": "http://evil.com"})
        d = r.to_dict()
        assert d["input_type"] == "url"
        assert d["is_phishing"] is True
        assert d["threat_score"] == 85.0


class TestRiskLevel:
    @pytest.mark.parametrize("score,expected", [
        (95, "critical"), (70, "high"), (50, "medium"), (25, "low"), (10, "safe"),
    ])
    def test_risk_levels(self, score, expected):
        assert _risk_level(score) == expected


class TestPhishDetectorURL:
    def test_scan_url_returns_result(self, trained_detector):
        result = trained_detector.scan_url("https://www.google.com")
        assert isinstance(result, ScanResult)
        assert result.input_type == "url"
        assert 0 <= result.threat_score <= 100

    def test_suspicious_url_higher_score(self, trained_detector):
        safe = trained_detector.scan_url("https://www.google.com")
        sus = trained_detector.scan_url(
            "http://192.168.1.1/paypal-login/verify.php?user=confirm@evil.tk"
        )
        assert sus.threat_score > safe.threat_score

    def test_batch_scan(self, trained_detector):
        urls = ["https://google.com", "http://evil.tk/phish"]
        results = trained_detector.scan_batch_urls(urls)
        assert len(results) == 2


class TestPhishDetectorEmail:
    def test_scan_email_returns_result(self, trained_detector):
        result = trained_detector.scan_email("Hey, lunch at noon?")
        assert isinstance(result, ScanResult)
        assert result.input_type == "email"

    def test_phishing_email_higher_score(self, trained_detector):
        safe = trained_detector.scan_email(
            "Hi team, the quarterly report is attached. Best, Alice"
        )
        phish = trained_detector.scan_email(
            "URGENT! Your account has been suspended. "
            "Verify your password immediately at https://evil-bank.tk/login "
            "or face legal action within 24 hours!",
            sender="security@definitely-not-bank.com",
            subject="Action Required: Account Suspended",
        )
        assert phish.threat_score > safe.threat_score
