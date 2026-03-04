"""Main PhishDetector API - unified interface for phishing detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from phish_detector.features.url_features import URLFeatureExtractor
from phish_detector.features.email_features import EmailFeatureExtractor
from phish_detector.models.classifier import (
    PhishClassifier,
    DEFAULT_URL_MODEL,
    DEFAULT_EMAIL_MODEL,
)
from phish_detector import ai_analyzer


@dataclass
class ScanResult:
    """Result of a phishing scan."""

    input_type: str
    is_phishing: bool
    threat_score: float
    risk_level: str
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "input_type": self.input_type,
            "is_phishing": self.is_phishing,
            "threat_score": self.threat_score,
            "risk_level": self.risk_level,
            "details": self.details,
        }


def _risk_level(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "safe"


class PhishDetector:
    """High-level API for detecting phishing URLs and emails.

    Usage:
        detector = PhishDetector()
        result = detector.scan_url("http://suspicious-site.tk/login")
        print(result.threat_score, result.risk_level)
    """

    def __init__(
        self,
        url_model_path: str | Path | None = None,
        email_model_path: str | Path | None = None,
    ):
        url_path = Path(url_model_path) if url_model_path else DEFAULT_URL_MODEL
        email_path = Path(email_model_path) if email_model_path else DEFAULT_EMAIL_MODEL

        self._url_extractor = URLFeatureExtractor()
        self._email_extractor = EmailFeatureExtractor()

        self._url_model = PhishClassifier(url_path if url_path.exists() else None)
        self._email_model = PhishClassifier(
            email_path if email_path.exists() else None
        )

    def scan_url(self, url: str, use_ai: bool = True) -> ScanResult:
        """Analyse a single URL and return a ScanResult."""
        features = self._url_extractor.extract(url)
        feature_dict = self._url_extractor.extract_dict(url)
        X = np.array([features])

        score = self._url_model.threat_score(X)[0]
        is_phish = score >= 50.0
        top_signals = self._top_signals(feature_dict, "url")

        ai_result = None
        if use_ai and ai_analyzer.is_available():
            ai_result = ai_analyzer.analyze_url(
                url, score, _risk_level(score), top_signals
            )
            score, is_phish = self._blend_scores(score, is_phish, ai_result)

        return ScanResult(
            input_type="url",
            is_phishing=is_phish,
            threat_score=score,
            risk_level=_risk_level(score),
            details={
                "url": url,
                "features": feature_dict,
                "top_signals": top_signals,
                **({"ai_analysis": ai_result.to_dict()} if ai_result else {}),
            },
        )

    def scan_email(
        self, body: str, sender: str = "", subject: str = "", use_ai: bool = True
    ) -> ScanResult:
        """Analyse email content and return a ScanResult."""
        features = self._email_extractor.extract(body, sender, subject)
        feature_dict = self._email_extractor.extract_dict(body, sender, subject)
        X = np.array([features])

        score = self._email_model.threat_score(X)[0]
        is_phish = score >= 50.0
        top_signals = self._top_signals(feature_dict, "email")

        ai_result = None
        if use_ai and ai_analyzer.is_available():
            ai_result = ai_analyzer.analyze_email(
                body, sender, subject, score, _risk_level(score), top_signals
            )
            score, is_phish = self._blend_scores(score, is_phish, ai_result)

        return ScanResult(
            input_type="email",
            is_phishing=is_phish,
            threat_score=score,
            risk_level=_risk_level(score),
            details={
                "subject": subject,
                "sender": sender,
                "features": feature_dict,
                "top_signals": top_signals,
                **({"ai_analysis": ai_result.to_dict()} if ai_result else {}),
            },
        )

    @staticmethod
    def _blend_scores(
        ml_score: float,
        ml_phish: bool,
        ai_result: ai_analyzer.AIAnalysis,
    ) -> tuple[float, bool]:
        """Combine ML score with Gemini verdict (ML 60%, AI 40%)."""
        if not ai_result.available or ai_result.error:
            return ml_score, ml_phish

        verdict_map = {"safe": 5.0, "suspicious": 55.0, "phishing": 95.0}
        ai_score = verdict_map.get(ai_result.verdict, ml_score)
        ai_score *= ai_result.confidence

        blended = round(ml_score * 0.6 + ai_score * 0.4, 1)
        return blended, blended >= 50.0

    def scan_batch_urls(self, urls: list[str]) -> list[ScanResult]:
        """Scan multiple URLs in a single batch."""
        return [self.scan_url(u) for u in urls]

    @staticmethod
    def _top_signals(features: dict, mode: str) -> list[str]:
        """Identify the most suspicious feature signals for explainability."""
        signals = []

        if mode == "url":
            if features.get("has_ip_address", 0):
                signals.append("URL uses an IP address instead of a domain name")
            if features.get("has_at_symbol", 0):
                signals.append("URL contains a deceptive @ symbol")
            if features.get("suspicious_tld", 0):
                signals.append("Domain uses a suspicious top-level domain")
            if features.get("brand_in_subdomain", 0):
                signals.append("Brand name detected in subdomain (possible spoofing)")
            if features.get("brand_in_path", 0):
                signals.append("Brand name detected in URL path")
            if features.get("is_shortened", 0):
                signals.append("URL appears to be shortened (hiding true destination)")
            if features.get("has_double_slash_redirect", 0):
                signals.append("URL contains suspicious redirect pattern")
            if features.get("url_length", 0) > 75:
                signals.append("Unusually long URL")
            if features.get("subdomain_depth", 0) >= 2:
                signals.append("Excessive subdomain depth")
            if not features.get("has_https", 0):
                signals.append("Connection is not encrypted (no HTTPS)")

        elif mode == "email":
            urgency = features.get("urgency_score", 0)
            if urgency >= 3:
                signals.append("Heavy urgency pressure — multiple urgent phrases detected")
            elif urgency >= 1:
                signals.append("Urgency language detected (e.g. 'act now', 'immediately')")

            cred = features.get("credential_score", 0)
            if cred >= 2:
                signals.append("Asks for multiple sensitive credentials (passwords, SSN, cards)")
            elif cred >= 1:
                signals.append("Requests sensitive personal information")

            if features.get("reward_score", 0) >= 1:
                signals.append("Contains unrealistic reward, prize, or refund claims")

            threat = features.get("threat_score", 0)
            if threat >= 2:
                signals.append("Multiple threatening phrases (legal action, account closure)")
            elif threat >= 1:
                signals.append("Contains threatening or fear-inducing language")

            impersonation = features.get("impersonation_score", 0)
            if impersonation >= 2:
                signals.append("Strong impersonation indicators (fake support team, generic greeting)")
            elif impersonation >= 1:
                signals.append("Uses generic/impersonal greeting typical of phishing")

            manipulation = features.get("manipulation_score", 0)
            if manipulation >= 2:
                signals.append("Manipulative social engineering language detected")
            elif manipulation >= 1:
                signals.append("Uses pretextual language ('for your protection', 'we noticed')")

            if features.get("sender_name_mismatch_proxy", 0):
                signals.append("Sender domain doesn't match any linked domains")

            if features.get("has_suspicious_link_tld", 0):
                signals.append("Email contains links to suspicious top-level domains")

            subj_urgency = features.get("subject_urgency_score", 0)
            if subj_urgency >= 1:
                signals.append("Subject line contains urgency keywords")

            if features.get("subject_caps_ratio", 0) > 0.4:
                signals.append("Subject line uses excessive capitalisation")

            if features.get("link_to_text_ratio", 0) > 0.15:
                signals.append("High ratio of links to text content")

            if features.get("num_links", 0) >= 3:
                signals.append("Email contains an unusual number of links")

            if features.get("caps_ratio", 0) > 0.12:
                signals.append("Body text has excessive capitalisation")

            if features.get("num_exclamation_marks", 0) >= 3:
                signals.append("Overuse of exclamation marks (creating artificial urgency)")

            if not features.get("has_unsubscribe", 0):
                signals.append("No unsubscribe option (common in phishing)")

            if features.get("num_spelling_errors_proxy", 0) >= 2:
                signals.append("Multiple unusual word patterns (possible misspellings)")

            if features.get("short_sentence_ratio", 0) > 0.4:
                signals.append("Many short, commanding sentences")

        return signals
