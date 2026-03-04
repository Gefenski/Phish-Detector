"""Tests for URL and email feature extraction."""

import pytest

from phish_detector.features.url_features import URLFeatureExtractor
from phish_detector.features.email_features import EmailFeatureExtractor


class TestURLFeatureExtractor:
    def setup_method(self):
        self.extractor = URLFeatureExtractor()

    def test_extract_returns_correct_length(self):
        features = self.extractor.extract("https://www.google.com")
        assert len(features) == len(URLFeatureExtractor.FEATURE_NAMES)

    def test_extract_dict_keys(self):
        result = self.extractor.extract_dict("https://example.com")
        assert set(result.keys()) == set(URLFeatureExtractor.FEATURE_NAMES)

    def test_https_detected(self):
        result = self.extractor.extract_dict("https://safe-site.com")
        assert result["has_https"] == 1.0

    def test_no_https_detected(self):
        result = self.extractor.extract_dict("http://unsafe-site.com")
        assert result["has_https"] == 0.0

    def test_ip_address_detected(self):
        result = self.extractor.extract_dict("http://192.168.1.1/login")
        assert result["has_ip_address"] == 1.0

    def test_at_symbol_detected(self):
        result = self.extractor.extract_dict("http://legit.com@evil.com/steal")
        assert result["has_at_symbol"] == 1.0

    def test_suspicious_tld(self):
        result = self.extractor.extract_dict("http://free-stuff.tk")
        assert result["suspicious_tld"] == 1.0

    def test_brand_in_subdomain(self):
        result = self.extractor.extract_dict("http://paypal.evil-domain.com/login")
        assert result["brand_in_subdomain"] == 1.0

    def test_shortened_url(self):
        result = self.extractor.extract_dict("https://bit.ly/abc123")
        assert result["is_shortened"] == 1.0

    def test_prepends_scheme_if_missing(self):
        features = self.extractor.extract("www.example.com")
        assert len(features) == len(URLFeatureExtractor.FEATURE_NAMES)

    def test_entropy_positive(self):
        result = self.extractor.extract_dict("https://example.com/path?q=test")
        assert result["entropy"] > 0


class TestEmailFeatureExtractor:
    def setup_method(self):
        self.extractor = EmailFeatureExtractor()

    def test_extract_returns_correct_length(self):
        features = self.extractor.extract("Hello, this is a test email.")
        assert len(features) == len(EmailFeatureExtractor.FEATURE_NAMES)

    def test_extract_dict_keys(self):
        result = self.extractor.extract_dict("Test body")
        assert set(result.keys()) == set(EmailFeatureExtractor.FEATURE_NAMES)

    def test_urgency_detection(self):
        phish_body = "URGENT: Your account has been suspended. Act now immediately!"
        result = self.extractor.extract_dict(phish_body)
        assert result["urgency_score"] >= 2

    def test_credential_detection(self):
        body = "Please enter your password and username to verify identity."
        result = self.extractor.extract_dict(body)
        assert result["credential_score"] >= 2

    def test_reward_detection(self):
        body = "Congratulations! You have won a cash prize of million dollars."
        result = self.extractor.extract_dict(body)
        assert result["reward_score"] >= 2

    def test_link_counting(self):
        body = "Visit https://evil.com and https://bad.com for details."
        result = self.extractor.extract_dict(body)
        assert result["num_links"] == 2
        assert result["num_unique_domains"] == 2

    def test_html_stripping(self):
        body = "<html><body><p>Hello <b>world</b></p></body></html>"
        result = self.extractor.extract_dict(body)
        assert result["has_html"] == 1.0

    def test_sender_mismatch(self):
        body = "Click https://evil-site.com to verify."
        result = self.extractor.extract_dict(body, sender="support@legit-bank.com")
        assert result["sender_name_mismatch_proxy"] == 1.0

    def test_caps_ratio(self):
        body = "THIS IS ALL CAPS TEXT"
        result = self.extractor.extract_dict(body)
        assert result["caps_ratio"] > 0.8

    def test_impersonation_detection(self):
        body = "Dear valued customer, this is from Apple Support. Do not reply to this automated message."
        result = self.extractor.extract_dict(body)
        assert result["impersonation_score"] >= 2

    def test_manipulation_detection(self):
        body = "For your protection, we detected unusual sign-in activity. Our records show a mandatory update is needed."
        result = self.extractor.extract_dict(body)
        assert result["manipulation_score"] >= 2

    def test_suspicious_link_tld(self):
        body = "Click https://verify-account.tk/login to continue."
        result = self.extractor.extract_dict(body)
        assert result["has_suspicious_link_tld"] == 1.0

    def test_subject_urgency(self):
        result = self.extractor.extract_dict(
            "Click the link below", subject="URGENT: Action required immediately"
        )
        assert result["subject_urgency_score"] >= 2

    def test_subject_caps_ratio(self):
        result = self.extractor.extract_dict(
            "See below", subject="ACCOUNT SUSPENDED"
        )
        assert result["subject_caps_ratio"] > 0.8

    def test_clean_email_low_scores(self):
        body = "Hi, just wanted to follow up on our meeting from last week."
        result = self.extractor.extract_dict(body)
        assert result["urgency_score"] == 0
        assert result["credential_score"] == 0
        assert result["reward_score"] == 0
        assert result["impersonation_score"] == 0
        assert result["manipulation_score"] == 0
        assert result["has_suspicious_link_tld"] == 0.0
