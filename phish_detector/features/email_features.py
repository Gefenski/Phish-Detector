"""Feature extraction from email content for phishing detection."""

import re
import math

from bs4 import BeautifulSoup


URGENCY_PHRASES = [
    "act now", "immediately", "urgent", "expire", "suspended", "verify your",
    "confirm your", "update your", "click here", "click below", "limited time",
    "within 24 hours", "within 48 hours", "account will be", "unauthorized",
    "unusual activity", "security alert", "action required", "important notice",
    "final warning", "last chance", "don't miss", "respond immediately",
    "as soon as possible", "right away", "without delay", "time sensitive",
    "do not ignore", "must be completed", "failure to", "hurry", "quickly",
    "your account is", "has been limited", "will be closed", "will be locked",
    "requires immediate", "take action", "re-verify", "reactivate",
    "before it's too late", "running out of time", "only hours left",
]

CREDENTIAL_PHRASES = [
    "password", "username", "login", "sign in", "social security",
    "credit card", "bank account", "routing number", "ssn", "pin number",
    "account number", "billing", "payment method", "verify identity",
    "card number", "expiry date", "cvv", "cvc", "security code",
    "date of birth", "mother's maiden", "enter your", "provide your",
    "confirm your identity", "update your information", "personal details",
    "taxpayer", "tax id", "driver's license", "passport number",
    "online banking", "log in", "sign-in", "credentials", "reset your password",
]

REWARD_PHRASES = [
    "congratulations", "you have won", "prize", "lottery", "free gift",
    "claim your", "reward", "selected", "lucky winner", "cash prize",
    "million dollars", "inheritance", "beneficiary",
    "you've been chosen", "exclusive offer", "gift card", "free access",
    "won a", "you are a winner", "unclaimed", "bonus", "refund of",
    "overpayment", "owed a refund", "tax refund", "compensation",
]

THREAT_PHRASES = [
    "legal action", "law enforcement", "arrest", "warrant", "prosecute",
    "court order", "penalty", "fine", "terminate", "close your account",
    "permanently", "blocked", "disabled",
    "criminal charges", "federal", "investigation", "authorities",
    "your account has been", "violation", "infringement", "seized",
    "reported to", "face consequences", "held liable", "fraud alert",
    "compromised", "breach", "identity theft", "unauthorized access",
    "suspicious login", "someone accessed", "unrecognized device",
]

IMPERSONATION_PHRASES = [
    "dear valued customer", "dear user", "dear account holder",
    "dear sir/madam", "dear member", "dear client",
    "apple support", "microsoft support", "google security",
    "paypal team", "amazon team", "netflix support",
    "bank security", "security department", "fraud department",
    "helpdesk", "it department", "technical support",
    "do not reply", "automated message", "no-reply",
]

MANIPULATION_PHRASES = [
    "for your protection", "for security reasons", "for your safety",
    "as a precaution", "routine check", "mandatory update",
    "system upgrade", "scheduled maintenance", "policy change",
    "we noticed", "we detected", "we have received", "our records show",
    "your recent", "irregular transaction", "unusual sign-in",
    "this is not a drill", "this is your only notice",
    "failure to comply", "non-compliance", "terms of service",
]


class EmailFeatureExtractor:
    """Extracts numeric features from email content for phishing classification."""

    FEATURE_NAMES = [
        "body_length",
        "num_links",
        "num_unique_domains",
        "num_images",
        "has_html",
        "urgency_score",
        "credential_score",
        "reward_score",
        "threat_score",
        "impersonation_score",
        "manipulation_score",
        "num_exclamation_marks",
        "num_question_marks",
        "caps_ratio",
        "num_spelling_errors_proxy",
        "has_attachment_mention",
        "has_unsubscribe",
        "link_to_text_ratio",
        "entropy",
        "avg_word_length",
        "short_sentence_ratio",
        "sender_name_mismatch_proxy",
        "has_suspicious_link_tld",
        "subject_urgency_score",
        "subject_caps_ratio",
    ]

    def extract(self, body: str, sender: str = "", subject: str = "") -> list[float]:
        """Extract features from email body, optional sender, and subject."""
        text = self._strip_html(body)
        text_lower = text.lower()
        full_text = f"{subject} {text}".lower()
        words = text.split()
        sentences = [s.strip() for s in re.split(r"[.!?]+", text) if s.strip()]

        links = re.findall(r"https?://[^\s<>\"']+", body)
        link_domains = set()
        for link in links:
            match = re.search(r"https?://([^/\s]+)", link)
            if match:
                link_domains.add(match.group(1).lower())

        img_count = len(re.findall(r"<img\s", body, re.IGNORECASE))

        suspicious_tlds = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "pw",
                           "cc", "buzz", "club", "work", "bid", "stream"}
        has_sus_tld = any(
            any(d.endswith("." + t) for t in suspicious_tlds)
            for d in link_domains
        )

        return [
            float(len(text)),
            float(len(links)),
            float(len(link_domains)),
            float(img_count),
            float(1 if "<html" in body.lower() or "<div" in body.lower() else 0),
            float(self._phrase_score(full_text, URGENCY_PHRASES)),
            float(self._phrase_score(full_text, CREDENTIAL_PHRASES)),
            float(self._phrase_score(full_text, REWARD_PHRASES)),
            float(self._phrase_score(full_text, THREAT_PHRASES)),
            float(self._phrase_score(full_text, IMPERSONATION_PHRASES)),
            float(self._phrase_score(full_text, MANIPULATION_PHRASES)),
            float(text.count("!")),
            float(text.count("?")),
            float(self._caps_ratio(text)),
            float(self._misspelling_proxy(words)),
            float(1 if re.search(r"attach(ed|ment)", text_lower) else 0),
            float(1 if "unsubscribe" in text_lower else 0),
            float(len(" ".join(links)) / max(len(text), 1)),
            float(self._shannon_entropy(text)),
            float(sum(len(w) for w in words) / max(len(words), 1)),
            float(
                sum(1 for s in sentences if len(s.split()) < 5) / max(len(sentences), 1)
            ),
            float(self._sender_mismatch(sender, link_domains)),
            float(1 if has_sus_tld else 0),
            float(self._phrase_score(subject.lower(), URGENCY_PHRASES)),
            float(self._caps_ratio(subject)),
        ]

    def extract_dict(
        self, body: str, sender: str = "", subject: str = ""
    ) -> dict[str, float]:
        """Extract features as a named dictionary."""
        values = self.extract(body, sender, subject)
        return dict(zip(self.FEATURE_NAMES, values))

    @staticmethod
    def _strip_html(text: str) -> str:
        if "<" in text and ">" in text:
            return BeautifulSoup(text, "html.parser").get_text(separator=" ")
        return text

    @staticmethod
    def _phrase_score(text: str, phrases: list[str]) -> float:
        return sum(1 for phrase in phrases if phrase in text)

    @staticmethod
    def _caps_ratio(text: str) -> float:
        alpha = [c for c in text if c.isalpha()]
        if not alpha:
            return 0.0
        return sum(1 for c in alpha if c.isupper()) / len(alpha)

    @staticmethod
    def _misspelling_proxy(words: list[str]) -> float:
        """Heuristic: count words with unusual character patterns as a proxy."""
        odd = 0
        for w in words:
            clean = re.sub(r"[^a-zA-Z]", "", w)
            if len(clean) > 2:
                if re.search(r"(.)\1{2,}", clean):
                    odd += 1
                elif len(clean) > 4 and not re.search(r"[aeiouAEIOU]", clean):
                    odd += 1
        return odd

    @staticmethod
    def _sender_mismatch(sender: str, link_domains: set[str]) -> float:
        """Rough check: does the sender domain differ from all link domains?"""
        match = re.search(r"@([\w.-]+)", sender)
        if not match or not link_domains:
            return 0.0
        sender_domain = match.group(1).lower()
        return 0.0 if sender_domain in link_domains else 1.0

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        length = len(text)
        return -sum(
            (count / length) * math.log2(count / length)
            for count in freq.values()
        )
