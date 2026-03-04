"""Feature extraction from URLs for phishing detection."""

import re
import math
from urllib.parse import urlparse, parse_qs

import tldextract


SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "pw", "cc", "buzz",
    "club", "work", "date", "racing", "win", "bid", "stream", "download",
    "loan", "trade", "webcam", "party", "review", "science", "accountant",
}

BRAND_KEYWORDS = {
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "chase", "wellsfargo", "bankofamerica", "citibank", "usps",
    "fedex", "dhl", "ups", "irs", "linkedin", "dropbox", "icloud", "outlook",
    "yahoo", "ebay", "walmart", "costco", "target", "bestbuy",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "short.io", "cutt.ly",
}


class URLFeatureExtractor:
    """Extracts numeric features from a URL for phishing classification."""

    FEATURE_NAMES = [
        "url_length",
        "domain_length",
        "path_length",
        "num_dots",
        "num_hyphens",
        "num_underscores",
        "num_slashes",
        "num_query_params",
        "num_fragments",
        "num_digits_in_domain",
        "num_special_chars",
        "has_ip_address",
        "has_at_symbol",
        "has_double_slash_redirect",
        "has_https",
        "suspicious_tld",
        "subdomain_depth",
        "path_depth",
        "brand_in_subdomain",
        "brand_in_path",
        "is_shortened",
        "entropy",
        "digit_ratio",
        "has_port",
        "query_length",
    ]

    def extract(self, url: str) -> list[float]:
        """Extract all features from a URL, returning a fixed-length vector."""
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        parsed = urlparse(url)
        ext = tldextract.extract(url)
        domain = parsed.netloc.split(":")[0].lower()
        path = parsed.path or ""

        return [
            float(len(url)),
            float(len(domain)),
            float(len(path)),
            float(url.count(".")),
            float(url.count("-")),
            float(url.count("_")),
            float(url.count("/")),
            float(len(parse_qs(parsed.query))),
            float(1 if parsed.fragment else 0),
            float(sum(c.isdigit() for c in domain)),
            float(sum(not c.isalnum() and c not in ".-" for c in domain)),
            float(self._has_ip_address(domain)),
            float(1 if "@" in url else 0),
            float(1 if "//" in url[8:] else 0),
            float(1 if parsed.scheme == "https" else 0),
            float(1 if ext.suffix in SUSPICIOUS_TLDS else 0),
            float(max(ext.subdomain.count(".") + 1, 0) if ext.subdomain else 0),
            float(max(path.count("/") - 1, 0)),
            float(self._brand_in_text(ext.subdomain)),
            float(self._brand_in_text(path)),
            float(1 if domain in SHORTENER_DOMAINS else 0),
            float(self._shannon_entropy(url)),
            float(sum(c.isdigit() for c in domain) / max(len(domain), 1)),
            float(1 if ":" in parsed.netloc and parsed.port else 0),
            float(len(parsed.query)),
        ]

    def extract_dict(self, url: str) -> dict[str, float]:
        """Extract features as a named dictionary."""
        values = self.extract(url)
        return dict(zip(self.FEATURE_NAMES, values))

    @staticmethod
    def _has_ip_address(domain: str) -> int:
        ipv4 = re.compile(
            r"^(?:\d{1,3}\.){3}\d{1,3}$"
            r"|0x[0-9a-fA-F]+"
        )
        return 1 if ipv4.search(domain) else 0

    @staticmethod
    def _brand_in_text(text: str) -> int:
        text_lower = text.lower()
        return 1 if any(brand in text_lower for brand in BRAND_KEYWORDS) else 0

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
