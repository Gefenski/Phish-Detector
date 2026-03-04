"""Synthetic training data generator for phishing detection models.

Generates realistic feature vectors based on statistical distributions observed
in real phishing vs. legitimate URL and email datasets.
"""

import numpy as np
import pandas as pd

from phish_detector.features.url_features import URLFeatureExtractor
from phish_detector.features.email_features import EmailFeatureExtractor


def generate_url_dataset(n_samples: int = 5000, seed: int = 42) -> pd.DataFrame:
    """Generate synthetic URL feature data with labels.

    Feature distributions are modeled after patterns from known phishing
    research (longer URLs, more special characters, IP usage, etc.).
    """
    rng = np.random.RandomState(seed)
    n_phish = n_samples // 2
    n_legit = n_samples - n_phish

    feature_names = URLFeatureExtractor.FEATURE_NAMES
    records = []

    for _ in range(n_legit):
        records.append(_sample_legit_url(rng))

    for _ in range(n_phish):
        records.append(_sample_phish_url(rng))

    df = pd.DataFrame(records, columns=feature_names)
    df["label"] = [0] * n_legit + [1] * n_phish
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


def generate_email_dataset(n_samples: int = 5000, seed: int = 42) -> pd.DataFrame:
    """Generate synthetic email feature data with labels."""
    rng = np.random.RandomState(seed)
    n_phish = n_samples // 2
    n_legit = n_samples - n_phish

    feature_names = EmailFeatureExtractor.FEATURE_NAMES
    records = []

    for _ in range(n_legit):
        records.append(_sample_legit_email(rng))

    for _ in range(n_phish):
        records.append(_sample_phish_email(rng))

    df = pd.DataFrame(records, columns=feature_names)
    df["label"] = [0] * n_legit + [1] * n_phish
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


def _sample_legit_url(rng: np.random.RandomState) -> list[float]:
    return [
        rng.normal(45, 15),       # url_length
        rng.normal(15, 5),        # domain_length
        rng.normal(12, 8),        # path_length
        rng.choice([2, 3], p=[0.6, 0.4]),  # num_dots
        rng.choice([0, 1], p=[0.8, 0.2]),  # num_hyphens
        rng.choice([0, 1], p=[0.9, 0.1]),  # num_underscores
        rng.choice([2, 3, 4], p=[0.3, 0.5, 0.2]),  # num_slashes
        rng.choice([0, 1, 2], p=[0.5, 0.3, 0.2]),  # num_query_params
        rng.choice([0, 1], p=[0.9, 0.1]),  # num_fragments
        rng.choice([0, 1], p=[0.85, 0.15]),  # num_digits_in_domain
        0.0,                      # num_special_chars
        0.0,                      # has_ip_address
        0.0,                      # has_at_symbol
        0.0,                      # has_double_slash_redirect
        1.0,                      # has_https
        0.0,                      # suspicious_tld
        rng.choice([0, 1], p=[0.7, 0.3]),  # subdomain_depth
        rng.choice([1, 2, 3], p=[0.4, 0.4, 0.2]),  # path_depth
        0.0,                      # brand_in_subdomain
        0.0,                      # brand_in_path
        0.0,                      # is_shortened
        rng.normal(3.8, 0.4),     # entropy
        rng.uniform(0, 0.1),      # digit_ratio
        0.0,                      # has_port
        rng.normal(10, 15),       # query_length
    ]


def _sample_phish_url(rng: np.random.RandomState) -> list[float]:
    return [
        rng.normal(85, 25),       # url_length (longer)
        rng.normal(28, 10),       # domain_length (longer)
        rng.normal(30, 15),       # path_length (deeper)
        rng.choice([3, 4, 5, 6], p=[0.2, 0.3, 0.3, 0.2]),  # num_dots (more)
        rng.choice([1, 2, 3], p=[0.3, 0.4, 0.3]),  # num_hyphens (more)
        rng.choice([0, 1, 2], p=[0.4, 0.3, 0.3]),  # num_underscores
        rng.choice([3, 4, 5, 6], p=[0.2, 0.3, 0.3, 0.2]),  # num_slashes
        rng.choice([0, 1, 2, 3], p=[0.2, 0.3, 0.3, 0.2]),  # num_query_params
        rng.choice([0, 1], p=[0.6, 0.4]),  # num_fragments
        rng.choice([0, 1, 2, 3], p=[0.2, 0.3, 0.3, 0.2]),  # num_digits_in_domain
        rng.choice([0, 1, 2], p=[0.3, 0.4, 0.3]),  # num_special_chars
        rng.choice([0, 1], p=[0.75, 0.25]),  # has_ip_address
        rng.choice([0, 1], p=[0.85, 0.15]),  # has_at_symbol
        rng.choice([0, 1], p=[0.7, 0.3]),   # has_double_slash_redirect
        rng.choice([0, 1], p=[0.6, 0.4]),   # has_https (less often)
        rng.choice([0, 1], p=[0.5, 0.5]),   # suspicious_tld
        rng.choice([1, 2, 3], p=[0.3, 0.4, 0.3]),  # subdomain_depth (deeper)
        rng.choice([2, 3, 4, 5], p=[0.2, 0.3, 0.3, 0.2]),  # path_depth
        rng.choice([0, 1], p=[0.6, 0.4]),   # brand_in_subdomain
        rng.choice([0, 1], p=[0.5, 0.5]),   # brand_in_path
        rng.choice([0, 1], p=[0.8, 0.2]),   # is_shortened
        rng.normal(4.5, 0.5),     # entropy (higher)
        rng.uniform(0.05, 0.3),   # digit_ratio (higher)
        rng.choice([0, 1], p=[0.8, 0.2]),   # has_port
        rng.normal(30, 20),       # query_length (longer)
    ]


def _sample_legit_email(rng: np.random.RandomState) -> list[float]:
    return [
        rng.normal(800, 300),     # body_length
        rng.choice([0, 1, 2], p=[0.3, 0.4, 0.3]),  # num_links
        rng.choice([0, 1], p=[0.4, 0.6]),           # num_unique_domains
        rng.choice([0, 1], p=[0.7, 0.3]),            # num_images
        rng.choice([0, 1], p=[0.4, 0.6]),            # has_html
        rng.choice([0, 1], p=[0.85, 0.15]),          # urgency_score
        0.0,                      # credential_score
        0.0,                      # reward_score
        0.0,                      # threat_score
        0.0,                      # impersonation_score
        rng.choice([0, 1], p=[0.85, 0.15]),  # manipulation_score
        rng.choice([0, 1], p=[0.8, 0.2]),  # num_exclamation_marks
        rng.choice([0, 1, 2], p=[0.5, 0.3, 0.2]),  # num_question_marks
        rng.uniform(0.01, 0.08),  # caps_ratio (low)
        0.0,                      # num_spelling_errors_proxy
        rng.choice([0, 1], p=[0.7, 0.3]),  # has_attachment_mention
        rng.choice([0, 1], p=[0.4, 0.6]),  # has_unsubscribe
        rng.uniform(0, 0.1),      # link_to_text_ratio (low)
        rng.normal(4.2, 0.3),     # entropy
        rng.normal(5.0, 0.8),     # avg_word_length
        rng.uniform(0.05, 0.25),  # short_sentence_ratio
        0.0,                      # sender_name_mismatch_proxy
        0.0,                      # has_suspicious_link_tld
        0.0,                      # subject_urgency_score
        rng.uniform(0.0, 0.15),   # subject_caps_ratio
    ]


def _sample_phish_email(rng: np.random.RandomState) -> list[float]:
    return [
        rng.normal(500, 200),     # body_length (shorter)
        rng.choice([2, 3, 4, 5], p=[0.2, 0.3, 0.3, 0.2]),  # num_links (more)
        rng.choice([1, 2, 3], p=[0.3, 0.4, 0.3]),  # num_unique_domains (more)
        rng.choice([0, 1, 2, 3], p=[0.2, 0.3, 0.3, 0.2]),  # num_images
        rng.choice([0, 1], p=[0.2, 0.8]),   # has_html (usually)
        rng.choice([2, 3, 4, 5, 6], p=[0.1, 0.2, 0.3, 0.25, 0.15]),  # urgency_score (higher)
        rng.choice([1, 2, 3, 4], p=[0.2, 0.3, 0.3, 0.2]),  # credential_score (high)
        rng.choice([0, 1, 2, 3], p=[0.3, 0.3, 0.2, 0.2]),  # reward_score
        rng.choice([0, 1, 2, 3], p=[0.2, 0.3, 0.3, 0.2]),  # threat_score
        rng.choice([1, 2, 3, 4], p=[0.2, 0.3, 0.3, 0.2]),  # impersonation_score (high)
        rng.choice([1, 2, 3, 4, 5], p=[0.15, 0.2, 0.3, 0.2, 0.15]),  # manipulation_score (high)
        rng.choice([1, 2, 3, 4], p=[0.2, 0.3, 0.3, 0.2]),  # num_exclamation_marks
        rng.choice([0, 1, 2], p=[0.3, 0.4, 0.3]),  # num_question_marks
        rng.uniform(0.05, 0.25),  # caps_ratio (higher)
        rng.choice([0, 1, 2, 3], p=[0.3, 0.3, 0.2, 0.2]),  # spelling errors
        rng.choice([0, 1], p=[0.6, 0.4]),  # has_attachment_mention
        rng.choice([0, 1], p=[0.8, 0.2]),  # has_unsubscribe (less often)
        rng.uniform(0.1, 0.5),    # link_to_text_ratio (higher)
        rng.normal(3.8, 0.4),     # entropy
        rng.normal(4.5, 1.0),     # avg_word_length
        rng.uniform(0.2, 0.5),    # short_sentence_ratio (more short sentences)
        rng.choice([0, 1], p=[0.4, 0.6]),  # sender_name_mismatch_proxy
        rng.choice([0, 1], p=[0.4, 0.6]),  # has_suspicious_link_tld
        rng.choice([1, 2, 3], p=[0.3, 0.4, 0.3]),  # subject_urgency_score (high)
        rng.uniform(0.1, 0.6),    # subject_caps_ratio (higher)
    ]
