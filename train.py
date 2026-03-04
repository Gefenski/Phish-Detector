"""Train phishing detection models and save them to disk."""

import sys
from pathlib import Path

import numpy as np
from sklearn.model_selection import cross_val_score

from phish_detector.data_generator import generate_url_dataset, generate_email_dataset
from phish_detector.models.classifier import (
    PhishClassifier,
    DEFAULT_URL_MODEL,
    DEFAULT_EMAIL_MODEL,
)


def train_url_model(n_samples: int = 8000) -> None:
    print(f"Generating {n_samples} synthetic URL samples...")
    df = generate_url_dataset(n_samples=n_samples)
    X = df.drop(columns=["label"]).values
    y = df["label"].values

    clf = PhishClassifier()
    clf.build("random_forest")

    print("Cross-validating URL model...")
    scores = cross_val_score(clf.pipeline, X, y, cv=5, scoring="f1")
    print(f"  F1 scores: {np.round(scores, 3)}")
    print(f"  Mean F1:   {scores.mean():.3f} (+/- {scores.std():.3f})")

    print("Training final URL model on full dataset...")
    metrics = clf.train(X, y)
    print(f"  Train accuracy: {metrics['train_accuracy']:.3f}")

    clf.save(DEFAULT_URL_MODEL)
    print(f"  Saved to {DEFAULT_URL_MODEL}\n")


def train_email_model(n_samples: int = 8000) -> None:
    print(f"Generating {n_samples} synthetic email samples...")
    df = generate_email_dataset(n_samples=n_samples)
    X = df.drop(columns=["label"]).values
    y = df["label"].values

    clf = PhishClassifier()
    clf.build("random_forest")

    print("Cross-validating email model...")
    scores = cross_val_score(clf.pipeline, X, y, cv=5, scoring="f1")
    print(f"  F1 scores: {np.round(scores, 3)}")
    print(f"  Mean F1:   {scores.mean():.3f} (+/- {scores.std():.3f})")

    print("Training final email model on full dataset...")
    metrics = clf.train(X, y)
    print(f"  Train accuracy: {metrics['train_accuracy']:.3f}")

    clf.save(DEFAULT_EMAIL_MODEL)
    print(f"  Saved to {DEFAULT_EMAIL_MODEL}\n")


if __name__ == "__main__":
    print("=" * 50)
    print("  Phish Detector - Model Training")
    print("=" * 50 + "\n")

    train_url_model()
    train_email_model()

    print("All models trained successfully!")
