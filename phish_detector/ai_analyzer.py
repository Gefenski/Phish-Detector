"""Gemini AI-powered deep analysis for phishing detection.

When a GEMINI_API_KEY is set, this module provides contextual analysis
that goes beyond pattern-matching — understanding intent, social engineering
tactics, and subtle deception that rule-based systems miss.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

_client = None
_MODEL = "gemini-2.5-flash"


def _get_client():
    global _client
    if _client is not None:
        return _client
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        from google import genai
        _client = genai.Client(api_key=api_key)
        return _client
    except Exception as e:
        log.warning("Failed to initialise Gemini client: %s", e)
        return None


def is_available() -> bool:
    return _get_client() is not None


@dataclass
class AIAnalysis:
    available: bool = False
    verdict: str = ""
    confidence: float = 0.0
    reasoning: str = ""
    tactics: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        if not self.available:
            return {"available": False, "error": self.error or "Gemini API not configured"}
        return {
            "available": True,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "tactics": self.tactics,
            "recommendations": self.recommendations,
        }


_URL_PROMPT = """\
You are a cybersecurity expert specialising in phishing detection.

Analyse the following URL for phishing indicators. Consider:
- Domain legitimacy and brand impersonation
- URL structure anomalies (encoding, redirects, suspicious paths)
- Social engineering intent behind the URL
- Known phishing patterns and attack vectors

URL: {url}

The local ML model assigned a threat score of {score}/100 ({risk_level}) and detected these signals:
{signals}

Respond with ONLY valid JSON (no markdown, no code fences):
{{
  "verdict": "safe" | "suspicious" | "phishing",
  "confidence": <0.0-1.0>,
  "reasoning": "<2-3 sentence explanation of your analysis>",
  "tactics": ["<specific tactic or deception technique identified>", ...],
  "recommendations": ["<actionable advice for the user>", ...]
}}"""

_EMAIL_PROMPT = """\
You are a cybersecurity expert specialising in phishing email detection.

Analyse the following email for phishing indicators. Consider:
- Social engineering and manipulation tactics
- Impersonation and authority exploitation
- Urgency and fear-based pressure
- Credential harvesting attempts
- Link legitimacy within the email
- Linguistic red flags (grammar, tone inconsistencies)

Sender: {sender}
Subject: {subject}
Body:
{body}

The local ML model assigned a threat score of {score}/100 ({risk_level}) and detected these signals:
{signals}

Respond with ONLY valid JSON (no markdown, no code fences):
{{
  "verdict": "safe" | "suspicious" | "phishing",
  "confidence": <0.0-1.0>,
  "reasoning": "<2-3 sentence explanation of your analysis>",
  "tactics": ["<specific social engineering tactic identified>", ...],
  "recommendations": ["<actionable advice for the user>", ...]
}}"""


def analyze_url(url: str, ml_score: float, ml_risk: str, ml_signals: list[str]) -> AIAnalysis:
    client = _get_client()
    if not client:
        return AIAnalysis(available=False)

    prompt = _URL_PROMPT.format(
        url=url,
        score=ml_score,
        risk_level=ml_risk,
        signals="\n".join(f"- {s}" for s in ml_signals) if ml_signals else "None",
    )
    return _call_gemini(client, prompt)


def analyze_email(
    body: str,
    sender: str,
    subject: str,
    ml_score: float,
    ml_risk: str,
    ml_signals: list[str],
) -> AIAnalysis:
    client = _get_client()
    if not client:
        return AIAnalysis(available=False)

    prompt = _EMAIL_PROMPT.format(
        sender=sender or "(not provided)",
        subject=subject or "(not provided)",
        body=body[:3000],
        score=ml_score,
        risk_level=ml_risk,
        signals="\n".join(f"- {s}" for s in ml_signals) if ml_signals else "None",
    )
    return _call_gemini(client, prompt)


def _call_gemini(client, prompt: str) -> AIAnalysis:
    try:
        response = client.models.generate_content(
            model=_MODEL,
            contents=prompt,
        )
        text = response.text.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text[3:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()

        data = json.loads(text)
        return AIAnalysis(
            available=True,
            verdict=data.get("verdict", "unknown"),
            confidence=float(data.get("confidence", 0.0)),
            reasoning=data.get("reasoning", ""),
            tactics=data.get("tactics", []),
            recommendations=data.get("recommendations", []),
        )
    except json.JSONDecodeError as e:
        log.warning("Gemini returned invalid JSON: %s", e)
        return AIAnalysis(available=True, error="AI returned an unparseable response")
    except Exception as e:
        log.warning("Gemini API call failed: %s", e)
        return AIAnalysis(available=False, error=str(e))
