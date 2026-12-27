"""Hybrid Investigative Information Extraction Agent.

Combines:
- Deterministic Indian/Global cybercrime validators (phone, UPI VPA, IFSC, bank acct, crypto, URL, domain, email, TG/WA handles)
- Contextual claim patterns (aliases/names, claimed locations, organizations, advertised schemes/products)
- Exact character-span anchoring ([span_start, span_end]) linked to raw_message_id
- Strict 3-tier Epistemic Classification:
    DIRECTLY_OBSERVED | UNVERIFIED_CLAIM | AI_INFERENCE
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Set, Tuple
from urllib.parse import urlparse


@dataclass
class ExtractedAtom:
    indicator_type: str
    raw_value: str
    normalized_value: str
    epistemic_class: str  # DIRECTLY_OBSERVED | UNVERIFIED_CLAIM | AI_INFERENCE
    confidence: float
    span_start: int
    span_end: int
    source_excerpt: str


def _excerpt(text: str, start: int, end: int, pad: int = 35) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    return text[s:e].replace("\n", " ").strip()


def _normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    if len(digits) == 10:
        return f"+91{digits}"
    return digits


def _defang_url(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://")


# Deterministic rules (Directly Observed)
_DETERMINISTIC_RULES: List[Tuple[str, re.Pattern[str], float]] = [
    ("upi_id", re.compile(r"\b[a-zA-Z0-9._-]{3,64}@(?:ybl|okaxis|oksbi|okicici|okhdfcbank|axl|ibl|paytm|upi|fbl|apl|sbi|icici|hdfc)\b", re.I), 0.97),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.96),
    ("phone", re.compile(r"(?:\+91[-\s]?|0)?[6-9]\d{4}[-\s]?\d{5}\b"), 0.93),
    ("ifsc", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), 0.95),
    ("bank_account", re.compile(r"(?:a/c|acct|account)\s*(?:no\.?|number|#|:)?\s*(\d{9,18})\b", re.I), 0.88),
    ("crypto_wallet", re.compile(r"\b(?:0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39})\b"), 0.96),
    ("telegram_id", re.compile(r"(?:https?://)?t\.me/([A-Za-z0-9_]{4,32})\b", re.I), 0.94),
    ("whatsapp_id", re.compile(r"(?:https?://)?wa\.me/(\d{10,15})\b", re.I), 0.94),
    ("url", re.compile(r"https?://[^\s\"'<>),]+", re.I), 0.95),
    ("social_handle", re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z][A-Za-z0-9_.]{3,28}\b"), 0.84),
]

# Contextual claim rules (Unverified Claim — suspect-asserted facts!)
_CLAIM_RULES: List[Tuple[str, re.Pattern[str], float]] = [
    ("name_alias", re.compile(r"(?:my name is|i am|i'm|this is|en peru|naan)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)", re.I), 0.72),
    ("location", re.compile(r"(?:from|based in|office (?:is )?(?:in|at)|located (?:in|at))\s+([A-Z][a-zA-Z.]+(?:\s+[A-Z][a-zA-Z]+)?)", re.I), 0.70),
    ("organization", re.compile(r"(?:company|firm|agency|bank|store|team)\s+(?:name\s+is\s+|is\s+|:?\s*)([A-Z][A-Za-z0-9&.\- ]{2,35})", re.I), 0.68),
    ("product_scheme", re.compile(r"((?:guaranteed|daily|weekly)\s+(?:profit|return|income|earning)[^.!?\n]{0,45}|(?:VIP|premium)\s+(?:group|plan|task)[^.!?\n]{0,35}|₹\s?[\d,]{2,10}(?:\s*(?:fee|deposit|registration|charge))?)", re.I), 0.76),
]


class InformationExtractor:
    def extract(self, text: str) -> List[ExtractedAtom]:
        atoms: List[ExtractedAtom] = []
        seen: Set[Tuple[str, str]] = set()
        email_spans: List[Tuple[int, int]] = []

        # Pass 1: Deterministic Identifiers
        for ind_type, pattern, conf in _DETERMINISTIC_RULES:
            for match in pattern.finditer(text):
                start, end = match.span()
                raw = match.group(1) if ind_type in ("bank_account",) else match.group(0)
                if ind_type == "email":
                    email_spans.append((start, end))
                # Prevent capturing email domain part as a @social_handle
                if ind_type == "social_handle" and any(es <= start <= ee for es, ee in email_spans):
                    continue

                if ind_type == "phone":
                    norm = _normalize_phone(raw)
                elif ind_type == "upi_id":
                    norm = raw.lower()
                elif ind_type == "url":
                    norm = raw.rstrip(".,;").lower()
                    raw = _defang_url(raw.rstrip(".,;"))
                elif ind_type == "telegram_id":
                    norm = f"tg:{match.group(1).lower()}"
                elif ind_type == "whatsapp_id":
                    norm = f"wa:{_normalize_phone(match.group(1))}"
                else:
                    norm = raw.strip().lower()

                if (ind_type, norm) in seen:
                    continue
                seen.add((ind_type, norm))

                atoms.append(
                    ExtractedAtom(
                        indicator_type=ind_type,
                        raw_value=raw,
                        normalized_value=norm,
                        epistemic_class="DIRECTLY_OBSERVED",
                        confidence=conf,
                        span_start=start,
                        span_end=end,
                        source_excerpt=_excerpt(text, start, end),
                    )
                )

                # Also extract domain indicator from URL
                if ind_type == "url":
                    host = (urlparse(norm).hostname or "").lower()
                    if host and ("domain", host) not in seen:
                        seen.add(("domain", host))
                        atoms.append(
                            ExtractedAtom(
                                indicator_type="domain",
                                raw_value=host,
                                normalized_value=host,
                                epistemic_class="DIRECTLY_OBSERVED",
                                confidence=0.95,
                                span_start=start,
                                span_end=end,
                                source_excerpt=_excerpt(text, start, end),
                            )
                        )

        # Pass 2: Suspect-asserted Claims (always tagged UNVERIFIED_CLAIM)
        stopwords = {"here", "sorry", "ready", "fine", "okay", "sure", "very", "now", "sending", "waiting", "calling"}
        for ind_type, pattern, conf in _CLAIM_RULES:
            for match in pattern.finditer(text):
                raw = (match.group(1) if match.lastindex else match.group(0)).strip(" .,:;")
                if len(raw) < 3 or raw.lower() in stopwords:
                    continue
                start, end = match.span()
                norm = re.sub(r"\s+", " ", raw.lower())
                if (ind_type, norm) in seen:
                    continue
                seen.add((ind_type, norm))
                atoms.append(
                    ExtractedAtom(
                        indicator_type=ind_type,
                        raw_value=raw,
                        normalized_value=norm,
                        epistemic_class="UNVERIFIED_CLAIM",
                        confidence=conf,
                        span_start=start,
                        span_end=end,
                        source_excerpt=_excerpt(text, start, end),
                    )
                )

        return atoms
