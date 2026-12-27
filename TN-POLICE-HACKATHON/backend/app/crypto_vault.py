"""Cryptographic Forensic Vault: Merkle SHA-256 Chain, Credential Encryption & DLP Proxy."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict, List, Tuple

from cryptography.fernet import Fernet, InvalidToken


def canonical_json(data: Any) -> str:
    """Deterministic JSON serialization used for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def compute_chained_hash(prev_hash: str, record_payload: Dict[str, Any]) -> str:
    """Compute Merkle-style chained SHA-256 hash linking each raw evidence record."""
    material = f"{prev_hash}|{canonical_json(record_payload)}"
    return sha256_text(material)


class CredentialVault:
    """Encrypts platform credentials at rest using Fernet (AES-128-CBC + HMAC-SHA256)."""

    def __init__(self, master_key: str = "") -> None:
        self._key = self._normalize_key(master_key)
        self._fernet = Fernet(self._key)

    @staticmethod
    def _normalize_key(master_key: str) -> bytes:
        if master_key:
            raw = master_key.encode("utf-8")
            try:
                Fernet(raw)
                return raw
            except Exception:
                digest = hashlib.sha256(raw).digest()
                return base64.urlsafe_b64encode(digest)
        # Deterministic dev-only fallback key derived from fixed notice (override in prod!)
        return base64.urlsafe_b64encode(hashlib.sha256(b"netra-hive-dev-vault-key").digest())

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            return ""


class DLPRedactor:
    """Masks sensitive police identifiers before transmitting text to external cloud LLMs."""

    _PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
        ("CASE_REF", re.compile(r"\b(?:FIR|CSR|NCRP|CASE)[-/ ]?\d{2,6}(?:[-/]\d{2,6})?\b", re.I)),
        ("OFFICER_TAG", re.compile(r"\b(?:Inspector|SI|DSP|SP|ACP)\s+[A-Z][a-z]+\b")),
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
        ("PHONE", re.compile(r"(?:\+91[-\s]?)?[6-9]\d{9}\b")),
    ]

    @classmethod
    def redact(cls, text: str) -> Tuple[str, Dict[str, str]]:
        """Replace sensitive literals with reversible placeholders."""
        mapping: Dict[str, str] = {}
        counter = 0
        redacted = text

        for label, pattern in cls._PATTERNS:
            def _sub(match: re.Match[str], lbl: str = label) -> str:
                nonlocal counter
                original = match.group(0)
                counter += 1
                token = f"[{lbl}_{counter}]"
                mapping[token] = original
                return token

            redacted = pattern.sub(_sub, redacted)

        return redacted, mapping

    @staticmethod
    def restore(text: str, mapping: Dict[str, str]) -> str:
        restored = text
        for token, original in mapping.items():
            restored = restored.replace(token, original)
        return restored
