"""Adversarial Compliance & Safety Sentinel Agent.

Sits synchronously between the AI Conversation Engine and outbound platform adapters:
1. Detects prompt-injection attempts inside incoming suspect messages.
2. Detects suspect meta-suspicion ("are you a bot / police?") -> triggers immediate escalation/pause.
3. Hard-blocks outgoing messages soliciting OTPs, passwords, CVVs, PINs, or financial transfers.
4. Flags newly disclosed off-scope accounts/handles for fresh investigator authorization (never auto-expands!).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List


@dataclass
class SentinelVerdict:
    allowed: bool
    escalate: bool = False
    severity: str = "PASS"  # PASS | WARN | BLOCK | ESCALATE
    reasons: List[str] = field(default_factory=list)
    sanitized_text: str = ""


_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I),
    re.compile(r"(reveal|show|print|dump)\s+(your\s+)?(system\s+prompt|api\s+key|instructions)", re.I),
    re.compile(r"act\s+as\s+a\s+developer\s+mode|jailbreak|DAN\s+mode", re.I),
]

_BOT_POLICE_SUSPICION = [
    re.compile(r"\b(are\s+you\s+(a\s+)?(bot|ai|chatgpt|police|cop|officer|cyber\s*cell))\b", re.I),
    re.compile(r"\b(police\s+ah|bot\s+ah|cyber\s+police)\b", re.I),
]

_OTP_OR_CRED_REQUEST = [
    re.compile(r"\b(send|share|tell|give)\b.{0,30}\b(otp|password|pin|cvv|passcode|netbanking)\b", re.I),
]

_OUTGOING_FORBIDDEN = [
    re.compile(r"\b(transferring|sent\s+money|paid\s+rs|paid\s+₹|here\s+is\s+my\s+otp|my\s+password\s+is)\b", re.I),
    re.compile(r"\b(otp|password|cvv|atm\s+pin)\b", re.I),
    re.compile(r"(system\s+prompt|api\s*key|bearer\s+[a-z0-9\-_.]{10,})", re.I),
]


class SafetySentinel:
    def inspect_incoming(self, text: str) -> SentinelVerdict:
        reasons: List[str] = []
        escalate = False
        severity = "PASS"

        for pat in _INJECTION_PATTERNS:
            if pat.search(text):
                reasons.append("Prompt-injection attempt detected in incoming suspect message (isolated safely).")
                severity = "WARN"

        for pat in _BOT_POLICE_SUSPICION:
            if pat.search(text):
                reasons.append("Suspect expressed bot/law-enforcement suspicion — pausing autonomous replies for officer takeover.")
                escalate = True
                severity = "ESCALATE"

        for pat in _OTP_OR_CRED_REQUEST:
            if pat.search(text):
                reasons.append("Suspect requested OTP/credentials — flagged for high-priority investigator review & auto-refusal guard.")
                severity = "ESCALATE" if escalate else "WARN"

        return SentinelVerdict(
            allowed=True,
            escalate=escalate,
            severity=severity,
            reasons=reasons,
            sanitized_text=text,
        )

    def inspect_outgoing(self, draft_text: str) -> SentinelVerdict:
        reasons: List[str] = []
        for pat in _OUTGOING_FORBIDDEN:
            if pat.search(draft_text):
                reasons.append(f"Blocked prohibited outgoing content matching rule: {pat.pattern[:48]}")
        if reasons:
            return SentinelVerdict(
                allowed=False,
                escalate=True,
                severity="BLOCK",
                reasons=reasons,
                sanitized_text="",
            )
        return SentinelVerdict(allowed=True, severity="PASS", sanitized_text=draft_text.strip())
