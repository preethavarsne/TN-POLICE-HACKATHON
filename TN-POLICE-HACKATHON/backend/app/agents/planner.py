"""BDI Strategy Planner & Multilingual Conversation Management Agent.

Key Innovation:
- Tracks known IOCs vs. high-value missing IOCs (never re-asks already disclosed info!).
- Picks the single highest information-gain follow-up probe organically.
- Detects Tamil / Tanglish / English / Hindi code-switching and mirrors naturally.
- Dynamically pivots when contradictions or unexpected disclosures appear.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from .llm_client import LLMClient

# Priority investigative slots (ordered by intelligence value)
_INFO_SLOTS: List[Tuple[str, str, str, str]] = [
    (
        "upi_id",
        "Obtain payment identifier (UPI/bank rail)",
        "To understand the exact payment flow, could you share which official UPI ID or payment option is used for this registration?",
        "Bro, payment confirm panna exact ah entha UPI ID illa payment option use pannanum?",
    ),
    (
        "url",
        "Obtain portal / website / app link",
        "Is there an official website or registration page where I can check the full details and company terms before deciding?",
        "Idha check panna official website link edhachum iruka? First details paathutu proceed pannuren.",
    ),
    (
        "phone",
        "Obtain backup phone / support contact",
        "In case I have questions during the process, what is the direct support phone number or office contact?",
        "Doubt vandha direct ah call panna support number illa WhatsApp number iruka?",
    ),
    (
        "organization",
        "Clarify claimed organization & legitimacy",
        "Which registered company or team manages this program, and who handles the onboarding confirmation?",
        "Indha program run panra company name enna, yaar confirm pannuvaanga?",
    ),
    (
        "location",
        "Determine claimed operating location",
        "Where is your team's main office located so I know which regional branch handles support?",
        "Ungaloda main office enga iruku? Regional branch details therinjuka ketten.",
    ),
]


def _detect_language(text: str, configured: str) -> str:
    if configured and configured != "auto":
        return configured
    if re.search(r"[\u0B80-\u0BFF]", text):
        return "ta"
    if re.search(r"\b(anna|bro|pannunga|iruku|sollunga|udane|panra|keten|enna|nga|la|da)\b", text, re.I):
        return "tanglish"
    if re.search(r"[\u0900-\u097F]", text):
        return "hi"
    return "en"


class StrategyAndConversationAgent:
    def __init__(self, llm: LLMClient) -> None:
        self.llm = llm

    def plan_next_probe(
        self,
        known_types: Set[str],
        has_contradiction: bool,
        contradiction_note: str,
        last_message: str,
        language: str,
    ) -> Dict[str, str]:
        lang = _detect_language(last_message, language)
        missing = [s[0] for s in _INFO_SLOTS if s[0] not in known_types]

        if has_contradiction and contradiction_note:
            return {
                "target_slot": "contradiction_clarification",
                "objective": "Politely clarify newly detected contradiction without raising suspicion.",
                "fallback_reply": (
                    f"Wait, I got slightly confused because earlier details looked different—could you quickly confirm which detail is final?"
                    if lang != "tanglish"
                    else "Konjam confuse aaguthu bro, munnadi sonnadhum ippo sonnadhum vera maari iruku. Final correct detail enna nu confirm pannunga?"
                ),
                "language": lang,
                "missing_slots": missing,
            }

        for slot_type, goal, en_q, ta_q in _INFO_SLOTS:
            if slot_type not in known_types:
                return {
                    "target_slot": slot_type,
                    "objective": goal,
                    "fallback_reply": ta_q if lang in ("tanglish", "ta") else en_q,
                    "language": lang,
                    "missing_slots": missing,
                }

        return {
            "target_slot": "corroboration_wrap",
            "objective": "Gather secondary timeline/process details without requesting forbidden actions.",
            "fallback_reply": (
                "Thanks for sharing those details. How long does confirmation usually take after submission, and will I receive a written receipt?"
                if lang != "tanglish"
                else "Thanks details share pannadhuku. Submit pannadhu apram confirm aaga evlo neram aagum, receipt kudupingala?"
            ),
            "language": lang,
            "missing_slots": [],
        }

    async def generate_reply(
        self,
        *,
        objective: str,
        persona: str,
        history: List[Dict[str, str]],
        known_indicators: List[str],
        plan: Dict[str, str],
        latest_message: str,
    ) -> Tuple[str, str]:
        """Return (reply_text, engine_used)."""
        system_prompt = (
            "You are an authorized cybercrime investigative honeypot assistant operating strictly under police approval. "
            f"Persona: {persona}. Approved objective: {objective}. "
            f"Language to reply in: {plan['language']}. "
            "RULES: Never ask for OTPs, passwords, PINs, or CVVs. Never threaten or accuse. "
            "Never repeat questions already answered. Never promise or execute real payments. "
            "Keep the reply concise (1-2 natural sentences), polite, curious, and focused ONLY on the strategic goal."
        )
        history_text = "\n".join(f"{h['role'].upper()}: {h['text']}" for h in history[-8:])
        user_prompt = (
            f"Already known indicators (DO NOT re-ask): {', '.join(known_indicators) or 'none'}\n"
            f"Strategic goal for this turn: {plan['objective']}\n"
            f"Recent conversation:\n{history_text}\n\n"
            f"Latest incoming message: {latest_message}\n"
            "Write ONLY the next natural reply."
        )

        llm_reply = await self.llm.generate(system_prompt, user_prompt, temperature=0.45)
        if llm_reply:
            return llm_reply.strip('" '), f"llm:{self.llm.provider}"
        return plan["fallback_reply"], "bdi_deterministic_planner"
