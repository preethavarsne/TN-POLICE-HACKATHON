"""Multi-Agent Cognitive Hive Orchestrator.

Coordinates all 7 agents deterministically with full Glass-Box tracing:
1. Safety Sentinel (incoming prompt-injection / bot-suspicion check)
2. Information Extraction Agent (span-anchored hybrid extraction)
3. Contradiction & Temporal Fact Agent
4. Intelligence Correlation Agent (3-tier weighted cross-platform matching)
5. Profiling & MO Analysis Agent
6. BDI Strategy Planner & Conversation Management Agent
7. Safety Sentinel (pre-send firewall before dispatching to platform adapter)
"""
from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..adapters.registry import AdapterRegistry
from ..db import (
    AgentTrace,
    Conversation,
    ExtractedIndicator,
    RawMessage,
    RawPlatformError,
    append_raw_message,
    log_audit,
)
from .contradiction import ContradictionDetector
from .correlation import CorrelationEngine
from .extraction import InformationExtractor
from .llm_client import LLMClient
from .planner import StrategyAndConversationAgent
from .profiler import ProfilingAgent
from .sentinel import SafetySentinel


class HiveOrchestrator:
    def __init__(self, llm: LLMClient, adapters: AdapterRegistry) -> None:
        self.sentinel = SafetySentinel()
        self.extractor = InformationExtractor()
        self.contradictions = ContradictionDetector()
        self.correlator = CorrelationEngine()
        self.profiler = ProfilingAgent()
        self.planner = StrategyAndConversationAgent(llm)
        self.adapters = adapters

    def _trace(self, db: Session, conv_id: int, agent: str, action: str, summary: str, payload: Dict[str, Any] | None = None) -> None:
        db.add(
            AgentTrace(
                conversation_id=conv_id,
                agent_name=agent,
                action=action,
                reasoning_summary=summary,
                decision_payload_json=payload or {},
            )
        )
        db.flush()

    async def process_incoming_message(
        self,
        db: Session,
        conversation: Conversation,
        raw_msg: RawMessage,
        dispatch_live: bool = True,
    ) -> Dict[str, Any]:
        # 1. Safety Sentinel (Incoming Scan)
        in_verdict = self.sentinel.inspect_incoming(raw_msg.body)
        self._trace(
            db,
            conversation.id,
            "SafetySentinel",
            "INCOMING_SCAN",
            f"Severity={in_verdict.severity}. " + ("; ".join(in_verdict.reasons) or "No policy violation detected."),
            {"severity": in_verdict.severity, "escalate": in_verdict.escalate, "reasons": in_verdict.reasons},
        )

        # 2. Information Extraction (linked to raw_msg.id + exact character offsets!)
        atoms = self.extractor.extract(raw_msg.body)
        new_indicators: List[ExtractedIndicator] = []
        for atom in atoms:
            exists = db.execute(
                select(ExtractedIndicator).where(
                    ExtractedIndicator.conversation_id == conversation.id,
                    ExtractedIndicator.indicator_type == atom.indicator_type,
                    ExtractedIndicator.normalized_value == atom.normalized_value,
                    ExtractedIndicator.raw_message_id == raw_msg.id,
                )
            ).scalar_one_or_none()
            if exists:
                continue
            ind = ExtractedIndicator(
                case_id=conversation.case_id,
                conversation_id=conversation.id,
                raw_message_id=raw_msg.id,
                platform=conversation.platform,
                indicator_type=atom.indicator_type,
                raw_value=atom.raw_value,
                normalized_value=atom.normalized_value,
                epistemic_class=atom.epistemic_class,
                confidence=atom.confidence,
                span_start=atom.span_start,
                span_end=atom.span_end,
                source_excerpt=atom.source_excerpt,
            )
            db.add(ind)
            new_indicators.append(ind)
        db.flush()
        self._trace(
            db,
            conversation.id,
            "InformationExtractor",
            "EXTRACT_INDICATORS",
            f"Extracted {len(new_indicators)} new indicator(s) anchored to raw_message #{raw_msg.id}.",
            {"types": [i.indicator_type for i in new_indicators]},
        )

        # 3. Contradiction & Temporal Fact Analysis
        new_contras = self.contradictions.analyze_conversation(db, conversation.case_id, conversation.id)
        if new_contras:
            self._trace(
                db,
                conversation.id,
                "ContradictionAgent",
                "CONTRADICTION_DETECTED",
                f"Detected {len(new_contras)} contradiction(s): " + "; ".join(c.explanation for c in new_contras),
                {"count": len(new_contras)},
            )

        # 4. Cross-Platform Intelligence Correlation
        new_edges = self.correlator.correlate_conversation(db, conversation.id)
        self._trace(
            db,
            conversation.id,
            "CorrelationAgent",
            "CORRELATE_GRAPH",
            f"Evaluated cross-platform graph — created {len(new_edges)} new evidentiary edge(s).",
            {"edges": [{"tier": e.match_tier, "value": e.shared_indicator_value} for e in new_edges]},
        )

        # 5. Suspect Account Profiling & MO Analysis
        profile = self.profiler.update_profile(db, conversation.id)
        self._trace(
            db,
            conversation.id,
            "ProfilingAgent",
            "UPDATE_PROFILE",
            f"MO='{profile.suggested_fraud_category}' (conf={profile.mo_confidence}, phase={profile.mo_phase}).",
            {"mo": profile.suggested_fraud_category, "phase": profile.mo_phase},
        )

        # Escalate / Pause check before generating autonomous reply
        if in_verdict.escalate:
            conversation.status = "PAUSED"
            conversation.autonomy_enabled = False
            conversation.escalation_reason = "; ".join(in_verdict.reasons)
            log_audit(db, "agent:SafetySentinel", "AUTO_PAUSE_ESCALATE", "conversation", conversation.id, {"reasons": in_verdict.reasons})
            db.commit()
            return {"reply_sent": False, "paused": True, "reason": conversation.escalation_reason, "new_indicators": len(new_indicators), "new_edges": len(new_edges)}

        if conversation.status != "ACTIVE" or not conversation.autonomy_enabled:
            db.commit()
            return {"reply_sent": False, "paused": True, "reason": "Awaiting investigator approval or paused.", "new_indicators": len(new_indicators), "new_edges": len(new_edges)}

        if conversation.ai_turns_taken >= conversation.max_turns:
            conversation.status = "PAUSED"
            conversation.autonomy_enabled = False
            conversation.escalation_reason = f"Reached approved turn boundary ({conversation.max_turns} turns)."
            log_audit(db, "agent:StrategyPlanner", "TURN_LIMIT_PAUSE", "conversation", conversation.id)
            db.commit()
            return {"reply_sent": False, "paused": True, "reason": conversation.escalation_reason, "new_indicators": len(new_indicators), "new_edges": len(new_edges)}

        # 6. BDI Strategy Planner & Conversation Management Agent
        all_inds = db.execute(
            select(ExtractedIndicator).where(ExtractedIndicator.conversation_id == conversation.id)
        ).scalars().all()
        known_types = {i.indicator_type for i in all_inds}
        known_summary = [f"{i.indicator_type}={i.raw_value}" for i in all_inds[-12:]]
        history_rows = db.execute(
            select(RawMessage).where(RawMessage.conversation_id == conversation.id).order_by(RawMessage.id.asc())
        ).scalars().all()
        history = [{"role": "suspect" if m.sender_origin == "SUSPECT" else "assistant", "text": m.body} for m in history_rows]

        plan = self.planner.plan_next_probe(
            known_types=known_types,
            has_contradiction=bool(new_contras),
            contradiction_note=new_contras[0].explanation if new_contras else "",
            last_message=raw_msg.body,
            language=conversation.language,
        )
        draft_reply, engine_used = await self.planner.generate_reply(
            objective=conversation.engagement_objective or "Identify payment rails, contact channels and fraud claims safely.",
            persona=conversation.persona,
            history=history,
            known_indicators=known_summary,
            plan=plan,
            latest_message=raw_msg.body,
        )
        self._trace(
            db,
            conversation.id,
            "StrategyPlanner",
            f"PLAN_NEXT_TURN ({engine_used})",
            f"Target slot='{plan['target_slot']}', language='{plan['language']}', missing={plan['missing_slots']}.",
            {"plan": plan, "draft_reply": draft_reply},
        )

        # 7. Safety Sentinel Pre-Send Firewall
        out_verdict = self.sentinel.inspect_outgoing(draft_reply)
        if not out_verdict.allowed:
            conversation.status = "PAUSED"
            conversation.autonomy_enabled = False
            conversation.escalation_reason = "; ".join(out_verdict.reasons)
            append_raw_message(
                db,
                conversation_id=conversation.id,
                case_id=conversation.case_id,
                platform=conversation.platform,
                direction="OUTGOING",
                sender_origin="AI_AGENT",
                body=draft_reply,
                delivery_status="BLOCKED",
                error_detail=conversation.escalation_reason,
            )
            self._trace(db, conversation.id, "SafetySentinel", "PRE_SEND_BLOCK", conversation.escalation_reason)
            db.commit()
            return {"reply_sent": False, "blocked": True, "reason": conversation.escalation_reason}

        # Dispatch through official platform adapter (never fakes live delivery!)
        delivery_status = "RECORDED"
        ext_msg_id = ""
        err_detail = ""
        if dispatch_live and not conversation.is_lab_sandbox:
            adapter = self.adapters.get(conversation.platform)
            receipt = await adapter.send_message(
                recipient_id=conversation.external_conversation_id,
                text=draft_reply,
                metadata={"website_url": conversation.website_url},
            )
            ext_msg_id = receipt.external_message_id
            delivery_status = receipt.status
            if not receipt.success:
                err_detail = f"{receipt.error_code}: {receipt.error_message}"
                db.add(
                    RawPlatformError(
                        platform=conversation.platform,
                        conversation_id=conversation.id,
                        error_code=receipt.error_code or "SEND_ERROR",
                        error_message=receipt.error_message,
                        raw_payload_json=receipt.raw_response,
                    )
                )
        else:
            delivery_status = "SANDBOX_LOCAL"

        out_msg = append_raw_message(
            db,
            conversation_id=conversation.id,
            case_id=conversation.case_id,
            platform=conversation.platform,
            direction="OUTGOING",
            sender_origin="AI_AGENT",
            external_message_id=ext_msg_id,
            body=draft_reply,
            platform_metadata={"engine": engine_used, "target_slot": plan["target_slot"]},
            delivery_status=delivery_status,
            error_detail=err_detail,
        )
        conversation.ai_turns_taken += 1
        log_audit(
            db,
            "agent:ConversationAgent",
            "SEND_AUTONOMOUS_REPLY",
            "raw_message",
            out_msg.id,
            {"delivery_status": delivery_status, "engine": engine_used, "slot": plan["target_slot"]},
        )
        db.commit()

        return {
            "reply_sent": delivery_status in ("SENT", "SANDBOX_LOCAL"),
            "delivery_status": delivery_status,
            "reply_text": draft_reply,
            "target_slot": plan["target_slot"],
            "engine_used": engine_used,
            "new_indicators": len(new_indicators),
            "new_contradictions": len(new_contras),
            "new_edges": len(new_edges),
            "error_detail": err_detail,
        }
