"""X (Twitter) API v2 Direct Messages Adapter (Official OAuth 2.0)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from .base import (
    CapabilityManifest,
    ChannelAdapter,
    DeliveryReceipt,
    HealthReport,
    IntegrationStatus,
    NormalizedMessage,
)


class XAdapter(ChannelAdapter):
    PLATFORM = "x"

    def __init__(self, enabled: bool, bearer_token: str, user_access_token: str, bot_user_id: str) -> None:
        self.enabled = enabled
        self.bearer_token = bearer_token.strip()
        self.user_access_token = user_access_token.strip()
        self.bot_user_id = bot_user_id.strip()

    def get_manifest(self) -> CapabilityManifest:
        return CapabilityManifest(
            platform=self.PLATFORM,
            display_name="X (Twitter)",
            official_mechanism="X API v2 Direct Messages Endpoints (OAuth 2.0 PKCE)",
            supports_outbound_init=True,
            supports_inbound_webhook=False,
            supports_history_fetch=True,
            supports_attachments=True,
            messaging_window_hours=None,
            required_permissions=["dm.read", "dm.write", "users.read", "Basic/Pro X API Tier"],
            rate_limit_note="Strict per-15-min DM rate limits on Basic/Pro tiers",
            compliance_note="Target account must accept DMs; Free API tier blocks DM endpoints (reported honestly as RESTRICTED).",
        )

    async def health_check(self) -> HealthReport:
        if not self.enabled or not self.user_access_token:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.RESTRICTED,
                account_identifier=self.bot_user_id or "unconfigured",
                reason="X API v2 DM scopes require Basic/Pro API tier and OAuth 2.0 user context token.",
                missing_requirements=[
                    "X_ENABLED=true",
                    "X_USER_ACCESS_TOKEN (dm.read, dm.write, users.read)",
                    "X_BOT_USER_ID",
                ],
            )
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    "https://api.twitter.com/2/users/me",
                    headers={"Authorization": f"Bearer {self.user_access_token}"},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("data"):
                user = data["data"]
                return HealthReport(
                    platform=self.PLATFORM,
                    status=IntegrationStatus.CONNECTED,
                    account_identifier=f"@{user.get('username', user.get('id'))}",
                    reason="Connected live via X API v2 /users/me verification.",
                )
            status = IntegrationStatus.RESTRICTED if resp.status_code in (401, 403) else IntegrationStatus.ERROR
            return HealthReport(
                platform=self.PLATFORM,
                status=status,
                account_identifier=self.bot_user_id or "x_account",
                reason=data.get("detail") or data.get("title") or f"HTTP {resp.status_code}",
            )
        except Exception as exc:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.bot_user_id or "x_account",
                reason=str(exc),
            )

    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        if not self.enabled or not self.user_access_token:
            return DeliveryReceipt(
                success=False,
                status="RESTRICTED",
                error_code="API_TIER_RESTRICTED",
                error_message="X API v2 DM user token not configured or tier lacks dm.write scope.",
            )
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"https://api.twitter.com/2/dm_conversations/with/{recipient_id}/messages",
                    headers={"Authorization": f"Bearer {self.user_access_token}"},
                    json={"text": text},
                )
                data = resp.json()
            if resp.status_code in (200, 201) and data.get("data"):
                return DeliveryReceipt(
                    success=True,
                    external_message_id=data["data"].get("dm_event_id", ""),
                    raw_response=data,
                )
            return DeliveryReceipt(
                success=False,
                status="FAILED",
                error_code=str(resp.status_code),
                error_message=data.get("detail") or data.get("title") or "X DM send failed",
                raw_response=data,
            )
        except Exception as exc:
            return self.map_error("NETWORK_ERROR", str(exc))

    async def fetch_history(self, conversation_id: str, limit: int = 20) -> List[NormalizedMessage]:
        if not self.enabled or not self.user_access_token:
            return []
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"https://api.twitter.com/2/dm_conversations/{conversation_id}/dm_events",
                    params={"max_results": min(limit, 50), "dm_event.fields": "sender_id,created_at,text"},
                    headers={"Authorization": f"Bearer {self.user_access_token}"},
                )
                data = resp.json()
            out: List[NormalizedMessage] = []
            for ev in data.get("data", []):
                sender_id = str(ev.get("sender_id", ""))
                if self.bot_user_id and sender_id == self.bot_user_id:
                    continue
                out.append(
                    NormalizedMessage(
                        platform=self.PLATFORM,
                        external_conversation_id=conversation_id,
                        suspect_account_id=sender_id,
                        suspect_display_name=f"x_uid:{sender_id}",
                        external_message_id=str(ev.get("id", "")),
                        text=ev.get("text", ""),
                        raw_metadata={"created_at": ev.get("created_at")},
                    )
                )
            return out
        except Exception:
            return []
