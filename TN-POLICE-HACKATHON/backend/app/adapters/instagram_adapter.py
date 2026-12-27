"""Instagram Direct Messages Adapter (Official Instagram Graph API)."""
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


class InstagramAdapter(ChannelAdapter):
    PLATFORM = "instagram"

    def __init__(self, enabled: bool, access_token: str, business_account_id: str) -> None:
        self.enabled = enabled
        self.access_token = access_token.strip()
        self.business_account_id = business_account_id.strip()

    def get_manifest(self) -> CapabilityManifest:
        return CapabilityManifest(
            platform=self.PLATFORM,
            display_name="Instagram Direct",
            official_mechanism="Instagram Graph API (Professional Account DM Webhook)",
            supports_outbound_init=False,
            supports_inbound_webhook=True,
            supports_history_fetch=True,
            supports_attachments=True,
            messaging_window_hours=24,
            required_permissions=[
                "instagram_manage_messages",
                "instagram_basic",
                "Instagram Professional/Creator account linked to Facebook Page",
                "Meta App Review Approval",
            ],
            rate_limit_note="24h customer-service window; private reply API restrictions apply",
            compliance_note="Cannot cold-DM personal accounts without opt-in thread. Honest PENDING_APPROVAL until token verified.",
        )

    async def health_check(self) -> HealthReport:
        if not self.enabled or not self.access_token or not self.business_account_id:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.PENDING_APPROVAL,
                account_identifier=self.business_account_id or "unconfigured",
                reason="Awaiting Meta Instagram Graph API approval & instagram_manage_messages scope.",
                missing_requirements=[
                    "INSTAGRAM_ENABLED=true",
                    "INSTAGRAM_ACCESS_TOKEN",
                    "INSTAGRAM_BUSINESS_ACCOUNT_ID",
                ],
            )
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    f"https://graph.facebook.com/v20.0/{self.business_account_id}",
                    params={"fields": "username,id", "access_token": self.access_token},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("id"):
                return HealthReport(
                    platform=self.PLATFORM,
                    status=IntegrationStatus.CONNECTED,
                    account_identifier=f"@{data.get('username', data['id'])}",
                    reason="Connected live via Instagram Graph API.",
                )
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.business_account_id,
                reason=data.get("error", {}).get("message", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.business_account_id,
                reason=str(exc),
            )

    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        if not self.enabled or not self.access_token:
            return DeliveryReceipt(
                success=False,
                status="RESTRICTED",
                error_code="PENDING_APPROVAL",
                error_message="Instagram Graph API token not approved or configured.",
            )
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"https://graph.facebook.com/v20.0/{self.business_account_id}/messages",
                    params={"access_token": self.access_token},
                    json={"recipient": {"id": recipient_id}, "message": {"text": text}},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("message_id"):
                return DeliveryReceipt(success=True, external_message_id=data["message_id"], raw_response=data)
            err = data.get("error", {})
            return DeliveryReceipt(
                success=False,
                status="FAILED",
                error_code=str(err.get("code", resp.status_code)),
                error_message=err.get("message", "Instagram send failed"),
                raw_response=data,
            )
        except Exception as exc:
            return self.map_error("NETWORK_ERROR", str(exc))

    def parse_webhook(self, payload: Dict[str, Any]) -> List[NormalizedMessage]:
        out: List[NormalizedMessage] = []
        for entry in payload.get("entry", []):
            for ev in entry.get("messaging", []):
                msg = ev.get("message", {})
                if not msg or msg.get("is_echo"):
                    continue
                ig_id = str(ev.get("sender", {}).get("id", ""))
                out.append(
                    NormalizedMessage(
                        platform=self.PLATFORM,
                        external_conversation_id=ig_id,
                        suspect_account_id=ig_id,
                        suspect_display_name=f"ig_user:{ig_id}",
                        external_message_id=str(msg.get("mid", "")),
                        text=msg.get("text", "[Attachment received]"),
                        attachments=msg.get("attachments", []),
                        raw_metadata={"timestamp": ev.get("timestamp")},
                    )
                )
        return out
