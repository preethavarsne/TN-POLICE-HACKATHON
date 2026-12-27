"""Facebook Messenger Platform API Adapter (Official Meta Graph API)."""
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


class MessengerAdapter(ChannelAdapter):
    PLATFORM = "messenger"

    def __init__(self, enabled: bool, page_access_token: str, page_id: str) -> None:
        self.enabled = enabled
        self.page_access_token = page_access_token.strip()
        self.page_id = page_id.strip()

    def get_manifest(self) -> CapabilityManifest:
        return CapabilityManifest(
            platform=self.PLATFORM,
            display_name="Facebook Messenger",
            official_mechanism="Meta Messenger Platform API (Page Webhook + Send API)",
            supports_outbound_init=False,
            supports_inbound_webhook=True,
            supports_history_fetch=True,
            supports_attachments=True,
            messaging_window_hours=24,
            required_permissions=[
                "pages_messaging",
                "pages_show_list",
                "Meta App Review Approval (Live Mode)",
                "Connected Facebook Page",
            ],
            rate_limit_note="Standard Meta Send API throttling; strict 24h messaging window",
            compliance_note="Requires user-initiated message to connected Page (PSID). Never marked operational without approved token.",
        )

    async def health_check(self) -> HealthReport:
        if not self.enabled or not self.page_access_token or not self.page_id:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.PENDING_APPROVAL,
                account_identifier=self.page_id or "unconfigured",
                reason="Awaiting Meta App Review / pages_messaging Page Access Token.",
                missing_requirements=[
                    "MESSENGER_ENABLED=true",
                    "MESSENGER_PAGE_ACCESS_TOKEN (with pages_messaging scope)",
                    "MESSENGER_PAGE_ID",
                ],
            )
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    f"https://graph.facebook.com/v20.0/{self.page_id}",
                    params={"fields": "name,id", "access_token": self.page_access_token},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("id"):
                return HealthReport(
                    platform=self.PLATFORM,
                    status=IntegrationStatus.CONNECTED,
                    account_identifier=f"Page:{data.get('name', data['id'])}",
                    reason="Connected live via Meta Graph API.",
                )
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.page_id,
                reason=data.get("error", {}).get("message", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.page_id,
                reason=str(exc),
            )

    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        if not self.enabled or not self.page_access_token:
            return DeliveryReceipt(
                success=False,
                status="RESTRICTED",
                error_code="PENDING_APPROVAL",
                error_message="Facebook Messenger integration lacks approved Page Access Token.",
            )
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    "https://graph.facebook.com/v20.0/me/messages",
                    params={"access_token": self.page_access_token},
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
                error_message=err.get("message", "Messenger send failed"),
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
                psid = str(ev.get("sender", {}).get("id", ""))
                out.append(
                    NormalizedMessage(
                        platform=self.PLATFORM,
                        external_conversation_id=psid,
                        suspect_account_id=psid,
                        suspect_display_name=f"fb_psid:{psid}",
                        external_message_id=str(msg.get("mid", "")),
                        text=msg.get("text", "[Attachment received]"),
                        attachments=msg.get("attachments", []),
                        raw_metadata={"timestamp": ev.get("timestamp")},
                    )
                )
        return out
