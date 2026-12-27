"""Meta WhatsApp Business Cloud API Adapter (Official Graph API)."""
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


class WhatsAppAdapter(ChannelAdapter):
    PLATFORM = "whatsapp"

    def __init__(
        self,
        enabled: bool,
        access_token: str,
        phone_number_id: str,
        api_version: str = "v20.0",
    ) -> None:
        self.enabled = enabled
        self.access_token = access_token.strip()
        self.phone_number_id = phone_number_id.strip()
        self.api_version = api_version
        self.graph_base = f"https://graph.facebook.com/{self.api_version}/{self.phone_number_id}"

    def get_manifest(self) -> CapabilityManifest:
        return CapabilityManifest(
            platform=self.PLATFORM,
            display_name="WhatsApp Business Cloud",
            official_mechanism="Meta WhatsApp Business Cloud API + Webhook",
            supports_outbound_init=True,
            supports_inbound_webhook=True,
            supports_history_fetch=False,
            supports_attachments=True,
            messaging_window_hours=24,
            required_permissions=[
                "whatsapp_business_messaging",
                "whatsapp_business_management",
                "Permanent/System User Access Token",
                "Verified Meta Business Webhook URL",
            ],
            rate_limit_note="Tiered per-24h unique recipient quota + 24h free-form reply window",
            compliance_note="Free-form AI replies allowed ONLY inside 24h customer-service window; templates required outside.",
        )

    async def health_check(self) -> HealthReport:
        if not self.enabled or not self.access_token or not self.phone_number_id:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.PENDING_APPROVAL,
                account_identifier="unconfigured",
                reason="WhatsApp Cloud API credentials are not configured.",
                missing_requirements=[
                    "Set WHATSAPP_ENABLED=true",
                    "Set WHATSAPP_ACCESS_TOKEN (Meta Graph API token)",
                    "Set WHATSAPP_PHONE_NUMBER_ID (sandbox or verified test number)",
                ],
            )
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    self.graph_base,
                    params={"fields": "display_phone_number,verified_name,quality_rating"},
                    headers={"Authorization": f"Bearer {self.access_token}"},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("display_phone_number"):
                return HealthReport(
                    platform=self.PLATFORM,
                    status=IntegrationStatus.CONNECTED,
                    account_identifier=data["display_phone_number"],
                    reason=f"Connected live ({data.get('verified_name', 'Business Test Number')}).",
                )
            err = data.get("error", {}).get("message", f"HTTP {resp.status_code}")
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.phone_number_id,
                reason=err,
                missing_requirements=["Refresh WHATSAPP_ACCESS_TOKEN and check Meta App permissions"],
            )
        except Exception as exc:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier=self.phone_number_id,
                reason=f"Graph API unreachable: {exc}",
            )

    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        if not self.enabled or not self.access_token or not self.phone_number_id:
            return DeliveryReceipt(
                success=False,
                status="RESTRICTED",
                error_code="NOT_CONFIGURED",
                error_message="WhatsApp Business Cloud API credentials missing.",
            )
        payload = {
            "messaging_product": "whatsapp",
            "to": recipient_id,
            "type": "text",
            "text": {"preview_url": False, "body": text},
        }
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"{self.graph_base}/messages",
                    json=payload,
                    headers={"Authorization": f"Bearer {self.access_token}"},
                )
                data = resp.json()
            if resp.status_code in (200, 201) and data.get("messages"):
                return DeliveryReceipt(
                    success=True,
                    external_message_id=data["messages"][0].get("id", ""),
                    status="SENT",
                    raw_response=data,
                )
            err = data.get("error", {})
            return DeliveryReceipt(
                success=False,
                status="FAILED",
                error_code=str(err.get("code", resp.status_code)),
                error_message=err.get("message", "WhatsApp send failed"),
                raw_response=data,
            )
        except Exception as exc:
            return self.map_error("NETWORK_ERROR", str(exc))

    def parse_webhook(self, payload: Dict[str, Any]) -> List[NormalizedMessage]:
        messages: List[NormalizedMessage] = []
        for entry in payload.get("entry", []):
            for change in entry.get("changes", []):
                val = change.get("value", {})
                contacts = {c.get("wa_id"): c.get("profile", {}).get("name", "") for c in val.get("contacts", [])}
                for msg in val.get("messages", []):
                    wa_id = msg.get("from", "")
                    mtype = msg.get("type", "text")
                    text = ""
                    attachments: List[Dict[str, Any]] = []
                    if mtype == "text":
                        text = msg.get("text", {}).get("body", "")
                    elif mtype == "image":
                        img = msg.get("image", {})
                        text = img.get("caption", "[Image received]")
                        attachments.append({"type": "image", "media_id": img.get("id"), "mime_type": img.get("mime_type")})
                    elif mtype == "document":
                        doc = msg.get("document", {})
                        text = doc.get("caption", f"[Document: {doc.get('filename', 'file')}]")
                        attachments.append({"type": "document", "media_id": doc.get("id"), "filename": doc.get("filename")})
                    else:
                        text = f"[Unsupported WhatsApp message type: {mtype}]"
                    messages.append(
                        NormalizedMessage(
                            platform=self.PLATFORM,
                            external_conversation_id=wa_id,
                            suspect_account_id=wa_id,
                            suspect_display_name=contacts.get(wa_id) or wa_id,
                            external_message_id=msg.get("id", ""),
                            text=text,
                            attachments=attachments,
                            raw_metadata={"timestamp": msg.get("timestamp"), "type": mtype},
                        )
                    )
        return messages
