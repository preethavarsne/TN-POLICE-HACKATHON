"""Telegram Bot API Adapter (Official Mechanism — Live Bidirectional Messaging)."""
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


class TelegramAdapter(ChannelAdapter):
    PLATFORM = "telegram"

    def __init__(self, enabled: bool, bot_token: str) -> None:
        self.enabled = enabled
        self.bot_token = bot_token.strip()
        self.base_url = f"https://api.telegram.org/bot{self.bot_token}" if self.bot_token else ""
        self._last_update_id = 0

    def get_manifest(self) -> CapabilityManifest:
        return CapabilityManifest(
            platform=self.PLATFORM,
            display_name="Telegram",
            official_mechanism="Telegram Bot API (HTTPS Webhook / Long Polling)",
            supports_outbound_init=False,
            supports_inbound_webhook=True,
            supports_history_fetch=False,
            supports_attachments=True,
            messaging_window_hours=None,
            required_permissions=["TELEGRAM_BOT_TOKEN from @BotFather", "User must initiate chat with test bot"],
            rate_limit_note="~30 msgs/sec globally, ~1 msg/sec per chat",
            compliance_note="Operates strictly through authorized bot account; cannot cold-message arbitrary users.",
        )

    async def health_check(self) -> HealthReport:
        if not self.enabled or not self.bot_token:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.PENDING_APPROVAL,
                account_identifier="unconfigured",
                reason="TELEGRAM_ENABLED is false or TELEGRAM_BOT_TOKEN is missing.",
                missing_requirements=["Set TELEGRAM_ENABLED=true and TELEGRAM_BOT_TOKEN in .env"],
            )
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(f"{self.base_url}/getMe")
                data = resp.json()
            if resp.status_code == 200 and data.get("ok"):
                username = data["result"].get("username", "unknown_bot")
                return HealthReport(
                    platform=self.PLATFORM,
                    status=IntegrationStatus.CONNECTED,
                    account_identifier=f"@{username}",
                    reason="Connected live via Telegram Bot API getMe verification.",
                )
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier="invalid_token",
                reason=data.get("description", f"HTTP {resp.status_code}"),
                missing_requirements=["Verify TELEGRAM_BOT_TOKEN with @BotFather"],
            )
        except Exception as exc:
            return HealthReport(
                platform=self.PLATFORM,
                status=IntegrationStatus.ERROR,
                account_identifier="network_error",
                reason=f"Unable to reach Telegram API: {exc}",
            )

    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        if not self.enabled or not self.bot_token:
            return DeliveryReceipt(
                success=False,
                status="RESTRICTED",
                error_code="NOT_CONFIGURED",
                error_message="Telegram adapter is not configured with a live bot token.",
            )
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"{self.base_url}/sendMessage",
                    json={"chat_id": recipient_id, "text": text},
                )
                data = resp.json()
            if resp.status_code == 200 and data.get("ok"):
                return DeliveryReceipt(
                    success=True,
                    external_message_id=str(data["result"]["message_id"]),
                    status="SENT",
                    raw_response=data,
                )
            return DeliveryReceipt(
                success=False,
                status="FAILED",
                error_code=str(data.get("error_code", resp.status_code)),
                error_message=data.get("description", "Telegram sendMessage failed"),
                raw_response=data,
            )
        except Exception as exc:
            return self.map_error("NETWORK_ERROR", str(exc))

    def parse_webhook(self, payload: Dict[str, Any]) -> List[NormalizedMessage]:
        msg = payload.get("message") or payload.get("edited_message")
        if not msg:
            return []
        chat = msg.get("chat", {})
        sender = msg.get("from", {})
        text = msg.get("text") or msg.get("caption") or ""
        attachments: List[Dict[str, Any]] = []
        if msg.get("photo"):
            largest = msg["photo"][-1]
            attachments.append({"type": "photo", "file_id": largest.get("file_id"), "size": largest.get("file_size")})
        if msg.get("document"):
            doc = msg["document"]
            attachments.append({"type": "document", "file_id": doc.get("file_id"), "filename": doc.get("file_name")})
        if not text and not attachments:
            return []
        display_name = " ".join(filter(None, [sender.get("first_name"), sender.get("last_name")])).strip()
        if sender.get("username"):
            display_name = f"{display_name} (@{sender['username']})".strip()
        return [
            NormalizedMessage(
                platform=self.PLATFORM,
                external_conversation_id=str(chat.get("id", "")),
                suspect_account_id=str(sender.get("username") or sender.get("id", "")),
                suspect_display_name=display_name or str(sender.get("id", "telegram_user")),
                external_message_id=str(msg.get("message_id", "")),
                text=text or "[Attachment received]",
                attachments=attachments,
                raw_metadata={"chat_type": chat.get("type"), "date": msg.get("date")},
            )
        ]

    async def poll_updates(self) -> List[NormalizedMessage]:
        if not self.enabled or not self.bot_token:
            return []
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"{self.base_url}/getUpdates",
                    params={"offset": self._last_update_id + 1, "timeout": 1, "limit": 20},
                )
                data = resp.json()
            if not data.get("ok"):
                return []
            messages: List[NormalizedMessage] = []
            for upd in data.get("result", []):
                self._last_update_id = max(self._last_update_id, int(upd.get("update_id", 0)))
                messages.extend(self.parse_webhook(upd))
            return messages
        except Exception:
            return []
