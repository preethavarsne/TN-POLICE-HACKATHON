"""Central Adapter Registry enforcing honest live status across all 6 platforms."""
from __future__ import annotations

from typing import Dict, List

from ..config import Settings
from .base import ChannelAdapter
from .ecommerce_adapter import EcommerceAdapter
from .instagram_adapter import InstagramAdapter
from .messenger_adapter import MessengerAdapter
from .telegram_adapter import TelegramAdapter
from .whatsapp_adapter import WhatsAppAdapter
from .x_adapter import XAdapter


class AdapterRegistry:
    def __init__(self, settings: Settings) -> None:
        self.telegram = TelegramAdapter(
            enabled=settings.TELEGRAM_ENABLED,
            bot_token=settings.TELEGRAM_BOT_TOKEN,
        )
        self.whatsapp = WhatsAppAdapter(
            enabled=settings.WHATSAPP_ENABLED,
            access_token=settings.WHATSAPP_ACCESS_TOKEN,
            phone_number_id=settings.WHATSAPP_PHONE_NUMBER_ID,
            api_version=settings.WHATSAPP_API_VERSION,
        )
        self.messenger = MessengerAdapter(
            enabled=settings.MESSENGER_ENABLED,
            page_access_token=settings.MESSENGER_PAGE_ACCESS_TOKEN,
            page_id=settings.MESSENGER_PAGE_ID,
        )
        self.instagram = InstagramAdapter(
            enabled=settings.INSTAGRAM_ENABLED,
            access_token=settings.INSTAGRAM_ACCESS_TOKEN,
            business_account_id=settings.INSTAGRAM_BUSINESS_ACCOUNT_ID,
        )
        self.x = XAdapter(
            enabled=settings.X_ENABLED,
            bearer_token=settings.X_BEARER_TOKEN,
            user_access_token=settings.X_USER_ACCESS_TOKEN,
            bot_user_id=settings.X_BOT_USER_ID,
        )
        self.ecommerce = EcommerceAdapter(
            allowed_hosts=settings.allowed_ecommerce_hosts,
            headless=settings.ECOMMERCE_HEADLESS,
            timeout_ms=settings.ECOMMERCE_TIMEOUT_MS,
            screenshot_dir=settings.ECOMMERCE_SCREENSHOT_DIR,
        )
        self._map: Dict[str, ChannelAdapter] = {
            "telegram": self.telegram,
            "whatsapp": self.whatsapp,
            "messenger": self.messenger,
            "instagram": self.instagram,
            "x": self.x,
            "ecommerce": self.ecommerce,
        }

    def get(self, platform: str) -> ChannelAdapter:
        key = platform.lower().strip()
        if key not in self._map:
            raise KeyError(f"Unsupported platform: {platform}")
        return self._map[key]

    def all_adapters(self) -> List[ChannelAdapter]:
        return list(self._map.values())

    async def status_snapshot(self) -> List[Dict]:
        results: List[Dict] = []
        for adapter in self.all_adapters():
            health = await adapter.health_check()
            manifest = adapter.get_manifest()
            results.append({**health.to_dict(), "capabilities": manifest.to_dict()})
        return results
