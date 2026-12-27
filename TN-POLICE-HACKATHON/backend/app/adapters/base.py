"""Abstract ChannelAdapter SPI, Capability Manifest, and Honest Status enums."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class IntegrationStatus(str, Enum):
    CONNECTED = "CONNECTED"
    RESTRICTED = "RESTRICTED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ERROR = "ERROR"


@dataclass
class CapabilityManifest:
    platform: str
    display_name: str
    official_mechanism: str
    supports_outbound_init: bool = False
    supports_inbound_webhook: bool = True
    supports_history_fetch: bool = False
    supports_attachments: bool = True
    messaging_window_hours: Optional[int] = None
    required_permissions: List[str] = field(default_factory=list)
    rate_limit_note: str = ""
    compliance_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "display_name": self.display_name,
            "official_mechanism": self.official_mechanism,
            "supports_outbound_init": self.supports_outbound_init,
            "supports_inbound_webhook": self.supports_inbound_webhook,
            "supports_history_fetch": self.supports_history_fetch,
            "supports_attachments": self.supports_attachments,
            "messaging_window_hours": self.messaging_window_hours,
            "required_permissions": self.required_permissions,
            "rate_limit_note": self.rate_limit_note,
            "compliance_note": self.compliance_note,
        }


@dataclass
class HealthReport:
    platform: str
    status: IntegrationStatus
    account_identifier: str
    reason: str
    missing_requirements: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "status": self.status.value,
            "account_identifier": self.account_identifier,
            "reason": self.reason,
            "missing_requirements": self.missing_requirements,
        }


@dataclass
class NormalizedMessage:
    platform: str
    external_conversation_id: str
    suspect_account_id: str
    suspect_display_name: str
    external_message_id: str
    text: str
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DeliveryReceipt:
    success: bool
    external_message_id: str = ""
    status: str = "SENT"  # SENT | FAILED | RESTRICTED
    error_code: str = ""
    error_message: str = ""
    raw_response: Dict[str, Any] = field(default_factory=dict)


class ChannelAdapter(ABC):
    """Unified contract decoupling AI agents from platform-specific APIs."""

    @abstractmethod
    def get_manifest(self) -> CapabilityManifest:
        ...

    @abstractmethod
    async def health_check(self) -> HealthReport:
        ...

    @abstractmethod
    async def send_message(
        self,
        recipient_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DeliveryReceipt:
        ...

    async def fetch_history(self, conversation_id: str, limit: int = 50) -> List[NormalizedMessage]:
        """Override where official platform API permits history retrieval."""
        return []

    def parse_webhook(self, payload: Dict[str, Any]) -> List[NormalizedMessage]:
        """Parse official incoming webhook payloads into NormalizedMessage objects."""
        return []

    def map_error(self, code: str, message: str) -> DeliveryReceipt:
        return DeliveryReceipt(
            success=False,
            status="FAILED",
            error_code=code,
            error_message=message,
        )
