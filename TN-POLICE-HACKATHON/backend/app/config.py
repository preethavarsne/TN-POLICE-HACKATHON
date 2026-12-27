"""Typed application configuration using Pydantic Settings."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Core
    APP_NAME: str = "NETRA-HIVE"
    APP_ENV: str = "development"
    SECRET_KEY: str = "dev-secret-change-in-production"
    VAULT_MASTER_KEY: str = ""
    INVESTIGATOR_API_KEY: str = "netra-demo-investigator-key-2026"
    CORS_ORIGINS: str = "http://localhost:8000,http://127.0.0.1:8000"

    # Storage
    DATABASE_URL: str = "sqlite:///./data/netra_hive.db"
    ECOMMERCE_SCREENSHOT_DIR: str = "./data/screenshots"
    EVIDENCE_EXPORT_DIR: str = "./data/exports"

    # Sovereign AI / DLP Controls
    AI_PROCESSING_MODE: str = "CLOUD_REDACTED"  # SOVEREIGN_LOCAL | CLOUD_REDACTED | RULE_BASED_FALLBACK
    LLM_PROVIDER: str = "offline"               # gemini | openai | ollama | offline
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "qwen2.5:7b"

    # Telegram
    TELEGRAM_ENABLED: bool = False
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_WEBHOOK_SECRET: str = ""
    TELEGRAM_POLLING_ENABLED: bool = True

    # WhatsApp Business Cloud API
    WHATSAPP_ENABLED: bool = False
    WHATSAPP_ACCESS_TOKEN: str = ""
    WHATSAPP_PHONE_NUMBER_ID: str = ""
    WHATSAPP_VERIFY_TOKEN: str = "netra-wa-verify-token"
    WHATSAPP_API_VERSION: str = "v20.0"

    # Facebook Messenger
    MESSENGER_ENABLED: bool = False
    MESSENGER_PAGE_ACCESS_TOKEN: str = ""
    MESSENGER_PAGE_ID: str = ""
    MESSENGER_VERIFY_TOKEN: str = "netra-fb-verify-token"

    # Instagram Direct
    INSTAGRAM_ENABLED: bool = False
    INSTAGRAM_ACCESS_TOKEN: str = ""
    INSTAGRAM_BUSINESS_ACCOUNT_ID: str = ""
    INSTAGRAM_VERIFY_TOKEN: str = "netra-ig-verify-token"

    # X / Twitter v2
    X_ENABLED: bool = False
    X_BEARER_TOKEN: str = ""
    X_USER_ACCESS_TOKEN: str = ""
    X_BOT_USER_ID: str = ""

    # E-Commerce Adaptive Browser
    ECOMMERCE_HEADLESS: bool = True
    ECOMMERCE_ALLOWED_HOSTS: str = "localhost,127.0.0.1,test-store-a,test-store-b"
    ECOMMERCE_TIMEOUT_MS: int = 25000

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def allowed_ecommerce_hosts(self) -> List[str]:
        return [h.strip().lower() for h in self.ECOMMERCE_ALLOWED_HOSTS.split(",") if h.strip()]

    def ensure_dirs(self) -> None:
        Path("./data").mkdir(parents=True, exist_ok=True)
        Path(self.ECOMMERCE_SCREENSHOT_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.EVIDENCE_EXPORT_DIR).mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings
