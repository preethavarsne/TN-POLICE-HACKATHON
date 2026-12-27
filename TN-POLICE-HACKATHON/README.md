# NETRA-HIVE — Agentic AI-Powered Interactive Honeypot Platform

> **TN Police Hackathon Submission Blueprint & Full Working Codebase**  
> Unified multi-platform cybercrime honeypot, adaptive e-commerce investigator, Tamil/Tanglish/English/Hindi 7-agent cognitive hive, 3-tier probabilistic correlation graph, and cryptographically verifiable forensic vault.

---

## Quick Start (Zero-Friction Local Run)

```powershell
# 1. Configure environment (copy template and add authorized test keys if running live platforms)
copy .env.example .env

# 2. Install backend dependencies
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
# Optional: enable full Chromium adaptive e-commerce automation
playwright install chromium

# 3. Start NETRA-HIVE API + SOC Command Center UI
uvicorn app.main:app --reload --port 8000
```

Open **http://localhost:8000** in your browser. Click **Load Lab Sandbox Demo** to immediately explore the clearly-badged synthetic drill (cross-platform Telegram + WhatsApp shared UPI match, contradiction alert, Glass-Box agent trace, and PDF/XLSX/ZIP forensic exports).

---

## Full-Stack Docker Deployment (Includes PostgreSQL 16 + 2 Authorized Test Storefronts)

```powershell
copy .env.example .env
docker compose up --build
```

| Service | URL | Purpose |
| :--- | :--- | :--- |
| **NETRA-HIVE SOC Command Center** | `http://localhost:8000` | Unified investigator dashboard & FastAPI webhooks |
| **OpenAPI Interactive Docs** | `http://localhost:8000/docs` | Full REST API documentation & schema explorer |
| **Authorized Test Storefront A (SPA)** | `http://localhost:8081` | Floating JS chat widget + live **Layout-Drift Mutation** demo |
| **Authorized Test Storefront B (Classic)** | `http://localhost:8082` | Classic enquiry form + `upi://pay` / `wa.me` / `t.me` + CAPTCHA barrier test |

---

## Platform Connector Matrix & Honest Status (F.3, F.4, F.9)

All 6 required integrations share the unified [`ChannelAdapter`](backend/app/adapters/base.py) SPI and report honest real-time status (`CONNECTED` / `RESTRICTED` / `PENDING_APPROVAL` / `ERROR`):

| Platform | Official Integration Mechanism | Required Env Vars / Scopes |
| :--- | :--- | :--- |
| **Telegram** | Bot API (Long Polling or `/webhooks/telegram`) | `TELEGRAM_ENABLED=true`, `TELEGRAM_BOT_TOKEN` |
| **WhatsApp Business Cloud** | Meta Graph API + `/webhooks/whatsapp` | `WHATSAPP_ENABLED=true`, `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID` |
| **Facebook Messenger** | Meta Page Send API + `/webhooks/messenger` | `MESSENGER_ENABLED=true`, `MESSENGER_PAGE_ACCESS_TOKEN` (`pages_messaging`), `MESSENGER_PAGE_ID` |
| **Instagram Direct** | Instagram Graph API + `/webhooks/instagram` | `INSTAGRAM_ENABLED=true`, `INSTAGRAM_ACCESS_TOKEN` (`instagram_manage_messages`), `INSTAGRAM_BUSINESS_ACCOUNT_ID` |
| **X (Twitter)** | X API v2 DM endpoints (OAuth 2.0) | `X_ENABLED=true`, `X_USER_ACCESS_TOKEN` (`dm.read`, `dm.write`, `users.read`), Basic/Pro tier |
| **E-Commerce Websites** | 3-Tier Adaptive Playwright + Semantic DOM + Self-Healing Cache | Approved URL allowlist `ECOMMERCE_ALLOWED_HOSTS` (stops cleanly on CAPTCHAs/logins) |

---

## 7-Agent Cognitive Hive Architecture

Located under `backend/app/agents/`:
1. **`sentinel.py`** — Pre-send safety firewall: isolates prompt-injections, pauses on bot/police suspicion, blocks OTP/password/payment solicitation.
2. **`extraction.py`** — Hybrid validator & claim extractor (Indian phone, UPI VPA, IFSC, bank account, crypto wallet, URLs/domains defanged, Telegram/WhatsApp IDs, aliases, locations, orgs, schemes) with **exact character-span anchors** and **3 epistemic classes** (`DIRECTLY_OBSERVED` / `UNVERIFIED_CLAIM` / `AI_INFERENCE`).
3. **`contradiction.py`** — Bi-temporal claim-shift detector (location, alias, organization, UPI, bank account shifts).
4. **`correlation.py`** — 3-tier weighted cross-platform entity graph (`TIER_1_EXACT_HARD_ID`, `TIER_2_QUASI_ID`, `TIER_3_BEHAVIOURAL_MO`) — explicitly forbids equating shared indicators with confirmed common identity.
5. **`planner.py`** — BDI strategy planner + multilingual conversation engine (English, Tamil, Tanglish, Hindi) using non-repetitive information-gain slot probing.
6. **`profiler.py`** — India-focused MO classification (7 fraud categories + escalation phase) and evidence-linked suspect account profiling.
7. **`orchestrator.py`** — Coordinated execution pipeline writing transparent traces to `ai_agent_traces`.

---

## Forensic Preservation & Exports

- **Three Isolated Data Layers** (`backend/app/db.py`): `raw_*` (append-only Merkle SHA-256 chain), `ai_*` (linked back to `raw_message_id`), and `inv_*` (approvals, indicator corrections overlay, edge review decisions, remarks, audit log).
- **One-Click Exports** (`backend/app/reporting.py`):
  - `GET /api/cases/{id}/export/pdf` — Investigator-readable PDF dossier with **BSA 2023 Sec. 63** certificate placeholder.
  - `GET /api/cases/{id}/export/xlsx` — Multi-sheet intelligence workbook (7 sheets).
  - `GET /api/cases/{id}/export/csv` — Structured indicators table.
  - `GET /api/cases/{id}/export/zip` — Tamper-evident bundle with `manifest.sha256.json`.

---

## Known Limitations & Compliance (F.9)

- **Meta / X App Reviews:** Live Messenger, Instagram, and X DM messaging require verified apps, business/creator accounts, API tier plans, and platform review approvals. Until granted, connectors honestly display `PENDING_APPROVAL` or `RESTRICTED`.
- **24-Hour Messaging Windows:** WhatsApp, Messenger, and Instagram enforce Meta's 24-hour customer-service window.
- **Anti-Bypass Enforcement:** CAPTCHA, MFA, and login walls halt automation cleanly and alert the officer instead of attempting any bypass.
- **Lead Attribution:** All AI profiles, MO tags, and correlation edges are *investigative leads*, not conclusive identity proof.
- **Sovereign AI Control:** Set `AI_PROCESSING_MODE=SOVEREIGN_LOCAL` and `LLM_PROVIDER=ollama` to run with zero external cloud data egress, or `CLOUD_REDACTED` to run cloud LLMs behind the reversible DLP redaction proxy.
