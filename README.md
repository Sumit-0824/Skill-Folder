# Antigravity Skill Folder & SaaS Service

Reusable AI agent skills and a zero-retention, PII-masked SaaS backend built with strict validation and automated tests.

## Contents

### 1. [`candidate-profile-extractor`](./candidate-profile-extractor/SKILL.md) (Antigravity Skill)
Act as a Senior Recruiter to validate uploaded candidate resumes or profile documents (`.pdf`, `.docx`, `.html`, `.htm`, `.txt`), extract structured candidate details, mask sensitive PII by default, and collect missing submission parameters without making assumptions.

- **Guardrails:** Strict magic-byte/zip-bomb/XXE/encryption validation, PII masking by default, zero fabrication, and prompt-injection defense.
- **Run tests:** `python candidate-profile-extractor/scripts/test_validate_and_extract.py`

### 2. [`candidate-profile-saas`](./candidate-profile-saas/README.md) (FastAPI Web Portal, REST API & Remote MCP)
Cloud-ready, zero-retention service wrapping the extractor with:
- **Web Upload Portal** (`GET /`)
- **REST API** (`POST /v1/extract`, `GET /v1/usage`, `POST /v1/admin/orgs`)
- **Remote MCP Server** (`POST /v1/mcp`)
- **Billing & Quotas** (`POST /v1/billing/checkout`, `POST /v1/webhooks/billing` for Stripe & Razorpay)
- **Docker / Render Config:** `Dockerfile` and `render.yaml`

#### Quick Start (SaaS)
```powershell
cd candidate-profile-saas
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload --port 8000
```
