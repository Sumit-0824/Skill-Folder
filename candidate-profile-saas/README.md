# Candidate Profile Extractor — SaaS API, Web Portal & Remote MCP

A zero-retention, PII-masked candidate intake backend ready for global SaaS deployment on **Render**, **Railway**, or **AWS App Runner**.

## Key Capabilities
- **Strict In-Memory Validation:** Accepts only valid `.pdf`, `.docx`, `.html`, `.htm`, and `.txt` uploads; rejects corrupted, empty, encrypted, XXE, zip-bomb, or spoofed payloads without touching disk.
- **PII Masking by Default:** Masks `PAN`, `DOB`, `Aadhaar`, `Passport`, and `UAN/PF` identifiers (with optional contact masking).
- **JD Skill Prioritization:** Reorders verified resume skills to highlight matches against an optional target Job Description.
- **Multi-Channel Delivery:**
  - `GET /` — Built-in Web Upload Portal
  - `POST /v1/extract` — REST API (`json`, `text`, `markdown`, `csv`)
  - `POST /v1/mcp` — Remote MCP JSON-RPC 2.0 endpoint for AI agents
  - `GET /v1/usage` & `POST /v1/webhooks/billing` — Per-organization quota metering & Stripe/Razorpay webhook updates

## Local Setup & Run
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload --port 8000
```

## Run Tests
```powershell
pytest
```
