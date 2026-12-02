"""FastAPI application for Candidate Profile Extractor SaaS & Remote MCP server."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from app.billing import (
    BillingConfigError,
    create_razorpay_payment_link,
    create_stripe_checkout_session,
    parse_billing_event,
    verify_stripe_signature,
)
from app.extractor import FileValidationError, format_result, process_upload_bytes
from app.mcp import handle_mcp_request
from app.metering import AuthError, UsageMeteringStore

APP_DIR = Path(__file__).resolve().parent
STATIC_INDEX = APP_DIR / "static" / "index.html"
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "10"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

store = UsageMeteringStore(os.getenv("DATABASE_PATH", str(APP_DIR.parent / "usage_metering.db")))

app = FastAPI(
    title="Candidate Profile Extractor SaaS",
    version="1.0.0",
    description="Zero-retention resume validation, PII-masked extraction API, Web Portal, and Remote MCP server.",
)


def _extract_api_key(authorization: str | None, x_api_key: str | None) -> str:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return ""


@app.get("/", response_class=HTMLResponse)
def web_portal() -> HTMLResponse:
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "candidate-profile-extractor-saas"}


@app.get("/v1/usage")
def get_usage(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> dict[str, object]:
    key = _extract_api_key(authorization, x_api_key)
    try:
        org = store.authenticate_and_check_quota(key)
    except AuthError as err:
        raise HTTPException(status_code=err.status_code, detail={"code": err.code, "message": err.message}) from err
    return {
        "org_id": org.org_id,
        "org_name": org.org_name,
        "plan": org.plan,
        "used_this_month": org.used_this_month,
        "monthly_quota": org.monthly_quota,
        "remaining": max(org.monthly_quota - org.used_this_month, 0),
    }


@app.post("/v1/extract")
async def extract_endpoint(
    file: UploadFile = File(...),
    jd_text: str | None = Form(default=None),
    mask_sensitive: bool = Form(default=True),
    mask_contact: bool = Form(default=False),
    format: Literal["json", "text", "markdown", "csv"] = Form(default="json"),
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    key = _extract_api_key(authorization, x_api_key)
    try:
        org = store.authenticate_and_check_quota(key)
    except AuthError as err:
        raise HTTPException(status_code=err.status_code, detail={"code": err.code, "message": err.message}) from err

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail={"code": "FILE_TOO_LARGE", "message": f"Max size is {MAX_UPLOAD_MB} MB."})

    filename = file.filename or "upload"
    ext = Path(filename).suffix.lower() or ".unknown"

    try:
        result = process_upload_bytes(
            filename=filename,
            raw_bytes=raw_bytes,
            jd_text=jd_text,
            mask_sensitive=mask_sensitive,
            mask_contact=mask_contact,
            max_bytes=MAX_UPLOAD_BYTES,
        )
        store.record_usage(org.org_id, ext, "VALID")
    except FileValidationError as err:
        store.record_usage(org.org_id, ext, "REJECTED")
        raise HTTPException(status_code=422, detail={"code": err.code, "message": err.message}) from err

    if format == "json":
        result["quota"] = {
            "plan": org.plan,
            "used_this_month": org.used_this_month + 1,
            "monthly_quota": org.monthly_quota,
        }
        return JSONResponse(result)

    media_type = "text/csv" if format == "csv" else "text/plain"
    return PlainTextResponse(format_result(result, format), media_type=media_type)


@app.post("/v1/mcp")
async def mcp_endpoint(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> JSONResponse:
    payload = await request.json()
    key = _extract_api_key(authorization, x_api_key)
    return JSONResponse(handle_mcp_request(payload, key, store))


@app.post("/v1/admin/orgs")
def admin_create_org(
    org_name: str = Form(...),
    plan: str = Form(default="free"),
    x_admin_token: str | None = Header(default=None),
) -> dict[str, str]:
    admin_token = os.getenv("ADMIN_BOOTSTRAP_TOKEN", "")
    if not admin_token or x_admin_token != admin_token:
        raise HTTPException(status_code=403, detail="Invalid or unconfigured admin token.")
    org_id, raw_key = store.create_org_and_key(org_name=org_name, plan=plan)
    return {"org_id": org_id, "api_key": raw_key, "plan": plan}


@app.post("/v1/billing/checkout")
def create_checkout(
    provider: Literal["stripe", "razorpay"] = Form(...),
    plan: Literal["starter", "team", "enterprise"] = Form(...),
    success_url: str = Form(default="https://example.com/billing/success"),
    cancel_url: str = Form(default="https://example.com/billing/cancel"),
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> dict[str, object]:
    key = _extract_api_key(authorization, x_api_key)
    try:
        org = store.authenticate_and_check_quota(key)
    except AuthError as err:
        raise HTTPException(status_code=err.status_code, detail={"code": err.code, "message": err.message}) from err

    try:
        if provider == "stripe":
            return create_stripe_checkout_session(org.org_id, plan, success_url, cancel_url)
        return create_razorpay_payment_link(org.org_id, plan, success_url)
    except BillingConfigError as err:
        raise HTTPException(status_code=503, detail={"code": "BILLING_NOT_CONFIGURED", "message": str(err)}) from err


@app.post("/v1/webhooks/billing")
async def billing_webhook(
    request: Request,
    x_webhook_signature: str | None = Header(default=None),
    stripe_signature: str | None = Header(default=None),
    x_razorpay_signature: str | None = Header(default=None),
) -> dict[str, str]:
    body = await request.body()
    verified = False

    if stripe_signature:
        verified = verify_stripe_signature(body, stripe_signature, os.getenv("STRIPE_WEBHOOK_SECRET", ""))
    elif x_razorpay_signature:
        verified = store.verify_webhook_signature(body, x_razorpay_signature, os.getenv("RAZORPAY_WEBHOOK_SECRET", ""))
    elif x_webhook_signature:
        verified = store.verify_webhook_signature(body, x_webhook_signature, os.getenv("BILLING_WEBHOOK_SECRET", ""))

    if not verified:
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")

    try:
        org_id, new_plan = parse_billing_event(body)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err

    try:
        store.update_plan(org_id, new_plan)
    except AuthError as err:
        raise HTTPException(status_code=err.status_code, detail={"code": err.code, "message": err.message}) from err
    return {"status": "updated", "org_id": org_id, "plan": new_plan}
