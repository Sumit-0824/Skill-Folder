"""Payment provider adapters for Razorpay (India/Global) and Stripe (Global).

Uses httpx directly so no extra heavy SDKs are required. Keeps all plan pricing
centralized and validates webhook signatures before upgrading organization quotas.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

import httpx

PLAN_PRICING = {
    "starter": {"inr_paise": 99900, "usd_cents": 1500, "label": "Starter Plan (300 resumes/mo)"},
    "team": {"inr_paise": 399900, "usd_cents": 4900, "label": "Team Plan (2,000 resumes/mo)"},
    "enterprise": {"inr_paise": 1499900, "usd_cents": 19900, "label": "Enterprise Plan (50,000 resumes/mo)"},
}


class BillingConfigError(Exception):
    """Raised when payment provider credentials are missing or invalid."""


def create_stripe_checkout_session(
    org_id: str,
    plan: str,
    success_url: str,
    cancel_url: str,
) -> dict[str, Any]:
    secret_key = os.getenv("STRIPE_SECRET_KEY", "").strip()
    if not secret_key:
        raise BillingConfigError("STRIPE_SECRET_KEY is not configured.")
    plan_key = plan.lower()
    if plan_key not in PLAN_PRICING:
        raise ValueError(f"Unsupported paid plan: {plan}")

    pricing = PLAN_PRICING[plan_key]
    data = {
        "mode": "subscription",
        "success_url": success_url,
        "cancel_url": cancel_url,
        "line_items[0][price_data][currency]": "usd",
        "line_items[0][price_data][product_data][name]": pricing["label"],
        "line_items[0][price_data][unit_amount]": str(pricing["usd_cents"]),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][quantity]": "1",
        "metadata[org_id]": org_id,
        "metadata[plan]": plan_key,
    }
    resp = httpx.post(
        "https://api.stripe.com/v1/checkout/sessions",
        data=data,
        auth=(secret_key, ""),
        timeout=15.0,
    )
    resp.raise_for_status()
    body = resp.json()
    return {"provider": "stripe", "session_id": body["id"], "checkout_url": body["url"]}


def create_razorpay_payment_link(
    org_id: str,
    plan: str,
    callback_url: str,
) -> dict[str, Any]:
    key_id = os.getenv("RAZORPAY_KEY_ID", "").strip()
    key_secret = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
    if not key_id or not key_secret:
        raise BillingConfigError("RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET are not configured.")
    plan_key = plan.lower()
    if plan_key not in PLAN_PRICING:
        raise ValueError(f"Unsupported paid plan: {plan}")

    pricing = PLAN_PRICING[plan_key]
    payload = {
        "amount": pricing["inr_paise"],
        "currency": "INR",
        "description": pricing["label"],
        "callback_url": callback_url,
        "callback_method": "get",
        "notes": {"org_id": org_id, "plan": plan_key},
    }
    resp = httpx.post(
        "https://api.razorpay.com/v1/payment_links",
        json=payload,
        auth=(key_id, key_secret),
        timeout=15.0,
    )
    resp.raise_for_status()
    body = resp.json()
    return {"provider": "razorpay", "payment_link_id": body["id"], "checkout_url": body["short_url"]}


def verify_stripe_signature(payload: bytes, stripe_sig_header: str, secret: str) -> bool:
    """Verify Stripe-Signature header (`t=...,v1=...`)."""
    if not secret or not stripe_sig_header:
        return False
    parts: dict[str, str] = {}
    for item in stripe_sig_header.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
    ts = parts.get("t")
    v1 = parts.get("v1")
    if not ts or not v1:
        return False
    signed = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, v1)


def parse_billing_event(payload: bytes) -> tuple[str, str]:
    """Extract (org_id, plan) from normalized, Stripe, or Razorpay webhook JSON."""
    event = json.loads(payload.decode("utf-8"))

    # Direct normalized webhook format
    if "org_id" in event and "plan" in event:
        return str(event["org_id"]), str(event["plan"])

    # Stripe checkout.session.completed
    obj = ((event.get("data") or {}).get("object")) or {}
    meta = obj.get("metadata") or {}
    if "org_id" in meta and "plan" in meta:
        return str(meta["org_id"]), str(meta["plan"])

    # Razorpay payment_link.paid / payment.captured
    rzp_notes = (((event.get("payload") or {}).get("payment_link") or {}).get("entity") or {}).get("notes") or {}
    if "org_id" in rzp_notes and "plan" in rzp_notes:
        return str(rzp_notes["org_id"]), str(rzp_notes["plan"])

    raise ValueError("Unable to resolve org_id and plan from billing webhook payload.")
