"""Live FastAPI endpoint tests using Starlette/FastAPI TestClient."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from fastapi.testclient import TestClient

import app.main as main_mod
from app.metering import UsageMeteringStore


def _build_synthetic_pdf(text_lines: list[str]) -> bytes:
    """Create a minimal single-page uncompressed PDF readable by pypdf."""
    cmds = ["BT", "/F1 12 Tf", "72 740 Td"]
    for idx, line in enumerate(text_lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx > 0:
            cmds.append("0 -18 Td")
        cmds.append(f"({escaped}) Tj")
    cmds.append("ET")
    stream = "\n".join(cmds).encode("latin-1")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))
    return bytes(out)


def _setup_test_app(tmp_path, monkeypatch) -> tuple[TestClient, str]:
    db_file = tmp_path / "live_test.db"
    test_store = UsageMeteringStore(db_file)
    monkeypatch.setattr(main_mod, "store", test_store)
    monkeypatch.setenv("ADMIN_BOOTSTRAP_TOKEN", "test_admin_secret")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_stripe_test")
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", "rzp_secret_test")

    client = TestClient(main_mod.app)
    resp = client.post(
        "/v1/admin/orgs",
        data={"org_name": "Live QA Org", "plan": "free"},
        headers={"X-Admin-Token": "test_admin_secret"},
    )
    assert resp.status_code == 200
    api_key = resp.json()["api_key"]
    return client, api_key


def test_web_ui_health_and_auth_guards(tmp_path, monkeypatch) -> None:
    client, _ = _setup_test_app(tmp_path, monkeypatch)

    ui = client.get("/")
    assert ui.status_code == 200
    assert "Candidate Profile Extractor" in ui.text

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    no_auth = client.get("/v1/usage")
    assert no_auth.status_code == 401

    bad_admin = client.post("/v1/admin/orgs", data={"org_name": "X"}, headers={"X-Admin-Token": "wrong"})
    assert bad_admin.status_code == 403


def test_live_extract_real_pdf_and_formats(tmp_path, monkeypatch) -> None:
    client, api_key = _setup_test_app(tmp_path, monkeypatch)

    # Test synthetic valid PDF using installed pypdf parser
    pdf_bytes = _build_synthetic_pdf(
        [
            "Priya Sharma",
            "priya@example.com | +91 9876543210 | Bengaluru",
            "6 years of overall experience",
        ]
    )
    res_pdf = client.post(
        "/v1/extract",
        headers={"X-API-Key": api_key},
        files={"file": ("resume.pdf", pdf_bytes, "application/pdf")},
        data={"format": "json"},
    )
    assert res_pdf.status_code == 200
    body = res_pdf.json()
    assert body["status"] == "VALID"
    assert body["metadata"]["parser"] == "pypdf"
    assert body["extracted_fields"]["full_name"] == "Priya Sharma"
    assert body["extracted_fields"]["email_id"] == "priya@example.com"
    assert body["quota"]["used_this_month"] == 1

    # Test TXT with PII masking and CSV/text outputs
    txt_payload = (
        b"Priya Sharma\n"
        b"priya@example.com | +91 9876543210 | Bengaluru\n"
        b"PAN: ABCDE1234F\nDOB: 05-09-1992\n"
        b"6 years of overall experience\n"
    )
    res_txt = client.post(
        "/v1/extract",
        headers={"Authorization": f"Bearer {api_key}"},
        files={"file": ("priya.txt", txt_payload, "text/plain")},
        data={"format": "text", "mask_sensitive": "true"},
    )
    assert res_txt.status_code == 200
    assert "PAN Number: XXXXXX234F" in res_txt.text
    assert "Date of Birth: XX-XX-1992" in res_txt.text
    assert "ABCDE1234F" not in res_txt.text

    # Test invalid file rejection (422)
    res_bad = client.post(
        "/v1/extract",
        headers={"X-API-Key": api_key},
        files={"file": ("corrupt.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj", "application/pdf")},
    )
    assert res_bad.status_code == 422
    assert res_bad.json()["detail"]["code"] == "CORRUPTED_PDF"


def test_live_mcp_and_billing_webhooks(tmp_path, monkeypatch) -> None:
    client, api_key = _setup_test_app(tmp_path, monkeypatch)
    usage = client.get("/v1/usage", headers={"X-API-Key": api_key}).json()
    org_id = usage["org_id"]
    assert usage["monthly_quota"] == 15

    # Unconfigured checkout returns 503 cleanly
    chk = client.post(
        "/v1/billing/checkout",
        headers={"X-API-Key": api_key},
        data={"provider": "stripe", "plan": "starter"},
    )
    assert chk.status_code == 503
    assert chk.json()["detail"]["code"] == "BILLING_NOT_CONFIGURED"

    # Stripe signed webhook upgrades plan to starter (300/mo)
    stripe_event = json.dumps(
        {
            "type": "checkout.session.completed",
            "data": {"object": {"metadata": {"org_id": org_id, "plan": "starter"}}},
        }
    ).encode("utf-8")
    ts = "1700000000"
    sig = hmac.new(b"whsec_stripe_test", f"{ts}.".encode("utf-8") + stripe_event, hashlib.sha256).hexdigest()
    w1 = client.post(
        "/v1/webhooks/billing",
        content=stripe_event,
        headers={"Stripe-Signature": f"t={ts},v1={sig}"},
    )
    assert w1.status_code == 200
    assert client.get("/v1/usage", headers={"X-API-Key": api_key}).json()["monthly_quota"] == 300

    # Razorpay signed webhook upgrades plan to team (2000/mo)
    rzp_event = json.dumps(
        {
            "event": "payment_link.paid",
            "payload": {"payment_link": {"entity": {"notes": {"org_id": org_id, "plan": "team"}}}},
        }
    ).encode("utf-8")
    rzp_sig = hmac.new(b"rzp_secret_test", rzp_event, hashlib.sha256).hexdigest()
    w2 = client.post(
        "/v1/webhooks/billing",
        content=rzp_event,
        headers={"X-Razorpay-Signature": rzp_sig},
    )
    assert w2.status_code == 200
    assert client.get("/v1/usage", headers={"X-API-Key": api_key}).json()["monthly_quota"] == 2000

    # Remote MCP endpoint over HTTP
    sample_b64 = base64.b64encode(b"Jane Doe\njane@example.com | +1 2065550100 | Seattle\n5 years overall experience").decode()
    mcp_res = client.post(
        "/v1/mcp",
        headers={"X-API-Key": api_key},
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "extract_candidate_profile", "arguments": {"filename": "jane.txt", "content_base64": sample_b64}},
        },
    )
    assert mcp_res.status_code == 200
    assert mcp_res.json()["result"]["isError"] is False
