"""Core unit & integration tests for extractor, metering, billing hooks, and MCP."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import zipfile
from io import BytesIO

import pytest

from app.extractor import FileValidationError, format_result, process_upload_bytes
from app.mcp import handle_mcp_request
from app.metering import AuthError, UsageMeteringStore


def _make_docx_bytes(doc_xml: str) -> bytes:
    buf = BytesIO()
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def test_in_memory_extraction_pii_masking_and_jd_filter() -> None:
    payload = (
        "Priya Sharma\n"
        "priya.sharma@example.com | +44 7700900123 | London\n"
        "6 years of overall experience | 4 years in software testing\n"
        "Technical Skills\n"
        "Automation: Java, Selenium, Playwright, Python\n"
        "Professional Experience\n"
        "Senior QA Engineer | Acme Global Ltd\n"
        "PAN: ABCDE1234F\n"
        "DOB: 12-05-1993\n"
        "https://www.linkedin.com/in/priya-example\n"
    ).encode("utf-8")

    res = process_upload_bytes(
        filename="priya_resume.txt",
        raw_bytes=payload,
        jd_text="Looking for Python and Playwright QA engineer",
        mask_sensitive=True,
    )
    fields = res["extracted_fields"]
    assert fields["full_name"] == "Priya Sharma"
    assert fields["mobile_number"] == "+44 7700900123"
    assert fields["current_location"] == "London"
    assert fields["current_designation"] == "Senior QA Engineer"
    assert fields["current_company"] == "Acme Global Ltd"
    assert fields["pan_number"] == "XXXXXX234F"
    assert fields["date_of_birth"] == "XX-XX-1993"
    assert len(res["jd_matched_skills"]) >= 1

    csv_text = format_result(res, "csv")
    assert "Full Name,Priya Sharma,Extracted" in csv_text


def test_reject_invalid_corrupted_and_xxe_payloads() -> None:
    with pytest.raises(FileValidationError) as exc1:
        process_upload_bytes("bad.exe", b"MZ12345")
    assert exc1.value.code == "UNSUPPORTED_FILE_TYPE"

    with pytest.raises(FileValidationError) as exc2:
        process_upload_bytes("empty.txt", b"")
    assert exc2.value.code == "EMPTY_FILE"

    with pytest.raises(FileValidationError) as exc3:
        process_upload_bytes("broken.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj")
    assert exc3.value.code == "CORRUPTED_PDF"

    xxe_bytes = _make_docx_bytes(
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "x">]>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>Test</w:t></w:r></w:p></w:body></w:document>"
    )
    with pytest.raises(FileValidationError) as exc4:
        process_upload_bytes("xxe.docx", xxe_bytes)
    assert exc4.value.code == "UNSAFE_XML"


def test_metering_quota_zero_pii_and_webhook(tmp_path) -> None:
    db_file = tmp_path / "metering.db"
    store = UsageMeteringStore(db_file)
    org_id, api_key = store.create_org_and_key("Demo Agency", plan="free")

    # Exhaust 15 free extractions
    for _ in range(15):
        org = store.authenticate_and_check_quota(api_key)
        assert org.org_id == org_id
        store.record_usage(org_id, ".txt", "VALID")

    with pytest.raises(AuthError) as quota_err:
        store.authenticate_and_check_quota(api_key)
    assert quota_err.value.status_code == 429

    # Upgrade plan via verified webhook
    secret = "whsec_test_secret"
    body = json.dumps({"org_id": org_id, "plan": "starter"}).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert store.verify_webhook_signature(body, f"sha256={sig}", secret)
    store.update_plan(org_id, "starter")

    upgraded = store.authenticate_and_check_quota(api_key)
    assert upgraded.monthly_quota == 300

    # Confirm zero PII tables/columns in SQLite database
    with sqlite3.connect(db_file) as conn:
        tables = {t[0] for t in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"organizations", "api_keys", "usage_events"}.issubset(tables)
        assert tables - {"organizations", "api_keys", "usage_events", "sqlite_sequence"} == set()


def test_remote_mcp_initialize_list_and_call(tmp_path) -> None:
    store = UsageMeteringStore(tmp_path / "mcp.db")
    _, api_key = store.create_org_and_key("MCP Corp", plan="team")

    init_res = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, api_key, store)
    assert init_res["result"]["serverInfo"]["name"] == "candidate-profile-extractor-mcp"

    list_res = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, api_key, store)
    assert list_res["result"]["tools"][0]["name"] == "extract_candidate_profile"

    sample_b64 = base64.b64encode(
        b"Alex Rivera\nalex.rivera@example.com | +1 4155550199 | San Francisco\n8 years of overall experience"
    ).decode("ascii")
    call_res = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "extract_candidate_profile",
                "arguments": {"filename": "alex.txt", "content_base64": sample_b64, "format": "text"},
            },
        },
        api_key,
        store,
    )
    assert call_res["result"]["isError"] is False
    text_out = call_res["result"]["content"][0]["text"]
    assert "Full Name: Alex Rivera" in text_out
    assert "Current Location: San Francisco" in text_out
