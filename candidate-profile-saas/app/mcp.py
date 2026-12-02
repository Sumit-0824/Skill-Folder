"""Remote MCP (Model Context Protocol) JSON-RPC handler for AI agent clients."""

from __future__ import annotations

import base64
from typing import Any

from app.extractor import FileValidationError, format_result, process_upload_bytes
from app.metering import AuthError, UsageMeteringStore


MCP_TOOL_DEFINITION = {
    "name": "extract_candidate_profile",
    "description": (
        "Validate a base64-encoded resume/document (.pdf, .docx, .html, .txt), extract "
        "structured candidate parameters, mask sensitive PII by default, and flag missing fields."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "filename": {"type": "string", "description": "Original file name with extension"},
            "content_base64": {"type": "string", "description": "Base64-encoded file bytes"},
            "jd_text": {"type": "string", "description": "Optional Job Description to prioritize matching skills"},
            "mask_sensitive": {"type": "boolean", "default": True},
            "mask_contact": {"type": "boolean", "default": False},
            "format": {"type": "string", "enum": ["json", "text", "markdown", "csv"], "default": "json"},
        },
        "required": ["filename", "content_base64"],
    },
}


def handle_mcp_request(
    payload: dict[str, Any],
    api_key: str,
    store: UsageMeteringStore,
) -> dict[str, Any]:
    """Handle JSON-RPC 2.0 MCP requests over HTTPS with org API-key metering."""
    req_id = payload.get("id")
    method = payload.get("method", "")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "candidate-profile-extractor-mcp", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [MCP_TOOL_DEFINITION]}}

    if method == "tools/call":
        try:
            org = store.authenticate_and_check_quota(api_key)
        except AuthError as err:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": f"{err.code}: {err.message}"}}

        params = payload.get("params") or {}
        if params.get("name") != "extract_candidate_profile":
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Unknown tool name"}}

        args = params.get("arguments") or {}
        filename = str(args.get("filename") or "")
        b64 = str(args.get("content_base64") or "")
        try:
            raw_bytes = base64.b64decode(b64, validate=True)
        except Exception:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": "INVALID_BASE64: Invalid base64 file content."}]},
            }

        try:
            res = process_upload_bytes(
                filename=filename,
                raw_bytes=raw_bytes,
                jd_text=args.get("jd_text"),
                mask_sensitive=bool(args.get("mask_sensitive", True)),
                mask_contact=bool(args.get("mask_contact", False)),
            )
            store.record_usage(org.org_id, res["extension"], "VALID")
            out_fmt = str(args.get("format") or "json")
            rendered = format_result(res, out_fmt if out_fmt in {"json", "text", "markdown", "csv"} else "json")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": False, "content": [{"type": "text", "text": rendered}]},
            }
        except FileValidationError as err:
            store.record_usage(org.org_id, "." + filename.split(".")[-1].lower() if "." in filename else ".unknown", "REJECTED")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"{err.code}: {err.message}"}]},
            }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}
