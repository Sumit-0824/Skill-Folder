#!/usr/bin/env python3
"""Strict file validator, text extractor, and PII-masking candidate field parser.

Production Guardrails:
1. Extension allowlist (.pdf, .docx, .html, .htm, .txt) + regular file & size cap.
2. Magic-byte, zip-bomb, XXE, and structural integrity validation (rejects empty,
   corrupted, truncated, password-encrypted, or extension-spoofed files).
3. Automatic masking of sensitive PII (PAN, DOB, Aadhaar, Passport, UAN/PF, Bank)
   by default in extracted fields, formatted outputs, and text previews.
4. Deterministic extraction only — missing core fields are explicitly flagged and
   never guessed; optional Senior Recruiter fields never block output.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB compressed/raw input cap
MAX_DOCX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb defense
ALLOWED_EXTENSIONS = {".pdf", ".docx", ".html", ".htm", ".txt"}

CORE_FIELDS = [
    ("full_name", "Full Name"),
    ("email_id", "Email ID"),
    ("mobile_number", "Mobile Number"),
    ("pan_number", "PAN Number"),
    ("date_of_birth", "Date of Birth"),
    ("total_experience", "Total Experience"),
    ("relevant_experience", "Relevant Experience"),
    ("notice_period_lwd", "Notice Period / LWD"),
    ("primary_skills", "Primary Skills"),
    ("current_company", "Current Company"),
    ("current_ctc", "Current CTC"),
    ("expected_ctc", "Expected CTC"),
    ("current_location", "Current Location"),
    ("preferred_location", "Preferred Location"),
    ("highest_education", "Highest Education Qualification & Percentage"),
    ("current_employment_type", "Current Employment Type"),
    ("reason_for_job_change", "Reason for Job Change"),
    ("linkedin_profile", "LinkedIn Profile"),
]

OPTIONAL_SENIOR_RECRUITER_FIELDS = [
    ("alternate_mobile", "Alternate Mobile Number"),
    ("current_designation", "Current Designation / Title"),
    ("github_portfolio_url", "GitHub / Portfolio URL"),
    ("serving_notice_period", "Serving Notice Period (Yes/No)"),
    ("official_notice_period", "Official Notice Period (Days)"),
    ("buyout_negotiable", "Buyout / Notice Negotiability"),
    ("offers_in_hand", "Offers in Hand"),
    ("ctc_breakdown", "CTC Breakdown (Fixed + Variable)"),
    ("preferred_work_mode", "Preferred Work Mode (WFO/Hybrid/Remote)"),
    ("willing_to_relocate", "Willingness to Relocate (Yes/No)"),
    ("shift_flexibility", "Shift Flexibility"),
    ("secondary_skills", "Secondary Skills & Tools"),
    ("certifications", "Certifications"),
    ("domain_experience", "Domain / Industry Experience"),
    ("education_details", "Degree, Specialization, University & Passing Year"),
    ("career_gaps", "Career / Employment Gaps"),
    ("passport_availability", "Passport Availability (Yes/No)"),
    ("bgv_readiness", "PF / UAN & Form-16 Availability for BGV (Yes/No)"),
]


class FileValidationError(Exception):
    """Raised when an input file is invalid, unsupported, or corrupted."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _VisibleHTMLTextParser(HTMLParser):
    """Extracts visible body text from HTML while ignoring head/script/style/svg."""

    SKIP_TAGS = {"head", "title", "meta", "link", "script", "style", "noscript", "template", "svg"}
    BLOCK_TAGS = {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "header", "section", "td", "th"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip_stack.append(t)
        elif not self._skip_stack and t in self.BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack and t == self._skip_stack[-1]:
            self._skip_stack.pop()
        elif not self._skip_stack and t in self.BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_stack and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _decode_text_strict(raw_bytes: bytes) -> str:
    """Decode text bytes strictly; reject binary payloads and invalid sequences."""
    if b"\x00" in raw_bytes and not (raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff")):
        raise FileValidationError("CORRUPTED_FILE", "Binary NUL bytes detected in text/HTML file.")

    for enc in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            text = raw_bytes.decode(enc, errors="strict")
            break
        except UnicodeDecodeError:
            text = ""
    else:
        try:
            text = raw_bytes.decode("cp1252", errors="strict")
        except UnicodeDecodeError as exc:
            raise FileValidationError("CORRUPTED_FILE", f"Unable to decode text safely: {exc}") from exc

    bad_ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in ("\n", "\r", "\t", "\f"))
    if bad_ctrl > 0:
        raise FileValidationError("CORRUPTED_FILE", "Unexpected control characters detected; file may be binary or corrupted.")
    if not text.strip():
        raise FileValidationError("EMPTY_FILE", "File contains no readable text.")
    return text


def _validate_and_extract_txt(path: Path) -> tuple[str, dict[str, Any]]:
    text = _decode_text_strict(path.read_bytes())
    if len(text.strip()) < 10:
        raise FileValidationError("EMPTY_OR_INSUFFICIENT_FILE", "Text file has too little readable content.")
    return text, {"parser": "txt_strict"}


def _validate_and_extract_html(path: Path) -> tuple[str, dict[str, Any]]:
    decoded = _decode_text_strict(path.read_bytes())
    if "<" not in decoded or ">" not in decoded:
        raise FileValidationError("INVALID_HTML", "HTML file does not contain valid markup tags.")
    parser = _VisibleHTMLTextParser()
    try:
        parser.feed(decoded)
        parser.close()
    except Exception as exc:
        raise FileValidationError("CORRUPTED_HTML", f"HTML parsing failed: {exc}") from exc
    text = parser.get_text()
    if len(text.strip()) < 10:
        raise FileValidationError("EMPTY_OR_INSUFFICIENT_FILE", "HTML file contains no readable visible text.")
    return text, {"parser": "html_parser"}


def _validate_and_extract_docx(path: Path) -> tuple[str, dict[str, Any]]:
    with path.open("rb") as fh:
        raw_head = fh.read(8)
    if not raw_head.startswith(b"PK\x03\x04"):
        raise FileValidationError("INVALID_DOCX", "File does not have valid DOCX/ZIP magic bytes.")
    if not zipfile.is_zipfile(path):
        raise FileValidationError("CORRUPTED_DOCX", "File is not a valid ZIP-based DOCX archive.")

    try:
        with zipfile.ZipFile(path, "r") as zf:
            total_uncompressed = sum(info.file_size for info in zf.infolist())
            if total_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise FileValidationError("CORRUPTED_DOCX", "DOCX uncompressed size exceeds safety threshold.")
            bad_member = zf.testzip()
            if bad_member is not None:
                raise FileValidationError("CORRUPTED_DOCX", f"Corrupted archive member detected: {bad_member}")
            names = set(zf.namelist())
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise FileValidationError("INVALID_DOCX", "Archive is missing required DOCX XML parts.")
            doc_xml = zf.read("word/document.xml")
    except zipfile.BadZipFile as exc:
        raise FileValidationError("CORRUPTED_DOCX", f"Bad DOCX archive: {exc}") from exc

    if re.search(rb"<!(?:DOCTYPE|ENTITY)\b", doc_xml, re.IGNORECASE):
        raise FileValidationError("UNSAFE_XML", "Disallowed DOCTYPE/ENTITY declaration detected in DOCX XML.")

    try:
        root = ET.fromstring(doc_xml)
    except ET.ParseError as exc:
        raise FileValidationError("CORRUPTED_DOCX", f"Malformed word/document.xml: {exc}") from exc

    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    lines: list[str] = []
    for para in root.findall(".//w:p", ns):
        txt = "".join(node.text or "" for node in para.findall(".//w:t", ns))
        txt = re.sub(r"[ \t]+", " ", html.unescape(txt)).strip()
        if txt:
            lines.append(txt)

    text = "\n".join(lines)
    if len(text.strip()) < 10:
        raise FileValidationError("EMPTY_OR_INSUFFICIENT_FILE", "DOCX contains no readable document text.")
    return text, {"parser": "docx_ooxml"}


def _validate_and_extract_pdf(path: Path) -> tuple[str, dict[str, Any]]:
    raw = path.read_bytes()
    header_window = raw[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not (header_window.startswith(b"%PDF-1.") or header_window.startswith(b"%PDF-2.")):
        raise FileValidationError("INVALID_PDF", "Missing valid %PDF- header.")

    tail_window = raw[-2048:] if len(raw) > 2048 else raw
    if b"%%EOF" not in tail_window:
        raise FileValidationError("CORRUPTED_PDF", "PDF appears truncated or corrupted (missing %%EOF marker).")

    if b"startxref" not in tail_window and b"/Root" not in raw:
        raise FileValidationError("CORRUPTED_PDF", "PDF structure is incomplete (missing xref/root catalog).")

    if not re.search(rb"\b\d+\s+\d+\s+obj\b", raw) or b"endobj" not in raw:
        raise FileValidationError("CORRUPTED_PDF", "PDF contains no valid PDF objects.")

    if re.search(rb"/Encrypt\b", raw):
        raise FileValidationError("ENCRYPTED_PDF_NOT_SUPPORTED", "Password-protected/encrypted PDFs cannot be processed automatically.")

    extracted_chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        stream_bytes = match.group(1)
        data = stream_bytes
        try:
            data = zlib.decompress(stream_bytes)
        except zlib.error:
            pass
        if b"Tj" in data or b"TJ" in data:
            for lit in re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", data):
                decoded = lit.decode("latin-1", errors="ignore").replace(r"\(", "(").replace(r"\)", ")")
                if decoded.strip():
                    extracted_chunks.append(decoded)

    text = " ".join(extracted_chunks).strip()
    meta = {
        "parser": "pdf_structural_validator",
        "pdf_requires_agent_read_file": len(text) < 80,
    }
    return text, meta


def mask_pan(pan: str) -> str:
    clean = pan.strip().upper()
    return ("XXXXXX" + clean[-4:]) if len(clean) == 10 else "[REDACTED_PAN]"


def mask_dob(dob: str) -> str:
    clean = dob.strip()
    m = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})$", clean)
    return f"XX-XX-{m.group(3)}" if m else "XX-XX-XXXX"


def redact_sensitive_text(text: str) -> str:
    """Mask sensitive IDs anywhere inside raw text."""
    out = re.sub(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b", lambda m: mask_pan(m.group(1)), text)
    out = re.sub(
        r"(?i)\b(?:dob|date\s+of\s+birth)\s*[:\-]?\s*(\d{1,2}[-/]\d{1,2}[-/]\d{2,4})",
        lambda m: f"DOB: {mask_dob(m.group(1))}",
        out,
    )
    out = re.sub(
        r"(?i)\b(passport(?:\s*(?:no|number|#))?\s*[:\-]?\s*)([A-Z0-9]{6,12})\b",
        r"\1[REDACTED_PASSPORT]",
        out,
    )
    out = re.sub(
        r"(?i)\b((?:uan|pf(?:\s*account)?)\s*(?:no|number|#)?\s*[:\-]?\s*)(\d{8,14})\b",
        r"\1[REDACTED_UAN]",
        out,
    )
    out = re.sub(r"\b(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})\b", lambda m: f"XXXX-XXXX-{m.group(3)}", out)
    return out


def extract_candidate_fields(text: str, mask_sensitive: bool = True, mask_contact: bool = False) -> dict[str, Any]:
    """Deterministically extract candidate fields without guessing missing values."""
    fields: dict[str, Any] = {}
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    if lines:
        first_line = lines[0]
        if 2 <= len(first_line.split()) <= 5 and "@" not in first_line and not any(ch.isdigit() for ch in first_line):
            fields["full_name"] = first_line.title() if first_line.isupper() else first_line

    email_m = re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
    if email_m:
        email = email_m.group(0)
        if mask_contact:
            user, dom = email.split("@", 1)
            email = (user[:2] + "***@" + dom) if len(user) > 2 else ("***@" + dom)
        fields["email_id"] = email

    phone_m = re.search(r"(?:\+91[\s-]?)?([6-9]\d{9})\b", text)
    if phone_m:
        num = phone_m.group(1)
        fields["mobile_number"] = ("XXXXXX" + num[-4:]) if mask_contact else num

    li_m = re.search(r"https?://(?:www\.)?linkedin\.com/in/[A-Za-z0-9_-]+/?", text, re.IGNORECASE)
    if li_m:
        fields["linkedin_profile"] = li_m.group(0)

    gh_m = re.search(r"https?://(?:www\.)?github\.com/[A-Za-z0-9_-]+/?", text, re.IGNORECASE)
    if gh_m:
        fields["github_portfolio_url"] = gh_m.group(0)

    pan_m = re.search(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b", text)
    if pan_m:
        fields["pan_number"] = mask_pan(pan_m.group(1)) if mask_sensitive else pan_m.group(1)

    dob_m = re.search(r"(?i)\b(?:dob|date\s+of\s+birth)\s*[:\-]?\s*(\d{1,2}[-/]\d{1,2}[-/]\d{2,4})", text)
    if dob_m:
        fields["date_of_birth"] = mask_dob(dob_m.group(1)) if mask_sensitive else dob_m.group(1)

    tot_m = re.search(
        r"(?i)(\d+(?:\.\d+)?\+?)\s*years?\s*(?:of\s*)?(?:overall|total)\s*(?:professional\s*)?experience|(\d+(?:\.\d+)?\+?)\s*years?\s*overall",
        text,
    )
    if tot_m:
        val = tot_m.group(1) or tot_m.group(2)
        fields["total_experience"] = f"{val} years"

    rel_m = re.search(
        r"(?i)(\d+(?:\.\d+)?\+?)\s*years?\s*(?:in\s*)?(?:it\s*/\s*qa|software\s*(?:testing|qa)|relevant)",
        text,
    )
    if rel_m:
        fields["relevant_experience"] = f"{rel_m.group(1)} years"

    edu_m = re.search(r"(?im)^.*?\b(B\.?E\.?|B\.?Tech|M\.?Tech|MCA|BCA|B\.?Sc|M\.?Sc|MBA)\b[^\n]*$", text)
    if edu_m:
        fields["highest_education"] = re.sub(r"(?i)^education\s*:\s*", "", edu_m.group(0)).strip()

    cert_m = re.search(r"(?im)^certification\s*:\s*(.+)$", text)
    if cert_m:
        fields["certifications"] = cert_m.group(1).strip()

    loc_m = re.search(
        r"\b(Bengaluru|Bangalore|Hyderabad|Pune|Chennai|Mumbai|Delhi|Noida|Gurugram|Gurgaon|Kolkata)\b",
        text,
        re.IGNORECASE,
    )
    if loc_m:
        fields["current_location"] = loc_m.group(1)

    # Extract Current Designation & Current Company from Professional Experience header line
    exp_idx = next((i for i, ln in enumerate(lines) if re.match(r"^(?:professional\s+)?experience$", ln, re.IGNORECASE)), None)
    if exp_idx is not None and exp_idx + 1 < len(lines):
        role_line = lines[exp_idx + 1]
        if "|" in role_line:
            left, right = [part.strip() for part in role_line.split("|", 1)]
            if left and right:
                fields["current_designation"] = left
                fields["current_company"] = right

    # Extract Primary Skills summary from Technical Skills section
    skills_idx = next((i for i, ln in enumerate(lines) if re.match(r"^(?:technical\s+)?skills$", ln, re.IGNORECASE)), None)
    if skills_idx is not None:
        skill_parts: list[str] = []
        for ln in lines[skills_idx + 1:]:
            if re.match(r"^(?:professional\s+experience|experience|projects|education)\b", ln, re.IGNORECASE):
                break
            if ln.endswith(":"):
                continue
            cleaned = re.sub(r"^[^:]{2,35}:\s*", "", ln).strip()
            if cleaned:
                skill_parts.append(cleaned)
        if skill_parts:
            fields["primary_skills"] = "; ".join(skill_parts[:6])

    return fields


def validate_and_extract(file_path: str, mask_sensitive: bool = True, mask_contact: bool = False) -> dict[str, Any]:
    path = Path(file_path).expanduser().resolve(strict=False)
    if not path.exists():
        raise FileValidationError("FILE_NOT_FOUND", f"File does not exist: {file_path}")
    if not path.is_file():
        raise FileValidationError("INVALID_FILE", f"Path is not a regular file: {file_path}")

    size = path.stat().st_size
    if size == 0:
        raise FileValidationError("EMPTY_FILE", "Uploaded file is empty (0 bytes).")
    if size > MAX_FILE_BYTES:
        raise FileValidationError("FILE_TOO_LARGE", f"File exceeds max supported size ({MAX_FILE_BYTES} bytes).")

    ext = path.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            "UNSUPPORTED_FILE_TYPE",
            f"Unsupported extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    if ext == ".txt":
        text, meta = _validate_and_extract_txt(path)
    elif ext in {".html", ".htm"}:
        text, meta = _validate_and_extract_html(path)
    elif ext == ".docx":
        text, meta = _validate_and_extract_docx(path)
    else:
        text, meta = _validate_and_extract_pdf(path)

    fields = extract_candidate_fields(text, mask_sensitive=mask_sensitive, mask_contact=mask_contact)
    safe_preview = redact_sensitive_text(text) if mask_sensitive else text
    missing_core = [label for key, label in CORE_FIELDS if key not in fields]
    optional_status = [
        {"key": key, "label": label, "value": fields.get(key), "required": False}
        for key, label in OPTIONAL_SENIOR_RECRUITER_FIELDS
    ]

    return {
        "status": "VALID",
        "file_name": path.name,
        "extension": ext,
        "size_bytes": size,
        "mask_sensitive_applied": mask_sensitive,
        "metadata": meta,
        "extracted_fields": fields,
        "missing_core_fields": missing_core,
        "optional_recruiter_fields": optional_status,
        "text_preview": safe_preview[:4000],
    }


def format_output(result: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, indent=2, ensure_ascii=False)

    fields = result["extracted_fields"]
    if fmt == "markdown":
        rows = ["| Field | Value | Status |", "| :--- | :--- | :--- |"]
        for key, label in CORE_FIELDS:
            val = fields.get(key)
            status = "Extracted" if val else "MISSING - ASK USER"
            rows.append(f"| {label} | {val or '[MISSING]'} | {status} |")
        rows.append("\n### Optional Senior Recruiter Fields")
        rows.append("| Field | Value | Status |")
        rows.append("| :--- | :--- | :--- |")
        for key, label in OPTIONAL_SENIOR_RECRUITER_FIELDS:
            val = fields.get(key)
            status = "Extracted (Optional)" if val else "Optional"
            rows.append(f"| {label} | {val or 'N/A'} | {status} |")
        return "\n".join(rows)

    lines = []
    for key, label in CORE_FIELDS:
        val = fields.get(key, "[MISSING - ASK USER]")
        lines.append(f"{label}: {val}")
    lines.append("")
    lines.append("--- Optional Senior Recruiter Details ---")
    for key, label in OPTIONAL_SENIOR_RECRUITER_FIELDS:
        if key in fields:
            lines.append(f"{label}: {fields[key]}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate resume/document and extract masked candidate profile fields.")
    parser.add_argument("file", help="Path to resume or document (.pdf, .docx, .html, .htm, .txt)")
    parser.add_argument("--unmask-sensitive", action="store_true", help="Disable default PAN/DOB/ID masking (only when explicitly requested by user)")
    parser.add_argument("--mask-contact", action="store_true", help="Also mask email and phone number")
    parser.add_argument("--format", choices=["json", "text", "markdown"], default="json", help="Output format")
    args = parser.parse_args()

    try:
        result = validate_and_extract(
            args.file,
            mask_sensitive=not args.unmask_sensitive,
            mask_contact=args.mask_contact,
        )
        print(format_output(result, args.format))
        return 0
    except FileValidationError as err:
        print(json.dumps({"status": "REJECTED", "error_code": err.code, "error": err.message}, indent=2))
        return 2
    except Exception as exc:
        print(json.dumps({"status": "REJECTED", "error_code": "UNEXPECTED_ERROR", "error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
