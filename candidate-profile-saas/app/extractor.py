"""In-memory resume validator, extractor, JD matcher, and PII masker.

Zero-retention design: operates strictly on in-memory bytes and never writes
candidate resumes or PII to disk.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB default SaaS upload limit
MAX_DOCX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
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

OPTIONAL_RECRUITER_FIELDS = [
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
    """Raised when an uploaded file fails validation or integrity checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _VisibleHTMLTextParser(HTMLParser):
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
    if b"\x00" in raw_bytes and not (raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff")):
        raise FileValidationError("CORRUPTED_FILE", "Binary NUL bytes detected in text/HTML payload.")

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

    if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t", "\f") for ch in text):
        raise FileValidationError("CORRUPTED_FILE", "Unexpected binary control characters detected.")
    if not text.strip():
        raise FileValidationError("EMPTY_FILE", "Uploaded file contains no readable text.")
    return text


def _extract_txt_bytes(raw: bytes) -> tuple[str, dict[str, Any]]:
    text = _decode_text_strict(raw)
    if len(text.strip()) < 10:
        raise FileValidationError("EMPTY_OR_INSUFFICIENT_FILE", "Text file has too little readable content.")
    return text, {"parser": "txt_strict"}


def _extract_html_bytes(raw: bytes) -> tuple[str, dict[str, Any]]:
    decoded = _decode_text_strict(raw)
    if "<" not in decoded or ">" not in decoded:
        raise FileValidationError("INVALID_HTML", "HTML payload does not contain valid markup tags.")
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


def _extract_docx_bytes(raw: bytes) -> tuple[str, dict[str, Any]]:
    if not raw[:8].startswith(b"PK\x03\x04"):
        raise FileValidationError("INVALID_DOCX", "Invalid DOCX/ZIP magic bytes.")

    buf = io.BytesIO(raw)
    if not zipfile.is_zipfile(buf):
        raise FileValidationError("CORRUPTED_DOCX", "Payload is not a valid ZIP-based DOCX archive.")

    buf.seek(0)
    try:
        with zipfile.ZipFile(buf, "r") as zf:
            if sum(info.file_size for info in zf.infolist()) > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise FileValidationError("CORRUPTED_DOCX", "DOCX uncompressed size exceeds safety threshold.")
            bad_member = zf.testzip()
            if bad_member is not None:
                raise FileValidationError("CORRUPTED_DOCX", f"Corrupted archive member: {bad_member}")
            names = set(zf.namelist())
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise FileValidationError("INVALID_DOCX", "Missing required DOCX XML components.")
            doc_xml = zf.read("word/document.xml")
    except zipfile.BadZipFile as exc:
        raise FileValidationError("CORRUPTED_DOCX", f"Malformed DOCX archive: {exc}") from exc

    if re.search(rb"<!(?:DOCTYPE|ENTITY)\b", doc_xml, re.IGNORECASE):
        raise FileValidationError("UNSAFE_XML", "Disallowed DOCTYPE/ENTITY declaration in DOCX XML.")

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


def _extract_pdf_bytes(raw: bytes) -> tuple[str, dict[str, Any]]:
    header_window = raw[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not (header_window.startswith(b"%PDF-1.") or header_window.startswith(b"%PDF-2.")):
        raise FileValidationError("INVALID_PDF", "Missing valid %PDF- header.")

    tail_window = raw[-2048:] if len(raw) > 2048 else raw
    if b"%%EOF" not in tail_window:
        raise FileValidationError("CORRUPTED_PDF", "PDF is truncated or corrupted (missing %%EOF).")
    if b"startxref" not in tail_window and b"/Root" not in raw:
        raise FileValidationError("CORRUPTED_PDF", "PDF structure incomplete (missing xref/root).")
    if not re.search(rb"\b\d+\s+\d+\s+obj\b", raw) or b"endobj" not in raw:
        raise FileValidationError("CORRUPTED_PDF", "PDF contains no valid PDF objects.")
    if re.search(rb"/Encrypt\b", raw):
        raise FileValidationError("ENCRYPTED_PDF_NOT_SUPPORTED", "Encrypted/password-protected PDFs are not supported.")

    # Use pypdf when installed in production server image
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted:
            raise FileValidationError("ENCRYPTED_PDF_NOT_SUPPORTED", "Encrypted PDF cannot be processed.")
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages]
        text = "\n".join(p for p in pages_text if p)
        return text, {"parser": "pypdf", "page_count": len(reader.pages), "ocr_needed": len(text) < 40}
    except ImportError:
        pass

    # Pure-stdlib FlateDecode fallback
    extracted_chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        data = match.group(1)
        try:
            data = zlib.decompress(data)
        except zlib.error:
            pass
        if b"Tj" in data or b"TJ" in data:
            for lit in re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", data):
                decoded = lit.decode("latin-1", errors="ignore").replace(r"\(", "(").replace(r"\)", ")")
                if decoded.strip():
                    extracted_chunks.append(decoded)

    text = " ".join(extracted_chunks).strip()
    return text, {"parser": "pdf_stdlib_fallback", "ocr_needed": len(text) < 40}


def mask_pan(pan: str) -> str:
    clean = pan.strip().upper()
    return ("XXXXXX" + clean[-4:]) if len(clean) == 10 else "[REDACTED_PAN]"


def mask_dob(dob: str) -> str:
    m = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})$", dob.strip())
    return f"XX-XX-{m.group(3)}" if m else "XX-XX-XXXX"


def redact_sensitive_text(text: str) -> str:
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


def _filter_skills_by_jd(skills_text: str, jd_text: str | None) -> tuple[str, list[str]]:
    """Prioritize verified resume skills that match keywords in the target JD."""
    if not jd_text or not jd_text.strip():
        return skills_text, []

    tokens = [tok.strip() for tok in re.split(r"[;,\n]+", skills_text) if tok.strip()]
    jd_lower = jd_text.lower()
    matched: list[str] = []
    other: list[str] = []

    for tok in tokens:
        words = [w for w in re.findall(r"[a-zA-Z0-9+#.-]{2,}", tok.lower()) if w not in {"and", "the", "with", "for", "tools", "concepts", "basics"}]
        if any(re.search(rf"\b{re.escape(w)}\b", jd_lower) for w in words):
            matched.append(tok)
        else:
            other.append(tok)

    ordered = matched + other
    return "; ".join(ordered), matched


def extract_candidate_fields(
    text: str,
    jd_text: str | None = None,
    mask_sensitive: bool = True,
    mask_contact: bool = False,
) -> tuple[dict[str, Any], list[str]]:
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

    # International E.164 or Indian 10-digit mobile
    phone_m = re.search(r"(\+\d{1,3}[\s-]?\d{7,12})\b|(?:\+91[\s-]?)?([6-9]\d{9})\b", text)
    if phone_m:
        raw_phone = (phone_m.group(1) or phone_m.group(2)).strip()
        digits = re.sub(r"\D", "", raw_phone)
        fields["mobile_number"] = ("X" * max(len(digits) - 4, 4) + digits[-4:]) if mask_contact else raw_phone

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
        fields["total_experience"] = f"{tot_m.group(1) or tot_m.group(2)} years"

    rel_m = re.search(
        r"(?i)(\d+(?:\.\d+)?\+?)\s*years?\s*(?:in\s*)?(?:it\s*/\s*qa|software\s*(?:testing|qa)|relevant)",
        text,
    )
    if rel_m:
        fields["relevant_experience"] = f"{rel_m.group(1)} years"

    edu_m = re.search(r"(?im)^.*?\b(B\.?E\.?|B\.?Tech|M\.?Tech|MCA|BCA|B\.?Sc|M\.?Sc|MBA|B\.?S\.?|M\.?S\.?)\b[^\n]*$", text)
    if edu_m:
        fields["highest_education"] = re.sub(r"(?i)^education\s*:\s*", "", edu_m.group(0)).strip()

    cert_m = re.search(r"(?im)^certification(?:s)?\s*:\s*(.+)$", text)
    if cert_m:
        fields["certifications"] = cert_m.group(1).strip()

    loc_m = re.search(
        r"\b(Bengaluru|Bangalore|Hyderabad|Pune|Chennai|Mumbai|Delhi|Noida|Gurugram|Gurgaon|Kolkata|London|New York|San Francisco|Austin|Seattle|Singapore|Dubai|Toronto|Berlin)\b",
        text,
        re.IGNORECASE,
    )
    if loc_m:
        fields["current_location"] = loc_m.group(1)

    exp_idx = next((i for i, ln in enumerate(lines) if re.match(r"^(?:professional\s+)?experience$", ln, re.IGNORECASE)), None)
    if exp_idx is not None and exp_idx + 1 < len(lines) and "|" in lines[exp_idx + 1]:
        left, right = [p.strip() for p in lines[exp_idx + 1].split("|", 1)]
        if left and right:
            fields["current_designation"] = left
            fields["current_company"] = right

    matched_jd_skills: list[str] = []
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
            combined = "; ".join(skill_parts[:6])
            filtered, matched_jd_skills = _filter_skills_by_jd(combined, jd_text)
            fields["primary_skills"] = filtered

    return fields, matched_jd_skills


def process_upload_bytes(
    filename: str,
    raw_bytes: bytes,
    jd_text: str | None = None,
    mask_sensitive: bool = True,
    mask_contact: bool = False,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> dict[str, Any]:
    """Validate and extract candidate fields purely in memory."""
    safe_name = Path(filename or "upload").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            "UNSUPPORTED_FILE_TYPE",
            f"Unsupported extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )
    if not raw_bytes:
        raise FileValidationError("EMPTY_FILE", "Uploaded file is empty (0 bytes).")
    if len(raw_bytes) > max_bytes:
        raise FileValidationError("FILE_TOO_LARGE", f"File exceeds max upload limit ({max_bytes} bytes).")

    if ext == ".txt":
        text, meta = _extract_txt_bytes(raw_bytes)
    elif ext in {".html", ".htm"}:
        text, meta = _extract_html_bytes(raw_bytes)
    elif ext == ".docx":
        text, meta = _extract_docx_bytes(raw_bytes)
    else:
        text, meta = _extract_pdf_bytes(raw_bytes)

    fields, matched_jd_skills = extract_candidate_fields(
        text,
        jd_text=jd_text,
        mask_sensitive=mask_sensitive,
        mask_contact=mask_contact,
    )
    missing_core = [label for key, label in CORE_FIELDS if key not in fields]
    optional_status = [
        {"key": key, "label": label, "value": fields.get(key), "required": False}
        for key, label in OPTIONAL_RECRUITER_FIELDS
    ]

    return {
        "status": "VALID",
        "file_name": safe_name,
        "extension": ext,
        "size_bytes": len(raw_bytes),
        "mask_sensitive_applied": mask_sensitive,
        "mask_contact_applied": mask_contact,
        "metadata": meta,
        "extracted_fields": fields,
        "jd_matched_skills": matched_jd_skills,
        "missing_core_fields": missing_core,
        "optional_recruiter_fields": optional_status,
    }


def format_result(result: dict[str, Any], fmt: str = "json") -> str:
    if fmt == "json":
        return json.dumps(result, indent=2, ensure_ascii=False)

    fields = result["extracted_fields"]
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Category", "Field", "Value", "Status"])
        for key, label in CORE_FIELDS:
            val = fields.get(key)
            writer.writerow(["Core", label, val or "", "Extracted" if val else "MISSING - ASK USER"])
        for key, label in OPTIONAL_RECRUITER_FIELDS:
            val = fields.get(key)
            writer.writerow(["Optional", label, val or "", "Extracted" if val else "Optional"])
        return buf.getvalue()

    if fmt == "markdown":
        rows = ["| Field | Value | Status |", "| :--- | :--- | :--- |"]
        for key, label in CORE_FIELDS:
            val = fields.get(key)
            rows.append(f"| {label} | {val or '[MISSING]'} | {'Extracted' if val else 'MISSING - ASK USER'} |")
        rows.append("\n### Optional Senior Recruiter Fields")
        rows.append("| Field | Value | Status |")
        rows.append("| :--- | :--- | :--- |")
        for key, label in OPTIONAL_RECRUITER_FIELDS:
            val = fields.get(key)
            rows.append(f"| {label} | {val or 'N/A'} | {'Extracted (Optional)' if val else 'Optional'} |")
        return "\n".join(rows)

    lines = [f"{label}: {fields.get(key, '[MISSING - ASK USER]')}" for key, label in CORE_FIELDS]
    lines.append("")
    lines.append("--- Optional Senior Recruiter Details ---")
    for key, label in OPTIONAL_RECRUITER_FIELDS:
        if key in fields:
            lines.append(f"{label}: {fields[key]}")
    return "\n".join(lines)
