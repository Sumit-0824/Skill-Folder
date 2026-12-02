#!/usr/bin/env python3
"""Automated test suite for candidate-profile-extractor skill guardrails."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from validate_and_extract import (
    FileValidationError,
    format_output,
    validate_and_extract,
)


def _build_minimal_docx(target: Path, document_xml: str) -> None:
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("word/document.xml", document_xml)


class CandidateProfileExtractorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_txt_and_pii_masking(self) -> None:
        sample = self.dir / "resume.txt"
        sample.write_text(
            "Priya Sharma\n"
            "priya.sharma@example.com | +91 9876543210 | Bengaluru\n"
            "6 years of overall experience | 4 years in software testing\n"
            "B.Tech CSE - 78%, VTU (2016)\n"
            "Certification: ISTQB Foundation\n"
            "PAN: ABCDE1234F\n"
            "DOB: 15-08-1994\n"
            "Aadhaar: 1234 5678 9012\n"
            "Passport No: Z9988776\n"
            "UAN: 100998877665\n"
            "https://www.linkedin.com/in/priya-sharma-example\n",
            encoding="utf-8",
        )
        res = validate_and_extract(str(sample))
        self.assertEqual(res["status"], "VALID")
        fields = res["extracted_fields"]
        self.assertEqual(fields["full_name"], "Priya Sharma")
        self.assertEqual(fields["email_id"], "priya.sharma@example.com")
        self.assertEqual(fields["mobile_number"], "9876543210")
        self.assertEqual(fields["pan_number"], "XXXXXX234F")
        self.assertEqual(fields["date_of_birth"], "XX-XX-1994")
        self.assertEqual(fields["total_experience"], "6 years")
        self.assertEqual(fields["relevant_experience"], "4 years")
        self.assertEqual(fields["certifications"], "ISTQB Foundation")

        preview = res["text_preview"]
        self.assertNotIn("ABCDE1234F", preview)
        self.assertNotIn("15-08-1994", preview)
        self.assertNotIn("1234 5678 9012", preview)
        self.assertNotIn("Z9988776", preview)
        self.assertNotIn("100998877665", preview)
        self.assertIn("XXXXXX234F", preview)
        self.assertIn("XX-XX-1994", preview)
        self.assertIn("XXXX-XXXX-9012", preview)
        self.assertIn("[REDACTED_PASSPORT]", preview)
        self.assertIn("[REDACTED_UAN]", preview)

        # Ensure all suggested optional fields are strictly non-mandatory
        self.assertTrue(len(res["optional_recruiter_fields"]) > 0)
        self.assertTrue(all(item["required"] is False for item in res["optional_recruiter_fields"]))

    def test_mask_contact_flag(self) -> None:
        sample = self.dir / "contact.txt"
        sample.write_text("Ravi Kumar\nravi.kumar@example.com\n+91 9123456789\n5 years overall experience", encoding="utf-8")
        res = validate_and_extract(str(sample), mask_sensitive=True, mask_contact=True)
        self.assertEqual(res["extracted_fields"]["email_id"], "ra***@example.com")
        self.assertEqual(res["extracted_fields"]["mobile_number"], "XXXXXX6789")

    def test_valid_html_ignores_head_title(self) -> None:
        html_file = self.dir / "resume.html"
        html_file.write_text(
            "<!DOCTYPE html><html><head><title>Priya Sharma - QA Engineer</title>"
            "<style>body{color:black}</style></head>"
            "<body><h1>PRIYA SHARMA</h1><p>priya@example.com | 9876543210 | Pune</p>"
            "<p>5 years of overall experience</p></body></html>",
            encoding="utf-8",
        )
        res = validate_and_extract(str(html_file))
        self.assertEqual(res["extracted_fields"]["full_name"], "Priya Sharma")
        self.assertEqual(res["extracted_fields"]["current_location"], "Pune")

    def test_valid_docx_extraction(self) -> None:
        docx_file = self.dir / "resume.docx"
        doc_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            "<w:p><w:r><w:t>Ananya Rao</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>ananya.rao@example.com | 9988776655 | Hyderabad</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>7 years of overall experience</w:t></w:r></w:p>"
            "</w:body></w:document>"
        )
        _build_minimal_docx(docx_file, doc_xml)
        res = validate_and_extract(str(docx_file))
        self.assertEqual(res["extracted_fields"]["full_name"], "Ananya Rao")
        self.assertEqual(res["extracted_fields"]["current_location"], "Hyderabad")

    def test_reject_xxe_in_docx(self) -> None:
        xxe_docx = self.dir / "xxe.docx"
        bad_xml = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Test User</w:t></w:r></w:p></w:body></w:document>'
        _build_minimal_docx(xxe_docx, bad_xml)
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(xxe_docx))
        self.assertEqual(ctx.exception.code, "UNSAFE_XML")

    def test_reject_invalid_and_corrupted_files(self) -> None:
        # Missing file
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(self.dir / "missing.pdf"))
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")

        # Empty file
        empty = self.dir / "empty.txt"
        empty.write_bytes(b"")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(empty))
        self.assertEqual(ctx.exception.code, "EMPTY_FILE")

        # Unsupported extension
        exe = self.dir / "payload.exe"
        exe.write_bytes(b"MZ1234567890")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(exe))
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_FILE_TYPE")

        # Binary spoofed as .txt
        spoof_txt = self.dir / "spoof.txt"
        spoof_txt.write_bytes(b"Hello\x00Binary\x00Data")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(spoof_txt))
        self.assertEqual(ctx.exception.code, "CORRUPTED_FILE")

        # Spoofed .docx
        spoof_docx = self.dir / "spoof.docx"
        spoof_docx.write_bytes(b"Not a zip archive")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(spoof_docx))
        self.assertEqual(ctx.exception.code, "INVALID_DOCX")

        # Truncated .pdf
        trunc_pdf = self.dir / "trunc.pdf"
        trunc_pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(trunc_pdf))
        self.assertEqual(ctx.exception.code, "CORRUPTED_PDF")

        # Hollow .pdf without objects
        hollow_pdf = self.dir / "hollow.pdf"
        hollow_pdf.write_bytes(b"%PDF-1.7\nstartxref\n0\n%%EOF")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(hollow_pdf))
        self.assertEqual(ctx.exception.code, "CORRUPTED_PDF")

        # Encrypted .pdf
        enc_pdf = self.dir / "locked.pdf"
        enc_pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Encrypt 2 0 R >>\nendobj\nstartxref\n0\n%%EOF")
        with self.assertRaises(FileValidationError) as ctx:
            validate_and_extract(str(enc_pdf))
        self.assertEqual(ctx.exception.code, "ENCRYPTED_PDF_NOT_SUPPORTED")

    def test_output_formatters(self) -> None:
        sample = self.dir / "fmt.txt"
        sample.write_text("Priya Sharma\npriya@example.com\n9876543210\n6 years of overall experience", encoding="utf-8")
        res = validate_and_extract(str(sample))
        txt_out = format_output(res, "text")
        md_out = format_output(res, "markdown")
        self.assertIn("Full Name: Priya Sharma", txt_out)
        self.assertIn("PAN Number: [MISSING - ASK USER]", txt_out)
        self.assertIn("| Full Name | Priya Sharma | Extracted |", md_out)
        self.assertIn("Optional Senior Recruiter Fields", md_out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
