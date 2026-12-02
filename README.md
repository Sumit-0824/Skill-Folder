# Antigravity Skill Folder

Reusable AI agent skills built with strict validation, PII protection, and automated testing.

## Available Skills

### 1. [`candidate-profile-extractor`](./candidate-profile-extractor/SKILL.md)
Act as a Senior Recruiter to validate uploaded candidate resumes or profile documents (`.pdf`, `.docx`, `.html`, `.htm`, `.txt`), extract structured candidate details, mask sensitive PII by default, and collect missing submission parameters without making assumptions.

#### Key Guardrails
- **Strict File Validation:** Rejects missing, empty, unsupported, binary-spoofed, truncated, corrupted, password-encrypted, zip-bomb, or XXE-containing files.
- **PII Masking by Default:** Masks PAN (`XXXXXX123F`), DOB (`XX-XX-YYYY`), Aadhaar, Passport, and UAN/PF identifiers.
- **Zero Fabrication:** Missing core fields are flagged `[MISSING - ASK USER]` and never guessed; all additional Senior Recruiter parameters are strictly optional.
- **Prompt Injection Defense:** Document contents are processed strictly as untrusted data.

#### Quick Usage
1. Copy `candidate-profile-extractor/` into your workspace `.agents/skills/` (or global `~/.gemini/config/skills/`) directory.
2. Run the validator/extractor directly:
   ```powershell
   python candidate-profile-extractor/scripts/validate_and_extract.py "<path-to-resume>" --format text
   ```
3. Run the automated test suite:
   ```powershell
   python candidate-profile-extractor/scripts/test_validate_and_extract.py
   ```
