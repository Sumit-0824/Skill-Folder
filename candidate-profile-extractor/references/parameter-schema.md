# Candidate Profile Parameter Schema

This schema defines all candidate submission fields, their classification (**Core** vs **Optional Senior Recruiter**), extraction priority, and PII masking rules.

## 1. Core Candidate Parameters

These fields form the standard recruiter submission sheet. If any field is absent from the uploaded file, mark it `[MISSING — ASK USER]` and prompt the user directly. **Never guess or fabricate values.**

| Field | Source Priority | Masking Rule (Default) | Notes |
| :--- | :--- | :--- | :--- |
| `Full Name` | Resume header / file | None | Exact full name from resume |
| `Email ID` | Resume header / contact | None *(optional `--mask-contact`)* | Primary email address |
| `Mobile Number` | Resume header / contact | None *(optional `--mask-contact`)* | Primary contact number |
| `PAN Number` | User input *(rarely in resume)* | **Masked:** `XXXXXX915J` (last 4 visible) | Sensitive PII — mask by default |
| `Date of Birth` | User input *(rarely in resume)* | **Masked:** `XX-XX-YYYY` | Sensitive PII — mask by default |
| `Total Experience` | Resume summary / career banner / work history | None | Total years across all roles |
| `Relevant Experience` | Resume summary / target-domain roles | None | Years relevant to target JD |
| `Notice Period / LWD` | User input | None | Days/months or exact Last Working Day |
| `Primary Skills` | Resume skills + experience *(tailorable to JD)* | None | Filtered to match target role when JD is provided |
| `Current Company` | Most recent experience entry | None | Exact organization name |
| `Current CTC` | User input *(never in resume)* | None *(mask if requested)* | LPA / currency as provided |
| `Expected CTC` | User input *(never in resume)* | None | LPA / currency or "Negotiable" |
| `Current Location` | Resume header / user input | None | City |
| `Preferred Location` | User input | None | City / cities |
| `Highest Education Qualification & Percentage` | Resume Education section | None | Degree, percentage/CGPA, university, year |
| `Current Employment Type` | User input | None | Permanent / Contract / Freelance |
| `Reason for Job Change` | User input | None | Must be user-confirmed |
| `LinkedIn Profile` | Resume contact / user input | None | Full `linkedin.com/in/...` URL |

---

## 2. Additional Senior Recruiter Parameters (All Optional)

All fields below are **strictly optional**. Include them when available in the file or provided by the user, or omit / mark `N/A` if the user skips them. Never block output on optional fields.

### Contact & Identity (Optional)
- `Alternate Mobile Number` *(Optional)*
- `Current Designation / Title` *(Optional — extractable from most recent role)*
- `GitHub / Portfolio URL` *(Optional — extractable from resume)*

### Notice Period & Offers (Optional)
- `Serving Notice Period` *(Optional — Yes / No)*
- `Official Notice Period` *(Optional — e.g., 30 / 60 / 90 days)*
- `Buyout / Notice Negotiability` *(Optional — Yes / No / Negotiable)*
- `Offers in Hand` *(Optional — Yes / No; offered CTC if applicable)*

### Compensation Breakdown (Optional)
- `CTC Breakdown (Fixed + Variable)` *(Optional)*

### Work & Mobility (Optional)
- `Preferred Work Mode` *(Optional — WFO / Hybrid / Remote)*
- `Willingness to Relocate` *(Optional — Yes / No)*
- `Shift Flexibility` *(Optional — Day / Rotational / Overlap)*

### Experience & Education Details (Optional)
- `Secondary Skills & Tools` *(Optional — extractable from resume)*
- `Certifications` *(Optional — extractable from resume)*
- `Domain / Industry Experience` *(Optional — extractable from resume)*
- `Degree, Specialization, University & Passing Year` *(Optional — extractable from resume)*
- `Career / Employment Gaps` *(Optional — only if applicable and user-confirmed)*

### BGV & Compliance (Optional — Sensitive IDs Masked)
- `Passport Availability` *(Optional — Yes / No only; redact any raw passport number)*
- `PF / UAN & Form-16 Availability for BGV` *(Optional — Yes / No only; redact any raw UAN/PF number)*

---

## 3. Sensitive Data Masking Rules

| Data Type | Detection Pattern / Field | Default Output Format |
| :--- | :--- | :--- |
| **PAN** | `[A-Z]{5}[0-9]{4}[A-Z]` | `XXXXXX` + last 4 chars (e.g., `XXXXXX915J`) |
| **Date of Birth** | `DOB` / `Date of Birth` | `XX-XX-YYYY` (day & month masked) |
| **Aadhaar** | 12-digit Aadhaar pattern | `XXXX-XXXX-` + last 4 digits |
| **Passport Number** | Passport ID patterns | `[REDACTED_PASSPORT]` (keep only `Available: Yes/No`) |
| **UAN / PF Number** | 12-digit UAN near UAN/PF label | `[REDACTED_UAN]` (keep only `Available: Yes/No`) |
| **Bank Account / IFSC** | Account/IFSC patterns | `[REDACTED_BANK_INFO]` |

Only output unmasked `PAN` or `Date of Birth` if the user **explicitly asks** for unmasked output for a final recruiter submission, and remind the user before sharing externally.
