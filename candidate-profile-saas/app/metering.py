"""Zero-PII organization API-key store, monthly quota metering, and billing hooks."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

PLAN_QUOTAS = {
    "free": 15,
    "starter": 300,
    "team": 2000,
    "enterprise": 50000,
}


class AuthError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass
class OrgAccount:
    org_id: str
    org_name: str
    plan: str
    monthly_quota: int
    used_this_month: int


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _current_month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


class UsageMeteringStore:
    """SQLite-backed usage metering store. Never stores candidate PII or resumes."""

    def __init__(self, db_path: str | Path = "./usage_metering.db") -> None:
        self.db_path = str(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS organizations (
                    org_id TEXT PRIMARY KEY,
                    org_name TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'free',
                    monthly_quota INTEGER NOT NULL DEFAULT 15,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_hash TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (org_id) REFERENCES organizations(org_id)
                );
                CREATE TABLE IF NOT EXISTS usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    org_id TEXT NOT NULL,
                    month_key TEXT NOT NULL,
                    file_ext TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def create_org_and_key(self, org_name: str, plan: str = "free") -> tuple[str, str]:
        normalized_plan = plan.lower()
        if normalized_plan not in PLAN_QUOTAS:
            raise ValueError(f"Unsupported plan: {plan}")
        org_id = f"org_{secrets.token_hex(8)}"
        raw_key = f"cpe_live_{secrets.token_urlsafe(24)}"
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO organizations (org_id, org_name, plan, monthly_quota, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (org_id, org_name, normalized_plan, PLAN_QUOTAS[normalized_plan], now),
            )
            conn.execute(
                "INSERT INTO api_keys (key_hash, org_id, key_prefix, active, created_at) VALUES (?, ?, ?, 1, ?)",
                (hash_api_key(raw_key), org_id, raw_key[:14], now),
            )
        return org_id, raw_key

    def authenticate_and_check_quota(self, raw_key: str) -> OrgAccount:
        if not raw_key or not raw_key.strip():
            raise AuthError(401, "MISSING_API_KEY", "Provide an API key via Authorization: Bearer <key> or X-API-Key.")

        key_h = hash_api_key(raw_key.strip())
        month = _current_month()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT o.org_id, o.org_name, o.plan, o.monthly_quota, o.active AS org_active, k.active AS key_active
                FROM api_keys k
                JOIN organizations o ON o.org_id = k.org_id
                WHERE k.key_hash = ?
                """,
                (key_h,),
            ).fetchone()
            if not row or not row["org_active"] or not row["key_active"]:
                raise AuthError(401, "INVALID_API_KEY", "API key is invalid or inactive.")

            used = conn.execute(
                "SELECT COUNT(*) AS cnt FROM usage_events WHERE org_id = ? AND month_key = ? AND status = 'VALID'",
                (row["org_id"], month),
            ).fetchone()["cnt"]

            if used >= row["monthly_quota"]:
                raise AuthError(
                    429,
                    "QUOTA_EXCEEDED",
                    f"Monthly quota ({row['monthly_quota']}) reached for plan '{row['plan']}'. Upgrade plan to continue.",
                )

            return OrgAccount(
                org_id=row["org_id"],
                org_name=row["org_name"],
                plan=row["plan"],
                monthly_quota=row["monthly_quota"],
                used_this_month=used,
            )

    def record_usage(self, org_id: str, file_ext: str, status: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO usage_events (org_id, month_key, file_ext, status, created_at) VALUES (?, ?, ?, ?, ?)",
                (org_id, _current_month(), file_ext, status, now),
            )

    def update_plan(self, org_id: str, new_plan: str) -> None:
        normalized = new_plan.lower()
        if normalized not in PLAN_QUOTAS:
            raise ValueError(f"Unknown plan: {new_plan}")
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE organizations SET plan = ?, monthly_quota = ? WHERE org_id = ?",
                (normalized, PLAN_QUOTAS[normalized], org_id),
            )
            if cur.rowcount == 0:
                raise AuthError(404, "ORG_NOT_FOUND", f"Organization not found: {org_id}")

    @staticmethod
    def verify_webhook_signature(payload: bytes, signature_header: str, secret: str) -> bool:
        if not secret or not signature_header:
            return False
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        provided = signature_header.split("=", 1)[-1].strip()
        return hmac.compare_digest(expected, provided)
