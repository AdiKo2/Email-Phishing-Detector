"""All database access. detector.py stays pure and never imports this module."""
from dataclasses import replace
from pathlib import Path
from typing import Optional

import psycopg
from psycopg.rows import dict_row

import config
from detector import ScanIndicatorRow, ScanResult, SenderReputationRow

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def _connect_once() -> psycopg.Connection:
    host, port, dbname = config.get_db_settings()
    user, password = config.get_db_credentials()
    return psycopg.connect(
        host=host, port=port, dbname=dbname, user=user, password=password,
        row_factory=dict_row,
    )


def _is_auth_failure(exc: psycopg.OperationalError) -> bool:
    # SQLSTATE 28P01 = invalid_password; 28000 = invalid_authorization_specification.
    # Connection-time errors carry no sqlstate, so also match the server message.
    state = getattr(exc, "sqlstate", None)
    return state in ("28P01", "28000") or "password authentication failed" in str(exc).lower()


def connect() -> psycopg.Connection:
    try:
        return _connect_once()
    except psycopg.OperationalError as exc:
        if not _is_auth_failure(exc):
            raise
        # The managed DB password may have rotated: re-fetch once and retry once.
        config.refresh_db_credentials()
        return _connect_once()


def init_schema() -> None:
    with connect() as conn:
        conn.execute(SCHEMA_PATH.read_text(encoding="utf-8"))


def _reputation_row(row: dict) -> SenderReputationRow:
    return SenderReputationRow(
        sender_domain=row["sender_domain"],
        times_seen=row["times_seen"],
        times_flagged=row["times_flagged"],
        first_seen=row["first_seen"].isoformat(),
        last_seen=row["last_seen"].isoformat(),
    )


def get_sender_reputation(domain: Optional[str]) -> Optional[SenderReputationRow]:
    if not domain:
        return None
    with connect() as conn:
        row = conn.execute(
            "SELECT sender_domain, times_seen, times_flagged, first_seen, last_seen "
            "FROM sender_reputation WHERE sender_domain = %s",
            (domain,),
        ).fetchone()
    return _reputation_row(row) if row else None


def list_recent_scans(limit: int = 20) -> list[dict]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC, id DESC LIMIT %s", (limit,)
        ).fetchall()
    for row in rows:
        for key in ("created_at", "claimed_sent_at"):
            if row[key] is not None:
                row[key] = row[key].isoformat()
    return rows


def save_scan(result: ScanResult) -> ScanResult:
    """Insert scan + indicators and upsert sender_reputation in one transaction.

    Returns the result with the real DB ids and the updated reputation row.
    """
    s = result.scan
    with connect() as conn:  # commits on success, rolls back on exception
        scan_id = conn.execute(
            """
            INSERT INTO scans (created_at, sender_address, sender_domain, reply_to, subject,
                               claimed_sent_at, recipient_domain, recipient_hash, verdict,
                               risk_score, source, served_by, duration_ms)
            VALUES (%s::timestamptz, %s, %s, %s, %s, %s::timestamptz, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (s.created_at, s.sender_address, s.sender_domain, s.reply_to, s.subject,
             s.claimed_sent_at, s.recipient_domain, s.recipient_hash, s.verdict,
             s.risk_score, s.source, s.served_by, s.duration_ms),
        ).fetchone()["id"]

        indicators = []
        for ind in result.indicators:
            ind_id = conn.execute(
                "INSERT INTO scan_indicators (scan_id, type, severity, points, detail) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (scan_id, ind.type, ind.severity, ind.points, ind.detail),
            ).fetchone()["id"]
            indicators.append(replace(ind, id=ind_id, scan_id=scan_id))

        reputation = None
        if s.sender_domain:
            row = conn.execute(
                """
                INSERT INTO sender_reputation
                    (sender_domain, times_seen, times_flagged, first_seen, last_seen)
                VALUES (%s, 1, %s, %s::timestamptz, %s::timestamptz)
                ON CONFLICT (sender_domain) DO UPDATE SET
                    times_seen    = sender_reputation.times_seen + 1,
                    times_flagged = sender_reputation.times_flagged + EXCLUDED.times_flagged,
                    last_seen     = EXCLUDED.last_seen
                RETURNING sender_domain, times_seen, times_flagged, first_seen, last_seen
                """,
                (s.sender_domain, int(s.verdict == "phishing"), s.created_at, s.created_at),
            ).fetchone()
            reputation = _reputation_row(row)

    return ScanResult(replace(s, id=scan_id), indicators, reputation)
