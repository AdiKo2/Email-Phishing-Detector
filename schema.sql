-- Schema from docs/data-model.md. Applied by db.init_schema() at app startup.

CREATE TABLE IF NOT EXISTS scans (
    id               BIGSERIAL PRIMARY KEY,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    sender_address   TEXT,
    sender_domain    TEXT,
    reply_to         TEXT,
    subject          TEXT,
    claimed_sent_at  TIMESTAMPTZ,
    recipient_domain TEXT,
    recipient_hash   CHAR(64),
    verdict          TEXT NOT NULL CHECK (verdict IN ('phishing', 'suspicious', 'clean')),
    risk_score       SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    source           TEXT NOT NULL CHECK (source IN ('upload', 'gmail')),
    served_by        TEXT NOT NULL,
    duration_ms      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_sender_domain ON scans (sender_domain);
CREATE INDEX IF NOT EXISTS idx_scans_sender_domain_recipient_hash ON scans (sender_domain, recipient_hash);

CREATE TABLE IF NOT EXISTS scan_indicators (
    id       BIGSERIAL PRIMARY KEY,
    scan_id  BIGINT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    type     TEXT NOT NULL CHECK (type IN ('link', 'sender', 'wording', 'attachment', 'history', 'header')),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    points   SMALLINT NOT NULL,
    detail   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_indicators_scan_id ON scan_indicators (scan_id);

CREATE TABLE IF NOT EXISTS sender_reputation (
    sender_domain TEXT PRIMARY KEY,
    times_seen    INTEGER NOT NULL,
    times_flagged INTEGER NOT NULL,
    first_seen    TIMESTAMPTZ NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL
);
