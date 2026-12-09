"""The web side of the phishing detector (see docs/app-structure.md).

Sections: 1. settings and secrets, 2. database, 3. cache, 4. detector, 5. HTTP.
The detection logic itself lives in detector.py.

Never log email addresses, subjects or content. Log scan ids only.
"""
import base64
import binascii
import http.client
import json
import logging
import os
import secrets
import socket
import time
import traceback
import urllib.request
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Callable, Optional

import psycopg
import redis
from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from python_multipart.multipart import parse_options_header
from redis.backoff import NoBackoff
from redis.retry import Retry
from starlette.datastructures import Headers
from starlette.formparsers import MultiPartParser

import detector

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BASE_DIR / "schema.sql"
INDEX_PATH = BASE_DIR / "static" / "index.html"

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_BODY_BYTES = MAX_FILE_BYTES + 64 * 1024  # the file plus its multipart framing
TOO_LARGE_MESSAGE = "The file is too large (the limit is 5 MB)."

logger = logging.getLogger("uvicorn.error")


# ===========================================================================
# 1. Settings and secrets
#
# Read once at startup and kept in memory only.
# Local: everything comes from environment variables (.env via Docker Compose).
# AWS:   DB_SECRET_ARN            -> DB user and password from Secrets Manager
#        RECIPIENT_HMAC_KEY_PARAM -> HMAC key from SSM Parameter Store
#        APP_PASSWORD_PARAM       -> the login password from SSM Parameter Store
# There is deliberately no handling of password rotation: restart the app.
# ===========================================================================

IMDS_URL = "http://169.254.169.254/latest"


@dataclass(frozen=True)
class Settings:
    db_host: str
    db_port: str
    db_name: str
    db_user: str
    db_password: str = field(repr=False)   # repr=False keeps secrets out of logs
    hmac_key: bytes = field(repr=False)
    served_by: str
    cache_url: str = ""   # empty means no cache
    app_password: str = field(default="", repr=False)   # the login password


def load_settings() -> Settings:
    db_user, db_password = load_db_credentials()
    return Settings(
        db_host=require_env("DB_HOST"),
        db_port=require_env("DB_PORT"),
        db_name=require_env("DB_NAME"),
        db_user=db_user,
        db_password=db_password,
        hmac_key=load_hmac_key(),
        served_by=read_instance_id(),
        cache_url=os.getenv("CACHE_URL", ""),
        app_password=load_app_password(),
    )


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} is not set")
    return value


def aws_client(service: str):
    import boto3  # imported here because only AWS needs it

    # Credentials come from the instance role; region from AWS_DEFAULT_REGION.
    return boto3.client(service)


def load_db_credentials() -> tuple[str, str]:
    secret_arn = os.getenv("DB_SECRET_ARN")
    if not secret_arn:
        return require_env("DB_USER"), require_env("DB_PASSWORD")
    try:
        response = aws_client("secretsmanager").get_secret_value(SecretId=secret_arn)
        secret = json.loads(response["SecretString"])
        user, password = secret["username"], secret["password"]
        if not user or not password:
            raise ValueError("empty field")
    except Exception as exc:
        # Fail startup. "from None" because the original error could quote the secret.
        raise RuntimeError(
            f"Could not read the DB secret from Secrets Manager ({type(exc).__name__})"
        ) from None
    return user, password


def load_secret(local_name: str, param_name: str, what: str) -> str:
    """A secret from SSM when `param_name` is set, else from the environment."""
    parameter = os.getenv(param_name)
    if not parameter:
        return require_env(local_name)
    try:
        response = aws_client("ssm").get_parameter(Name=parameter, WithDecryption=True)
        value = response["Parameter"]["Value"]
        if not value:  # an empty secret would be guessable
            raise ValueError("empty value")
    except Exception as exc:
        # "from None" because the original error could quote the secret.
        raise RuntimeError(
            f"Could not read {what} from SSM Parameter Store ({type(exc).__name__})"
        ) from None
    return value


def load_hmac_key() -> bytes:
    return load_secret("RECIPIENT_HMAC_KEY", "RECIPIENT_HMAC_KEY_PARAM", "the HMAC key").encode("utf-8")


def load_app_password() -> str:
    return load_secret("APP_PASSWORD", "APP_PASSWORD_PARAM", "the app password")


def read_instance_id() -> str:
    """The EC2 instance ID from IMDSv2, or the hostname when not on EC2."""
    # The metadata address is local to the instance: never send it through a proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    token_request = urllib.request.Request(
        f"{IMDS_URL}/api/token",
        method="PUT",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
    )
    try:
        with opener.open(token_request, timeout=1) as response:
            token = response.read().decode()
        id_request = urllib.request.Request(
            f"{IMDS_URL}/meta-data/instance-id",
            headers={"X-aws-ec2-metadata-token": token},
        )
        with opener.open(id_request, timeout=1) as response:
            return response.read().decode()
    except (OSError, http.client.HTTPException):
        logger.warning("EC2 instance metadata not available; using the hostname as served_by")
        return socket.gethostname()


# ===========================================================================
# 2. Database (tables are described in docs/data-model.md)
#
# One short-lived connection per operation. Leaving a "with connect(...)" block
# commits, or rolls back after an exception, and always closes the connection.
# ===========================================================================

SCHEMA_LOCK_ID = 7_214_001  # any fixed number shared by all instances


def connect(settings: Settings) -> psycopg.Connection:
    return psycopg.connect(
        host=settings.db_host,
        port=settings.db_port,
        dbname=settings.db_name,
        user=settings.db_user,
        password=settings.db_password,
        connect_timeout=5,  # fail the request instead of hanging
        row_factory=dict_row,
    )


def apply_schema(settings: Settings) -> None:
    with connect(settings) as conn:
        # Both instances may boot at once, and CREATE TABLE IF NOT EXISTS alone
        # can still collide. The lock is released when the transaction ends.
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (SCHEMA_LOCK_ID,))
        conn.execute(SCHEMA_PATH.read_text(encoding="utf-8"))


def read_sender_reputation(
    settings: Settings, sender_domain: Optional[str]
) -> Optional[detector.SenderReputationRow]:
    if not sender_domain:
        return None
    with connect(settings) as conn:
        row = conn.execute(
            "SELECT sender_domain, times_seen, times_flagged, first_seen, last_seen "
            "FROM sender_reputation WHERE sender_domain = %s",
            (sender_domain,),
        ).fetchone()
    return to_reputation(row) if row else None


def to_reputation(row: dict) -> detector.SenderReputationRow:
    return detector.SenderReputationRow(
        sender_domain=row["sender_domain"],
        times_seen=row["times_seen"],
        times_flagged=row["times_flagged"],
        first_seen=row["first_seen"].isoformat(),
        last_seen=row["last_seen"].isoformat(),
    )


def save_scan(settings: Settings, result: detector.ScanResult) -> detector.ScanResult:
    """Store the scan, its indicators and the sender's reputation, all or nothing.

    Returns the result with the ids and reputation row the database now holds.
    """
    with connect(settings) as conn:  # one transaction
        scan_id = insert_scan(conn, result.scan)
        indicators = insert_indicators(conn, scan_id, result.indicators)
        reputation = update_sender_reputation(conn, result.scan)
    return detector.ScanResult(replace(result.scan, id=scan_id), indicators, reputation)


def insert_scan(conn: psycopg.Connection, scan: detector.ScanRow) -> int:
    row = conn.execute(
        """
        INSERT INTO scans (created_at, sender_address, sender_domain, reply_to, subject,
                           claimed_sent_at, recipient_domain, recipient_hash, verdict,
                           risk_score, source, served_by, duration_ms)
        VALUES (%(created_at)s, %(sender_address)s, %(sender_domain)s, %(reply_to)s,
                %(subject)s, %(claimed_sent_at)s, %(recipient_domain)s, %(recipient_hash)s,
                %(verdict)s, %(risk_score)s, %(source)s, %(served_by)s, %(duration_ms)s)
        RETURNING id
        """,
        asdict(scan),
    ).fetchone()
    return row["id"]


def insert_indicators(
    conn: psycopg.Connection, scan_id: int, indicators: list[detector.ScanIndicatorRow]
) -> list[detector.ScanIndicatorRow]:
    # COPY streams the rows. A long email can produce hundreds of thousands, and
    # sending that many INSERTs with executemany can deadlock the connection.
    copy_sql = "COPY scan_indicators (scan_id, type, severity, points, detail) FROM STDIN"
    with conn.cursor().copy(copy_sql) as copy:
        for i in indicators:
            copy.write_row((scan_id, i.type, i.severity, i.points, i.detail))
    rows = conn.execute(
        "SELECT id, scan_id, type, severity, points, detail FROM scan_indicators "
        "WHERE scan_id = %s ORDER BY id",
        (scan_id,),
    ).fetchall()
    return [detector.ScanIndicatorRow(**row) for row in rows]


def update_sender_reputation(
    conn: psycopg.Connection, scan: detector.ScanRow
) -> Optional[detector.SenderReputationRow]:
    if not scan.sender_domain:
        return None
    row = conn.execute(
        """
        INSERT INTO sender_reputation AS stored
            (sender_domain, times_seen, times_flagged, first_seen, last_seen)
        VALUES (%(domain)s, 1, %(flagged)s, %(seen_at)s, %(seen_at)s)
        ON CONFLICT (sender_domain) DO UPDATE SET
            times_seen    = stored.times_seen + 1,
            times_flagged = stored.times_flagged + EXCLUDED.times_flagged,
            -- scans can commit out of order, so never move the dates the wrong way
            first_seen    = LEAST(stored.first_seen, EXCLUDED.first_seen),
            last_seen     = GREATEST(stored.last_seen, EXCLUDED.last_seen)
        RETURNING sender_domain, times_seen, times_flagged, first_seen, last_seen
        """,
        {
            "domain": scan.sender_domain,
            "flagged": 1 if scan.verdict == "phishing" else 0,
            "seen_at": scan.created_at,
        },
    ).fetchone()
    return to_reputation(row)


# ===========================================================================
# 3. Cache (optional; see docs/aws-structure.md, "ElastiCache")
#
# Each sender domain's sender_reputation row, under "rep:<domain>". The cache
# only saves database reads, so any cache problem is a miss, never an error.
# ===========================================================================

CACHE_TTL_SECONDS = 600
CACHE_TIMEOUT_SECONDS = 0.5


def open_cache(url: str) -> Optional[redis.Redis]:
    """No url means no cache. redis-py connects on first use, so this cannot fail startup."""
    if not url:
        return None
    try:
        return redis.Redis.from_url(
            url,
            socket_timeout=CACHE_TIMEOUT_SECONDS,
            socket_connect_timeout=CACHE_TIMEOUT_SECONDS,
            # No retries, so each failing call costs at most one 0.5 s timeout,
            # whatever the library default is.
            retry=Retry(NoBackoff(), 0),
            decode_responses=True,
        )
    except Exception as exc:  # a malformed CACHE_URL must not stop startup
        # The type only: the message can contain the url, which may hold a password.
        logger.warning("cache disabled, bad CACHE_URL (%s)", type(exc).__name__)
        return None


def cache_key(domain: str) -> str:
    return "rep:" + domain


def cache_get_reputation(cache, domain: str) -> Optional[detector.SenderReputationRow]:
    if cache is None:
        return None
    try:
        value = cache.get(cache_key(domain))
        if not value:
            return None
        row = detector.SenderReputationRow(**json.loads(value))
        # A value with the wrong types would fail later in scoring: that is a miss too.
        counts = isinstance(row.times_seen, int) and isinstance(row.times_flagged, int)
        texts = all(isinstance(v, str) for v in (row.sender_domain, row.first_seen, row.last_seen))
        return row if counts and texts else None
    except Exception as exc:  # a timeout and an unreadable value are both just a miss
        # The type only: the message can contain the key, which holds the domain.
        logger.warning("cache unavailable (%s); using the database", type(exc).__name__)
        return None


def cache_put_reputation(cache, row: detector.SenderReputationRow) -> None:
    if cache is None:
        return
    try:
        cache.set(cache_key(row.sender_domain), json.dumps(asdict(row)), ex=CACHE_TTL_SECONDS)
    except Exception as exc:
        logger.warning("cache unavailable (%s); using the database", type(exc).__name__)


def load_reputation(
    settings: Settings, cache, domain: Optional[str]
) -> Optional[detector.SenderReputationRow]:
    """Cache-aside read: the cache first, then the database (filling the cache)."""
    if not domain:
        return None
    row = cache_get_reputation(cache, domain)
    if row is None:
        row = read_sender_reputation(settings, domain)
        if row is not None:
            cache_put_reputation(cache, row)
    return row


# ===========================================================================
# 4. Detector
# ===========================================================================

HistoryLoader = Callable[[Optional[str]], Optional[detector.SenderReputationRow]]


def run_detector(text: str, hmac_key: bytes, load_history: HistoryLoader) -> detector.ScanResult:
    """Analyze an email with the sender's history. The only call into detector.py.

    load_history takes a sender domain and returns its stored reputation, or None.
    """
    sender_domain = detector.sender_domain_of(text)
    history = None
    if sender_domain:
        # A sender we have never seen still gets a (clean) history indicator.
        history = load_history(sender_domain) or detector.never_seen(sender_domain)
    return detector.analyze(text, hmac_key, history=history)


def scan_email(settings: Settings, text: str, cache=None) -> detector.ScanResult:
    """Analyze one email and store the result. The email itself is never stored."""
    started = time.perf_counter()
    result = run_detector(text, settings.hmac_key, partial(load_reputation, settings, cache))
    # Two fields only the web side knows: which instance this is (the detector has
    # no AWS access), and the full time including the history lookup.
    scan = replace(
        result.scan,
        served_by=settings.served_by,
        duration_ms=round((time.perf_counter() - started) * 1000),
    )
    saved = save_scan(settings, replace(result, scan=scan))
    # Write-through: the next scan of this sender, on any instance, is a cache hit.
    if saved.sender_reputation is not None:
        cache_put_reputation(cache, saved.sender_reputation)
    return saved


# ===========================================================================
# 5. HTTP
# ===========================================================================


class UploadGuard:
    """Refuse request bodies before FastAPI's form parser gets hold of them."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # websocket: the app has none, and none is logged in
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return

        # A large urlencoded form takes seconds to parse on the event loop, which
        # stalls every request, /health included. Uploads are multipart anyway.
        content_type, _ = parse_options_header(Headers(scope=scope).get("content-type"))
        if content_type == b"application/x-www-form-urlencoded":
            refusal = JSONResponse({"detail": "Send a multipart file upload."}, status_code=415)
            await refusal(scope, receive, send)
            return

        received = 0

        async def counting_receive():
            # Stops an oversized body while it arrives, before it is all buffered.
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > self.max_bytes:
                raise HTTPException(413, TOO_LARGE_MESSAGE)
            return message

        await self.app(scope, counting_receive, send)


LOGIN_USER = b"admin"
LOGIN_CHALLENGE = 'Basic realm="Phishing Detector", charset="UTF-8"'


def check_login(authorization: Optional[str], password: str) -> bool:
    """True for a valid HTTP Basic header of the one user. Never raises."""
    if not authorization or not password:  # an empty password accepts nothing
        return False
    try:
        scheme, _, encoded = authorization.partition(" ")
        if scheme.lower() != "basic":
            return False
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
        user, separator, given = decoded.partition(":")
        if not separator:
            return False
    except (ValueError, binascii.Error):  # includes UnicodeDecodeError
        return False
    user_ok = secrets.compare_digest(user.encode("utf-8"), LOGIN_USER)
    password_ok = secrets.compare_digest(given.encode("utf-8"), password.encode("utf-8"))
    return user_ok and password_ok


class LoginGuard:
    """Refuse every request without a valid login, except GET/HEAD /health."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # websocket: the app has none, and none is logged in
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return

        async def send_no_store(message):
            if message["type"] == "http.response.start":
                headers = [(name, value) for name, value in message.get("headers", [])
                           if name.lower() != b"cache-control"]
                headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        if scope["method"] in ("GET", "HEAD") and scope["path"] == "/health":
            await self.app(scope, receive, send_no_store)
            return

        authorization = Headers(scope=scope).get("authorization")
        password = scope["app"].state.settings.app_password
        if not check_login(authorization, password):
            if authorization is not None:  # no header is just the browser's first request
                logger.warning("login failed")
            refusal = JSONResponse(
                {"detail": "Login required."}, status_code=401,
                headers={"WWW-Authenticate": LOGIN_CHALLENGE})
            await refusal(scope, receive, send_no_store)
            return

        await self.app(scope, receive, send_no_store)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Any failure here stops the app: better than serving with missing secrets.
    detector.load_rules()  # a broken rules file should stop startup, not every scan
    app.state.settings = load_settings()
    apply_schema(app.state.settings)
    app.state.cache = open_cache(app.state.settings.cache_url)
    yield


app = FastAPI(
    title="Email Phishing Detector",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(UploadGuard, max_bytes=MAX_BODY_BYTES)
# Added last, so it is the outermost: a request without a login is refused
# before UploadGuard or FastAPI read its body.
app.add_middleware(LoginGuard)
# Starlette moves uploads over 1 MB to a temp file. The raw email must never be
# written to disk, so keep every accepted upload in memory.
MultiPartParser.max_file_size = MAX_BODY_BYTES


@app.exception_handler(psycopg.Error)
def handle_database_error(request: Request, exc: psycopg.Error) -> JSONResponse:
    # Log the type and code only: database messages can quote stored values.
    logger.error("database error: %s (sqlstate %s)", type(exc).__name__, exc.sqlstate)
    # psycopg also calls "program limit exceeded" (class 54) an OperationalError,
    # but that means one value was too big, not that the database is down.
    too_big = (exc.sqlstate or "").startswith("54")
    if isinstance(exc, psycopg.OperationalError) and not too_big:
        return JSONResponse({"detail": "The database is unavailable."}, status_code=503)
    return JSONResponse({"detail": "The database rejected the request."}, status_code=500)


@app.exception_handler(RequestValidationError)
def handle_invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default answer echoes what was sent, which is email content. Some
    # values cannot even be encoded, and that crash is then logged with them.
    return JSONResponse({"detail": "Send the email as a file in the 'file' field."}, status_code=422)


def read_email_text(upload: UploadFile) -> str:
    data = upload.file.read()
    if len(data) > MAX_FILE_BYTES:
        raise HTTPException(413, TOO_LARGE_MESSAGE)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "The file is not UTF-8 text.") from None
    if "\x00" in text:  # a binary file; PostgreSQL cannot store NUL either
        raise HTTPException(400, "The file is not a text file.")
    if not text.strip():
        raise HTTPException(400, "The file is empty.")
    return text


@app.get("/")
def serve_ui() -> HTMLResponse:
    # Not FileResponse: this Starlette version parses a crafted Range header so
    # slowly that it stalls the server (CVE-2025-62727).
    return HTMLResponse(INDEX_PATH.read_text(encoding="utf-8"))


# async: answered directly, even when all worker threads are busy with scans.
@app.api_route("/health", methods=["GET", "HEAD"])
async def health() -> dict:
    # Deliberately does not touch the database (ALB health check).
    return {"status": "ok"}


# The routes below are plain "def" so FastAPI runs their blocking work in threads.
@app.post("/analyze")
def analyze_upload(file: UploadFile, request: Request) -> dict:
    text = read_email_text(file)
    try:
        saved = scan_email(request.app.state.settings, text, request.app.state.cache)
    except psycopg.Error:
        raise  # handle_database_error answers
    except Exception as exc:
        # An unhandled error would be logged with its message, which may quote the
        # email. Log the type and the code location only.
        location = "".join(traceback.format_tb(exc.__traceback__))
        logger.error("scan failed: %s\n%s", type(exc).__name__, location)
        raise HTTPException(500, "The file could not be analyzed.") from None
    logger.info("scan saved id=%s", saved.scan.id)
    return asdict(saved)
