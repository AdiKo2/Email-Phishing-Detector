# Email Phishing Detector on AWS

A phishing detector (a command-line script and a small web app) deployed on AWS with Terraform.
It is the home assignment for the Cloud Monitoring Engineer role. This README is a **walkthrough of the code**:
what each file is for, how it is organised, what its main functions and resources do, and why.

- **Part 1, the detector:** [`detector.py`](detector.py) reads an email and returns a verdict and a risk score with a list of indicators
  (links, spoofed senders, wording, attachments, the sender's history). [`static/index.html`](static/index.html) is the upload page.
- **Part 2, AWS:** two EC2 instances behind an Application Load Balancer, PostgreSQL on RDS, a Valkey cache on ElastiCache,
  HTTPS through CloudFront, and a CloudWatch dashboard, alarms and logs, all created by Terraform in two stacks.
- **Status:** deployed and checked live through CloudFront: `401` without the login, `200` with it, and real scan results.
  The Gmail add-on bonus was **not built**.

## Contents

1. [The code at a glance](#1-the-code-at-a-glance)
2. [One scan, function by function](#2-one-scan-function-by-function)
3. [`detector.py`](#3-detectorpy)
4. [`detector_keywords.json`](#4-detector_keywordsjson)
5. [`app.py`](#5-apppy)
6. [`schema.sql` and the data model](#6-schemasql-and-the-data-model)
7. [`static/index.html`](#7-staticindexhtml)
8. [Docker files and dependencies](#8-docker-files-and-dependencies)
9. [The tests](#9-the-tests)
10. [Terraform, resource by resource](#10-terraform-resource-by-resource)
11. [AWS services used](#11-aws-services-used)
12. [Design reasoning, tied to the code](#12-design-reasoning-tied-to-the-code)
13. [Run and deploy (short)](#13-run-and-deploy-short)
14. [Known limits and the Gmail add-on](#14-known-limits-and-the-gmail-add-on)
15. [Screenshots](#15-screenshots)

---

## 1. The code at a glance

| Path | What it is |
|---|---|
| [`detector.py`](detector.py) | The detection logic **and** the command-line script. Pure Python: no network, no database, no AWS. |
| [`detector_keywords.json`](detector_keywords.json) | Every rule, point value, threshold and word list. Tuning the detector means editing this file. |
| [`app.py`](app.py) | The web side: settings and secrets, database, cache, login, upload limits, routes. The only file that opens a port. |
| [`schema.sql`](schema.sql) | Three tables, applied by `app.py` at startup. |
| [`static/index.html`](static/index.html) | The one-page upload UI. |
| [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml), [`requirements.txt`](requirements.txt), [`.env.example`](.env.example) | Local development with Docker. AWS does not use Docker. |
| [`samples/`](samples/), [`tests/`](tests/) | Four example emails; 117 unit tests. |
| [`terraform/foundation/`](terraform/foundation) | Stack 1, kept between sessions: network, RDS, ElastiCache, the HMAC key and the login password. |
| [`terraform/app/`](terraform/app) | Stack 2, created for each session: CloudFront, ALB, Auto Scaling Group, IAM, S3, CloudWatch. |
| [`terraform/README.md`](terraform/README.md), [`docs/`](docs/local-development.md) | The AWS runbook; developer instructions and the [screenshots](docs/screenshots/README.md) folder. |

The design rule: **two Python files and one HTML page.** `detector.py` knows nothing about the web, the database or AWS.
`app.py` knows all of that and calls the detector as a plain function. Both EC2 instances run the same complete app.

```mermaid
flowchart LR
    browser(["Browser"]) --> html["static/index.html<br/>upload form, result table"]
    html -- "fetch POST /analyze" --> app["app.py<br/>settings, login, upload limits,<br/>database, cache, routes"]
    app -- "analyze(text, hmac_key, history)" --> det["detector.py<br/>parse, checks, scoring"]
    det --> rules[("detector_keywords.json<br/>rules and points")]
    app --> sql[("schema.sql<br/>applied at startup")]
    app --> pg[("PostgreSQL<br/>scans, indicators, reputation")]
    app --> vk[("Valkey<br/>sender reputation cache")]
    app --> aws["Secrets Manager and SSM<br/>DB login, HMAC key, password"]
    cli(["Terminal"]) -- "python detector.py email.eml" --> det
    tests["tests/"] -. "check" .-> det
    tests -. "check" .-> app
```

---

## 2. One scan, function by function

The path of one upload. The login runs first, so a request without it is refused before its body is read.

```mermaid
sequenceDiagram
    autonumber
    participant B as index.html (browser)
    participant LG as LoginGuard
    participant UG as UploadGuard
    participant R as analyze_upload
    participant S as scan_email
    participant D as detector.py
    participant C as Valkey
    participant P as PostgreSQL

    B->>LG: POST /analyze with the Authorization header
    LG->>LG: check_login (compare_digest), else 401 + WWW-Authenticate
    LG->>UG: valid login
    UG->>UG: refuse urlencoded bodies (415), count bytes (413 over the limit)
    UG->>R: multipart body with field file
    R->>R: read_email_text (UTF-8, no NUL bytes, not empty)
    R->>S: scan_email(settings, text, cache)
    S->>D: sender_domain_of(text)
    S->>C: cache_get_reputation (key rep:domain)
    alt miss, or the cache failed
        S->>P: read_sender_reputation
        S->>C: cache_put_reputation (TTL 600 s)
    end
    S->>D: analyze(text, hmac_key, history)
    D-->>S: ScanResult (scan row and indicators, no ids yet)
    S->>S: set served_by and duration_ms
    S->>P: save_scan in one transaction: insert_scan, insert_indicators, update_sender_reputation
    P-->>S: real ids and the updated reputation row
    S->>C: cache_put_reputation (write-through)
    S-->>R: saved ScanResult
    R-->>B: JSON from asdict, and a log line with the scan id only
    LG-->>B: every response carries Cache-Control no-store
```

---

## 3. `detector.py`

About 1000 lines in labelled sections. `analyze(text, hmac_key, history=None, source="upload", rules=None)` is the one entry point.
It reads nothing but the rules file, calls no network, never fetches a link, and logs nothing.
The web app passes it the sender's history; the command line passes none.

```mermaid
flowchart TB
    analyze["analyze()"] --> prep["prepare + parse_email<br/>parse_message, part_text, attachment_name,<br/>read_html (HtmlReader), urls_in"]
    analyze --> addr["mailbox / first_mailbox<br/>recipient_addresses"]
    analyze --> cl["check_links<br/>unwrap_redirect, check_web_link"]
    analyze --> cs["check_sender<br/>check_sender_domain, check_display_name"]
    analyze --> ch["check_headers<br/>failed_authentication, parse_sent_at"]
    analyze --> cw["check_wording<br/>wording cap and label"]
    analyze --> ca["check_attachments<br/>attachment_finding"]
    analyze --> chi["check_history"]
    cl & cs & ch & cw & ca & chi --> bi["build_indicators<br/>one per rule, redact recipients"]
    bi --> sc["sum, cap at 100<br/>verdict_for"]
    analyze --> hr["hash_recipient<br/>HMAC-SHA256"]
    sc --> res["ScanResult"]
    hr --> res
```

### Data classes

| Class | Purpose |
|---|---|
| `ScanRow`, `ScanIndicatorRow`, `SenderReputationRow` | One per database table. The detector returns exactly the shape the database stores, so the web app inserts it without translating. |
| `ScanResult` | `scan`, `indicators`, `sender_reputation` (always `None` from the detector: `app.py` fills it after saving). |
| `Link`, `Email` | A URL plus the text an HTML email shows for it (to spot "text says one site, link opens another"); the parsed email (headers, visible text, links, attachments as name and first bytes). |
| `Finding` | One raw result of a check (type, rule, points, detail). Findings with the same rule are merged later. |

### Sections of the file

| Section | Key functions | What they do |
|---|---|---|
| Rules | `load_rules` | Reads the JSON, fails on a missing section (`REQUIRED_RULES`). A broken file is an error, never a silent "everything is clean". |
| Text decoding | `clean_text`, `one_line`, `decoded`, `header_text` | Strips control and invisible characters (they split words to dodge matching and break inserts) and decodes RFC 2047 header words. |
| Addresses | `first_mailbox`, `mailbox`, `normalise_address`, `domain_of` | Finds the real address in `From`, `To` or `Reply-To`; quoted display names are masked so an address inside one is not taken as the sender. |
| Parsing | `parse_message`, `part_text`, `attachment_name`, `parse_email`, `HtmlReader`, `read_html`, `urls_in`, `sender_domain_of` | Walks every MIME part, decodes base64 and quoted-printable, reads HTML into visible text and link targets, records attachment names and their first 4 bytes. `sender_domain_of` lets the web app look up history before calling `analyze`. |
| Domain helpers | `is_listed`, `registrable_domain`, `is_one_typo_apart`, `plain_letters`, `is_misspelling`, `imitated_brand`, `names_a_brand`, `is_punycode` | The look-alike logic. `plain_letters` undoes digit swaps (`0 1 3 4 5 7` to `o l e a s t`) and `rn` to `m`. `imitated_brand` also catches one typo in long brands and brands inside hyphenated names, and skips trusted domains and country domains such as `amazon.de`. |
| Scoring | `severity_for`, `build_indicators`, `verdict_for` | Below. |
| Command line | `read_email_file`, `format_summary`, `main` | Below. |

### The check families

| Family | Functions | What they catch (points from the rules file) |
|---|---|---|
| **Links** | `check_links`, `check_web_link`, `split_url`, `shown_domain_mismatch`, `unwrap_redirect`, `display_url` | IP address 30, brand look-alike 35, link text shows another domain 35, brand in a subdomain 30, host hidden behind `@` 30, `javascript:` or `data:` 30, punycode 20, high-risk ending 15, shortener, many subdomains, odd port 10 each, plain `http` 5, blocked domain 60. Redirects through trusted sites are unwrapped up to 3 times. `display_url` drops the query and fragment, which often carry the victim's address. |
| **Spoofed sender** | `check_sender`, `check_sender_domain`, `check_display_name` | Domain imitates a brand 35 (`paypa1-alerts.xyz`), display name shows a different address 30, display name claims a brand the domain does not own 25, punycode 20, high-risk ending 15. Trusted domains pass, except free mail (anyone can register there). |
| **Headers** | `check_headers`, `failed_authentication`, `parse_sent_at` | SPF, DKIM or DMARC `fail` 30 (a DMARC pass cancels forwarder noise), `Reply-To` on another domain 15, no usable sender 10, `Date` over a day ahead or a year old 10. |
| **Wording** | `check_wording`, `contains_phrase` | Four phrase lists, below. |
| **Attachments** | `check_attachments`, `attachment_finding` | Disguised executable 70 (`invoice.pdf.exe`, or a `.pdf` whose first bytes are `MZ` or `ELF`), executable 60, macro Office file 40, HTML or SVG 30, archive 15 (contents not opened). |
| **History** | `check_history` | Always returns one finding, so the output says whether history was checked: `not checked: no database` (CLI), `not seen before` or `never flagged` (0 points), or `flagged as phishing in X of N earlier scans`: +15 if at least half, otherwise +5. |

**Wording and the 20-point cap.** `check_wording` normalises the text (NFKC), finds whole-word phrases across line breaks in four categories
(urgency, threats, credentials, money), and keeps at most `max_hits` (2) per category. Wording alone is then capped at `wording_max_points` (**20**),
below the "suspicious" threshold of 25: pressure words alone should not condemn an email. The cap goes to the **heaviest phrases first**, not to
whichever category is listed first. A phrase that no longer fits is still shown, with its points reduced (possibly to 0) and the label
**`(wording limit reached)`**. The bonus `wording_with_link` (15, asks for credentials and has an untrusted link) is outside the cap.

**Scoring.** `build_indicators` keeps **one indicator per rule**, strongest first ("and N more" in the text), so ten look-alike links cannot inflate the score.
`analyze` adds the points and caps the total at 100. `severity_for`: 30 or more is `high`, 10 or more `medium`, else `low`.
`verdict_for`: below 25 `clean`, 25 to 59 `suspicious`, 60 and above `phishing`. The recipient's own organisation is added to the trusted domains for that scan only.

### Privacy, implemented in `detector.py`

- `hash_recipient` computes `HMAC-SHA256(recipient address, secret key)`. A plain hash of an address can be guessed by hashing candidates; a keyed one cannot. An empty key is refused.
- `recipient_addresses` collects every address in `To`, `Cc` and `Delivered-To`; `redact` replaces them with `[recipient]` in indicator text and the subject.
- If the sender is also a recipient (self-spoofing), the sender and reply-to are not stored. The raw email is never stored: it stays in memory.

### The command line

`python detector.py file.eml [--json] [-c rules.json]`. `read_email_file` accepts UTF-8, UTF-16 and bad bytes, so a strange file never stops a scan.
`format_summary` prints the headline, score, sender, subject and one line per indicator; `--json` prints the full `ScanResult`. `main` returns 2 if the file or rules cannot be read.
The HMAC key comes from `RECIPIENT_HMAC_KEY` or the clearly named `DEV_ONLY_HMAC_KEY` (CLI scans are never saved).

A real run, `python detector.py samples/phishing.eml` (wording adds 12 + 8 = 20 points, the rest show at 0 with the cap label, the link is shown without its `?email=...` query, history was not checked):

```text
Verdict:    LIKELY PHISHING
Risk score: 100/100
From:       security@paypa1-alerts.xyz
Subject:    Urgent: verify your account

Indicators:
  +35  high    sender      Sender domain imitates paypal: paypa1-alerts.xyz
  +30  high    link        IP-based URL: http://185.12.34.56/login
  +25  medium  sender      Display name claims to be paypal but the sender domain is paypa1-alerts.xyz
  +15  medium  sender      Sender domain has a high-risk ending: paypa1-alerts.xyz
  +15  medium  header      Reply-To goes to mailbox.top, not to the sender domain paypa1-alerts.xyz
  +15  medium  wording     Asks for credentials and includes an untrusted link
  +12  medium  wording     Threats wording: "account will be suspended"
  +8   low     wording     Credentials wording: "verify your account" (wording limit reached)
  +5   low     link        Unencrypted link: http://185.12.34.56/login
  +0   low     wording     Urgency wording: "urgent" (wording limit reached)
  +0   low     wording     Urgency wording: "immediately" (wording limit reached)
  +0   low     wording     Credentials wording: "password" (wording limit reached)
  +0   low     history     not checked: no database
```

| Sample | Score | Verdict | Shows |
|---|---|---|---|
| [`phishing.eml`](samples/phishing.eml) | 100 | phishing | Look-alike sender, IP link, display-name brand, reply-to elsewhere, wording |
| [`attachment.eml`](samples/attachment.eml) | 70 | phishing | `invoice.pdf` whose bytes are a Windows executable |
| [`suspicious.eml`](samples/suspicious.eml) | 46 | suspicious | Shortened link, reply-to elsewhere, urgency wording |
| [`clean.eml`](samples/clean.eml) | 0 | clean | Nothing found |

---

## 4. `detector_keywords.json`

All detection knowledge lives here, so it can be reviewed and tuned without touching code.

| Section | What it configures |
|---|---|
| `thresholds`, `wording_max_points` | Verdict boundaries (25 and 60) and the wording cap (20). |
| `points` | The value of every rule, by prefix: `link_*`, `sender_*`, `header_*`, `attachment_*`, `wording_with_link`, `history_*`. |
| `brands`, `trusted_domains` | Names attackers imitate, and the real domains of those brands and similar services, which are not flagged. |
| `free_mail_domains` | `gmail.com`, `outlook.com`, ...: anyone can register there, so a brand in the display name is still suspicious. |
| `blocked_domains` | A block list, empty by default; a match scores 60. |
| `suspicious_tlds`, `url_shorteners`, `max_subdomains` | High-risk endings, shortener hosts, and how many subdomain levels are "many" (3). |
| `attachment_extensions` | `executable`, `macro`, `web_page`, `archive`, and `decoy` (document types an executable pretends to be). |
| `wording` | Four categories, each with `points`, `max_hits` and `phrases`. |

---

## 5. `app.py`

About 600 lines in five numbered sections. It never logs addresses, subjects or content: only scan ids, error types and fixed messages.

### 1. Settings and secrets

| Name | What it does |
|---|---|
| `Settings` | Frozen dataclass of everything read at startup. Secrets use `repr=False`, so they cannot leak into a log or traceback. |
| `load_settings`, `require_env` | A missing variable stops the app. |
| `load_db_credentials` | With `DB_SECRET_ARN`, reads the login from Secrets Manager; otherwise `DB_USER` and `DB_PASSWORD`. Errors are raised `from None`, because the original message could quote the secret. |
| `load_secret`, `load_hmac_key`, `load_app_password` | One function for SSM `SecureString` parameters (the `*_PARAM` variable), falling back to a plain environment variable locally. Empty values are rejected. |
| `aws_client` | boto3 with the default credential chain (the instance role), imported lazily so local runs need no AWS. |
| `read_instance_id` | The EC2 instance ID through IMDSv2 (1 s timeout), or the hostname off EC2. Stored as `served_by`. |

### 2. Database

One short-lived connection per operation; leaving a `with connect(...)` block commits, or rolls back after an error.

| Name | What it does |
|---|---|
| `connect` | 5 s connect timeout, so a failing database fails the request instead of hanging. |
| `apply_schema` | Runs `schema.sql` under an advisory lock (`SCHEMA_LOCK_ID`), because both instances boot at once. |
| `read_sender_reputation`, `to_reputation` | Read one `sender_reputation` row as the detector's `SenderReputationRow`. |
| `save_scan` | One transaction, all or nothing: `insert_scan`, `insert_indicators` (uses `COPY`, because a huge email can produce hundreds of thousands of indicators), `update_sender_reputation`. Returns real ids and the new reputation. |
| `update_sender_reputation` | An upsert: `times_seen + 1`, `times_flagged + 1` for `phishing`, and `LEAST`/`GREATEST` on the dates so out-of-order commits never move them backwards. |

### 3. Cache (Valkey)

Every cache problem is a miss, never an error.

| Name | What it does |
|---|---|
| `CACHE_TTL_SECONDS` = 600, `CACHE_TIMEOUT_SECONDS` = 0.5 | Entries live 10 minutes; any call over half a second is abandoned. |
| `open_cache` | `None` for an empty `CACHE_URL`. No retries, so a dead cache costs at most one 0.5 s timeout. A malformed URL disables the cache and logs the error type only. |
| `cache_key`, `cache_get_reputation`, `cache_put_reputation` | Key `rep:<sender domain>`, JSON values. A value with the wrong types is a miss. Failures log the error type only (the message could hold the key). |
| `load_reputation` | Cache-aside read: cache, then database, then fill the cache. |

### 4. Detector glue

| Name | What it does |
|---|---|
| `run_detector` | The only call into `detector.py`: gets the sender domain, loads history (`never_seen` for a new sender, so the output says "not seen before"), calls `analyze`. |
| `scan_email` | Times the scan, sets `served_by` and `duration_ms` (the detector cannot know the instance), calls `save_scan`, then writes the new reputation to the cache (**write-through**, so the next scan of that sender hits on either instance). |

### 5. HTTP

| Name | What it does |
|---|---|
| `UploadGuard` | Middleware. Refuses urlencoded bodies with 415 (parsing a big one stalls the event loop, `/health` included) and counts bytes as they arrive, raising 413 over `MAX_BODY_BYTES` (5 MB file plus multipart framing) before buffering. |
| `check_login` | True only for a valid Basic header for `admin` and the configured password, both compared with `secrets.compare_digest`. A malformed header is a wrong login, never an exception. |
| `LoginGuard` | The outermost middleware, so new routes are protected by default and a request without a login is refused before any body is read. Only `GET`/`HEAD /health` is open. Everything else gets `401` with `WWW-Authenticate: Basic realm=...` (the browser's login box). Logs `login failed` and nothing else, only when a header was sent. Adds `Cache-Control: no-store` to every response. |
| `lifespan` | At startup: `load_rules()`, `load_settings()`, `apply_schema()`, `open_cache()`. Any failure stops the app rather than serving with missing secrets. |
| `app = FastAPI(...)` | API docs are off. `MultiPartParser.max_file_size` is raised so an accepted upload never spills to a temp file: the raw email must not touch disk. |
| `handle_database_error` | `503 The database is unavailable` for connection problems, `500` otherwise. Logs the error type and SQLSTATE only, since database messages can quote stored values. |
| `handle_invalid_request` | Replaces FastAPI's 422, which echoes what was sent (email content). |
| `read_email_text` | 5 MB (413), UTF-8, no NUL bytes (PostgreSQL cannot store them) and not empty (400). |
| `serve_ui`, `health` | `GET /` returns the page as an `HTMLResponse` (not `FileResponse`: this Starlette version parses a crafted `Range` header slowly enough to stall the server). `health` is `async` and touches no database or cache, so it answers even when every worker thread is busy. |
| `analyze_upload` | `POST /analyze`, a plain `def` so FastAPI runs it in a thread. Reads the file, calls `scan_email`, returns `asdict(saved)`. Other errors are logged as type and code location only and answered `500`. |

---

## 6. `schema.sql` and the data model

```mermaid
erDiagram
    scans ||--o{ scan_indicators : "scan_id, ON DELETE CASCADE"
    scans }o..o| sender_reputation : "sender_domain, no foreign key"

    scans {
        BIGSERIAL id PK
        TIMESTAMPTZ created_at "server time, trusted"
        TEXT sender_address
        TEXT sender_domain "indexed"
        TEXT reply_to
        TEXT subject
        TIMESTAMPTZ claimed_sent_at "Date header, untrusted"
        TEXT recipient_domain
        CHAR64 recipient_hash "HMAC-SHA256 hex"
        TEXT verdict "phishing, suspicious, clean"
        SMALLINT risk_score "0 to 100"
        TEXT source "upload or gmail"
        TEXT served_by "EC2 instance id"
        INTEGER duration_ms
    }
    scan_indicators {
        BIGSERIAL id PK
        BIGINT scan_id FK
        TEXT type "link, sender, wording, attachment, history, header"
        TEXT severity "low, medium, high"
        SMALLINT points
        TEXT detail "never the recipient address"
    }
    sender_reputation {
        TEXT sender_domain PK
        INTEGER times_seen
        INTEGER times_flagged
        TIMESTAMPTZ first_seen
        TIMESTAMPTZ last_seen
    }
```

| Table | Why it exists |
|---|---|
| `scans` | One row per scan: the history an administrator reads with `psql`, and the input for dashboards (`served_by` shows load balancing, `duration_ms` speed). `created_at` is server time; `claimed_sent_at` comes from the email and is untrusted. **No column identifies the email itself**, so scanning it twice gives two unrelated rows. |
| `scan_indicators` | One row per indicator, as a table so "most common indicator this week" is one query. `CHECK` constraints limit `type` and `severity`; the cascade removes them with their scan. |
| `sender_reputation` | A running count per sender domain, updated in the same transaction as each scan. It is what the History indicator reads (and Valkey caches), so history never scans the whole `scans` table. |

Statements are `IF NOT EXISTS`, so applying the schema on every start is safe. `CHECK` constraints make the database refuse values the detector should never produce.

---

## 7. `static/index.html`

One self-contained page (inline styles and script) served by `serve_ui`. It has no login code: after the browser's login box, the browser resends the credentials on its own `fetch`.

- **Submit handler:** sends the file as multipart field `file` to `POST /analyze`, disables the button while waiting, and shows `Verdict: ... (risk score N/100)`, `Served by: <instance id>` and the indicator table, or the error text.
- **`requestJson`:** wraps `fetch`. Load balancer error pages are not JSON and FastAPI's 422 detail can be a list, so it falls back to `Request failed (HTTP n).` unless the answer has a string `detail`.
- **`renderTable`:** builds a table from an array of objects. Everything is inserted with `textContent`, never `innerHTML`, so text from a hostile email cannot inject markup.

---

## 8. Docker files and dependencies

For **local development only**. AWS has no Docker: the same code and pinned `requirements.txt` run under systemd. `.dockerignore` keeps `.env`, tests, Terraform and state out of the image.

| File | What it does |
|---|---|
| [`Dockerfile`](Dockerfile) | `python:3.12-slim`, non-root user, dependencies installed before the code (cached layer), `uvicorn` with `--timeout-keep-alive 65`: longer than the load balancer's 60 s idle timeout, which avoids sporadic 502s. |
| [`docker-compose.yml`](docker-compose.yml) | `db` (Postgres 16, volume, health check on `127.0.0.1`), `valkey` (8.1, no persistence: rebuilt from the database), `app` (port 8000, settings from `.env`; waits for a healthy `db` but only a *started* `valkey`, since the cache is optional). `CACHE_URL: ${CACHE_URL-redis://valkey:6379}`: unset means the container, empty means no cache. |

---

## 9. The tests

117 tests, standard `unittest`. What each file proves (how to run: [`docs/local-development.md`](docs/local-development.md#tests)):

| File | What it proves |
|---|---|
| [`tests/test_detector.py`](tests/test_detector.py) (53) | **Scoring:** points add up, the wording cap goes to the strongest phrases and capped ones are labelled, a broken rules file is an error. **History**, **sender and header**, **link** and **attachment** checks fire on look-alikes, display-name tricks, failed authentication, `data:` links, disguised executables, and stay quiet on real brand domains and forwarder noise. **Bodies:** base64, quoted-printable, odd charsets, phrases across line breaks and HTML tags. **Privacy:** the recipient never appears, an empty key is rejected. **CLI:** summary, JSON, missing file, UTF-16. Malformed input never crashes. |
| [`tests/test_output_shape.py`](tests/test_output_shape.py) (7) | The output matches the data model: field names, allowed values and types, and `--json` printing that shape. |
| [`tests/test_app.py`](tests/test_app.py) (57) | **Settings:** local versus AWS secrets, secrets absent from `repr`, startup failing with no fallback. **Login and HTTP:** `/health` open, every other path needs the login and is refused before the body is read, `no-store` everywhere, no scan list exists, size limits, errors never echoed or logged with content, `/health` answers while scans are blocked. **Cache:** a hit skips the database, a broken cache or garbage value falls back, write-through. **Database** (needs Postgres): concurrent schema creation, real ids, out-of-order commits, a failed save leaves nothing. **Cache integration** (needs Valkey): a round trip with TTL. |

---

## 10. Terraform, resource by resource

Two stacks, each with its own local state. The foundation is created in advance and kept; the app stack is created for a session and destroyed after it.
The app reads the foundation's outputs with `terraform_remote_state` ([`app/foundation.tf`](terraform/app/foundation.tf)), so it is created last and destroyed first.
For a service-by-service view (what each service is, its settings and cost) see [section 11](#11-aws-services-used).

```mermaid
flowchart TB
    user(["Browser"])
    cf["CloudFront<br/>HTTPS on cloudfront.net, adds X-Origin-Verify"]
    subgraph vpc["VPC 10.0.0.0/16, two Availability Zones"]
        subgraph pub["Public subnets"]
            alb["ALB: 403 unless the header matches<br/>alb-sg allows CloudFront prefix list only"]
            subgraph asg["Auto Scaling Group 2 / 2 / 2"]
                ec2a["EC2 t4g.micro, AZ a<br/>app-sg: 8000 from alb-sg"]
                ec2b["EC2 t4g.micro, AZ b<br/>app-sg: 8000 from alb-sg"]
            end
        end
        subgraph priv["Private DB subnets, no internet route"]
            rds[("RDS PostgreSQL 16<br/>db-sg: 5432 from app-sg")]
            vk[("ElastiCache Valkey<br/>cache-sg: 6379 from app-sg")]
        end
    end
    s3[("S3 app zip")]
    sm["Secrets Manager<br/>DB login"]
    ssm["SSM Parameter Store<br/>HMAC key, password"]
    cw["CloudWatch<br/>logs, metrics, dashboard, alarms"]
    user -- "HTTPS" --> cf -- "HTTP 80" --> alb -- "8000" --> asg
    asg --> rds
    asg --> vk
    asg -. "boot" .-> s3
    asg -. "startup" .-> sm
    asg -. "startup" .-> ssm
    asg -. "logs, memory, disk" .-> cw
    alb -. "metrics" .-> cw
    cf -. "metrics" .-> cw
```

### Stack 1: `terraform/foundation/`

| File | What it creates and why |
|---|---|
| [`versions.tf`](terraform/foundation/versions.tf), [`variables.tf`](terraform/foundation/variables.tf) | Terraform `~> 1.10`, providers `aws ~> 6.0` and `random ~> 3.7`, **no backend** (local state, so no bucket must exist first), default tags. Variables: `region` (default `eu-north-1`), `project_name` (validated, the ALB name limit is the tightest) and the CIDR ranges. Set here only; the app stack reads them from the outputs so the two cannot disagree. |
| [`network.tf`](terraform/foundation/network.tf) | Picks two zones that sell `t4g.micro` (`local.azs`). `aws_vpc.main`, `aws_internet_gateway.main`, two **public subnets** (route to the gateway) for the ALB and instances, two **private DB subnets** (a route table with no routes) for RDS and the cache. **No NAT Gateway** (about $1 a day saved). |
| [`database.tf`](terraform/foundation/database.tf) | `aws_security_group.db` (no rules here: its one rule is created in the app stack, next to the group it refers to), `aws_db_subnet_group.main`, `aws_db_instance.main` (see [RDS](#rds-for-postgresql)). |
| [`cache.tf`](terraform/foundation/cache.tf) | `aws_security_group.cache`, `aws_elasticache_subnet_group.cache`, `aws_elasticache_replication_group.cache` (see [ElastiCache](#elasticache-valkey)). |
| [`secrets.tf`](terraform/foundation/secrets.tf) | `random_password` for the HMAC key (64 characters) and the login password (24), each stored as an SSM `SecureString`. In this stack so they **survive app teardowns**: a new HMAC key would make old recipient hashes incomparable, and rebuilding the app must not change the password. |
| [`outputs.tf`](terraform/foundation/outputs.tf) | What the app stack needs: VPC, subnets, DB address and secret ARN, parameter names and ARNs, `cache_url`, security group ids. The one sensitive output, `app_password`, is for the human to read. |

### Stack 2: `terraform/app/`

| File | What it creates and why |
|---|---|
| [`versions.tf`](terraform/app/versions.tf), [`foundation.tf`](terraform/app/foundation.tf), [`variables.tf`](terraform/app/variables.tf) | Providers (`aws`, `random`, `archive`); `terraform_remote_state` reads `../foundation/terraform.tfstate`, and `local.region`, `local.name` and `local.tags` come from it; the only variable is the optional `alarm_email`. |
| [`security.tf`](terraform/app/security.tf) | `alb-sg` and `app-sg`, every rule its own resource (the groups refer to each other). **alb-sg:** 80 in from the CloudFront prefix list only, 8000 out to app-sg. **app-sg:** 8000 in from alb-sg only; out 443, 5432 to db-sg, 6379 to cache-sg. `db_from_app` and `cache_from_app` add the matching rules to the foundation's groups, so they live and die with app-sg. No SSH. |
| [`cdn.tf`](terraform/app/cdn.tf) | `random_password.origin_secret`; the custom cache policy and the distribution (see [CloudFront](#cloudfront)). |
| [`alb.tf`](terraform/app/alb.tf) | `aws_lb.app`, `aws_lb_target_group.app`, `aws_lb_listener.http` (default action: fixed 403), `aws_lb_listener_rule.from_cloudfront` (forward only with the secret header). |
| [`storage.tf`](terraform/app/storage.tf) | `archive_file` zips an **allow-list** of six files (so `.env`, tests and state can never end up in it); a private S3 bucket; `aws_s3_object.app`, named with the zip's MD5, so **new code means a new object, a new user data and a rolling replacement**. |
| [`iam.tf`](terraform/app/iam.tf) | The instance role, profile and policies (see [IAM](#iam)). |
| [`compute.tf`](terraform/app/compute.tf) | The launch template and Auto Scaling Group (see [EC2](#ec2), [Auto Scaling](#auto-scaling)). `depends_on` makes the log group, IAM, the S3 object and the security group rules exist before the first instance boots. |
| [`user_data.sh.tftpl`](terraform/app/user_data.sh.tftpl) | The boot script, below. |
| [`monitoring.tf`](terraform/app/monitoring.tf), [`outputs.tf`](terraform/app/outputs.tf) | Logs, agent config, alarms, dashboard (see [CloudWatch](#cloudwatch)); `site_url`, `dashboard_url`, `log_group_name`, `asg_name`. |

### What the instance does at boot (`user_data.sh.tftpl`)

Terraform fills in only names and addresses; **no secret is in the script**. Output goes to `/var/log/cloud-init-output.log`.

1. **Packages:** `dnf install` Python 3.11, pip, the CloudWatch agent, unzip.
2. **Code:** `aws s3 cp` of the hashed zip with the instance role (retried up to 6 times, since a new role may not work for a few seconds), unzipped to `/opt/phishing-detector`.
3. **User and virtualenv:** a system user `phishing` with no login shell; the code is owned by root, so the service cannot change it. `pip install -r requirements.txt`.
4. **systemd unit:** `uvicorn app:app --port 8000 --timeout-keep-alive 65`, `Restart=always` (5 s), `StartLimitIntervalSec=0` (keep retrying while the database is unreachable), `NoNewPrivileges`. The environment holds names only (`DB_HOST`, `DB_SECRET_ARN`, `RECIPIENT_HMAC_KEY_PARAM`, `APP_PASSWORD_PARAM`, `CACHE_URL`, ...); the app fetches the secrets itself. Output goes to `/var/log/phishing-detector/app.log`.
5. **CloudWatch agent:** config written from Terraform, then started.

---

## 11. AWS services used

Everything runs in **`eu-north-1` (Stockholm)**, the one region a free-plan AWS project may use, except where the table says otherwise.
Costs are the rough per-day figures from the design notes (`us-east-1` prices); check current pricing before relying on them.

| Service | Its role here | Terraform | Region | Rough cost |
|---|---|---|---|---|
| [VPC](#vpc) | Two public subnets, two private DB subnets, routes, internet gateway | `foundation/network.tf` | eu-north-1 | Free, except public IPv4 |
| [EC2](#ec2) | Two `t4g.micro` app servers | `app/compute.tf` | eu-north-1 | about $0.40 a day |
| [Auto Scaling](#auto-scaling) | Keeps two instances, replaces failures, rolls out code | `app/compute.tf` | eu-north-1 | Free |
| [Elastic Load Balancing](#elastic-load-balancing) | An ALB that spreads traffic and health-checks | `app/alb.tf` | eu-north-1 | about $0.55 a day |
| [CloudFront](#cloudfront) | Free HTTPS, and the only way in | `app/cdn.tf` | Global (metrics in us-east-1) | About $0 |
| [RDS for PostgreSQL](#rds-for-postgresql) | Scans, indicators, sender reputation | `foundation/database.tf` | eu-north-1 | about $0.40 a day |
| [ElastiCache (Valkey)](#elasticache-valkey) | Sender reputation cache | `foundation/cache.tf` | eu-north-1 | about $0.35 a day |
| [S3](#s3) | Private bucket for the code zip | `app/storage.tf` | eu-north-1 | About $0 |
| [IAM](#iam) | The instance role and its policy | `app/iam.tf` | Global | Free |
| [Secrets Manager](#secrets-manager) | The DB login, managed by RDS | `foundation/database.tf` | eu-north-1 | Small, per secret |
| [Systems Manager](#systems-manager) | Parameter Store, Session Manager, public AMI parameter | `foundation/secrets.tf`, `app/iam.tf`, `app/compute.tf` | eu-north-1 | Free |
| [KMS](#kms) | AWS-managed keys behind the encryption | Implicit | eu-north-1 | Free |
| [CloudWatch](#cloudwatch) | Metrics, logs, dashboard, alarms, agent | `app/monitoring.tf` | eu-north-1 (CloudFront metrics from us-east-1) | Small |
| [SNS](#sns-sts-and-aws-budgets) | Optional alarm email | `app/monitoring.tf` | eu-north-1 | Free at this volume |
| [STS](#sns-sts-and-aws-budgets) | Temporary credentials for the instance role | Implicit | eu-north-1 | Free |
| [AWS Budgets](#sns-sts-and-aws-budgets) | Spending alert at $20 and $50 | Not in Terraform | Global | Free |

Not used: NAT Gateway, Route 53 or ACM (no domain), WAF, ECS or Docker on AWS, a customer-managed KMS key, an S3 Terraform backend.
About **$2.35 a day** with everything running. Destroy the app stack after each session and stop RDS between sessions.

### VPC

- **What it is:** your own private network in AWS, split into subnets with rules about what can reach what.
- **Here:** `aws_vpc.main` (`10.0.0.0/16`), `aws_internet_gateway.main`, `aws_subnet.public` and `.db` (two each, over two zones chosen because they sell `t4g.micro`), `aws_route_table.public` (`0.0.0.0/0` through the gateway) and `.db` (no routes beyond the VPC).
- **Why:** no NAT Gateway (about $1 a day): the instances have public IPs for outbound traffic only, and the security group allows inbound from the ALB only. The DB subnets cannot reach the internet.
- **Cost:** free, except each public IPv4 address (about $0.50 a day for the four: two on the ALB, two on the instances).

### EC2

- **What it is:** virtual servers.
- **Here:** `aws_launch_template.app` (`app/compute.tf`); the Auto Scaling Group launches the instances.
- **Why these settings:** `t4g.micro` ARM with the newest Amazon Linux 2023 image (cheapest); **IMDSv2 required** and hop limit 1, so instance credentials need a session token; **gp3 root volume, encrypted**; a public IP for outbound only; detailed (1-minute) monitoring so demo graphs move; tags on instance, volume and interface, because default tags do not reach what an Auto Scaling Group launches.

### Auto Scaling

- **What it is:** a group that keeps a set number of instances running and replaces any that fail.
- **Here:** `aws_autoscaling_group.app`, **`min = max = desired = 2`** across both zones: for availability, not scaling.
- **Why:** **`health_check_type = "ELB"`**, so an instance that fails `/health` is replaced, not only a dead one; 300 s grace for the boot; a rolling `instance_refresh` (50% healthy, 360 s warm-up) replaces one instance at a time when the launch template changes. The warm-up is longer than the grace period so an instance that cannot start is noticed before the last good one is replaced.

### Elastic Load Balancing

- **What it is:** a managed load balancer that spreads requests over healthy servers.
- **Here:** `aws_lb.app`, `aws_lb_target_group.app`, `aws_lb_listener.http`, `aws_lb_listener_rule.from_cloudfront`.
- **Why:** the listener's **default action is a fixed 403**; one rule forwards only when the request carries the secret `X-Origin-Verify` header. `alb-sg` accepts only CloudFront. Health check `GET /health` every 15 s, 2 failures to unhealthy, 2 successes to healthy, 30 s deregistration delay. Idle timeout 60 s, shorter than the app's 65 s keep-alive.

### CloudFront

- **What it is:** a global content delivery network that sits in front of a website.
- **Here:** `aws_cloudfront_distribution.app`, `aws_cloudfront_cache_policy.login`, `random_password.origin_secret` (`app/cdn.tf`); the AWS-managed `Managed-AllViewerExceptHostHeader` origin request policy (`data.aws_cloudfront_origin_request_policy`); the AWS-managed `com.amazonaws.global.cloudfront.origin-facing` prefix list (`app/security.tf`).
- **Why:** **free HTTPS without a domain** (`https://<id>.cloudfront.net`), so the login and the upload are encrypted, and it is the only way to the ALB. HTTP is redirected to HTTPS. The origin is the ALB over HTTP 80 with the secret header. The **cache policy is custom**: `Authorization` is its only header and TTLs are 0/0/1, because CloudFront drops that header otherwise and the managed `CachingDisabled` policy cannot hold headers; with the app's `Cache-Control: no-store`, nothing is stored. Errors 500 to 504 are not cached. `PriceClass_100`.
- **Region and cost:** global; metrics are published in `us-east-1`, so the dashboard's CloudFront widget reads that region. About $0 (always-free 1 TB and 10 million requests a month). A distribution takes 5 to 15 minutes to create or delete.

### RDS for PostgreSQL

- **What it is:** a managed database: AWS runs, patches and backs up PostgreSQL.
- **Here:** `aws_db_instance.main`, `aws_db_subnet_group.main`.
- **Why:** PostgreSQL 16, `db.t4g.micro`, 20 GB gp3, **encrypted**, `publicly_accessible = false`, private subnets, `db-sg` allows 5432 from app-sg only. `manage_master_user_password = true`: RDS keeps the password in Secrets Manager, so nobody types or sees it and it is not in the state. **Single-AZ** (Multi-AZ doubles the cost; production would use it). 1 day of backups, no deletion protection and no final snapshot, so `destroy` is clean. Created in advance, as the assignment allows.
- **Cost:** it can be stopped between sessions (AWS restarts it after 7 days); a stopped database still costs a little for storage and its secret.

### ElastiCache (Valkey)

- **What it is:** a managed in-memory cache (Valkey is the open-source Redis fork).
- **Here:** `aws_elasticache_replication_group.cache`, `aws_elasticache_subnet_group.cache`; `cache-sg` allows 6379 from app-sg only.
- **Why:** caches each sender domain's reputation for 10 minutes, shared by both instances; optional for the app. Valkey 8.1, one `cache.t4g.micro`, no replica or failover, **TLS and encryption at rest**, no AUTH token (the security group and TLS protect it, and only sender domains are cached), no snapshots. In the foundation because it takes 10 to 15 minutes to build.
- **Cost:** it **cannot be stopped**: about $0.35 a day for as long as the foundation exists.

### S3

- **What it is:** object storage. **Here:** `aws_s3_bucket.app` (public access blocked, `AES256` encryption, `force_destroy = true` so `destroy` removes it) holds the code zip as `aws_s3_object.app`. The instance role may only `s3:GetObject` on it.

### IAM

- **What it is:** identities and permissions.
- **Here:** `aws_iam_role.app`, `aws_iam_instance_profile.app`, the managed `AmazonSSMManagedInstanceCore` policy and one inline policy, so **no access keys exist anywhere**.
- **Why:** each statement is for one thing: read the one DB secret; read the two SSM parameters, with an explicit **Deny** on every other parameter (the managed policy would otherwise allow all); `s3:GetObject` on the one bucket; write to the one log group (no `CreateLogGroup`, narrower than the managed agent policy); `PutMetricData` only into the `CWAgent` namespace; `ec2:DescribeTags` for the agent. The deployer is a separate IAM user or role, never root. IAM is global and free.

### Secrets Manager

- **What it is:** a store for secrets such as database passwords.
- **Here:** no resource of its own: `aws_db_instance.main` makes the secret, `db_secret_arn` carries its ARN, and `app/iam.tf` allows reading exactly that secret. The app reads it at startup (`load_db_credentials`).
- **Note:** RDS rotates the password about every 7 days and the app reads it only at startup, so restart the service after a rotation (see the runbook). A small monthly charge per secret.

### Systems Manager

- **What it is:** a toolbox for managing servers; three parts are used.
- **Parameter Store:** two `SecureString` parameters, `/<project>/recipient-hmac-key` and `/<project>/app-password` (`foundation/secrets.tf`). The app fetches them with `load_secret`.
- **Session Manager:** a shell on an instance **without SSH** (no port 22, no keys), through the `AmazonSSMManagedInstanceCore` attachment.
- **Public AMI parameter:** `data.aws_ssm_parameter.al2023_arm64` reads the newest Amazon Linux 2023 ARM image id.
- Free (standard parameters).

### KMS

- **What it is:** the service that holds the encryption keys other services use. **Here:** only **AWS-managed keys** (`aws/rds`, `aws/ebs`, `aws/ssm`, `aws/secretsmanager`, ElastiCache's at-rest key), selected by `storage_encrypted`, `encrypted`, `SecureString` and `at_rest_encryption_enabled`. Nothing to create or pay for, and no `kms:Decrypt` in `iam.tf`: those keys' policies already allow it through the services. S3 uses its own `AES256` keys.

### CloudWatch

- **What it is:** AWS's monitoring service: metrics, logs, dashboards and alarms.
- **Here:** `app/monitoring.tf`: the log group `/phishing-detector/app` (7-day retention), three alarms, one dashboard, and the agent config installed by `user_data.sh.tftpl`. Details and the mapping to the assignment's section 1.1 are in [Monitoring](#monitoring-the-assignments-section-11-answered).
- **Cost:** small and not in the design notes' table. Detailed EC2 monitoring and the agent's custom metrics are billed per metric, and logs per GB; expect cents to a few dollars a month.

### SNS, STS and AWS Budgets

- **SNS** (notifications): `aws_sns_topic.alarms` and `aws_sns_topic_subscription.alarm_email`, created only when `alarm_email` is set (`count`). AWS sends a confirmation link first; without it the alarms only change state.
- **STS** (short-lived credentials): the instance role is assumed through STS (its trust policy, `app/iam.tf`); boto3 gets rotating credentials from the instance metadata service. The runbook uses `aws sts get-caller-identity` to confirm the deployer is not root.
- **AWS Budgets** (spending alert): **not created by Terraform.** The runbook asks for a budget with alerts at $20 and $50 ([`terraform/README.md`](terraform/README.md#prerequisites)).

---

## 12. Design reasoning, tied to the code

### Security and privacy

| Decision | Where it is implemented |
|---|---|
| Login on everything except `/health`; new routes protected by default | `LoginGuard` and `check_login` (outermost middleware, `compare_digest`, 401 with `WWW-Authenticate`). The password is `random_password.app_password` in `foundation/secrets.tf`. |
| HTTPS without a domain; nothing private cached | `aws_cloudfront_distribution.app` and the custom cache policy (`cdn.tf`); `Cache-Control: no-store` from `LoginGuard`. |
| Only CloudFront reaches the ALB | Two layers: the prefix-list rule `alb_http` (`security.tf`) **and** the 403 default action plus the secret-header rule (`alb.tf`). |
| Instances are public but not reachable | `app_from_alb` allows 8000 from alb-sg only. No SSH: Session Manager. IMDSv2, encrypted volume, non-root service. |
| Least-privilege IAM | `aws_iam_role_policy.app`, including the explicit Deny on other parameters. |
| No secret in Git, code, user data or on disk | Fetched at startup by `load_db_credentials` and `load_secret`, held in memory (`Settings`, `repr=False`). `.env` and `*.tfstate` are gitignored; the zip is an allow-list. |
| No raw email and no hash of it stored | `analyze` works in memory; `schema.sql` has no column for it. |
| Recipient only as domain plus a keyed hash, never in output | `hash_recipient`, `redact`, `display_url`; tests `PrivacyTest` and `test_recipient_address_never_appears`. |
| Logs hold scan ids only | `analyze_upload` logs the id; every error handler logs only the type. Tests in `test_app.py` capture the log and assert it. |
| No page that lists past scans | There is no such route (`test_there_is_no_scan_list`); an administrator reads `scans` with `psql` through Session Manager. |

### Availability and reliability

| Decision | Where it is implemented |
|---|---|
| Two identical instances in two zones; unhealthy ones replaced | `aws_autoscaling_group.app` (`min = max = desired = 2`, `health_check_type = "ELB"`) and the `/health` check in `alb.tf` (15 s, 2 failures, about 30 s). |
| A database blip does not cause replacement loops | `health()` never touches the database; `handle_database_error` answers 503 for real requests only. |
| Safe code updates, slow on purpose | The zip hash in `aws_s3_object.app` changes the launch template; `instance_refresh` replaces one instance at a time (about 15 minutes for two). |
| Self-healing and tolerant | `Restart=always`; every cache function turns errors into a miss; `apply_schema` takes an advisory lock; the 65 s keep-alive exceeds the ALB's 60 s idle timeout. |
| Budget trade-offs | Single-AZ RDS and a single cache node. In production both would be Multi-AZ. |

When one instance stops answering `/health`: the ALB marks it unhealthy after about 30 s and stops sending it traffic, the `unhealthy-hosts` alarm fires,
the Auto Scaling Group terminates it and launches a replacement, `user_data.sh.tftpl` runs for 2 to 4 minutes, and the alarm clears.

### Monitoring: the assignment's section 1.1, answered

| Question | Dashboard widget | Alarm | Defined in `monitoring.tf` |
|---|---|---|---|
| Are the EC2 instances healthy? | "Healthy and unhealthy instances (ALB view)", "EC2 status checks failed" | `unhealthy_hosts` (any unhealthy host for a minute) | `local.metric_widgets`, the alarm |
| How much CPU and system resources? | "CPU per instance", "Memory used per instance", "Root disk used per instance" | `high_cpu` (busiest instance above 80% for 5 minutes) | EC2 detailed monitoring in `compute.tf`; memory and disk from `cloudwatch_agent_config` |
| How many requests reach the load balancer? | "Requests reaching the load balancer", CloudFront widget | | ALB `RequestCount`; CloudFront `Requests` from `us-east-1` |
| Succeeding or failing? | "Succeeding or failing" (2xx, 4xx, 5xx, ALB 5xx), "Response time" (average, p95) | `target_5xx` (more than 5 in a minute) | `HTTPCode_Target_*`, `TargetResponseTime` |
| Where are the application logs? | "App log, newest first" | | `/phishing-detector/app`, a stream per instance, shipped from `app.log` by the agent |

The dashboard has 15 metric widgets laid out two per row (the ones above plus RDS CPU and connections, four cache panels and CloudFront error rates), an alarm-status widget and a Logs Insights widget.
`SEARCH` expressions draw one line per instance, replacements included, without Terraform knowing any instance ID. The agent publishes `mem_used_percent` and root `disk used_percent` to the `CWAgent` namespace every 60 s and writes **one log stream per instance**.
A browser's first request has no login header, so the app answers 401: part of the "4xx" line is simply that challenge. `served_by` and `duration_ms` stored with every scan tie application data to load balancing and performance.

### ElastiCache and performance

- **What is cached:** each sender domain's `sender_reputation` row, key `rep:<domain>`, TTL 10 minutes (`cache_key`, `CACHE_TTL_SECONDS`). Cache-aside on read (`load_reputation`), write-through after a save (`scan_email`).
- **Fallback:** never fatal. `open_cache` returns `None` without a URL; every error or slow call is a miss.
- **Why this and not something else:** results are unique per email, so caching them (or at CloudFront) would not help and would need a hash of the email, which breaks the privacy rule. Sender domains repeat, and one cache serves both instances.
- **Race:** two simultaneous scans of one sender can leave a counter off by one for at most 10 minutes; the same race exists without the cache.
- **Performance:** detection is in-memory Python with no network calls (milliseconds); uploads are capped at 5 MB and refused while arriving; `/health` is independent of the worker threads; indicators are saved with `COPY`; the dashboard shows response time, RDS load and cache hits and misses.

### Why two Terraform stacks, and other trade-offs

RDS and the cache take 10 to 15 minutes to create, and the assignment allows RDS in advance, so they live in the foundation and the live `apply` stays short.
The generated secrets live there too, and the disposable, costly parts (load balancer, instances, CloudFront) are in the app stack. State is local and gitignored; the foundation's state holds the generated secrets, so treat it as a secret.

| Decision | Alternative | Why |
|---|---|---|
| Public subnets plus security groups, no NAT | Private subnets with NAT or VPC endpoints | About $1 a day. Inbound is decided by the security group. In production: private subnets. |
| CloudFront in front | A domain with an ACM certificate, or an IP allow-list | Free HTTPS, reachable from anywhere but behind a login. |
| HTTP Basic, one user | Login page, Cognito, WAF | Least code for one user; Cognito needs a domain. |
| S3 zip plus systemd, no Docker on AWS | ECS, a baked AMI | One `terraform apply` ships code and infrastructure. |
| Pure-function detector, rules in JSON | A service, rules in code or the database | No port, easy to test, tunable in one place. |
| Local Terraform state | S3 backend | No bootstrap problem for a one-person demo. |

---

## 13. Run and deploy (short)

- **Locally:** `cp .env.example .env`, then `docker compose up --build`, open <http://localhost:8000> (user `admin`, password from `.env`). The CLI, tests, `psql` and the settings table are in [`docs/local-development.md`](docs/local-development.md).
- **On AWS:** deploy `terraform/foundation`, then `terraform/app`; read `site_url` and the password from the outputs; destroy in reverse and verify. Commands, boot expectations, dashboard and log access, failure exercises and the clean-up checklist are in [`terraform/README.md`](terraform/README.md).
- Prerequisites: Terraform 1.10 or newer, AWS CLI v2, a dedicated IAM user or role (never root), default region `eu-north-1`.

---

## 14. Known limits and the Gmail add-on

**Known limits**

- Not production-grade by design: single-AZ RDS, a single cache node, public IPs on the instances, no WAF.
- CloudFront to the ALB is plain HTTP (a certificate on the ALB needs a domain). The login and the upload are encrypted between the browser and CloudFront.
- One shared login, no logout, no rate limit; a random 24-character password is not guessable in practice.
- The app connects to RDS as the master user and does not verify the RDS certificate. A least-privilege user and `sslmode=verify-full` would be next.
- The app does not follow RDS password rotation: restart the service after a rotation.
- The detector is rule-based: it does not open attachments or follow links. No retention policy for old scans. Terraform state holds the generated secrets and lives on one machine.

**Gmail add-on: not built.** It would be a small Apps Script add-on that sends the open message to the same `POST /analyze` (the `source` column already allows `gmail`).
It needs HTTPS, which CloudFront provides, and authentication from Google's servers, for example a shared-secret header next to the login. No new backend would be needed.

---

## 15. Screenshots

All taken from the deployed stack in eu-north-1.

**The site, through CloudFront,** after scanning [`samples/phishing.eml`](samples/phishing.eml): the verdict, the score, the instance
that served it (`Served by`) and the indicator rows as they are saved in the database. The `history` row comes from earlier scans of the same sender.

<img src="docs/screenshots/site-result.png" alt="The site showing a phishing verdict with a risk score of 100 and its indicators" width="800">

**The CloudWatch dashboard** (`monitoring.tf`): healthy and unhealthy hosts as the load balancer sees them, EC2 status checks,
CPU, memory and disk per instance, and requests. Near 15:00 one host goes unhealthy and the count returns to 2 when Auto Scaling replaces it.

<img src="docs/screenshots/dashboard.png" alt="The CloudWatch dashboard with host health, CPU, memory, disk and request graphs" width="800">

**The three alarms,** all back to `OK`.

<img src="docs/screenshots/alarms.png" alt="The three CloudWatch alarms in the OK state" width="800">

**The app log** (the dashboard's log panel, health checks hidden): requests from both instances and one `scan saved id=…` line
per scan, with no addresses, subjects or email content.

<img src="docs/screenshots/logs.png" alt="CloudWatch log lines from two instances showing requests and saved scan ids" width="800">
