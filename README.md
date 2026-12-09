# Email Phishing Detector on AWS

A phishing detector (a command-line script and a small web app) deployed on AWS with Terraform.
It is the home assignment for the Cloud Monitoring Engineer role. This README is a **walkthrough of the code**:
what each file is for, how it is organised, what its main functions and resources do, and why.

- **Part 1, the detector:** [`detector.py`](detector.py) reads an email and returns a verdict and a risk score with a list of indicators
  (links, spoofed senders, wording, attachments, the sender's history). [`static/index.html`](static/index.html) is the upload page.
- **Part 2, AWS:** two EC2 instances behind an Application Load Balancer, PostgreSQL on RDS, a Valkey cache on ElastiCache,
  HTTPS through CloudFront, and a CloudWatch dashboard, alarms and logs, all created by Terraform in two stacks.
- **Status:** the stack was deployed and checked live through CloudFront: `401` without the login, `200` with it, and real scan results.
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
14. [Known limits, the Gmail add-on, screenshots](#14-known-limits-the-gmail-add-on-screenshots)

---

## 1. The code at a glance

| Path | What it is |
|---|---|
| [`detector.py`](detector.py) | The detection logic **and** the command-line script. Pure Python: no network, no database, no AWS. |
| [`detector_keywords.json`](detector_keywords.json) | Every rule, point value, threshold and word list. Tuning the detector means editing this file. |
| [`app.py`](app.py) | The web side: settings and secrets, database, cache, login, upload limits, HTTP routes. The only file that opens a port. |
| [`schema.sql`](schema.sql) | Three tables. `app.py` applies it at startup. |
| [`static/index.html`](static/index.html) | The one-page upload UI. |
| [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml), [`requirements.txt`](requirements.txt), [`.env.example`](.env.example) | Local development with Docker. AWS does not use Docker. |
| [`samples/`](samples/) | Four example emails: phishing, suspicious, disguised executable attachment, clean. |
| [`tests/`](tests/) | 117 unit tests for the detector, the output shape and the app. |
| [`terraform/foundation/`](terraform/foundation) | Stack 1, kept between sessions: network, RDS, ElastiCache, the HMAC key and the login password. |
| [`terraform/app/`](terraform/app) | Stack 2, created for each session: CloudFront, ALB, Auto Scaling Group, IAM, S3, CloudWatch. |
| [`terraform/README.md`](terraform/README.md) | The AWS runbook: deploy, look inside, break things on purpose, destroy, verify. |
| [`docs/`](docs/local-development.md) | Developer instructions, and the folder for [screenshots](docs/screenshots/README.md). |

The key design rule: **two Python files and one HTML page.** `detector.py` knows nothing about the web, the database or AWS.
`app.py` knows everything about them and calls the detector as a plain function. Both EC2 instances run the same complete app.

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

The path of one upload, with the real function names. The login runs first, so a request without it is refused before its body is read.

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
| `ScanRow`, `ScanIndicatorRow`, `SenderReputationRow` | One per database table (`scans`, `scan_indicators`, `sender_reputation`). The detector returns exactly the shape the database stores, so the web app inserts it without translating. |
| `ScanResult` | `scan`, `indicators`, `sender_reputation`. The reputation is always `None` from the detector: `app.py` fills it after saving. |
| `Link` | A URL plus the text an HTML email displays for it (`shown_text`), needed to spot "text says one site, link opens another". |
| `Email` | The parsed email: headers, `has_headers`, visible text, links, attachments as `(name, first bytes)`. |
| `Finding` | One raw finding from a check: type, rule name, points, detail, optional severity. Findings with the same rule are merged later. |

`PLACEHOLDER_ID` and `PLACEHOLDER_INSTANCE_ID` fill `id` and `served_by`, which only the database and the web app know. `never_seen(domain)` builds a zero-count history for a domain with no earlier scans.

### Sections of the file

| Section | Key functions | What they do and why |
|---|---|---|
| **Rules** | `load_rules` | Reads `detector_keywords.json`, fails on a missing section (`REQUIRED_RULES`), warns if the file is world-writable. A broken file is an error, never a silent "everything is clean". |
| **Text and header decoding** | `clean_text`, `one_line`, `decoded`, `header_text` | Strips control, invisible and surrogate characters (they split words to dodge matching, break database inserts, and inject terminal escape codes). Decodes RFC 2047 header words. |
| **Addresses** | `first_mailbox`, `mailbox`, `normalise_address`, `domain_of` | Finds the real address in a `From`, `To` or `Reply-To` value. Quoted display names are masked first so an address inside the name is not taken as the sender. |
| **Email parsing** | `parse_message`, `part_text`, `attachment_name`, `parse_email`, `HtmlReader`, `read_html`, `urls_in`, `sender_domain_of` | Walks every MIME part. Decodes base64 and quoted-printable, reads HTML into visible text and link targets (including `area` and `form` targets), records attachment names and their first 4 bytes. Plain text with no email headers is treated as a body. `sender_domain_of` lets the web app look up history before calling `analyze`. |
| **Recipient privacy** | `recipient_addresses`, `redact`, `hash_recipient` | See [Privacy](#privacy-implemented-in-detectorpy). |
| **Domain helpers** | `is_listed`, `registrable_domain`, `is_one_typo_apart`, `plain_letters`, `is_misspelling`, `is_country_domain`, `names_a_brand`, `imitated_brand`, `is_punycode`, `has_suspicious_tld` | The look-alike logic. `plain_letters` undoes digit swaps (`0 1 3 4 5 7` to `o l e a s t`) and `rn` to `m`, `vv` to `w`. `imitated_brand` also catches one typo from long brands and brands inside hyphenated names, and skips trusted domains and real country domains such as `amazon.de`. |
| **Checks** | `check_*`, one per family | Below. Each returns `Finding`s. |
| **Scoring** | `severity_for`, `build_indicators`, `verdict_for` | Below. |
| **Command line** | `read_email_file`, `format_summary`, `main`, the `__main__` block | Below. |

### The check families

| Family | Functions | What they catch (points from the rules file) |
|---|---|---|
| **Links** | `check_links`, `check_web_link`, `split_url`, `host_of`, `is_ip_address`, `has_odd_port`, `display_url`, `shown_domain_mismatch`, `redirect_target`, `unwrap_redirect` | IP address 30, look-alike of a brand 35, link text shows another domain 35, brand in a subdomain 30, real host hidden behind `@` 30, `javascript:` or `data:` 30, punycode 20, high-risk ending 15, shortener 10, many subdomains 10, odd port 10, plain `http` 5, blocked domain 60. Redirects through trusted sites (`google.com/url?q=...`) are unwrapped up to 3 times. A link to the sender's own domain is not "untrusted". `display_url` drops the query and fragment, because they often carry the victim's address. |
| **Spoofed sender** | `check_sender`, `check_sender_domain`, `check_display_name` | Sender domain imitates a brand 35 (`paypa1-alerts.xyz`), display name shows a different address 30, display name claims a brand the domain does not own 25, punycode 20, high-risk ending 15, blocked domain 60. A trusted domain is not flagged, except free mail (anyone can register `gmail.com` addresses). |
| **Headers** | `check_headers`, `failed_authentication`, `parse_sent_at` | SPF, DKIM or DMARC `fail` in `Authentication-Results` 30 (a DMARC pass cancels forwarder noise), `Reply-To` on another domain 15, no usable sender 10, `Date` more than a day in the future or over a year old 10. `parse_sent_at` drops impossible dates and time zones, which PostgreSQL would reject. |
| **Wording** | `check_wording`, `contains_phrase` | Four phrase lists. See below. |
| **Attachments** | `check_attachments`, `attachment_finding` | Executable disguised as a document 70 (`invoice.pdf.exe`, or a `.pdf` whose first bytes are `MZ` or `ELF`), executable 60, macro Office file 40, HTML or SVG 30, archive 15 (contents are not opened). Trailing dots and spaces are ignored, as Windows does. |
| **History of actions** | `check_history` | Always returns one finding so the output says whether history was checked: `not checked: no database` (CLI), `Sender domain not seen before`, `never flagged in N earlier scans` (all 0 points), `flagged as phishing in X of N earlier scans`: +15 (high) when at least half were flagged, otherwise +5. |

**Wording and the 20-point cap.** `check_wording` NFKC-normalises the text (folds full-width and styled letters), then for each of the four categories
(urgency, threats, credentials, money) finds the phrases that occur as whole words, across line breaks, and keeps at most `max_hits` (2) per category.
Wording alone is then capped at `wording_max_points` (**20**), which is below the "suspicious" threshold of 25: pressure words alone should not condemn an email.
The cap is spent on the **heaviest phrases first** (a stable sort by points), not on whichever category comes first in the file. A phrase that no longer fits keeps
appearing, with its points reduced (possibly to 0) and the label **`(wording limit reached)`** added to its text, so the reader sees it was found.
The bonus `wording_with_link` (15, "asks for credentials and includes an untrusted link") is outside the cap.

**Scoring.** `build_indicators` groups findings by rule and keeps **one indicator per rule**, strongest first, with "(and N more)" in the text, so ten look-alike links cannot inflate the score.
Details are redacted and cut to 300 characters (redaction comes first, so a cut never leaves half an address). `analyze` adds the points and caps the total at 100.
`severity_for`: 30 points or more is `high`, 10 or more `medium`, otherwise `low`. `verdict_for`: below 25 `clean`, 25 to 59 `suspicious`, 60 and above `phishing`.

**The recipient's own organisation** is added to `brands` and `trusted_domains` for that one scan, so a link to your own company is neither a look-alike nor suspicious.

### Privacy, implemented in `detector.py`

- `hash_recipient` computes `HMAC-SHA256(recipient address, secret key)`. A plain hash of an address can be guessed by hashing candidates; a keyed one cannot. `analyze` refuses an empty key.
- `recipient_addresses` collects every address in `To`, `Cc` and `Delivered-To`. `redact` replaces them with `[recipient]` in indicator text and the subject, with edges that stop `dan@x.co` matching inside `jordan@x.co`.
- If the sender is also a recipient (self-spoofing), the sender and reply-to addresses are not stored. The raw email is never stored: `analyze` keeps it in memory only.

### The command line

`python detector.py file.eml [--json] [-c rules.json]`. `read_email_file` reads whatever encoding the file has (UTF-16 with a byte-order mark, UTF-8, bad bytes replaced), so a strange file never stops a scan.
`format_summary` prints the verdict headline from `VERDICT_HEADLINES`, the score, the sender, the subject and one line per indicator. `--json` prints the full `ScanResult`.
`main` returns 2 if the file or rules cannot be read. The `__main__` block takes the HMAC key from `RECIPIENT_HMAC_KEY` or the clearly named `DEV_ONLY_HMAC_KEY` (CLI scans are never saved), and replaces characters the terminal cannot show instead of crashing.

A real run, `python detector.py samples/phishing.eml` (the wording adds 12 + 8 = 20 points, the rest show at 0 with the cap label, the link is shown without its `?email=...` query, and history says it was not checked):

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
| [`samples/phishing.eml`](samples/phishing.eml) | 100 | phishing | Look-alike sender, IP link, display-name brand, reply-to elsewhere, wording |
| [`samples/attachment.eml`](samples/attachment.eml) | 70 | phishing | A file named `invoice.pdf` whose bytes are a Windows executable |
| [`samples/suspicious.eml`](samples/suspicious.eml) | 46 | suspicious | Shortened link, reply-to elsewhere, urgency wording |
| [`samples/clean.eml`](samples/clean.eml) | 0 | clean | Nothing found |

---

## 4. `detector_keywords.json`

All detection knowledge lives here, so it can be reviewed and tuned without touching code. `load_rules` insists on every section below.

| Section | What it configures |
|---|---|
| `thresholds` | `suspicious` 25 and `phishing` 60: where the verdicts change. |
| `wording_max_points` | The cap on wording points (20). |
| `points` | The point value of every rule, grouped by prefix: `link_*`, `sender_*`, `header_*`, `attachment_*`, `wording_with_link`, `history_*`. The rule name in `detector.py` is the key. |
| `brands` | Names attackers imitate (paypal, microsoft, dhl, ...). Used for look-alike and display-name checks. |
| `trusted_domains` | Real domains of those brands and similar large services. Links and senders in them are not flagged. |
| `free_mail_domains` | `gmail.com`, `outlook.com`, ... Anyone can register an address there, so a brand in the display name is still suspicious. Also stops a free-mail recipient domain being treated as the user's own organisation. |
| `blocked_domains` | A block list. Empty by default. A match scores 60 for a link or a sender. |
| `suspicious_tlds`, `url_shorteners`, `max_subdomains` | High-risk endings (`xyz`, `top`, `tk`, ...), shortener hosts (`bit.ly`, ...) and how many subdomain levels are "many" (3). |
| `attachment_extensions` | Lists `executable`, `macro`, `web_page`, `archive` and `decoy` (document types an executable pretends to be). |
| `wording` | Four categories (`urgency`, `threats`, `credentials`, `money`), each with `points`, `max_hits` and `phrases`. |

---

## 5. `app.py`

About 600 lines in five numbered sections. It never logs addresses, subjects or content: only scan ids, error types and fixed messages.

### Section 1: settings and secrets

| Name | What it does |
|---|---|
| `Settings` | A frozen dataclass holding the DB host, port, name, user, password, the HMAC key, `served_by`, `cache_url` and the login password. Secrets use `repr=False`, so they cannot leak through a log line or a traceback. |
| `load_settings`, `require_env` | Read everything once at startup. A missing variable raises and stops the app. |
| `load_db_credentials` | With `DB_SECRET_ARN` set, reads the username and password from Secrets Manager (the secret RDS manages); otherwise `DB_USER` and `DB_PASSWORD`. Any failure becomes a short error raised `from None`, because the original message could quote the secret. |
| `load_secret`, `load_hmac_key`, `load_app_password` | One generic function for SSM `SecureString` parameters, used for the HMAC key and the login password. With the `*_PARAM` variable unset it falls back to the plain environment variable (local). An empty value is rejected: an empty secret would be guessable. |
| `aws_client` | Creates a boto3 client with the default credential chain (the instance role). boto3 is imported here, so local runs without AWS need no AWS access. |
| `read_instance_id` | Gets the EC2 instance ID from the metadata service with an IMDSv2 token (1 s timeout, never through a proxy). Off EC2 it logs a warning and uses the hostname. The result is stored as `served_by`. |

### Section 2: database

One short-lived connection per operation; leaving a `with connect(...)` block commits, or rolls back after an error, and always closes.

| Name | What it does |
|---|---|
| `connect` | `psycopg.connect` with a 5 s connect timeout (a failing database fails the request instead of hanging) and dict rows. |
| `apply_schema` | Runs `schema.sql` under a Postgres advisory lock (`SCHEMA_LOCK_ID`), because both instances boot at once and `CREATE TABLE IF NOT EXISTS` alone can collide. |
| `read_sender_reputation`, `to_reputation` | Read one `sender_reputation` row and convert it to the detector's `SenderReputationRow`. |
| `save_scan` | One transaction, all or nothing: `insert_scan`, `insert_indicators`, `update_sender_reputation`. Returns the result with the real ids and the updated reputation row. |
| `insert_scan` | The `scans` insert from the detector's `ScanRow`. |
| `insert_indicators` | Uses `COPY` (a very long email can produce hundreds of thousands of indicators, and `executemany` could deadlock the connection), then selects the rows back to get their ids. |
| `update_sender_reputation` | An upsert: `times_seen + 1`, `times_flagged + 1` when the verdict is `phishing`, and `LEAST`/`GREATEST` on the dates so two scans that commit out of order never move them backwards. Returns the new row. |

### Section 3: cache (Valkey)

The cache only saves database reads, so every cache problem is a miss and never an error.

| Name | What it does |
|---|---|
| `CACHE_TTL_SECONDS` = 600, `CACHE_TIMEOUT_SECONDS` = 0.5 | Entries live 10 minutes. Any cache call longer than half a second is abandoned. |
| `open_cache` | Returns `None` for an empty `CACHE_URL`. The redis client has no retries, so a dead cache costs at most one 0.5 s timeout per call. A malformed URL disables the cache and logs the error type only (the URL may hold a password). |
| `cache_key` | `rep:<sender domain>`. |
| `cache_get_reputation`, `cache_put_reputation` | JSON in and out. A value with the wrong types counts as a miss. Failures log a warning with the error type only (the message could contain the key, which is a domain). |
| `load_reputation` | Cache-aside read: cache first, then the database, then fill the cache. |

### Section 4: detector glue

| Name | What it does |
|---|---|
| `run_detector` | The only call into `detector.py`. Gets the sender domain with `sender_domain_of`, loads its history (`never_seen` for a new sender, so the output says "not seen before" rather than "not checked"), and calls `analyze`. |
| `scan_email` | Times the whole thing, sets `served_by` and `duration_ms` (the detector cannot know the instance, and the duration should include the history lookup), calls `save_scan`, then writes the updated reputation to the cache (**write-through**, so the next scan of that sender hits the cache on either instance). |

### Section 5: HTTP

| Name | What it does |
|---|---|
| `UploadGuard` | Middleware. Refuses `application/x-www-form-urlencoded` bodies with 415 (parsing a big one stalls the event loop, `/health` included) and counts bytes as they arrive, raising 413 over `MAX_BODY_BYTES` (5 MB file plus 64 KB of multipart framing) before the body is buffered. |
| `check_login` | True only for a valid HTTP Basic header for user `admin` and the configured password. Both parts use `secrets.compare_digest`. A malformed header is a wrong login, never an exception. An empty configured password accepts nothing. |
| `LoginGuard` | The outermost middleware, so a new route is protected by default and a request without a login is refused before any body is read. `GET`/`HEAD /health` is the only open path. Everything else gets `401` with `WWW-Authenticate: Basic realm="Phishing Detector"`, which makes the browser show its login box. It logs `login failed` (nothing else) only when a header was sent. It also wraps every response with `Cache-Control: no-store`. WebSockets are closed. |
| `lifespan` | At startup: `detector.load_rules()` (a broken rules file stops the app, not every scan), `load_settings()`, `apply_schema()`, `open_cache()`. Any failure stops the app rather than serving with missing secrets. |
| `app = FastAPI(...)` | API docs and OpenAPI are switched off. Middleware order is set here. `MultiPartParser.max_file_size` is raised so an accepted upload never spills to a temp file: the raw email must never touch disk. |
| `handle_database_error` | `psycopg.Error` becomes JSON: `503 The database is unavailable` for connection problems, `500` otherwise (including "program limit exceeded", which means one value was too big). Logs the error type and SQLSTATE only, because database messages can quote stored values. |
| `handle_invalid_request` | Replaces FastAPI's default 422, which echoes what was sent (email content). |
| `read_email_text` | Enforces 5 MB (413), UTF-8 (400), no NUL bytes (400, PostgreSQL cannot store them) and not empty (400). |
| `serve_ui` | `GET /` returns `static/index.html` as an `HTMLResponse`, not a `FileResponse`, because this Starlette version parses a crafted `Range` header slowly enough to stall the server. |
| `health` | `GET`/`HEAD /health`, `async`, returns `{"status": "ok"}` without touching the database or cache. Being `async`, it answers even when every worker thread is busy with scans. |
| `analyze_upload` | `POST /analyze`. A plain `def`, so FastAPI runs its blocking work in threads. Reads the file, calls `scan_email`, and returns `asdict(saved)`. Database errors go to their handler. Any other error is logged as type and code location only and answered `500 The file could not be analyzed`. |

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
| `scans` | One row per scan: the history an administrator can read with `psql`, and the input for dashboards (`served_by` shows load balancing, `duration_ms` shows speed). `created_at` is server time and trusted; `claimed_sent_at` comes from the email and is not. There is **no column that identifies the email itself**, so the same email scanned twice gives two unrelated rows. Indexes: `created_at DESC`, `sender_domain`, `(sender_domain, recipient_hash)`. |
| `scan_indicators` | One row per indicator, as a table rather than a JSON column, so questions like "most common indicator this week" are one query. `CHECK` constraints limit `type` and `severity`, and the cascade removes indicators with their scan. |
| `sender_reputation` | A running count per sender domain, updated in the same transaction as each scan. It is what the History indicator reads (and what Valkey caches), so history never needs a scan of the whole `scans` table. The distinct-recipients count is computed from `scans` when needed (`COUNT(DISTINCT recipient_hash)`). |

All statements are `IF NOT EXISTS`, so applying the schema on every start is safe. `CHECK` constraints on `verdict`, `risk_score` and `source` make the database refuse values the detector should never produce.

---

## 7. `static/index.html`

A single self-contained page (styles and script inline), served by `serve_ui`. It has no login code: after the browser's login box, the browser resends the Basic credentials on its own `fetch` to the same site.

| Piece | What it does |
|---|---|
| The form | A file input (`.txt`, `.eml`) and an **Analyze** button. |
| Submit handler | Sends the file as multipart field `file` to `POST /analyze`, disables the button while waiting, shows the error text on failure. On success it shows `Verdict: <verdict> (risk score N/100)`, `Served by: <instance id>` and the indicator table. |
| `requestJson` | Wraps `fetch`. Error pages from a load balancer are not JSON, and FastAPI's 422 detail can be a list, so it falls back to `Request failed (HTTP n).` unless the answer carries a string `detail`. |
| `renderTable` | Builds a table from an array of objects, with `NULL` for nulls. |

Everything is inserted with `textContent`, never `innerHTML`, so text from a hostile email (a subject, a link) cannot inject markup into the page.

---

## 8. Docker files and dependencies

These are for **local development only**. AWS has no Docker: the same code and the same pinned `requirements.txt` run under systemd.

| File | What it does |
|---|---|
| [`Dockerfile`](Dockerfile) | `python:3.12-slim`, a non-root user, `requirements.txt` copied and installed before the code (cached layer), `uvicorn` with `--timeout-keep-alive 65`: longer than the load balancer's 60 s idle timeout, which avoids sporadic 502s. |
| [`docker-compose.yml`](docker-compose.yml) | Three services. `db`: Postgres 16 with a volume and a health check (using `127.0.0.1`, because during first-boot setup Postgres answers only on its socket). `valkey`: Valkey 8.1 with persistence off and no volume, since it is rebuilt from the database. `app`: the image, port 8000, settings from `.env`; waits for a healthy `db` but only for a *started* `valkey`, because the cache is optional. `CACHE_URL: ${CACHE_URL-redis://valkey:6379}` means unset gives the container, and an empty value means no cache. |
| [`.dockerignore`](.dockerignore) | Keeps `.env`, tests, samples, Terraform, state files and other checkouts out of the image. |
| [`requirements.txt`](requirements.txt) | Pinned: `fastapi`, `uvicorn`, `python-multipart`, `psycopg[binary]`, `boto3`, `redis`. The detector itself needs only the standard library. |
| [`.env.example`](.env.example) | Placeholder, dev-only values. `.env` is gitignored. |

---

## 9. The tests

117 tests, standard `unittest`. What each file proves:

| File | What it proves |
|---|---|
| [`tests/test_detector.py`](tests/test_detector.py) (53) | **Scoring:** the sample is phishing, ordinary mail is clean, points add up to the score, the wording cap goes to the strongest phrases and capped ones are labelled, one weak signal stays clean, a broken rules file is an error. **History:** not checked without a database, flagged domains add points, never-seen domains are listed. **Sender and headers:** look-alikes, display-name tricks, encoded names, reply-to, failed authentication, future dates, impossible time zones. **Links:** broken URLs do not crash, own-domain look-alikes, repeated links reported once, queries hidden, HTML text versus target, `data:` links. **Bodies:** base64, quoted-printable, unknown charsets, phrases across line breaks, control characters. **False positives:** real brand domains, file names as link text, forwarder DKIM failures. **Attachments:** double extension, executable bytes under a document name, risky and harmless types. **Privacy:** the recipient never appears, an empty key is rejected. **Command line:** summary, JSON, missing file, non-UTF-8 and UTF-16 files. |
| [`tests/test_output_shape.py`](tests/test_output_shape.py) (7) | The detector's output matches the data model: field names, allowed values and types, header parsing, the recipient address absent everywhere, and `--json` printing that shape. |
| [`tests/test_app.py`](tests/test_app.py) (57) | **Settings:** local versus AWS secrets, secrets absent from `repr`, startup failing with no fallback and hiding the cause. **Login:** the right login accepted, everything else refused, WebSockets closed. **Instance ID:** IMDSv2 token flow and the hostname fallback. **Cache:** no URL or a bad URL means no cache, hit skips the database, a miss fills the cache, a broken cache or a garbage value falls back to the database, write-through on save. **HTTP:** `/health` open and unaffected by bad headers, every other path needs the login and is refused before the body is read, `no-store` on every response, no scan list exists, only the documented routes exist, size limits (one byte over, with and without `Content-Length`), urlencoded bodies refused, errors not echoed or logged with content, a detector crash gives 500 without logging content, `/health` answers while scans are blocked. **Database** (needs Postgres): two instances applying the schema at once, real ids, out-of-order commits keep dates in order, a failed save leaves nothing behind. **Cache integration** (needs Valkey): a round trip with the TTL. |

How to run them: [`docs/local-development.md`](docs/local-development.md#tests).

---

## 10. Terraform, resource by resource

Two stacks, each with its own local state. The foundation is created in advance and kept; the app stack is created for a session and destroyed after it.
The app stack reads the foundation's outputs with `terraform_remote_state` ([`terraform/app/foundation.tf`](terraform/app/foundation.tf)), so it is created last and destroyed first.
For a service-by-service view (what each AWS service is, what it does here, its settings and cost) see [section 11](#11-aws-services-used).

### The running system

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
| [`versions.tf`](terraform/foundation/versions.tf) | Terraform `~> 1.10`, providers `aws ~> 6.0` and `random ~> 3.7`, **no backend block** (local state, so there is no bucket to create before Terraform can start). The AWS provider sets `default_tags` (`Project`, `Stack`, `ManagedBy`). |
| [`variables.tf`](terraform/foundation/variables.tf) | `region` (default `eu-north-1`, the only region a free-plan project may use), `project_name` (validated: 3 to 28 lowercase characters, because the ALB name limit is the tightest), and the CIDR ranges. Set here only: the app stack reads them from this stack's outputs so the two cannot disagree. |
| [`network.tf`](terraform/foundation/network.tf) | `data.aws_ec2_instance_type_offerings` picks two Availability Zones that sell `t4g.micro` (`local.azs`). `aws_vpc.main` (10.0.0.0/16, DNS on), `aws_internet_gateway.main`. **Two public subnets** (`aws_subnet.public`, route to the gateway through `aws_route_table.public`) hold the ALB and the instances. **Two private DB subnets** (`aws_subnet.db`, a route table with no routes beyond the VPC) hold RDS and the cache. There is no NAT Gateway: about $1 a day saved, and the instances use their public IPs for outbound traffic only. |
| [`database.tf`](terraform/foundation/database.tf) | `aws_security_group.db` with **no rules here** (its one rule is created by the app stack, next to the group it refers to). `aws_db_subnet_group.main` (RDS needs two zones even for one database). `aws_db_instance.main`: PostgreSQL 16, `db.t4g.micro`, 20 GB gp3, **encrypted**, `publicly_accessible = false`, **`manage_master_user_password = true`** (RDS creates the password and keeps it in Secrets Manager: nobody types or sees it, and it is not in the state), single-AZ, 1 day of backups, no deletion protection and no final snapshot (so `destroy` is clean). |
| [`cache.tf`](terraform/foundation/cache.tf) | `aws_security_group.cache` (rule also in the app stack), `aws_elasticache_subnet_group.cache` on the private subnets, and `aws_elasticache_replication_group.cache`: **Valkey 8.1**, one `cache.t4g.micro` node, no replica or failover, TLS and encryption at rest, no AUTH token (the security group and TLS protect it, and only sender domains are cached), no snapshots. |
| [`secrets.tf`](terraform/foundation/secrets.tf) | `random_password.recipient_hmac_key` (64 characters) and `random_password.app_password` (24 characters), each stored as an SSM **`SecureString`** (`aws_ssm_parameter.recipient_hmac_key`, `aws_ssm_parameter.app_password`). They live in this stack so they **survive app teardowns**: a new HMAC key would make old recipient hashes incomparable, and rebuilding the app must not change the login password. |
| [`outputs.tf`](terraform/foundation/outputs.tf) | Names, ids and addresses the app stack needs (VPC, public subnets, `db_*`, `db_secret_arn`, parameter names and ARNs, `cache_url`, security group ids). The single sensitive output `app_password` is for the human to read. |

```mermaid
flowchart LR
    azs["data: AZs that sell t4g.micro"] --> pub["aws_subnet.public x2"]
    azs --> dbs["aws_subnet.db x2"]
    vpc["aws_vpc.main"] --> igw["aws_internet_gateway.main"]
    vpc --> pub
    vpc --> dbs
    igw --> rtp["aws_route_table.public<br/>0.0.0.0/0 via the gateway"]
    rtp --> pub
    dbs --> dbsg["aws_db_subnet_group.main"]
    dbs --> csg["aws_elasticache_subnet_group.cache"]
    vpc --> sgdb["aws_security_group.db"]
    vpc --> sgc["aws_security_group.cache"]
    dbsg --> rds["aws_db_instance.main<br/>managed password in Secrets Manager"]
    sgdb --> rds
    csg --> cache["aws_elasticache_replication_group.cache"]
    sgc --> cache
    pw1["random_password hmac key"] --> p1["aws_ssm_parameter hmac key"]
    pw2["random_password app password"] --> p2["aws_ssm_parameter app password"]
    rds --> out["outputs.tf"]
    cache --> out
    p1 --> out
    p2 --> out
    pub --> out
```

### Stack 2: `terraform/app/`

| File | What it creates and why |
|---|---|
| [`versions.tf`](terraform/app/versions.tf) | Providers `aws`, `random` and `archive` (builds the zip). The AWS provider takes its region from the foundation's outputs. |
| [`foundation.tf`](terraform/app/foundation.tf) | `data.terraform_remote_state.foundation` reads `../foundation/terraform.tfstate`. `local.region`, `local.name` and `local.tags` come from it. |
| [`variables.tf`](terraform/app/variables.tf) | Only `alarm_email` (optional, empty means no alarm email). |
| [`security.tf`](terraform/app/security.tf) | `aws_security_group.alb` and `.app`, with every rule as its own resource because the groups refer to each other. **alb-sg:** port 80 in from the AWS-managed CloudFront prefix list only (`data.aws_ec2_managed_prefix_list.cloudfront`), 8000 out to app-sg only. **app-sg:** 8000 in from alb-sg only, out on 443 (AWS APIs, S3, packages), 5432 to db-sg and 6379 to cache-sg. **The two rules that live next to app-sg but belong to other groups:** `db_from_app` (5432 into db-sg) and `cache_from_app` (6379 into cache-sg), so they are created and destroyed with app-sg. No SSH anywhere. |
| [`cdn.tf`](terraform/app/cdn.tf) | `random_password.origin_secret` (the shared secret). `aws_cloudfront_cache_policy.login`: custom, with `Authorization` as its only header and TTLs 0/0/1, because CloudFront drops that header otherwise and the managed `CachingDisabled` policy cannot hold headers; with the app's `Cache-Control: no-store`, nothing is ever stored. `aws_cloudfront_distribution.app`: origin = the ALB over HTTP 80 with the custom header `X-Origin-Verify`, `redirect-to-https`, all methods allowed, `PriceClass_100`, the default `*.cloudfront.net` certificate, and 500, 502, 503 and 504 not cached (so a failover blip does not stick for 10 s). |
| [`alb.tf`](terraform/app/alb.tf) | `aws_lb.app` (internet-facing, both public subnets, idle timeout 60 s, invalid headers dropped). `aws_lb_target_group.app` (port 8000, health check `GET /health` every 15 s, 2 failures to unhealthy, 2 successes to healthy, 30 s deregistration delay). `aws_lb_listener.http`: HTTP 80, **default action a fixed 403**. `aws_lb_listener_rule.from_cloudfront`: forwards to the target group **only when `X-Origin-Verify` equals the secret**. |
| [`storage.tf`](terraform/app/storage.tf) | `data.archive_file.app` zips an **allow-list** (`local.app_files`: `app.py`, `detector.py`, `detector_keywords.json`, `requirements.txt`, `schema.sql`, `static/index.html`), so `.env`, tests and state can never end up in it. `aws_s3_bucket.app` (private, public access blocked, encrypted, `force_destroy` so `destroy` works). `aws_s3_object.app` is named with the zip's MD5, **so new code means a new object, a new user data, and a rolling replacement of the instances**. |
| [`iam.tf`](terraform/app/iam.tf) | `aws_iam_role.app` + `aws_iam_instance_profile.app`. The managed `AmazonSSMManagedInstanceCore` policy (Session Manager, so no SSH). One inline policy, each statement for one thing: read the one DB secret; read the **two** SSM parameters; an explicit **Deny** on every other parameter (the managed SSM policy would otherwise allow all); `s3:GetObject` on the one bucket; `logs:CreateLogStream`, `PutLogEvents` and `DescribeLogStreams` on the one log group (narrower than the managed CloudWatch agent policy: it cannot create log groups); `cloudwatch:PutMetricData` only into the `CWAgent` namespace; `ec2:DescribeTags` so the agent finds its Auto Scaling Group. No `kms:Decrypt`: the AWS-managed keys already allow it through the services. |
| [`compute.tf`](terraform/app/compute.tf) | `data.aws_ssm_parameter.al2023_arm64` (latest Amazon Linux 2023 ARM image). `aws_launch_template.app`: `t4g.micro`, instance profile, a **public IP for outbound only**, **IMDSv2 required**, encrypted gp3 root volume, detailed (1-minute) monitoring, tags on instance, volume and network interface, and the rendered `user_data.sh.tftpl`. `aws_autoscaling_group.app`: **min = max = desired = 2** over both public subnets, attached to the target group, **`health_check_type = "ELB"`** (an instance failing `/health` is replaced, not only a dead one), 300 s grace period, and a rolling `instance_refresh` (50% healthy, 360 s warm-up). `depends_on` makes sure the log group, IAM, the S3 object and the security group rules exist before the first instance boots. |
| [`user_data.sh.tftpl`](terraform/app/user_data.sh.tftpl) | The boot script, below. |
| [`monitoring.tf`](terraform/app/monitoring.tf) | The log group, the CloudWatch agent config, optional SNS email, three alarms and the dashboard, below. |
| [`outputs.tf`](terraform/app/outputs.tf) | `site_url`, `dashboard_url`, `log_group_name`, `asg_name`. |

```mermaid
flowchart TB
    rs["terraform_remote_state<br/>foundation outputs"] --> sg["security.tf<br/>alb-sg, app-sg, rules,<br/>db_from_app, cache_from_app"]
    rs --> alb["aws_lb.app + target group<br/>+ listener 403 default"]
    sec["random_password.origin_secret"] --> rule["aws_lb_listener_rule.from_cloudfront<br/>matches X-Origin-Verify"]
    sec --> cf["aws_cloudfront_distribution.app<br/>adds X-Origin-Verify"]
    cp["aws_cloudfront_cache_policy.login"] --> cf
    alb --> cf
    alb --> rule
    sg --> alb
    zip["data.archive_file.app<br/>allow-listed files"] --> obj["aws_s3_object.app<br/>name contains the zip hash"]
    bucket["aws_s3_bucket.app"] --> obj
    role["aws_iam_role.app + policy"] --> prof["aws_iam_instance_profile.app"]
    bucket --> role
    lg["aws_cloudwatch_log_group.app"] --> role
    obj --> lt["aws_launch_template.app<br/>user_data.sh.tftpl"]
    prof --> lt
    sg --> lt
    lg --> lt
    lt --> asg["aws_autoscaling_group.app<br/>2 / 2 / 2, ELB health check,<br/>rolling instance refresh"]
    alb --> asg
    asg --> alarms["alarms: unhealthy-hosts,<br/>target-5xx, high-cpu"]
    alb --> alarms
    alarms --> dash["aws_cloudwatch_dashboard.app"]
    cf --> dash
    alb --> dash
    asg --> dash
```

### What the instance does at boot (`user_data.sh.tftpl`)

Terraform fills in only names and addresses; **no secret is in the script**. Output goes to `/var/log/cloud-init-output.log`.

| Step | What happens | Why |
|---|---|---|
| 1. Packages | `dnf install` Python 3.11, pip, the CloudWatch agent, unzip | The app and its log shipper. |
| 2. Code from S3 | `aws s3 cp` of the hashed zip with the instance role, retried up to 6 times, then unzip to `/opt/phishing-detector` | The role may not be usable in the first seconds. |
| 3. User and virtualenv | A system user `phishing` (no login shell), `python3.11 -m venv`, `pip install -r requirements.txt` | The service runs non-root and cannot change its own code (root owns the files). |
| 4. systemd unit | `phishing-detector.service` runs `uvicorn app:app --port 8000 --timeout-keep-alive 65`, `Restart=always` (5 s), `StartLimitIntervalSec=0` (keep retrying while the database is unreachable), `NoNewPrivileges`. The environment holds `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_SECRET_ARN`, `RECIPIENT_HMAC_KEY_PARAM`, `APP_PASSWORD_PARAM`, `CACHE_URL`, `AWS_DEFAULT_REGION`. Output is appended to `/var/log/phishing-detector/app.log` | Names only. The app fetches the real secrets itself at startup. |
| 5. CloudWatch agent | Writes the agent config from Terraform and starts it | Ships the log file and memory and disk metrics. |

### Monitoring (`monitoring.tf`)

| Resource | What it does |
|---|---|
| `local.cloudwatch_agent_config` | Agent config as JSON: every 60 s, `mem_used_percent` and root `disk used_percent` into the `CWAgent` namespace (EC2 does not report memory or disk by itself), dimensions `AutoScalingGroupName` and `InstanceId`, and tails `app.log` into the log group with **one stream per instance** (`{instance_id}`). |
| `aws_cloudwatch_log_group.app` | `/phishing-detector/app`, 7 days of retention. The app logs scan ids only. |
| `aws_sns_topic.alarms`, `aws_sns_topic_subscription.alarm_email` | Created only when `alarm_email` is set (`count`). The subscription must be confirmed from the email AWS sends. |
| `aws_cloudwatch_metric_alarm.unhealthy_hosts` | ALB `UnHealthyHostCount` above 0 for one minute. |
| `aws_cloudwatch_metric_alarm.target_5xx` | `HTTPCode_Target_5XX_Count` above 5 in a minute. Missing data counts as OK, because no errors means no data points. |
| `aws_cloudwatch_metric_alarm.high_cpu` | The **maximum** CPU across the group (the busiest instance, not the average) above 80% for 5 minutes, long enough to ignore the install at boot. |
| `aws_cloudwatch_dashboard.app` | `local.metric_widgets` is a list of 15 metric widgets laid out two per row, followed by an alarm-status widget and a Logs Insights widget. `SEARCH` expressions draw one line per instance (including replacements) without Terraform knowing any instance ID. The CloudFront widget reads `us-east-1`, where CloudFront publishes. |

The 15 widgets: healthy and unhealthy hosts; EC2 status checks; CPU, memory and root disk per instance; requests reaching the load balancer; 2xx, 4xx, 5xx and ALB-made 5xx; response time (average and p95); RDS CPU and connections; cache hits and misses, CPU, memory and connections; CloudFront requests and error rates.
The log widget queries `/phishing-detector/app`, newest first, hiding `GET /health` lines.

---

## 11. AWS services used

Everything runs in **`eu-north-1` (Stockholm)**, the one region a free-plan AWS project may use, except where the table says otherwise.
Prices are the rough per-day figures from the design notes (taken from `us-east-1`, which `eu-north-1` is close to); check current pricing before relying on them.

| Service | Its role here | Terraform | Region | Rough cost |
|---|---|---|---|---|
| [VPC](#vpc) | The network: two public subnets, two private DB subnets, route tables, internet gateway | `foundation/network.tf` | eu-north-1 | Free, except public IPv4 addresses |
| [EC2](#ec2) | Two `t4g.micro` app servers | `app/compute.tf` | eu-north-1 | about $0.40 a day for two |
| [Auto Scaling](#auto-scaling) | Keeps exactly two instances, replaces failed ones, rolls out new code | `app/compute.tf` | eu-north-1 | Free (you pay for the instances) |
| [Elastic Load Balancing](#elastic-load-balancing) | An Application Load Balancer that spreads traffic and health-checks | `app/alb.tf` | eu-north-1 | about $0.55 a day plus usage |
| [CloudFront](#cloudfront) | Free HTTPS in front of the ALB, and the only way in | `app/cdn.tf` | Global (metrics in us-east-1) | About $0 (always-free allowance) |
| [RDS for PostgreSQL](#rds-for-postgresql) | Stores scans, indicators and sender reputation | `foundation/database.tf` | eu-north-1 | about $0.40 a day |
| [ElastiCache (Valkey)](#elasticache-valkey) | Caches each sender's reputation | `foundation/cache.tf` | eu-north-1 | about $0.35 a day |
| [S3](#s3) | A private bucket holding the zipped app code | `app/storage.tf` | eu-north-1 | About $0 |
| [IAM](#iam) | The instance role and its least-privilege policy | `app/iam.tf` | Global | Free |
| [Secrets Manager](#secrets-manager) | The database login, created and managed by RDS | `foundation/database.tf` | eu-north-1 | Small (per secret per month) |
| [Systems Manager](#systems-manager) | Parameter Store for two secrets, Session Manager instead of SSH, the public AMI parameter | `foundation/secrets.tf`, `app/iam.tf`, `app/compute.tf` | eu-north-1 | Free (standard parameters) |
| [KMS](#kms) | The AWS-managed keys behind every encryption setting | Implicit | eu-north-1 | Free (AWS-managed keys) |
| [CloudWatch](#cloudwatch) | Metrics, Logs, one dashboard, three alarms, the agent | `app/monitoring.tf` | eu-north-1 (CloudFront metrics read from us-east-1) | Small (see the entry) |
| [SNS](#sns) | Optional alarm email | `app/monitoring.tf` | eu-north-1 | Free at this volume |
| [STS](#sts) | Short-lived credentials for the instance role (and the deployer's identity check) | Implicit | eu-north-1 | Free |
| [AWS Budgets](#aws-budgets) | A spending alert at $20 and $50 | Not in Terraform | Global | Free for a couple of budgets |

Not used: NAT Gateway, Route 53 or ACM (no domain), WAF, ECS or Docker on AWS, a KMS customer-managed key, an S3 Terraform backend.

### VPC

- **What it is:** a private network of your own inside AWS, split into subnets with rules about what can reach what.
- **Used for:** a VPC `10.0.0.0/16` over two Availability Zones. Two **public subnets** hold the ALB and the instances; two **private DB subnets** hold RDS and the cache.
- **Terraform:** `aws_vpc.main`, `aws_internet_gateway.main`, `aws_subnet.public` and `aws_subnet.db` (two each), `aws_route_table.public` (`0.0.0.0/0` through the gateway) and `aws_route_table.db` (no routes beyond the VPC), plus their associations, all in `foundation/network.tf`. Security groups (a VPC feature) are in `foundation/database.tf`, `foundation/cache.tf` and `app/security.tf`.
- **Key settings:** the zones are chosen with `data.aws_ec2_instance_type_offerings`, because not every zone sells `t4g.micro`. **No NAT Gateway** (about $1 a day): the instances have public IPs for outbound traffic only, and the security group allows inbound from the ALB only. The DB subnets have no route to the internet.
- **Cost:** the VPC, subnets, routes, gateway and security groups are free. Each **public IPv4 address** costs a small hourly fee: about $0.50 a day for the four (two on the ALB, two on the instances).

### EC2

- **What it is:** virtual servers.
- **Used for:** the two app servers, each running the whole app (UI, API and detector) as a systemd service.
- **Terraform:** `aws_launch_template.app` in `app/compute.tf` (the instances themselves are launched by the Auto Scaling Group). `data.aws_ssm_parameter.al2023_arm64` supplies the image.
- **Key settings:** `t4g.micro` (ARM, the cheapest option) with the latest Amazon Linux 2023 ARM image. **IMDSv2 required** (`http_tokens = "required"`, hop limit 1), so instance credentials need a session token. Root volume **gp3, encrypted**. A public IP for outbound traffic only. **Detailed (1-minute) monitoring** on, so graphs move during a demo. Tags set on the instance, volume and network interface, because default tags do not reach what an Auto Scaling Group launches. Boot script: `user_data.sh.tftpl`.
- **Cost:** about $0.40 a day for two instances, plus a few cents for the small EBS volumes.

### Auto Scaling

- **What it is:** a group that keeps a set number of instances running and replaces any that fail.
- **Used for:** keeping **exactly two** identical instances, one per zone, and rolling out new code.
- **Terraform:** `aws_autoscaling_group.app` in `app/compute.tf`.
- **Key settings:** `min = max = desired = 2` (this is for availability, not for scaling). **`health_check_type = "ELB"`**, so an instance that fails `/health` is replaced and not only a dead one. 300 s health-check grace period for the boot. A rolling `instance_refresh` (50% healthy, 360 s warm-up) replaces instances one at a time when the launch template changes, which happens when the code zip changes.
- **Cost:** free; you pay for the instances.

### Elastic Load Balancing

- **What it is:** a managed load balancer that spreads requests over healthy servers.
- **Used for:** one internet-facing **Application Load Balancer** in front of the instances.
- **Terraform:** `aws_lb.app`, `aws_lb_target_group.app`, `aws_lb_listener.http` and `aws_lb_listener_rule.from_cloudfront` in `app/alb.tf`; its security group `alb-sg` and rules in `app/security.tf`.
- **Key settings:** the listener is HTTP 80 and its **default action is a fixed 403**. One rule forwards to the target group only when the request carries the secret `X-Origin-Verify` header that CloudFront adds. `alb-sg` accepts port 80 from CloudFront only. The target group health check is `GET /health` every 15 s, 2 failures to unhealthy, 2 successes to healthy, with a 30 s deregistration delay. Idle timeout 60 s (shorter than the app's 65 s keep-alive), invalid header fields dropped.
- **Cost:** about $0.55 a day plus a small usage charge.

### CloudFront

- **What it is:** a global content delivery network that sits in front of a website.
- **Used for:** **HTTPS without owning a domain** (every distribution gets `https://<id>.cloudfront.net` with an AWS certificate), so the login and the email upload are encrypted. It is also the only thing allowed to reach the ALB.
- **Terraform:** `aws_cloudfront_distribution.app`, `aws_cloudfront_cache_policy.login` and `random_password.origin_secret` in `app/cdn.tf`; `data.aws_cloudfront_origin_request_policy.all_viewer_except_host` (the AWS-managed `Managed-AllViewerExceptHostHeader` policy) in the same file; `data.aws_ec2_managed_prefix_list.cloudfront` (the AWS-managed `com.amazonaws.global.cloudfront.origin-facing` list) in `app/security.tf`.
- **Key settings:** viewers are redirected to HTTPS and all methods are allowed. The origin is the ALB over HTTP 80, with the custom header `X-Origin-Verify`. The **cache policy is custom**: `Authorization` is its only header and the TTLs are 0/0/1, because CloudFront drops that header otherwise and the managed `CachingDisabled` policy cannot hold headers; with the app's `Cache-Control: no-store`, nothing is stored. The managed origin request policy forwards everything except `Host`. Errors 500, 502, 503 and 504 are not cached. `PriceClass_100`. The CloudFront-to-ALB hop is plain HTTP.
- **Region:** CloudFront is global. Its metrics are published in `us-east-1`, which is why the dashboard's CloudFront widget reads that region.
- **Cost:** about $0 (the always-free allowance is 1 TB and 10 million requests a month). A distribution takes 5 to 15 minutes to create or delete.

### RDS for PostgreSQL

- **What it is:** a managed database: AWS runs, patches and backs up PostgreSQL.
- **Used for:** the `scans`, `scan_indicators` and `sender_reputation` tables.
- **Terraform:** `aws_db_instance.main` and `aws_db_subnet_group.main` in `foundation/database.tf`.
- **Key settings:** PostgreSQL 16, `db.t4g.micro`, 20 GB gp3, **storage encrypted**, `publicly_accessible = false`, in the private DB subnets behind `db-sg` (5432 from the app's security group only). `manage_master_user_password = true`, so RDS creates the password and keeps it in Secrets Manager. **Single-AZ** (Multi-AZ doubles the cost; production would use it). 1 day of backups, no deletion protection and no final snapshot, so `terraform destroy` is clean. It can be created in advance, as the assignment allows.
- **Cost:** about $0.40 a day. It can be stopped between sessions (AWS restarts it after 7 days); a stopped database still costs a little for storage and its secret.

### ElastiCache (Valkey)

- **What it is:** a managed in-memory cache (here Valkey, the open-source Redis fork).
- **Used for:** caching each sender domain's reputation row for 10 minutes, shared by both instances. It is optional for the app: any failure falls back to RDS.
- **Terraform:** `aws_elasticache_replication_group.cache` and `aws_elasticache_subnet_group.cache` in `foundation/cache.tf`; `cache-sg` is created there and its rule (6379 from the app's security group) in `app/security.tf`.
- **Key settings:** Valkey 8.1, one `cache.t4g.micro` node, no replica or failover, **TLS and encryption at rest**, no AUTH token (the security group and TLS protect it, and only sender domains are cached), no snapshots. Created in the foundation because it takes 10 to 15 minutes.
- **Cost:** about $0.35 a day. It **cannot be stopped**, so it costs that for as long as the foundation exists.

### S3

- **What it is:** object storage.
- **Used for:** one private bucket holding the zipped app code, which each instance downloads at boot.
- **Terraform:** `aws_s3_bucket.app`, `aws_s3_bucket_public_access_block.app`, `aws_s3_bucket_server_side_encryption_configuration.app` and `aws_s3_object.app` in `app/storage.tf`. The zip is built by `data.archive_file.app` from an allow-list of six files.
- **Key settings:** public access fully blocked, server-side encryption (`AES256`, S3's own keys), `force_destroy = true` so `destroy` removes a non-empty bucket. The object name contains the zip's MD5, so new code means a new object, a new launch template and a rolling replacement. The instance role may only `s3:GetObject` on this bucket.
- **Cost:** about $0 (one small file).

### IAM

- **What it is:** identities and permissions.
- **Used for:** the role the instances run as, so **no access keys exist anywhere**.
- **Terraform:** `aws_iam_role.app`, `aws_iam_instance_profile.app`, `aws_iam_role_policy_attachment.ssm` and `aws_iam_role_policy.app` in `app/iam.tf`.
- **Key settings:** the managed `AmazonSSMManagedInstanceCore` policy (Session Manager), plus one inline policy where each statement is for one thing: read the **one** DB secret, read the **two** SSM parameters, an explicit **Deny** on every other parameter (the managed policy would otherwise allow all), `s3:GetObject` on the one bucket, write to the **one** log group (no `CreateLogGroup`, narrower than the managed CloudWatch agent policy), `cloudwatch:PutMetricData` only into the `CWAgent` namespace, and `ec2:DescribeTags` for the agent. The deployer is a separate IAM user or role, never the root account.
- **Cost:** free. IAM is global.

### Secrets Manager

- **What it is:** a store for secrets such as database passwords.
- **Used for:** the database username and password. RDS creates the secret itself (`manage_master_user_password`), so nobody types or sees the password, and it is not in the Terraform state. The app reads it at startup (`load_db_credentials` in `app.py`).
- **Terraform:** no separate resource: it is created by `aws_db_instance.main`; its ARN comes out as `db_secret_arn` (`foundation/outputs.tf`) and the role's `ReadDatabaseSecret` statement in `app/iam.tf` allows reading exactly that secret.
- **Key settings:** RDS rotates this password about every 7 days and the app reads it only at startup, so the service must be restarted after a rotation (see the runbook).
- **Cost:** a small monthly charge per secret, which is why a stopped database still costs a little.

### Systems Manager

- **What it is:** a toolbox for managing servers. This project uses three parts.
- **Parameter Store:** two **`SecureString`** parameters, `/<project>/recipient-hmac-key` (the key for recipient hashes) and `/<project>/app-password` (the login password), both generated by `random_password` and stored by `aws_ssm_parameter.recipient_hmac_key` and `aws_ssm_parameter.app_password` in `foundation/secrets.tf`. They live in the foundation so they survive app rebuilds. The app fetches them with `load_secret` at startup.
- **Session Manager:** a shell on an instance **without SSH**: no port 22, no keys. It works through the `AmazonSSMManagedInstanceCore` attachment in `app/iam.tf`.
- **Public AMI parameter:** `data.aws_ssm_parameter.al2023_arm64` in `app/compute.tf` reads `/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64`, so a new instance always gets the newest Amazon Linux 2023 ARM image.
- **Cost:** free (standard parameters and Session Manager).

### KMS

- **What it is:** the service that holds the encryption keys other services use.
- **Used for:** encryption everywhere in this project uses **AWS-managed keys**, so there is nothing to create, manage or pay for: `aws/rds` (database storage), `aws/ebs` (root volumes), `aws/ssm` (the two parameters), `aws/secretsmanager` (the DB secret) and the ElastiCache at-rest key. S3 uses its own `AES256` keys.
- **Terraform:** nothing explicit. `storage_encrypted = true`, `encrypted = true`, `type = "SecureString"` and `at_rest_encryption_enabled = true` select them. That is also why `iam.tf` grants no `kms:Decrypt`: the AWS-managed keys' policies already allow it through those services. A customer-managed key would need that permission.
- **Cost:** free for AWS-managed keys.

### CloudWatch

- **What it is:** AWS's monitoring service: metrics, logs, dashboards and alarms.
- **Used for:** the whole of section 1.1 of the assignment (see [Monitoring](#monitoring-the-assignments-section-11-answered)). Every service above publishes metrics on its own (ALB, EC2, RDS, ElastiCache, CloudFront); the CloudWatch agent adds memory, disk and the app log.
- **Terraform:** `app/monitoring.tf`: `aws_cloudwatch_log_group.app` (`/phishing-detector/app`, 7-day retention), `aws_cloudwatch_metric_alarm.unhealthy_hosts`, `.target_5xx` and `.high_cpu`, and `aws_cloudwatch_dashboard.app`. The agent config is `local.cloudwatch_agent_config`, installed and started by `user_data.sh.tftpl`.
- **Key settings:** one **dashboard** with 15 metric widgets, an alarm-status widget and a Logs Insights widget, using `SEARCH` expressions so replaced instances appear without changes. **Three alarms** (unhealthy hosts above 0, more than 5 target 5xx in a minute, the busiest instance above 80% CPU for 5 minutes). The **agent** publishes `mem_used_percent` and root `disk used_percent` to the `CWAgent` namespace every 60 s and ships `/var/log/phishing-detector/app.log`, one log stream per instance. The CloudFront widget reads `us-east-1`.
- **Cost:** small, and not in the design notes' table. The first dashboard and alarms fall in the free tier. Detailed EC2 monitoring and the agent's custom metrics are billed per metric, and logs per GB ingested (a few scan-id lines per scan here), so expect cents to a few dollars a month.

### SNS

- **What it is:** a notification service; here it sends an email.
- **Used for:** optionally emailing when an alarm changes state.
- **Terraform:** `aws_sns_topic.alarms` and `aws_sns_topic_subscription.alarm_email` in `app/monitoring.tf`, created only when the `alarm_email` variable is set (`count`). The alarms then use `alarm_actions` and `ok_actions`.
- **Key settings:** AWS sends a confirmation link first, and nothing is delivered until it is clicked. With no `alarm_email`, the alarms only change state.
- **Cost:** free at this volume.

### STS

- **What it is:** the service that hands out short-lived credentials.
- **Used for:** the instances' temporary credentials. The instance role is assumed through STS (`sts:AssumeRole` in the role's trust policy, `app/iam.tf`), boto3 picks the credentials up from the instance metadata service, and they rotate on their own, so there are no access keys. The runbook also uses `aws sts get-caller-identity` to confirm the deployer is not the root account.
- **Terraform:** only the role's trust policy.
- **Cost:** free.

### AWS Budgets

- **What it is:** a spending alert.
- **Used for:** the assignment's budget of $100. It is **not created by Terraform**: the runbook asks for a budget in the Billing console with alerts at $20 and $50 ([`terraform/README.md`](terraform/README.md#prerequisites)).
- **Cost:** free for a couple of budgets.

## 12. Design reasoning, tied to the code

### Security

| Decision | Where it is implemented |
|---|---|
| Login on everything except `/health`, a new route is protected by default | `LoginGuard` and `check_login` in `app.py` (outermost middleware, `compare_digest`, 401 with `WWW-Authenticate`). The password is `random_password.app_password` in `foundation/secrets.tf`. |
| HTTPS without a domain | `aws_cloudfront_distribution.app` (`redirect-to-https`, default certificate) in `cdn.tf`. A login over plain HTTP would send the password in clear text. |
| Nothing private is cached | `Cache-Control: no-store` added by `LoginGuard`; `aws_cloudfront_cache_policy.login` in `cdn.tf`. |
| Only CloudFront reaches the ALB | Two layers: `aws_vpc_security_group_ingress_rule.alb_http` (prefix list) in `security.tf`, **and** the 403 default action plus `aws_lb_listener_rule.from_cloudfront` (secret header) in `alb.tf`. |
| Instances are public but not reachable | `app_from_alb` allows 8000 from alb-sg only (`security.tf`). No SSH: Session Manager through the `AmazonSSMManagedInstanceCore` attachment in `iam.tf`. IMDSv2 required and an encrypted root volume in `aws_launch_template.app`. The service is non-root (`user_data.sh.tftpl`). |
| Database and cache are private | Private subnets with no route out (`network.tf`), `publicly_accessible = false` and encryption (`database.tf`), TLS and encryption at rest (`cache.tf`), rules from app-sg only (`db_from_app`, `cache_from_app`). |
| Least-privilege IAM | `aws_iam_role_policy.app` in `iam.tf`, including the explicit Deny on other SSM parameters. No access keys exist anywhere. |
| No secret in Git, code, user data or on disk | Secrets are fetched by `load_db_credentials` and `load_secret` at startup and held in memory (`Settings`, `repr=False`). `.env` and `*.tfstate` are gitignored, `.env.example` has placeholders, and the zip is an allow-list (`storage.tf`). |
| Uploads cannot hurt the server | `UploadGuard` (415 and 413), `read_email_text`, `MultiPartParser.max_file_size`, `serve_ui` not using `FileResponse`. |
| The Terraform user is never root | Dedicated IAM user or role ([`terraform/README.md`](terraform/README.md)). |

### Privacy

| Decision | Where it is implemented |
|---|---|
| No raw email and no hash of it stored | `analyze` works in memory; `schema.sql` has no column for it; uploads stay in memory (`MultiPartParser.max_file_size`). |
| Recipient only as domain and a keyed hash | `hash_recipient` in `detector.py` with the key from `recipient_hmac_key` in SSM. |
| Recipient never in output | `recipient_addresses`, `redact`, `display_url` in `detector.py`; tests `PrivacyTest` and `test_recipient_address_never_appears`. |
| Logs hold scan ids only | `analyze_upload` logs the id; every error handler logs only the type (`handle_database_error`, the cache functions, `LoginGuard`'s bare `login failed`). The log-capturing tests in `test_app.py` assert it. |
| No page that lists past scans | There is no such route (`test_there_is_no_scan_list`). An administrator reads the `scans` table with `psql` through Session Manager. |

### Availability and reliability

| Decision | Where it is implemented |
|---|---|
| Two identical instances in two zones | `aws_autoscaling_group.app` with `min = max = desired = 2` over both public subnets (`compute.tf`). |
| An unhealthy instance is replaced, not only a dead one | `health_check_type = "ELB"` and the target group health check (`GET /health` every 15 s, 2 failures, about 30 s) in `alb.tf`. |
| A database blip does not cause replacement loops | `health()` in `app.py` never touches the database; `handle_database_error` answers 503 for real requests only. |
| Safe code updates, slow on purpose | The zip hash in `aws_s3_object.app` changes the launch template, and `instance_refresh` replaces instances one at a time (50% healthy). The 360 s warm-up is longer than the 300 s grace period, so a new instance that cannot start is noticed before the last good one is replaced. About 15 minutes for two. |
| The app restarts itself | `Restart=always` in the systemd unit. |
| The cache can fail | Every cache function in `app.py` turns errors into a miss, with a 0.5 s timeout and no retries. |
| No sporadic 502 | The app's keep-alive (65 s, `Dockerfile` and the unit) is longer than the ALB idle timeout (60 s, `alb.tf`). |
| Two instances can start together | `apply_schema` takes an advisory lock. |
| Known budget trade-offs | Single-AZ RDS and a single cache node (`database.tf`, `cache.tf`). In production both would be Multi-AZ. |

```mermaid
flowchart LR
    stop["App stops on one instance"] --> chk["ALB health check fails twice<br/>about 30 s"]
    chk --> out["Instance marked unhealthy<br/>traffic goes to the other one"]
    out --> alarm["Alarm: unhealthy-hosts"]
    out --> asg["Auto Scaling Group terminates it<br/>and launches a replacement"]
    asg --> boot["user_data.sh.tftpl runs<br/>2 to 4 minutes"]
    boot --> ok["Healthy again, alarm clears"]
```

### Monitoring: the assignment's section 1.1, answered

| Question | Dashboard widget | Alarm | Defined in |
|---|---|---|---|
| Are the EC2 instances healthy? | "Healthy and unhealthy instances (ALB view)", "EC2 status checks failed" | `unhealthy_hosts` | `monitoring.tf`: `local.metric_widgets`, `aws_cloudwatch_metric_alarm.unhealthy_hosts` |
| How much CPU and system resources? | "CPU per instance", "Memory used per instance", "Root disk used per instance" | `high_cpu` | EC2 detailed monitoring in `compute.tf`; memory and disk from `cloudwatch_agent_config` |
| How many requests reach the load balancer? | "Requests reaching the load balancer" and the CloudFront widget | | ALB `RequestCount`; CloudFront `Requests` from `us-east-1` |
| Are requests succeeding or failing? | "Succeeding or failing" (2xx, 4xx, 5xx, ALB 5xx), "Response time" (average, p95) | `target_5xx` | `HTTPCode_Target_*`, `TargetResponseTime` |
| Where are the application logs? | "App log, newest first" | | Log group `/phishing-detector/app`, a stream per instance; written by `app.py` through `app.log` and the agent |

A browser's first request has no login header, so the app answers 401: part of the "4xx" line is simply that login challenge.
`served_by` and `duration_ms` stored with every scan tie the application data to load balancing and performance.

### ElastiCache (bonus)

- **What is cached:** each sender domain's `sender_reputation` row, key `rep:<domain>`, TTL 10 minutes (`cache_key`, `CACHE_TTL_SECONDS`).
- **How:** cache-aside on read (`load_reputation`) and write-through after a save (`scan_email`), so the next scan of a sender hits the cache on either instance.
- **Fallback:** never fatal. `open_cache` returns `None` without a URL; every error or slow call is a miss.
- **Why this and not something else:** results are unique per email, so caching them (or at CloudFront) does not help and would need a hash of the email, which breaks the privacy rule. Sender domains repeat, and one cache is shared by both instances.
- **Race:** two simultaneous scans of one sender can leave a counter off by one for at most 10 minutes. The same race exists without the cache.
- **Where:** `foundation/cache.tf` (created in advance, 10 to 15 minutes to build). Locally, the `valkey` service in `docker-compose.yml`.

### Performance considerations

Detection is in-memory Python with no network calls, so a scan takes milliseconds. Uploads are capped at 5 MB and refused while arriving.
`/health` is `async` and independent of the worker threads. Indicators are saved with `COPY`. The cache avoids a database read per scan.
The dashboard shows response time (average and p95), RDS CPU and connections, and cache hits and misses.

### Why two Terraform stacks

RDS and the cache take 10 to 15 minutes to create, and the assignment allows RDS in advance, so they live in the foundation and the live `apply` stays short.
The generated secrets also live there so they survive app rebuilds. The expensive, disposable parts (load balancer, instances, CloudFront) are in the app stack.
State is local and gitignored, and the foundation's state holds the generated secrets, so treat it as a secret.

### Other trade-offs

| Decision | Alternative | Why |
|---|---|---|
| Public subnets plus security groups, no NAT | Private subnets with NAT or VPC endpoints | About $1 a day. Being in a public subnet only allows a route out; inbound is decided by the security group. In production: private subnets. |
| CloudFront in front | A bought domain with an ACM certificate, or an IP allow-list | Free HTTPS without a domain, reachable from anywhere but protected by a login. |
| HTTP Basic, one user | Login page with cookies, Cognito, WAF | Least code for one user. Cognito needs a domain. |
| S3 zip plus systemd, no Docker on AWS | Containers on ECS, a baked AMI | One `terraform apply` deploys code and infrastructure. |
| The detector is a pure function | A separate service | No port, easy to test, the same code for CLI and web. |
| Rules in JSON | Rules in code or the database | Tunable and reviewable in one place. |
| Local Terraform state | S3 backend | No bootstrap problem for a one-person demo. |

**Cost:** about $2.35 a day with everything running; per-service figures are in [section 11](#11-aws-services-used). Destroy the app stack after each session, stop RDS between sessions, keep a Budgets alert.

---

## 13. Run and deploy (short)

- **Locally:** `cp .env.example .env`, then `docker compose up --build`, open <http://localhost:8000> (user `admin`, password from `.env`).
  The CLI, tests, `psql` and the settings table are in [`docs/local-development.md`](docs/local-development.md).
- **On AWS:** deploy `terraform/foundation` first, then `terraform/app`; read `site_url` and the password from the outputs; destroy in the reverse order and verify.
  Exact commands, boot expectations, dashboard and log access, failure exercises and the clean-up checklist are in [`terraform/README.md`](terraform/README.md).
- Prerequisites: Terraform 1.10 or newer, AWS CLI v2, a dedicated IAM user or role (never root), default region `eu-north-1`.

---

## 14. Known limits, the Gmail add-on, screenshots

**Known limits**

- Not production-grade by design: single-AZ RDS, a single cache node, public IPs on the instances, no WAF.
- CloudFront to the ALB is plain HTTP (a certificate on the ALB needs a domain). The login and the upload are encrypted between the browser and CloudFront.
- One shared login, no logout and no rate limit; a random 24-character password is not guessable in practice.
- The app connects to RDS as the master user and does not verify the RDS certificate. A least-privilege database user and `sslmode=verify-full` would be next.
- The app does not follow RDS password rotation: restart the service after a rotation (see the runbook).
- The detector is rule-based: it does not open attachments or follow links.
- No retention policy for old scans. Terraform state holds the generated secrets and lives on one machine.

**Gmail add-on: not built.** It would be a small Apps Script add-on that sends the open message to the same `POST /analyze` (the `source` column already allows `gmail`).
It needs HTTPS, which CloudFront provides, and authentication from Google's servers, for example a shared-secret header next to the login. No new backend would be needed.

**Screenshots:** none yet. **TODO:** add `site-result.png`, `dashboard.png`, `alarms.png`, `logs.png` and `terraform-apply.png` to
[`docs/screenshots/`](docs/screenshots/README.md) (names and contents are listed there), then show them here. Blur hostnames and never show the password.
