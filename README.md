# Email Phishing Detector on AWS

A small web app and command-line tool that read an email and say how likely it is to be phishing,
deployed on AWS with Terraform. It is the home assignment for the Cloud Monitoring Engineer role.

- **Part 1, the detector:** [`detector.py`](detector.py) scans an email file for suspicious links,
  spoofed senders, pressure wording, risky attachments and the sender's history, and prints a verdict
  with a risk score. [`static/index.html`](static/index.html) is the upload page.
- **Part 2, AWS:** two EC2 instances behind an Application Load Balancer, PostgreSQL on RDS, a Valkey cache
  on ElastiCache, HTTPS through CloudFront, and a CloudWatch dashboard with alarms and logs.
  Everything is created by Terraform.

The Gmail add-on bonus was **not built** (see [Bonuses](#7-bonuses)).

## Contents

1. [Start here: the assignment, mapped to this repo](#1-start-here)
2. [Architecture](#2-architecture)
3. [The detector](#3-the-detector)
4. [Security and privacy](#4-security-and-privacy)
5. [Availability and reliability](#5-availability-and-reliability)
6. [Monitoring](#6-monitoring)
7. [Bonuses](#7-bonuses)
8. [Run it locally](#8-run-it-locally)
9. [Deploy it on AWS](#9-deploy-it-on-aws)
10. [Cost and Terraform layout](#10-cost-and-terraform-layout)
11. [Key decisions and trade-offs](#11-key-decisions-and-trade-offs)
12. [Known limits](#12-known-limits)
13. [Screenshots](#13-screenshots)

---

## 1. Start here

### How to read this repo

| Path | What it is |
|---|---|
| [`detector.py`](detector.py) | The detection logic **and** the CLI. Pure Python: no network, no database, no AWS. |
| [`detector_keywords.json`](detector_keywords.json) | Every rule, point value, threshold and word list. Tune the detector here, not in code. |
| [`app.py`](app.py) | The web side: settings and secrets, login, database, cache, the HTTP routes. The only file that opens a port. |
| [`static/index.html`](static/index.html) | The one-page upload UI. |
| [`schema.sql`](schema.sql) | The three database tables. `app.py` applies it at startup. |
| [`samples/`](samples/) | Four example emails (phishing, suspicious, executable attachment, clean). |
| [`tests/`](tests/) | 117 unit tests for the detector and the app. |
| [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml), [`.env.example`](.env.example) | Local development with Docker (app, Postgres, Valkey). Not used on AWS. |
| [`terraform/foundation/`](terraform/foundation) | Stack 1, kept between sessions: VPC, RDS, ElastiCache, the HMAC key and the login password. |
| [`terraform/app/`](terraform/app) | Stack 2, created for each session: CloudFront, ALB, Auto Scaling Group, IAM, S3, CloudWatch. |
| [`terraform/README.md`](terraform/README.md) | The AWS runbook: deploy, look inside, break things on purpose, destroy, verify. |
| [`docs/screenshots/`](docs/screenshots/README.md) | Where the screenshots go (see [Screenshots](#13-screenshots)). |

### Assignment checklist

| The assignment asks for | Where it is |
|---|---|
| A script that takes an email text file and prints a verdict and the indicators | [`detector.py`](detector.py): `python detector.py file.eml` ([section 3](#3-the-detector)) |
| Indicators: links, spoofed senders, wording, risk score, attachments, history of actions | [Section 3](#indicator-families) |
| A simple UI to upload an email and show the result | [`static/index.html`](static/index.html) served by [`app.py`](app.py) |
| Terraform for the whole environment | [`terraform/`](terraform) ([section 10](#10-cost-and-terraform-layout)) |
| Two EC2 instances behind an Application Load Balancer | [`terraform/app/compute.tf`](terraform/app/compute.tf), [`terraform/app/alb.tf`](terraform/app/alb.tf) |
| RDS to store and retrieve data | [`terraform/foundation/database.tf`](terraform/foundation/database.tf), [`schema.sql`](schema.sql) |
| Availability, permissions, security, reliability | Sections [4](#4-security-and-privacy) and [5](#5-availability-and-reliability) |
| 1.1 Monitoring: health, CPU, requests, failures, logs | [Section 6](#6-monitoring), [`terraform/app/monitoring.tf`](terraform/app/monitoring.tf) |
| Bonus: performance and ElastiCache | [Section 7](#7-bonuses) |
| Bonus: Gmail add-on | Not built |
| Free plan, no credit card, under the $100 budget | [Section 10](#cost) |
| No secrets in Git | [Section 4](#4-security-and-privacy) |
| `terraform destroy`, then verify | [Section 9](#destroy-and-check) |
| Screenshots | Not added yet ([section 13](#13-screenshots)) |

---

## 2. Architecture

```mermaid
flowchart TB
    user(["Browser<br/>login: admin + password"])

    subgraph edge["AWS edge"]
        cf["CloudFront<br/>free HTTPS on *.cloudfront.net<br/>adds a secret header X-Origin-Verify"]
    end

    subgraph vpc["VPC 10.0.0.0/16 in eu-north-1, two Availability Zones"]
        subgraph pub["Public subnets"]
            alb["Application Load Balancer<br/>HTTP 80, answers 403 without the secret header<br/>security group: CloudFront prefix list only"]
            subgraph asg["Auto Scaling Group: min 2, max 2, desired 2"]
                ec2a["EC2 t4g.micro in AZ a<br/>FastAPI app + detector, systemd"]
                ec2b["EC2 t4g.micro in AZ b<br/>FastAPI app + detector, systemd"]
            end
        end
        subgraph priv["Private DB subnets, no route to the internet"]
            rds[("RDS PostgreSQL 16<br/>scans, indicators, sender reputation")]
            cache[("ElastiCache Valkey<br/>sender reputation, TTL 10 min")]
        end
    end

    s3[("S3<br/>app code zip")]
    sm["Secrets Manager<br/>DB login, managed by RDS"]
    ssm["SSM Parameter Store<br/>HMAC key, login password"]
    cw["CloudWatch<br/>logs, metrics, dashboard, alarms"]

    user -- "HTTPS" --> cf
    cf -- "HTTP 80 + header" --> alb
    alb -- "port 8000, health check /health" --> asg
    asg -- "5432" --> rds
    asg -- "6379, TLS" --> cache
    asg -. "boot: download code" .-> s3
    asg -. "startup: read secrets" .-> sm
    asg -. "startup: read secrets" .-> ssm
    asg -. "logs + memory + disk" .-> cw
    alb -. "metrics" .-> cw
    cf -. "metrics" .-> cw
```

| Piece | What it does | Why |
|---|---|---|
| CloudFront | Gives the site `https://<id>.cloudfront.net` with an AWS certificate | HTTPS without owning a domain. A login over plain HTTP would send the password in clear text. |
| ALB | Spreads requests over two instances and health-checks them | Required by the assignment. It only accepts traffic from CloudFront. |
| Auto Scaling Group (2/2/2) | Keeps exactly two identical instances, one per AZ, and replaces any that fail | Availability without managing instances by hand. |
| EC2 `t4g.micro` | Runs the whole app (UI, API, detector) as a systemd service | Small ARM instances are the cheapest option. Both instances are identical. |
| RDS PostgreSQL | Stores every scan, its indicators and the per-sender reputation | Required. The history indicator reads from it. |
| ElastiCache (Valkey) | Caches each sender's reputation for 10 minutes | The bonus. Fewer database reads, shared by both instances. |
| S3 | Holds the zipped app code | One `terraform apply` ships code and infrastructure. No Docker, no build step. |
| Secrets Manager + SSM | Hold the DB login, the HMAC key and the login password | Secrets are never in Git, Terraform code, user data or files on the instance. |
| CloudWatch | Logs, host metrics, one dashboard, three alarms | Section 1.1 of the assignment. |

### What happens when someone scans an email

```mermaid
sequenceDiagram
    autonumber
    actor U as Browser
    participant CF as CloudFront
    participant ALB as Load Balancer
    participant App as EC2 app (FastAPI)
    participant C as Valkey cache
    participant DB as RDS PostgreSQL

    U->>CF: POST /analyze over HTTPS, login header, .eml file
    CF->>ALB: HTTP 80 with X-Origin-Verify
    ALB->>App: forward to a healthy instance
    App->>App: check login, size limit and UTF-8 text
    App->>C: GET rep:sender-domain
    alt cache hit
        C-->>App: sender reputation
    else miss, or the cache is down
        App->>DB: SELECT from sender_reputation
        DB-->>App: row, or nothing for a new sender
        App->>C: SET rep:sender-domain with a 10 minute TTL
    end
    App->>App: detector.analyze(email, history) in memory
    App->>DB: one transaction: INSERT scan and indicators, UPSERT reputation
    DB-->>App: ids and the updated reputation
    App->>C: SET rep:sender-domain (write-through)
    App-->>U: JSON with verdict, risk score, indicators and served_by
```

Only the sender's **domain** reputation is cached. The email, its subject and its addresses never go to the cache.
`/health` does not touch the database or the cache, so a database problem never makes the load balancer pull healthy instances.

---

## 3. The detector

`detector.py` is one pure function, `analyze(text, hmac_key, history)`, plus the command-line wrapper around it.
It reads nothing but its rules file, calls no network, and never fetches a link.
`app.py` imports it and hands it the sender's history; the command line has no database, so it runs without history.

```mermaid
flowchart LR
    eml[".eml or text file"] --> parse["Parse<br/>headers, text, HTML links,<br/>attachment names and first bytes"]
    parse --> checks["Checks<br/>links, sender, headers,<br/>wording, attachments, history"]
    hist["Sender history<br/>web app only"] --> checks
    rules[("detector_keywords.json<br/>rules and points")] --> checks
    checks --> score["One indicator per rule<br/>add the points, cap at 100"]
    score --> verdict{"Risk score"}
    verdict -- "0 to 24" --> clean["clean"]
    verdict -- "25 to 59" --> sus["suspicious"]
    verdict -- "60 to 100" --> phish["phishing"]
```

### Indicator families

All point values below come from [`detector_keywords.json`](detector_keywords.json).

| Family | What it catches | Points |
|---|---|---|
| **Links** | IP address instead of a domain | 30 |
| | Look-alike of a known brand (`paypa1-login.com`) | 35 |
| | Link text shows one domain but the link opens another | 35 |
| | Brand name placed in a subdomain (`paypal.evil.com`), or a real host hidden behind `@` | 30 |
| | `javascript:` or `data:` link | 30 |
| | Non-Latin look-alike characters (punycode), high-risk ending (`.xyz`, `.top`, ...) | 20, 15 |
| | URL shortener, many subdomains, unusual port | 10 each |
| | Plain `http://` | 5 |
| | A domain on the block list (empty by default) | 60 |
| **Spoofed sender** | Sender domain imitates a brand (digit/letter swaps like `paypa1`, `rn` for `m`, one typo, brand inside the name) | 35 |
| | Display name shows a different address than the real sender | 30 |
| | Display name claims a brand the sender domain does not own | 25 |
| | Non-Latin characters in the domain, high-risk ending | 20, 15 |
| **Headers** | SPF, DKIM or DMARC failed in `Authentication-Results` | 30 |
| | `Reply-To` goes to a different domain than the sender | 15 |
| | No usable sender, or a `Date` header in the future or over a year old | 10 each |
| **Wording** | Urgency, threats, credential requests, money requests (word lists in the rules file, at most 2 phrases per category) | 8, 12, 12, 10 per phrase |
| | Asks for credentials **and** the email has an untrusted link | 15 |
| **Attachments** | Executable disguised as a document (`invoice.pdf.exe`, or a `.pdf` whose bytes are an executable) | 70 |
| | Executable (`.exe`, `.js`, `.scr`, ...) | 60 |
| | Office file with macros (`.docm`, `.xlsm`) | 40 |
| | HTML or SVG attachment (can fake a login page) | 30 |
| | Archive (contents are not opened) | 15 |
| **History of actions** | The sender's domain was flagged as phishing in at least half of earlier scans | +15 |
| | Flagged in some earlier scans | +5 |
| | Never seen, or never flagged | 0, but still listed |

How the score is built:

- **One indicator per rule.** Ten look-alike links count once ("and 9 more" is added to the text), so repeats cannot inflate the score.
- **The wording cap.** Wording alone can add at most **20 points**, which is below the "suspicious" threshold of 25: pressure words alone should not condemn an email.
  The cap is spent on the heaviest phrases first. A phrase that no longer fits is still shown, with its points
  reduced (possibly to 0) and the label **"(wording limit reached)"**, so the reader sees it was found. The "asks for credentials and has an untrusted link" bonus is outside the cap.
- **Thresholds:** 0 to 24 is `clean`, 25 to 59 is `suspicious`, 60 and above is `phishing`. The score stops at 100.
  Severity per indicator is `high` for 30 points or more, `medium` for 10 or more, otherwise `low`.
- **Fewer false positives:** domains in the trusted list are not flagged, forwarded redirects through them (Google, Microsoft Safe Links)
  are unwrapped, and the recipient's own organisation counts as trusted for that scan, so a link to your own company is fine.
- **Only the verdict `phishing` counts as "flagged"** in a sender's history.

### Try it: a real run

`samples/phishing.eml`:

```text
From: "PayPal Support" <Security@paypa1-alerts.xyz>
To: Jane Doe <jane.doe@upwind.io>
Reply-To: collect@mailbox.top
Subject: Urgent: verify your account
Date: Mon, 07 Dec 2026 09:15:00 +0200
Content-Type: text/plain; charset=utf-8

Dear customer,

Your account will be suspended. Verify your password immediately:
http://185.12.34.56/login?email=jane.doe@upwind.io

PayPal Support
```

```bash
python detector.py samples/phishing.eml
```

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

Things to notice: the wording phrases add 12 + 8 = 20 points and the rest are shown at 0 ("wording limit reached");
the link is shown **without its query string** (`?email=jane.doe@upwind.io`), because queries often carry the victim's address (see [section 4](#4-security-and-privacy));
and the last line says plainly that history was **not checked** because the command line has no database.

The four samples, run the same way:

| Sample | Score | Verdict | Why |
|---|---|---|---|
| [`samples/phishing.eml`](samples/phishing.eml) | 100 | phishing | Look-alike sender, IP link, spoofed display name, reply-to elsewhere, wording |
| [`samples/attachment.eml`](samples/attachment.eml) | 70 | phishing | A file named `invoice.pdf` whose content is a Windows executable |
| [`samples/suspicious.eml`](samples/suspicious.eml) | 46 | suspicious | Shortened link, reply-to elsewhere, urgency wording |
| [`samples/clean.eml`](samples/clean.eml) | 0 | clean | Nothing found |

### The command line

```bash
python detector.py email.eml            # readable summary, as above
python detector.py email.eml --json     # the full result: scan, indicators (the same shape the database stores)
python detector.py email.eml -c rules.json   # use another rules file
```

No server or database is needed. The exit code is 0 after a scan and 2 if the file or rules cannot be read.
`RECIPIENT_HMAC_KEY` is used for the recipient hash if set; otherwise a clearly named dev-only key (CLI scans are never saved).
The same command works on an AWS instance through Session Manager, against the deployed code and rules ([`terraform/README.md`](terraform/README.md)).

### The web UI and API

Open the site, log in, choose an `.eml` or `.txt` file and press **Analyze**. The page shows the verdict, the risk score,
the indicator table, and `Served by: <instance id>` (reload and scan again to see the load balancer use both instances).

| Route | Purpose |
|---|---|
| `GET /` | The upload page |
| `POST /analyze` | Multipart field `file`: a UTF-8 email, up to 5 MB. Returns the scan and its indicators as JSON |
| `GET /health` | `200` without touching the database. The load balancer's health check, and the only route without a login |

---

## 4. Security and privacy

| Area | What was done |
|---|---|
| **Login** | HTTP Basic, one user `admin`. The password is 24 random characters generated by Terraform and kept in SSM Parameter Store as a `SecureString`. Every path needs it except `/health`, including unknown paths, because the check is a middleware in front of everything. Compared with `secrets.compare_digest`. A failed login logs only the words `login failed`. |
| **HTTPS** | CloudFront serves HTTPS with AWS's certificate and redirects HTTP to HTTPS, so the password and the email never travel in clear text over the internet. |
| **No caching of private data** | Every response has `Cache-Control: no-store`. CloudFront's cache policy is custom because CloudFront drops the `Authorization` header otherwise. |
| **Only CloudFront reaches the ALB** | Two layers: the ALB security group allows only CloudFront's managed prefix list, **and** the listener answers `403` unless the request carries a secret `X-Origin-Verify` header that only the distribution adds. |
| **Instances** | In public subnets (no NAT Gateway, to save money) but the security group allows port 8000 from the ALB only. **No SSH**: a shell is opened with Session Manager. **IMDSv2 required**, encrypted root volume, the service runs as a non-root user. |
| **Database and cache** | Private subnets with no route to the internet. `db-sg` accepts 5432 from the app's security group only, `cache-sg` accepts 6379 from it only. RDS storage is encrypted and its password is generated and stored by RDS in Secrets Manager: nobody types or sees it. The cache uses TLS and encryption at rest. |
| **Least-privilege IAM** | The instance role can: read **one** secret, read **two** SSM parameters (an explicit *Deny* covers every other parameter, because the managed SSM policy would otherwise allow all), read **one** S3 bucket, write to **one** log group, publish metrics only to the `CWAgent` namespace. No access keys exist anywhere. See [`terraform/app/iam.tf`](terraform/app/iam.tf). |
| **Secrets** | Never in Git, Terraform code, user data or files on an instance. The app fetches them at startup with the instance role, keeps them in memory, and refuses to start if one is missing: it never runs without a login. `.env` and `*.tfstate` are gitignored; [`.env.example`](.env.example) holds placeholders only. |
| **Terraform user** | A dedicated IAM user or role, never the root account. |

### What is stored about an email

| Data | Stored? | How |
|---|---|---|
| The raw email (headers and body), or any hash of it | **No** | Processed in memory and discarded. The upload is kept in memory, never written to a temp file. |
| Attachment contents | **No** | Only the finding ("Executable attachment: invoice.exe") |
| Recipient address | **No** | Only the recipient's **domain**, plus `HMAC-SHA256(address, secret key)`. A plain hash of an address could be guessed; the keyed one cannot. It lets the database count distinct recipients per sender without keeping who they are. |
| Sender address, subject | Yes | Plain text. Needed for look-alike and reputation checks; mostly attacker data. |
| The `Date` header | Yes | As `claimed_sent_at`, treated as untrusted. The trusted time is `created_at`, set by the server. |

- Recipient addresses are also **redacted** from indicator text and the subject, and links are shown without their query string or fragment, so a phishing link containing `?email=jane@...` does not leak the recipient into the database.
- **Logs contain scan ids only**, never addresses, subjects or content. Error handlers log the error type, not its message, because messages can quote data.
- The web app deliberately has **no page that lists past scans**, because that table holds sender addresses and subjects. An administrator reads it with `psql` through Session Manager.

Settings, local versus AWS:

| Setting | Local (Docker Compose) | AWS |
|---|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME` | `.env` | Environment variables set by Terraform (not secret) |
| DB user and password | `.env` | Secrets Manager secret that RDS manages, named in `DB_SECRET_ARN` |
| HMAC key for recipient hashes | `.env` (`RECIPIENT_HMAC_KEY`) | SSM parameter named in `RECIPIENT_HMAC_KEY_PARAM` |
| Login password | `.env` (`APP_PASSWORD`) | SSM parameter named in `APP_PASSWORD_PARAM` |
| `CACHE_URL` | `redis://valkey:6379`, or empty for no cache | `rediss://<endpoint>:6379` (TLS) |

### Who can talk to whom

```mermaid
flowchart LR
    cf["CloudFront"] -- "TCP 80, prefix list only" --> alb["alb-sg<br/>load balancer"]
    alb -- "TCP 8000" --> app["app-sg<br/>EC2 instances"]
    app -- "TCP 5432" --> db["db-sg<br/>RDS"]
    app -- "TCP 6379" --> cache["cache-sg<br/>ElastiCache"]
    app -- "TCP 443 out" --> aws["AWS APIs, S3, packages"]
```

---

## 5. Availability and reliability

- **Two identical instances in two Availability Zones** behind the ALB, kept at exactly two by an Auto Scaling Group
  (`min = max = desired = 2`). Either one can serve everything.
- **The Auto Scaling Group uses the load balancer's health check** (`health_check_type = ELB`), so an instance that fails `/health` is replaced,
  not only one that is dead. Health check: `GET /health` every 15 s, two failures to mark unhealthy, two successes to mark healthy.
- **Rolling code updates:** a code change gives a new zip name in S3, a new launch template, and an *instance refresh* that replaces the instances **one at a time** with no downtime.
  It is slow on purpose (about 15 minutes for two instances): each new instance gets a 360 s warm-up, longer than the 300 s
  health-check grace period, so a new instance that cannot start is noticed **before** the refresh touches the last good one.
- **Cache is optional.** If Valkey is down or slower than 0.5 s, the app logs a warning (error type only) and reads RDS.

```mermaid
flowchart LR
    stop["App stops on one instance<br/>(for example systemctl stop)"] --> chk["ALB health check fails twice<br/>about 30 s"]
    chk --> out["Instance marked unhealthy<br/>traffic goes to the other one"]
    out --> alarm["Alarm: unhealthy-hosts"]
    out --> asg["Auto Scaling Group terminates it<br/>and launches a replacement"]
    asg --> boot["New instance installs Python and the app<br/>2 to 4 minutes"]
    boot --> ok["Healthy again<br/>alarm clears"]
```

| What fails | What happens |
|---|---|
| The app process crashes | systemd restarts it after 5 s (`Restart=always`) |
| An instance fails `/health` | The ALB stops sending it traffic after about 30 s, the alarm fires, the Auto Scaling Group replaces it |
| An instance or an AZ is lost | The other instance keeps serving. A replacement is launched |
| The cache is down | A warning in the log, every scan reads RDS (each failing call costs at most 0.5 s) |
| The database is down | `/analyze` answers `503 The database is unavailable`. `/health` still answers 200, so healthy instances are **not** replaced over and over |
| RDS rotates its password (every 7 days) | The app reads it only at startup: restart the service. The runbook shows how to check the next rotation date |
| Idle connections | The app's keep-alive (65 s) is longer than the ALB's idle timeout (60 s), which avoids sporadic 502s |

**Trade-offs I made on purpose (budget):** RDS is single-AZ and the cache is a single node with no failover.
In production both would be Multi-AZ. See [Key decisions](#11-key-decisions-and-trade-offs).

---

## 6. Monitoring

The Terraform in [`terraform/app/monitoring.tf`](terraform/app/monitoring.tf) creates one CloudWatch dashboard (named `phishing-detector`), three alarms and the log group.
Open the dashboard with `terraform -chdir=terraform/app output -raw dashboard_url`.

Each question from section 1.1 of the assignment, and where the answer is:

| Question | Dashboard panel | Alarm | Source |
|---|---|---|---|
| **Are the EC2 instances healthy?** | "Healthy and unhealthy instances (ALB view)" and "EC2 status checks failed" | `phishing-detector-unhealthy-hosts`: any unhealthy host for a minute | ALB `HealthyHostCount`, `UnHealthyHostCount`; EC2 `StatusCheckFailed` |
| **How much CPU and memory do they use?** | "CPU per instance", "Memory used per instance", "Root disk used per instance" | `phishing-detector-high-cpu`: busiest instance above 80% for 5 minutes | EC2 `CPUUtilization` (1-minute detail on); memory and disk from the CloudWatch agent, because EC2 does not report them |
| **How many requests reach the load balancer?** | "Requests reaching the load balancer", and "CloudFront" next to it | | ALB `RequestCount`; CloudFront `Requests` (published in `us-east-1`) |
| **Are requests succeeding or failing?** | "Succeeding or failing" (2xx, 4xx, 5xx from the app, plus errors the ALB itself made) and "Response time" (average and p95) | `phishing-detector-target-5xx`: more than 5 server errors in a minute | ALB `HTTPCode_Target_*`, `HTTPCode_ELB_5XX_Count`, `TargetResponseTime` |
| **Where can I read the application logs?** | "App log, newest first" at the bottom of the dashboard (health checks hidden) | | CloudWatch Logs group `/phishing-detector/app`, one stream per instance, kept 7 days |

Also on the dashboard: RDS CPU and connections, and four ElastiCache panels (hits and misses, CPU, memory, connections), plus the CloudFront error rates.

- **Read the logs from a terminal:** `aws logs tail /phishing-detector/app --follow`. On the instance the file is `/var/log/phishing-detector/app.log`.
- **Tip:** a browser's first request has no login header, so the app answers `401`. Part of the "4xx" line is simply that login challenge.
- **Alarm emails** are optional: set `alarm_email` in `terraform/app/terraform.tfvars` and confirm the email AWS sends. Without it the alarms only change state.
- **The alarm for a stopped app** needs `sudo systemctl stop phishing-detector` on one instance. Terminating an instance lowers `HealthyHostCount` but usually does not show as *unhealthy*.
  The runbook has both exercises: [`terraform/README.md`](terraform/README.md#showing-failure-and-recovery).

---

## 7. Bonuses

### ElastiCache

| | |
|---|---|
| **Engine and size** | Valkey 8.1 (the open-source Redis that AWS recommends), one `cache.t4g.micro`, TLS and encryption at rest, no replica |
| **What is cached** | Each **sender domain's reputation row** (`times_seen`, `times_flagged`, dates), key `rep:<domain>`. The app reads it on every scan. |
| **How** | Cache-aside on read (cache, then RDS, then fill the cache). Write-through after a save, so the next scan of that sender is a hit on **either** instance. |
| **TTL** | 10 minutes. Two simultaneous scans of one sender can leave a counter off by one for at most that long. The same race exists without the cache. |
| **Fallback** | Never fatal. No `CACHE_URL`, a timeout (0.5 s) or an unreadable value is a cache miss and the app uses RDS. |
| **Where it lives** | The foundation stack, because it takes 10 to 15 minutes to create. [`terraform/foundation/cache.tf`](terraform/foundation/cache.tf) |

Rejected: caching whole results by an email hash (breaks the "no hash of the email" rule), and caching at CloudFront (every result is unique per email).
The same sender domains repeat, and one cache is shared by both instances, so caching inside the app is the one that helps.

### Performance considerations

- Detection is pure in-memory Python with no network calls, so a scan takes a few milliseconds. `duration_ms` and `served_by` are stored with every scan.
- Uploads are capped at 5 MB and refused while they arrive, before they are buffered. A large urlencoded form is refused up front, because parsing it would stall the server.
- `/health` is `async` and answers directly even when every worker thread is busy with scans.
- Indicators are saved with `COPY`, and one connection is used per operation with a 5 s connect timeout.
- The load balancer idle timeout and the app keep-alive are matched (60 s and 65 s), and failed health checks are detected within about 30 s.
- Dashboard panels for response time (average and p95), RDS CPU and connections, and cache hits and misses show whether the cache helps.

### Gmail add-on: not built

It would be a small Apps Script add-on that sends the open message to the same `POST /analyze` (the table already has a `gmail` source value).
It needs HTTPS, which CloudFront now provides, and a way to authenticate from Google's servers, for example a shared-secret header added next to the login.
No new backend would be needed.

---

## 8. Run it locally

You need Docker. One command starts the app, Postgres and Valkey.

```bash
cp .env.example .env              # dev-only credentials; .env is gitignored
docker compose up --build
```

Open <http://localhost:8000>. The browser asks for a login: user `admin`, password `APP_PASSWORD` from `.env`.
The app creates its tables on startup. If your `.env` predates the login, add `APP_PASSWORD` from `.env.example`: the app refuses to start without it.

Scan a file with curl (use the `APP_PASSWORD` from your `.env`):

```bash
curl -u admin:<APP_PASSWORD> -F file=@samples/phishing.eml http://localhost:8000/analyze
```

Run the command-line tool inside the image (no database needed). The samples are not in the image, so mount them:

```bash
docker compose run --rm --no-deps -v "$PWD/samples:/samples:ro" app python detector.py /samples/phishing.eml
```

Or, with Python 3.9 or newer and no Docker at all: `python detector.py samples/phishing.eml` (the CLI uses only the standard library).

Run the tests inside the image. The database and cache tests run only when Postgres and Valkey are up, so this is **not** run with `--no-deps`
(the database tests create and drop their own database). With both up, all 117 tests run and pass:

```bash
docker compose run --rm -v "$PWD/tests:/app/tests:ro" -v "$PWD/samples:/app/samples:ro" app python -m unittest discover -s tests
```

Open psql:

```bash
docker compose exec db psql -U phishing -d phishing
```

Stop with `docker compose down` (keeps the database volume) or `docker compose down -v` (also deletes the volume and all data).
Set `CACHE_URL=` (empty) in `.env` to run without the cache.

---

## 9. Deploy it on AWS

Full runbook with every check: [`terraform/README.md`](terraform/README.md). The short version, from the repository root:

**Prerequisites:** Terraform 1.10 or newer, AWS CLI v2, a dedicated IAM user or role for Terraform (never root) signed in with `aws configure`,
and the CLI's default region set to the deployment region (`eu-north-1`). A free-plan AWS project can use EC2, RDS and the rest only in the
region chosen when the project was created, so the region is a variable whose default is `eu-north-1`.

```bash
aws sts get-caller-identity           # the ARN must not end in :root
aws configure set region eu-north-1
```

### Deploy

1. **Foundation**, once, about 15 minutes (RDS and the cache are created in parallel). It can be created before the demo, as the assignment allows.

```bash
terraform -chdir=terraform/foundation init
terraform -chdir=terraform/foundation apply
```

2. **App**, about 15 to 20 minutes (CloudFront adds 5 to 15 minutes to apply and to destroy). Nothing to configure.

```bash
terraform -chdir=terraform/app init
terraform -chdir=terraform/app apply
```

If you stopped RDS earlier, start it and wait for it first:

```bash
aws rds start-db-instance --db-instance-identifier phishing-detector-db
aws rds wait db-instance-available --db-instance-identifier phishing-detector-db
```

3. **Open the site.** For 2 to 4 minutes after `apply` the instances install Python and the app, and the URL may answer 502 or 503.

```bash
curl "$(terraform -chdir=terraform/app output -raw site_url)/health"      # {"status":"ok"} means it is up
terraform -chdir=terraform/app output -raw site_url                        # open this in a browser
terraform -chdir=terraform/foundation output -raw app_password             # the password; the user name is admin
terraform -chdir=terraform/app output -raw dashboard_url                   # the CloudWatch dashboard
```

**Deploying a code change** is the same `terraform -chdir=terraform/app apply`: the Auto Scaling Group replaces the instances one at a time.
Do it only while both instances are healthy. A file added to the app must also be added to `app_files` in [`terraform/app/storage.tf`](terraform/app/storage.tf).

### Look inside

- **Shell on an instance, without SSH:** EC2 console, Connect, Session Manager. Or `aws ssm start-session --target <instance-id>`.
- **Run the CLI on the deployed code:** `/opt/phishing-detector/venv/bin/python /opt/phishing-detector/detector.py /tmp/test.eml`
- **Boot problems:** `sudo cat /var/log/cloud-init-output.log` on the instance.

### Destroy and check

**App first, then foundation.** The app stack reads the foundation's state and uses its network.

```bash
terraform -chdir=terraform/app destroy
terraform -chdir=terraform/foundation destroy
```

Destroying the foundation deletes the database and every scan, with no final snapshot. Then verify that nothing is left. Each of these must print nothing or an empty list
(the runbook has the complete set, including snapshots, secrets, parameters, S3, log groups and VPCs):

```bash
terraform -chdir=terraform/app state list
terraform -chdir=terraform/foundation state list
aws ec2 describe-instances --filters Name=tag:Project,Values=phishing-detector Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId'
aws elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName'
aws rds describe-db-instances --query 'DBInstances[].DBInstanceIdentifier'
aws elasticache describe-replication-groups --query 'ReplicationGroups[].ReplicationGroupId'
```

---

## 10. Cost and Terraform layout

### Cost

The account is on the AWS free plan with a $100 credit and no credit card. Rough prices (taken from the design notes, based on `us-east-1` prices, which `eu-north-1` is close to):

| Resource | About per day |
|---|---|
| Application Load Balancer | $0.55 + usage |
| 2 × `t4g.micro` | $0.40 |
| RDS `db.t4g.micro` | $0.40 |
| ElastiCache `cache.t4g.micro` (cannot be stopped) | $0.35 |
| Public IPv4 addresses (2 for the ALB, 2 for the instances) | $0.50 |
| S3 (one small zip), CloudFront (always-free allowance) | about $0 |
| **Everything running** | **about $2.35** |

Even ten days of everything running would be about $24. The discipline: destroy the app stack after every session, stop RDS when it is not in use
(AWS starts it again by itself after 7 days), set a Budgets alert at $20 and $50, and destroy the foundation when the project is over.
No NAT Gateway (about $1 a day) is used, and that is the main reason the instances sit in public subnets.

### Two Terraform stacks

```mermaid
flowchart LR
    subgraph F["terraform/foundation: created in advance, kept between sessions"]
        net["VPC, subnets, route tables"]
        rds["RDS PostgreSQL"]
        ec["ElastiCache Valkey"]
        sec["HMAC key and login password<br/>in SSM"]
    end
    subgraph A["terraform/app: created for each session, destroyed after"]
        cfd["CloudFront"]
        lb["ALB, target group"]
        grp["Launch template, Auto Scaling Group"]
        iam["IAM role, S3 bucket"]
        mon["CloudWatch logs, dashboard, alarms"]
    end
    F -- "outputs, read with terraform_remote_state" --> A
```

| Why two stacks | |
|---|---|
| Slow and stateful things live in the foundation | RDS and the cache take 10 to 15 minutes to create. The assignment allows RDS to exist before the demo. The live `apply` stays short. |
| Secrets survive app rebuilds | The HMAC key and login password are generated once. A new HMAC key would make old recipient hashes impossible to compare. |
| Cheap to tear down | The app stack (the expensive load balancer and instances) is destroyed after each session. |
| Safe order | The app reads the foundation's outputs, so it is created last and destroyed first. |

State is a local file per stack (gitignored): there is no S3 backend, which avoids creating a bucket before Terraform can start.
The foundation's state contains the generated keys, so treat it as a secret and never delete it while resources exist.
`region` and `project_name` are set in the foundation only; the app stack reads them from its outputs so the two cannot disagree.

---

## 11. Key decisions and trade-offs

| Decision | Alternatives | Why |
|---|---|---|
| Instances in public subnets, locked by security group, no NAT | Private subnets with a NAT Gateway, or VPC endpoints | NAT is about $1 a day and a single-AZ dependency. Being in a public subnet only *allows* a route out. Inbound is decided by the security group (ALB only). In production: private subnets. |
| CloudFront in front of the ALB | A bought domain plus an ACM certificate, or plain HTTP with an IP allow-list | Free HTTPS without a domain, reachable from anywhere (an interviewer, a Gmail add-on) but protected by a login. |
| HTTP Basic login, one user | Login page with a session cookie, Cognito, WAF IP allow-list | Least code for one user. Cognito needs a domain. An IP allow-list would block Google's servers. |
| Code from S3 plus systemd, no Docker on AWS | Containers on ECS, or a baked AMI | One `terraform apply` deploys everything. Docker stays for local work. The same pinned `requirements.txt` is used in both. |
| An Auto Scaling Group fixed at 2 | Two standalone instances | Self-healing through the load balancer's health check, and rolling updates for free. |
| `/health` does not use the database | A deep health check | A database blip must not make the group replace healthy instances in a loop. |
| Valkey caches sender reputation only | Caching results by email hash, caching at CloudFront | The only data that repeats across emails. Keeps "no hash of the email" true. |
| Two stacks (foundation and app) | One stack | Slow things in advance, short live deploy, secrets survive (see above). |
| RDS single-AZ, cache single node | Multi-AZ and replicas | Doubles the cost. A conscious budget trade-off. |
| RDS-managed DB secret, Terraform-generated app secrets in SSM | Passwords in variables or files | Nobody types or sees the DB password. Nothing secret in Git. |
| Local Terraform state | S3 backend with locking | No bootstrap problem for a one-person demo. The state is gitignored. |
| The detector is a pure function | A separate detection service | No port, no network, easy to test, the same code for the CLI and the web app. |
| Rules in a JSON file | Rules in code or in the database | Tunable without touching code, reviewable in one place. |
| Two Python files and one HTML page | Several modules, a frontend framework | Easy to explain end to end. Sections inside the files keep concerns apart. |
| No page that lists past scans | A history page | The table holds sender addresses and subjects. An administrator reads it through `psql`. |

---

## 12. Known limits

Stated plainly, so they are not a surprise in the interview:

- **Not production-grade by design:** single-AZ RDS, a single cache node, public IPs on the instances, no WAF.
- **CloudFront to the ALB is plain HTTP.** It crosses AWS's network, not the open internet, but it is not encrypted, because a certificate on the ALB needs a domain.
  The login and the upload are encrypted between the browser and CloudFront.
- **One shared login**, no logout (the browser keeps it until closed) and no rate limit. A random 24-character password is not guessable in practice.
- **The app connects to RDS as the master user** and does not verify the RDS certificate. A least-privilege database user and `sslmode=verify-full` would be next.
- **The app does not follow RDS password rotation:** restart it after a rotation (documented above and in the runbook).
- **Terraform state holds the generated secrets** and lives on one laptop.
- **The detector is rule-based:** it does not open attachments or follow links, so a brand-new phishing site on a clean-looking domain is judged by its wording and sender only.
- **No retention policy for old scans** yet.
- **Checked by validation and review, not by a live run in this write-up:** the boot script on a fresh Amazon Linux 2023 instance and anything that needs AWS
  (quotas, dashboard data). Rehearse a full deploy and destroy a few days before a demo: a new AWS account can have limits that only show up on the first `apply`.

---

## 13. Screenshots

> **TODO:** the screenshots have not been taken yet. Add the files below to [`docs/screenshots/`](docs/screenshots/README.md)
> and replace this table with the images.

| Planned file | What it should show |
|---|---|
| `docs/screenshots/site-result.png` | The site after scanning `samples/phishing.eml`: verdict, risk score, indicators, `Served by` |
| `docs/screenshots/dashboard.png` | The CloudWatch dashboard: health, CPU, memory, requests, errors |
| `docs/screenshots/alarms.png` | The three alarms, ideally one in the `In alarm` state during the stopped-app exercise |
| `docs/screenshots/logs.png` | CloudWatch Logs for `/phishing-detector/app` (scan ids only) |
| `docs/screenshots/terraform-apply.png` | The end of `terraform apply` with its outputs (**blur the site URL**; never show the password) |
