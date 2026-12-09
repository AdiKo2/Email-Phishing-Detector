# Local development

How to run the detector, the web app and the tests on a laptop. The code itself is explained in the
[main README](../README.md); the AWS runbook is [`terraform/README.md`](../terraform/README.md).

## Run the app with Docker

One app container, one Postgres container and one Valkey container. Valkey caches each sender domain's reputation
for 10 minutes. The cache is optional: the app works (it reads the database every time) if `CACHE_URL` is unset or Valkey is down.

```bash
cp .env.example .env              # dev-only credentials; .env is gitignored
docker compose up --build
```

Open <http://localhost:8000>. The browser asks for a login: user `admin`, password `APP_PASSWORD` from `.env`.
The app creates its tables on startup. If your `.env` predates the login, add `APP_PASSWORD` from `.env.example`:
the app refuses to start without it. Set `CACHE_URL=` (empty) in `.env` to run without the cache.

| Route | Purpose |
|---|---|
| `GET /` | Upload page |
| `POST /analyze` | Multipart field `file`: a UTF-8 email, up to 5 MB. Returns the scan and its indicators as JSON |
| `GET /health` | `200` without touching the database (load balancer check). The only route open without a login |

Scan a file with curl (use the `APP_PASSWORD` from your `.env`):

```bash
curl -u admin:<APP_PASSWORD> -F file=@samples/phishing.eml http://localhost:8000/analyze
```

Open psql:

```bash
docker compose exec db psql -U phishing -d phishing
```

Stop with `docker compose down` (keeps the database volume) or `docker compose down -v` (also deletes the volume and all data).

## The command-line detector

No database or server is needed, and it uses only the Python standard library (Python 3.9 or newer):

```bash
python detector.py samples/phishing.eml            # readable summary
python detector.py samples/phishing.eml --json     # the full result, in the shape the database stores
python detector.py samples/phishing.eml -c rules.json   # use another rules file
```

Inside the Docker image (mount the samples, which are not in the image):

```bash
docker compose run --rm --no-deps -v "$PWD/samples:/samples:ro" app python detector.py /samples/phishing.eml
```

Exit code: 0 after a scan, 2 if the file or the rules cannot be read. `RECIPIENT_HMAC_KEY` is used for the recipient hash
if set, otherwise a clearly named dev-only key (CLI scans are never saved).

## Tests

Run them inside the image. The database and cache tests run only when Postgres and Valkey are reachable (the database
tests create and drop their own database). With both up, all 117 tests run:

```bash
docker compose run --rm -v "$PWD/tests:/app/tests:ro" -v "$PWD/samples:/app/samples:ro" app python -m unittest discover -s tests
```

Without them, those tests skip instead of failing. `--no-deps` alone does not show this if the services are already
running, because the container can still reach them; stop them first with `docker compose stop db valkey`.

## Settings: local versus AWS

The app reads its settings and secrets once at startup. There is no `.env` file on AWS.

| Setting | Local (Docker Compose) | AWS |
|---|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME` | `.env` | Environment variables set by Terraform (the RDS endpoint) |
| DB user and password | `.env` (`DB_USER`, `DB_PASSWORD`) | Secrets Manager secret that RDS manages, named in `DB_SECRET_ARN` |
| HMAC key for recipient hashes | `.env` (`RECIPIENT_HMAC_KEY`) | SSM `SecureString` named in `RECIPIENT_HMAC_KEY_PARAM` |
| Login password | `.env` (`APP_PASSWORD`) | SSM `SecureString` named in `APP_PASSWORD_PARAM` |
| `CACHE_URL` | `redis://valkey:6379`, or empty for no cache | `rediss://<endpoint>:6379` (TLS) |
| `AWS_DEFAULT_REGION` | not set | Region of the secret and the parameters (boto3 reads this name, not `AWS_REGION`) |

Notes for running the app outside this repo's Terraform:

- The app does not follow password rotation: restart it after RDS rotates the password, or disable rotation.
- If you start the app without the Dockerfile (for example with systemd), keep `--timeout-keep-alive 65`: it must exceed the load balancer's idle timeout.
- `served_by` is the EC2 instance ID. If the app runs in a container on EC2, set the instance's metadata hop limit to 2, or it falls back to the container's hostname.
