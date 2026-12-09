# Email-Phishing-Detector

| File | What it is |
|---|---|
| `detector.py` | Detection logic. No network, database or AWS. |
| `app.py` | The web side: settings and secrets, database, HTTP routes. |
| `static/index.html` | Upload page, served by `app.py`. |

## Run locally with Docker

One app container, one Postgres container and one Valkey container. Valkey caches each
sender domain's reputation for 10 minutes; the cache is optional, and the app works
(just reads the database every time) if `CACHE_URL` is unset or Valkey is down.

```sh
cp .env.example .env              # dev-only credentials; .env is gitignored
docker compose up --build
```

Open http://localhost:8000. The browser asks for a login: user `admin`, password `APP_PASSWORD` from `.env`. The app creates its tables on startup. If your `.env` predates the login, add `APP_PASSWORD` from `.env.example`: the app refuses to start without it.

| Route | Purpose |
|---|---|
| `GET /` | Upload page |
| `POST /analyze` | Multipart field `file`: a UTF-8 email, up to 5 MB. The page shows the verdict, the indicators and `served_by` (the instance that answered) |
| `GET /health` | 200 without touching the database (load balancer check). The only route open without a login |

Scan a file with curl:

```sh
curl -u admin:dev-only-login-password -F file=@samples/phishing.eml http://localhost:8000/analyze
```

Run the CLI inside the image (no database needed). Mount the samples, which are not in the image:

```sh
docker compose run --rm --no-deps -v "$PWD/samples:/samples:ro" app python detector.py /samples/phishing.eml
```

Run the tests inside the image. The database and cache tests run only when Postgres and Valkey are up, so not with
`--no-deps` (the database tests create and drop their own database):

```sh
docker compose run --rm --no-deps -v "$PWD/tests:/app/tests:ro" -v "$PWD/samples:/app/samples:ro" app python -m unittest discover -s tests
```

Open psql:

```sh
docker compose exec db psql -U phishing -d phishing
```

Stop with `docker compose down` (keeps the database volume) or `docker compose down -v` (also deletes the volume, wiping all data).

## Running on AWS

The app fetches its own secrets at startup and refuses to start if it cannot.
Set these environment variables (there is no `.env` file on the instances):

| Variable | Value |
|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME` | The RDS endpoint |
| `DB_SECRET_ARN` | The Secrets Manager secret RDS manages (`username`, `password`) |
| `RECIPIENT_HMAC_KEY_PARAM` | Name of the SSM `SecureString` parameter |
| `AWS_DEFAULT_REGION` | Region of the secret and the parameter |

- The app does not follow password rotation: restart it after RDS rotates the password,
  or disable rotation for the demo.
- If you start the app without the Dockerfile (for example with systemd), keep
  `--timeout-keep-alive 65`: it must exceed the load balancer's idle timeout.
- `served_by` is the EC2 instance ID. If the app runs in a container, set the instance's
  metadata hop limit to 2, or it falls back to the container's hostname.
