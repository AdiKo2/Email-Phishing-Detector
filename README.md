# Email-Phishing-Detector

## Run locally with Docker

One app container plus one Postgres container.

```sh
cp .env.example .env              # dev-only credentials; .env is gitignored
docker compose up --build
```

Open http://localhost:8000. The app creates its tables on startup.
Other endpoints: `GET /health`, `GET /scans` (last 20 scans).

Run the CLI inside the image (no database needed). Mount the samples, which are not in the image:

```sh
docker compose run --rm --no-deps -v "$PWD/samples:/samples:ro" app python cli.py /samples/phishing.eml
```

Open psql:

```sh
docker compose exec db psql -U phishing -d phishing
```

Stop with `docker compose down` (keeps the database volume) or `docker compose down -v` (also deletes the volume, wiping all data).
