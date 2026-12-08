from contextlib import asynccontextmanager
import logging
from pathlib import Path
import threading
import webbrowser

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse
import uvicorn

import config
import db
from detector import DEFAULT_DETECTOR_DATA, ScanResult, analyze_text, load_json_file

# Log scan ids only: never email addresses, subjects or content.
logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.hmac_key = config.get_hmac_key()  # fail startup loudly if unavailable
    db.init_schema()
    yield


app = FastAPI(title="Email Phishing Detector", lifespan=lifespan)
STATIC_DIR = Path(__file__).resolve().parent / "static"

detector_data = load_json_file(
    path_arg=None,
    env_path=config.get_keywords_file(),
    filename="detector_keywords.json",
    default=DEFAULT_DETECTOR_DATA,
    label="detector keywords",
)


@app.get("/", response_class=HTMLResponse)
def serve_ui() -> HTMLResponse:
    index_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=index_path.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict:
    # Deliberately does not touch the DB (ALB health check).
    return {"status": "ok"}


@app.get("/scans")
def recent_scans() -> list[dict]:
    return db.list_recent_scans(20)


@app.post("/analyze", response_model=ScanResult)
async def analyze_upload(file: UploadFile, request: Request) -> ScanResult:
    hmac_key = request.app.state.hmac_key
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid file encoding. Please upload a UTF-8 text file.",
        ) from exc

    # Analyzed in memory: the raw email must not be written to disk.
    # Cheap pre-parse of the sender domain so reputation can be read before analysis.
    sender_domain = analyze_text(content, {}, {}, hmac_key).scan.sender_domain
    reputation = db.get_sender_reputation(sender_domain)
    result = analyze_text(
        content,
        detector_data.get("domains", {}),
        detector_data.get("keywords", {}),
        hmac_key,
        reputation=reputation,
        history_checked=True,
    )
    saved = db.save_scan(result)
    logger.info("scan saved id=%s", saved.scan.id)
    return saved


def launch_ui(host: str = "127.0.0.1", port: int = 8000) -> None:
    url = f"http://{host}:{port}"
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    launch_ui()
