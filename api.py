from pathlib import Path
import os
import tempfile
import threading
import webbrowser

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
import uvicorn

from detector import DEFAULT_DETECTOR_DATA, ScanResult, analyze_file, load_json_file

app = FastAPI(title="Email Phishing Detector")
STATIC_DIR = Path(__file__).resolve().parent / "static"

detector_data = load_json_file(
    path_arg=None,
    env_var="DETECTOR_KEYWORDS_FILE",
    filename="detector_keywords.json",
    default=DEFAULT_DETECTOR_DATA,
    label="detector keywords",
)


@app.get("/", response_class=HTMLResponse)
def serve_ui() -> HTMLResponse:
    index_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=index_path.read_text(encoding="utf-8"))


@app.post("/analyze", response_model=ScanResult)
async def analyze_upload(file: UploadFile) -> ScanResult:
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid file encoding. Please upload a UTF-8 text file.",
        ) from exc

    # analyze_file() reads from a path, so save the upload to a temporary file first.
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
        tmp.write(raw_bytes)
    try:
        result = analyze_file(
            tmp.name,
            detector_data.get("domains", {}),
            detector_data.get("keywords", {}),
        )
    finally:
        os.unlink(tmp.name)

    if result is None:
        raise HTTPException(status_code=500, detail="Could not analyze the file.")
    result.email.file = file.filename or "upload.txt"
    return result


def launch_ui(host: str = "127.0.0.1", port: int = 8000) -> None:
    url = f"http://{host}:{port}"
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    launch_ui()
