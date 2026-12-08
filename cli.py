import argparse
import json
import os
import sys
from dataclasses import asdict
from typing import Optional

from detector import DEFAULT_DETECTOR_DATA, analyze_file, load_json_file

# Fixed key for local CLI scans when RECIPIENT_HMAC_KEY is not set. DEV ONLY: never used by the API.
DEV_ONLY_HMAC_KEY = b"dev-only-insecure-recipient-hmac-key"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan a text file for links and phishing keywords."
    )
    parser.add_argument("file_path", help="Path to the text file to scan")
    parser.add_argument(
        "-c", "--config",
        default=None,
        help="Optional path to detector_keywords.json",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    detector_data = load_json_file(
        path_arg=args.config,
        env_path=os.getenv("DETECTOR_KEYWORDS_FILE"),
        filename="detector_keywords.json",
        default=DEFAULT_DETECTOR_DATA,
        label="detector keywords",
    )

    try:
        result = analyze_file(
            args.file_path,
            detector_data.get("domains", {}),
            detector_data.get("keywords", {}),
            os.getenv("RECIPIENT_HMAC_KEY") or DEV_ONLY_HMAC_KEY,
        )
    except (UnicodeDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if result is None:  # analyze_file already printed the error
        return 2

    print(json.dumps(asdict(result), indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
