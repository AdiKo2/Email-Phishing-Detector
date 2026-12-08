import argparse
import json
import os
import sys
from dataclasses import asdict
from typing import Optional

from detector import DEV_ONLY_HMAC_KEY, analyze, load_rules, read_email_file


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

    try:
        result = analyze(
            read_email_file(args.file_path),
            os.getenv("RECIPIENT_HMAC_KEY") or DEV_ONLY_HMAC_KEY,
            rules=load_rules(args.config or os.getenv("DETECTOR_KEYWORDS_FILE")),
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(asdict(result), indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
