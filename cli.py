import argparse
import json
import sys
from dataclasses import asdict
from typing import Optional

from detector import (
    DEFAULT_DETECTOR_DATA, EmailRow, IndicatorRow, LinkRow, ScanResult,
    analyze_file, load_json_file, print_table,
)


def print_result(result: ScanResult) -> None:
    print_table("emails", EmailRow, [result.email])
    print_table("links", LinkRow, result.links)
    print_table("indicators", IndicatorRow, result.indicators)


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
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output the result as JSON",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    detector_data = load_json_file(
        path_arg=args.config,
        env_var="DETECTOR_KEYWORDS_FILE",
        filename="detector_keywords.json",
        default=DEFAULT_DETECTOR_DATA,
        label="detector keywords",
    )

    try:
        result = analyze_file(
            args.file_path,
            detector_data.get("domains", {}),
            detector_data.get("keywords", {}),
        )
    except (UnicodeDecodeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if result is None:  # analyze_file already printed the error
        return 2

    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print_result(result)

    return 0


if __name__ == "__main__":
    sys.exit(main())
