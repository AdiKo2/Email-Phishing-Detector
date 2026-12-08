"""The detector output must match the three tables in docs/data-model.md."""
import io
import json
import re
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import detector  # noqa: E402
from detector import analyze, never_seen  # noqa: E402

SCAN_COLUMNS = [
    "id", "created_at", "sender_address", "sender_domain", "reply_to", "subject",
    "claimed_sent_at", "recipient_domain", "recipient_hash", "verdict", "risk_score",
    "source", "served_by", "duration_ms",
]
INDICATOR_COLUMNS = ["id", "scan_id", "type", "severity", "points", "detail"]
REPUTATION_COLUMNS = ["sender_domain", "times_seen", "times_flagged", "first_seen", "last_seen"]
SAMPLE = (ROOT / "samples" / "phishing.eml").read_text(encoding="utf-8")


def scan(text, **options):
    return asdict(analyze(text, b"test-key", **options))


class OutputShapeTest(unittest.TestCase):
    def test_top_level_and_column_names(self):
        result = scan(SAMPLE, history=never_seen("paypa1-alerts.xyz"))
        self.assertEqual(list(result), ["scan", "indicators", "sender_reputation"])
        self.assertEqual(list(result["scan"]), SCAN_COLUMNS)
        self.assertEqual(list(result["sender_reputation"]), REPUTATION_COLUMNS)
        self.assertTrue(result["indicators"])
        for row in result["indicators"]:
            self.assertEqual(list(row), INDICATOR_COLUMNS)

    def test_allowed_values_and_types(self):
        result = scan(SAMPLE)
        row = result["scan"]
        self.assertIn(row["verdict"], {"phishing", "suspicious", "clean"})
        self.assertTrue(0 <= row["risk_score"] <= 100)
        self.assertEqual(row["source"], "upload")
        self.assertRegex(row["recipient_hash"], r"^[0-9a-f]{64}$")
        for value in (row["created_at"], row["claimed_sent_at"]):
            self.assertIsNotNone(datetime.fromisoformat(value).tzinfo)
        for indicator in result["indicators"]:
            self.assertIn(indicator["type"],
                          {"link", "sender", "wording", "attachment", "history", "header"})
            self.assertIn(indicator["severity"], {"low", "medium", "high"})
            self.assertEqual(indicator["scan_id"], row["id"])

    def test_parsed_headers(self):
        row = scan(SAMPLE)["scan"]
        self.assertEqual(row["sender_address"], "security@paypa1-alerts.xyz")
        self.assertEqual(row["sender_domain"], "paypa1-alerts.xyz")
        self.assertEqual(row["reply_to"], "collect@mailbox.top")
        self.assertEqual(row["recipient_domain"], "upwind.io")
        self.assertEqual(row["claimed_sent_at"], "2026-12-07T09:15:00+02:00")

    def test_recipient_address_never_appears(self):
        text = (
            "From: Jane <Jane.Doe@upwind.io>\n"
            "To: jane.doe@upwind.io\n"
            "Cc: bob@upwind.io\n"
            "Reply-To: jane.doe@upwind.io\n"
            "Subject: Invoice for JANE.DOE@upwind.io and bob@upwind.io\n"
            "\n"
            "http://10.0.0.1/?a=jane.doe%40upwind.io&b=bob@upwind.io\n"
        )
        output = json.dumps(scan(text)).lower()
        self.assertIsNone(re.search(r"(jane\.doe|bob)(@|%40)", output), output)
        self.assertEqual(scan(text)["scan"]["sender_domain"], "upwind.io")

    def test_text_without_headers(self):
        result = scan("just some words")
        self.assertIsNone(result["sender_reputation"])
        for column in ("sender_address", "sender_domain", "reply_to", "subject",
                       "claimed_sent_at", "recipient_domain", "recipient_hash"):
            self.assertIsNone(result["scan"][column], column)

    def test_unparseable_headers_do_not_crash(self):
        row = scan("From: nobody\nDate: yesterday\nSubject: =?bad?q?x?=\n\nhi")["scan"]
        self.assertIsNone(row["sender_address"])
        self.assertIsNone(row["claimed_sent_at"])

    def test_cli_prints_json(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = detector.main([str(ROOT / "samples" / "phishing.eml"), "--json"], b"test-key")
        self.assertEqual(code, 0)
        self.assertEqual(list(json.loads(out.getvalue())["scan"]), SCAN_COLUMNS)


if __name__ == "__main__":
    unittest.main()
