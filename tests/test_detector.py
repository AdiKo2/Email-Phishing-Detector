"""Detection behaviour of detector.py: one test per fixed bug."""
import base64
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import detector  # noqa: E402

KEY = b"test-key"
SAMPLE = (ROOT / "samples" / "phishing.eml").read_text(encoding="utf-8")


def scan(text, **options):
    return asdict(detector.analyze(text, KEY, **options))


def email_text(body, sender="Bob <bob@example.org>", extra="", subject="Hello"):
    return f"From: {sender}\nTo: jane@upwind.io\nSubject: {subject}\n{extra}\n{body}\n"


def details(result, kind=None):
    return [i["detail"] for i in result["indicators"] if kind in (None, i["type"])]


def found(result, kind, fragment):
    return any(fragment.lower() in d.lower() for d in details(result, kind))


class ScoringTest(unittest.TestCase):
    def test_sample_is_phishing(self):
        result = scan(SAMPLE)
        self.assertEqual(result["scan"]["verdict"], "phishing")
        for kind in ("link", "sender", "wording", "header", "history"):
            self.assertTrue(details(result, kind), kind)

    def test_ordinary_email_is_clean(self):
        result = scan(email_text("Lunch on Friday? Menu: https://example.org/menu"))
        self.assertEqual(result["scan"]["verdict"], "clean")
        self.assertEqual(result["scan"]["risk_score"], 0)

    def test_points_add_up_to_risk_score(self):
        for text in (SAMPLE, email_text("see http://10.0.0.1/x")):
            result = scan(text)
            total = sum(i["points"] for i in result["indicators"])
            self.assertEqual(result["scan"]["risk_score"], min(100, total))

    def test_wording_cap_goes_to_the_strongest_phrases_first(self):
        # Urgency comes first in the rules file but is worth less than credentials;
        # it must not use up the wording cap before the heavier phrase gets its points.
        result = scan(email_text("Urgent: act immediately. Enter your password."))
        points = {i["detail"].split(" (")[0]: i["points"]
                  for i in result["indicators"] if i["type"] == "wording"}
        rules = detector.load_rules()
        self.assertEqual(points['Credentials wording: "password"'],
                         rules["wording"]["credentials"]["points"])
        self.assertEqual(sum(points.values()), rules["wording_max_points"])

    def test_phrases_past_the_wording_cap_are_labelled(self):
        rules = detector.load_rules()
        full = {f'{c.capitalize()} wording': w["points"] for c, w in rules["wording"].items()}
        wording = [i for i in scan(SAMPLE)["indicators"]
                   if i["type"] == "wording" and " wording: " in i["detail"]]
        password = [i for i in wording if '"password"' in i["detail"]]
        self.assertEqual(len(password), 1)
        self.assertEqual(password[0]["points"], 0)
        for item in wording:
            capped = item["points"] < full[item["detail"].split(":")[0]]
            self.assertEqual(item["detail"].endswith("(wording limit reached)"), capped, item)

    def test_one_weak_signal_stays_clean(self):
        result = scan(email_text("docs at http://example.org/"))
        self.assertEqual(result["scan"]["verdict"], "clean")

    def test_rules_file_missing_keys_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.json"
            path.write_text('{"trusted_domains": []}')
            with self.assertRaises(ValueError):
                detector.load_rules(str(path))


class HistoryTest(unittest.TestCase):
    def test_not_checked_without_database(self):
        result = scan(SAMPLE)
        history = [i for i in result["indicators"] if i["type"] == "history"]
        self.assertEqual([(i["points"], i["detail"]) for i in history],
                         [(0, "not checked: no database")])
        self.assertIsNone(result["sender_reputation"])

    def test_flagged_domain_adds_points(self):
        past = detector.SenderReputationRow("example.org", 4, 3, "2026-01-01T00:00:00+00:00",
                                            "2026-02-01T00:00:00+00:00")
        result = scan(email_text("hi"), history=past)
        history = [i for i in result["indicators"] if i["type"] == "history"][0]
        self.assertEqual((history["severity"], history["points"]), ("high", 15))
        self.assertIn("3 of 4", history["detail"])

    def test_never_seen_domain(self):
        result = scan(email_text("hi"), history=detector.never_seen("example.org"))
        self.assertTrue(found(result, "history", "not seen before"))

    def test_sender_domain_of(self):
        self.assertEqual(detector.sender_domain_of(SAMPLE), "paypa1-alerts.xyz")
        self.assertIsNone(detector.sender_domain_of("no headers here"))


class SenderAndHeaderTest(unittest.TestCase):
    def test_lookalike_sender_domain(self):
        for domain in ("paypa1.com", "gooogle.com", "micros0ft-support.com", "paypal.xyz"):
            result = scan(email_text("hi", sender=f"x@{domain}"))
            self.assertTrue(found(result, "sender", "imitates"), domain)

    def test_similar_but_unrelated_domain_is_not_lookalike(self):
        for domain in ("mail.com", "email.com", "google.co.il", "mail.google.com"):
            result = scan(email_text("hi", sender=f"x@{domain}"))
            self.assertFalse(found(result, "sender", "imitates"), domain)

    def test_brand_in_display_name_from_free_mail(self):
        result = scan(email_text("hi", sender='"PayPal Security" <x1@gmail.com>'))
        self.assertTrue(found(result, "sender", "paypal"))

    def test_address_in_display_name(self):
        for sender in ('"support@paypal.com" <x@evil.example>',
                       "support@paypal.com <x@evil.example>"):
            result = scan(email_text("hi", sender=sender))
            self.assertEqual(result["scan"]["sender_address"], "x@evil.example", sender)
            self.assertTrue(found(result, "sender", "display name"), sender)

    def test_encoded_display_name(self):
        name = base64.b64encode("PayPal".encode()).decode()
        result = scan(email_text("hi", sender=f"=?utf-8?b?{name}?= <x@evil.example>"))
        self.assertTrue(found(result, "sender", "paypal"))

    def test_reply_to_other_domain(self):
        result = scan(email_text("hi", extra="Reply-To: x@other.example\n"))
        self.assertTrue(found(result, "header", "reply-to"))

    def test_failed_authentication(self):
        result = scan(email_text("hi", extra="Authentication-Results: mx; spf=fail; dmarc=fail\n"))
        self.assertTrue(found(result, "header", "authentication"))

    def test_future_date(self):
        result = scan(email_text("hi", extra="Date: Mon, 07 Dec 2099 09:15:00 +0200\n"))
        self.assertTrue(found(result, "header", "date"))

    def test_impossible_time_zone_is_dropped(self):
        result = scan(email_text("hi", extra="Date: Mon, 07 Dec 2026 09:15:00 +2300\n"))
        self.assertIsNone(result["scan"]["claimed_sent_at"])

    def test_overlong_sender_domain_is_dropped(self):
        result = scan(email_text("hi", sender="a@" + "b" * 5000 + ".com"))
        self.assertIsNone(result["scan"]["sender_domain"])


class LinkTest(unittest.TestCase):
    def link_result(self, url):
        return scan(email_text(f"go to {url} now"))

    def test_bracketed_and_broken_urls_do_not_crash(self):
        for url in ("http://[::1]/a", "http://[abc", "http://host:abc/", "http://"):
            self.link_result(url)
        self.assertTrue(found(self.link_result("http://[::1]/a"), "link", "IP"))

    def test_lookalike_of_recipients_own_domain(self):
        self.assertTrue(found(self.link_result("https://upwind-mail.com/login"), "link", "imitates"))
        self.assertEqual(self.link_result("https://upwind.io/x")["scan"]["risk_score"], 0)


    def test_trusted_domain_used_as_subdomain(self):
        result = self.link_result("https://login.microsoftonline.com.evil.example/x")
        self.assertTrue(found(result, "link", "in front of evil.example"))


    def test_repeated_links_are_reported_once(self):
        body = "\n".join(f"http://10.0.0.{n % 250}/p{n}" for n in range(2000))
        result = scan(email_text(body))
        self.assertLessEqual(len(details(result, "link")), 2)
        self.assertTrue(found(result, "link", "more"))

    def test_url_query_is_not_shown(self):
        result = self.link_result("http://10.0.0.1/login?u=amFuZUB1cHdpbmQuaW8#frag")
        self.assertNotIn("amFuZ", json.dumps(result))

    def test_html_text_and_target_differ(self):
        html = '<p>Sign in: <a href="http://evil.example/x">https://www.paypal.com</a></p>'
        result = scan(email_text(html, extra="Content-Type: text/html\n"))
        self.assertTrue(found(result, "link", "evil.example"))
        self.assertTrue(found(result, "link", "paypal.com"))

    def test_file_name_as_link_text_is_not_a_mismatch(self):
        html = '<a href="https://example.org/f">report.pdf</a>'
        result = scan(email_text(html, extra="Content-Type: text/html\n"))
        self.assertEqual(result["scan"]["risk_score"], 0)

    def test_data_link(self):
        html = '<a href="data:text/html;base64,PHA+aGk8L3A+">open</a>'
        result = scan(email_text(html, extra="Content-Type: text/html\n"))
        self.assertTrue(details(result, "link"))

    def test_malformed_html_does_not_crash(self):
        scan(email_text("<![if x <a href=", extra="Content-Type: text/html\n"))

    def test_links_in_headers_are_ignored(self):
        result = scan(email_text("hi", extra="List-Unsubscribe: <http://10.0.0.1/u>\n"))
        self.assertEqual(details(result, "link"), [])


class BodyTest(unittest.TestCase):
    def test_base64_body_is_decoded(self):
        body = base64.b64encode(b"Verify your password at http://10.0.0.1/").decode()
        result = scan(email_text(body, extra="Content-Transfer-Encoding: base64\n"))
        self.assertTrue(details(result, "wording"))
        self.assertTrue(details(result, "link"))

    def test_quoted_printable_body_is_decoded(self):
        body = "Verify your pass=\nword at http://10.0.0.1/"
        result = scan(email_text(body, extra="Content-Transfer-Encoding: quoted-printable\n"))
        self.assertTrue(found(result, "wording", "password"))

    def test_unknown_charset(self):
        result = scan(email_text("your password", extra="Content-Type: text/plain; charset=nope\n"))
        self.assertTrue(found(result, "wording", "password"))

    def test_phrase_across_line_break_and_html_tags(self):
        result = scan(email_text("please verify your\naccount"))
        self.assertTrue(found(result, "wording", "verify your account"))
        result = scan(email_text("pass<b></b>word", extra="Content-Type: text/html\n"))
        self.assertTrue(found(result, "wording", "password"))

    def test_text_that_only_looks_like_a_header(self):
        result = scan("Note: open http://10.0.0.1/ today")
        self.assertTrue(details(result, "link"))


    def test_control_characters_are_removed(self):
        text = email_text("hi\x00", subject="=?utf-8?q?a=00b=1B[31mc?=")
        text += "\ud800"
        output = json.dumps(scan(text), ensure_ascii=False)
        output.encode("utf-8")
        self.assertEqual(scan(text)["scan"]["subject"], "ab[31mc")


class FalsePositiveTest(unittest.TestCase):
    def test_real_brand_domains_are_not_imitations(self):
        for domain in ("amazon.de", "amazon.co.il", "cloud.com", "paypal-communication.com",
                       "outlook.cloud.microsoft", "outlook.office365.com"):
            result = scan(email_text(f"see https://{domain}/x", sender=f"x@{domain}"))
            self.assertEqual(result["scan"]["risk_score"], 0, (domain, details(result)))

    def test_file_names_as_link_text(self):
        html = "".join(f'<a href="https://example.org/f">{n}</a>'
                       for n in ("Node.js", "Q3-report.pptx", "logs.zip"))
        result = scan(email_text(html, extra="Content-Type: text/html\n"))
        self.assertEqual(result["scan"]["risk_score"], 0)

    def test_forwarder_dkim_failure_with_dmarc_pass(self):
        header = ("Authentication-Results: mx; dkim=pass header.d=example.org; "
                  "dkim=fail header.d=esp.example; spf=pass; dmarc=pass\n")
        self.assertEqual(details(scan(email_text("hi", extra=header)), "header"), [])


class AttachmentTest(unittest.TestCase):
    def attachment_result(self, filename, payload="aGk="):
        text = (
            "From: a@example.org\nContent-Type: multipart/mixed; boundary=x\n\n"
            "--x\nContent-Type: text/plain\n\nhi\n"
            "--x\nContent-Type: application/octet-stream\n"
            f'Content-Disposition: attachment; filename="{filename}"\n'
            "Content-Transfer-Encoding: base64\n\n" + payload + "\n--x--\n"
        )
        return scan(text)

    def test_double_extension(self):
        result = self.attachment_result("invoice.pdf.exe")
        self.assertTrue(found(result, "attachment", "invoice.pdf.exe"))
        self.assertEqual(result["scan"]["verdict"], "phishing")

    def test_disguised_by_content(self):
        result = self.attachment_result("invoice.pdf", "TVqQAAMA")      # starts with "MZ"
        self.assertTrue(found(result, "attachment", "disguised"))
        self.assertEqual(details(self.attachment_result("a.pdf", "JVBERi0x"), "attachment"), [])

    def test_other_risky_types(self):
        for name in ("a.js", "a.docm", "a.html", "a.zip", "a.EXE. ",
                     "=?utf-8?q?run=2Eexe?="):
            self.assertTrue(details(self.attachment_result(name), "attachment"), name)

    def test_harmless_types(self):
        for name in ("report.pdf", "photo.final.jpg"):
            self.assertEqual(details(self.attachment_result(name), "attachment"), [], name)


class PrivacyTest(unittest.TestCase):

    def test_recipient_hidden_everywhere(self):
        text = ('From: "jane@upwind.io" <x@evil.example>\nTo: jane@upwind.io\n'
                "Subject: for jane@upwind.io\n\nhttp://10.0.0.1/u/jane@upwind.io\n")
        self.assertNotIn("jane@", json.dumps(scan(text)))

    def test_longer_address_is_not_the_recipient(self):
        text = "From: marijane@upwind.io\nTo: jane@upwind.io\nSubject: marijane@upwind.io\n\nx"
        row = scan(text)["scan"]
        self.assertEqual(row["sender_address"], "marijane@upwind.io")
        self.assertEqual(row["subject"], "marijane@upwind.io")


    def test_empty_hmac_key_rejected(self):
        with self.assertRaises(ValueError):
            detector.analyze(SAMPLE, b"")

    def test_unknown_source_rejected(self):
        with self.assertRaises(ValueError):
            detector.analyze(SAMPLE, KEY, source="api")


class CommandLineTest(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = detector.main(list(args), KEY)
        return code, out.getvalue()

    def test_summary(self):
        code, out = self.run_cli(str(ROOT / "samples" / "phishing.eml"))
        self.assertEqual(code, 0)
        self.assertIn("LIKELY PHISHING", out)
        self.assertIn("Risk score: 100/100", out)
        self.assertIn("not checked: no database", out)

    def test_json(self):
        code, out = self.run_cli(str(ROOT / "samples" / "phishing.eml"), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(list(json.loads(out)), ["scan", "indicators", "sender_reputation"])

    def test_missing_file(self):
        self.assertEqual(self.run_cli("/no/such/file")[0], 2)

    def test_non_utf8_and_utf16_files(self):
        for data in (b"Subject: caf\xe9\n\npassword", "password".encode("utf-16")):
            with tempfile.NamedTemporaryFile(suffix=".eml") as handle:
                handle.write(data)
                handle.flush()
                code, out = self.run_cli(handle.name)
            self.assertEqual(code, 0)
            self.assertIn("password", out)

    def test_run_as_script(self):
        done = subprocess.run(
            [sys.executable, str(ROOT / "detector.py"), str(ROOT / "samples" / "phishing.eml")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("LIKELY PHISHING", done.stdout)


if __name__ == "__main__":
    unittest.main()
