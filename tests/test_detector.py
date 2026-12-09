"""Detection behaviour of detector.py: one test per fixed bug."""
import base64
import io
import json
import re
import subprocess
import sys
import tempfile
import time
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
        self.assertEqual(result["sender_reputation"]["times_seen"], 5)
        self.assertEqual(result["sender_reputation"]["first_seen"], past.first_seen)

    def test_never_seen_domain(self):
        result = scan(email_text("hi"), history=detector.never_seen("example.org"))
        self.assertTrue(found(result, "history", "not seen before"))
        self.assertEqual(result["sender_reputation"]["times_seen"], 1)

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

    def test_backslash_does_not_hide_the_host(self):
        result = self.link_result("http://10.0.0.1\\@google.com/x")
        self.assertTrue(found(result, "link", "IP"))

    def test_trusted_domain_used_as_subdomain(self):
        result = self.link_result("https://login.microsoftonline.com.evil.example/x")
        self.assertTrue(found(result, "link", "in front of evil.example"))

    def test_numeric_ip(self):
        self.assertTrue(found(self.link_result("http://3109848632/login"), "link", "IP"))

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

    def test_deeply_nested_multipart_does_not_crash(self):
        text = "From: a@b.example\n"
        for depth in range(3000):
            text += f"Content-Type: multipart/mixed; boundary=b{depth}\n\n--b{depth}\n"
        scan(text + "\nhi")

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


class HostileInputTest(unittest.TestCase):
    def html(self, body):
        return scan(email_text(body, extra="Content-Type: text/html\n"))

    def test_long_encoded_href_is_fast(self):
        started = time.perf_counter()
        self.html('<a href="http://x.example/%' + "25" * 40000 + '">x</a>')
        self.assertLess(time.perf_counter() - started, 3)

    def test_malformed_mime_parameter(self):
        multipart = ("From: a@example.org\nContent-Type: multipart/mixed; boundary=x; a*0=1; a*=2"
                     "\n\n--x\nContent-Type: text/plain; a*0=1; a*=2\n"
                     "Content-Transfer-Encoding: base64\n\ncGFzc3dvcmQ=\n--x--\n")
        self.assertTrue(found(scan(multipart), "wording", "password"))
        self.assertEqual(detector.sender_domain_of(multipart), "example.org")

    def test_hidden_characters_inside_encoded_address(self):
        for header in ("From", "Reply-To"):
            word = base64.b64encode(b"a\x00\x1bb@evil.example").decode()
            row = scan(f"{header}: =?utf-8?b?{word}?=\n\nhi")["scan"]
            self.assertNotIn("\\u00", json.dumps(row))

    def test_html_entities_cannot_hide_words(self):
        result = self.html("Ver&#8203;ify your acc&shy;ount pass&zwnj;word")
        self.assertTrue(found(result, "wording", "verify your account"))
        self.assertTrue(found(result, "wording", "password"))

    def test_area_tag_does_not_swallow_later_urls(self):
        result = self.html('<map><area href="https://google.com"></map> http://10.0.0.1/x')
        self.assertTrue(found(result, "link", "IP"))

    def test_trusted_target_with_misleading_text(self):
        result = self.html('<a href="https://www.google.com/url?q=x">https://www.mybank.example</a>')
        self.assertTrue(found(result, "link", "mybank.example"))

    def test_date_that_overflows_in_utc(self):
        result = scan(email_text("hi", extra="Date: Fri, 31 Dec 9999 23:00:00 -1400\n"))
        self.assertIsNone(result["scan"]["claimed_sent_at"])


class ParsingEdgeTest(unittest.TestCase):
    def html(self, body):
        return scan(email_text(body, extra="Content-Type: text/html\n"))

    def test_unusable_parameter_charset(self):
        for name in ("idna''invoice.pdf.exe", "punycode''invoice%ff.pdf.exe"):
            text = email_text("hi", extra=f"Content-Disposition: attachment; filename*={name}\n")
            self.assertTrue(details(scan(text), "attachment"), name)
        text = "From: a@b.example\nContent-Type: multipart/mixed; boundary*=undefined''b\n\n--b--\n"
        self.assertEqual(detector.sender_domain_of(text), "b.example")
        scan(text)

    def test_redirect_wrappers_are_unwrapped(self):
        for wrapper in ("https://nam12.safelinks.protection.outlook.com/?url=",
                        "https://www.google.com/url?q="):
            result = self.html(f'<a href="{wrapper}http%3A%2F%2F10.0.0.1%2Flogin">open</a>')
            self.assertTrue(found(result, "link", "IP-based URL: http://10.0.0.1/login"), wrapper)
            result = self.html(f'<a href="{wrapper}https%3A%2F%2Fexample.org%2Fa">'
                               'https://example.org/a</a>')
            self.assertEqual(details(result, "link"), [], wrapper)

    def test_names_that_look_like_domains_in_link_text(self):
        html = "".join(f'<a href="https://github.com/o/r">{n}</a>' for n in ("README.md", "setup.py"))
        html += '<a href="https://learn.microsoft.com/aspnet">ASP.NET</a>'
        self.assertEqual(details(self.html(html), "link"), [])

    def test_more_brand_country_domains(self):
        for domain in ("amazon.co.za", "amazon.com.mx", "amazon.de"):
            result = scan(email_text(f"https://www.{domain}/x", sender=f"Amazon <a@{domain}>"))
            self.assertEqual(result["scan"]["risk_score"], 0, (domain, details(result)))
        result = scan(email_text("hi", sender="PayPal <a@amazon.de>"))
        self.assertTrue(found(result, "sender", "paypal"))

    def test_browser_ignores_tabs_and_newlines_in_links(self):
        self.assertTrue(found(self.html('<a href="ht&#9;tp://10.0.0.1/x">a</a>'), "link", "IP"))
        self.assertTrue(found(self.html('<a href="java&#10;script:alert(1)">a</a>'), "link", "code"))

    def test_first_of_two_href_attributes_wins(self):
        result = self.html('<a href="http://10.0.0.1/x" href="https://www.paypal.com/">a</a>')
        self.assertTrue(found(result, "link", "IP"))

    def test_raw_non_ascii_in_quoted_printable(self):
        extra = "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n"
        result = scan(email_text('<a href="http://\u0430\u0440\u0440le.example/">caf\u00e9 pass=\nword</a>',
                                 extra=extra))
        self.assertTrue(found(result, "link", "non-Latin"))
        self.assertTrue(found(result, "link", "\u0430\u0440\u0440le"))
        self.assertTrue(found(result, "wording", "password"))

    def test_too_deeply_nested_email_is_not_clean(self):
        text = "From: a@b.example\n"
        for depth in range(1500):
            text += f"Content-Type: multipart/mixed; boundary=b{depth}\n\n--b{depth}\n"
        result = scan(text + "\nhi")
        self.assertTrue(found(result, "header", "could not be read"))
        self.assertNotEqual(result["scan"]["verdict"], "clean")

    def test_many_recipients_and_huge_subject_are_fast(self):
        recipients = ", ".join(f"a@x{i}.example" for i in range(8000))
        started = time.perf_counter()
        scan(f"From: b@c.example\nTo: {recipients}\nSubject: {'a ' * 8000}\n\nhi")
        result = scan("From: b@c.example\nSubject: " + "=?a?q?b?= " * 80000 + "\n\nhi")
        self.assertLess(time.perf_counter() - started, 4)
        self.assertLessEqual(len(result["scan"]["subject"]), 1000)


class MailClientBehaviourTest(unittest.TestCase):
    def html(self, body):
        return scan(email_text(body, extra="Content-Type: text/html\n"))

    def test_typographic_punctuation_ends_a_url(self):
        for ending in ('\u201d.', "\u2026", "\u2014let", "\u00bb", "\u3002", "`", "|more"):
            result = scan(email_text(f"Manage at \u201chttps://www.paypal.com{ending}"))
            self.assertEqual(details(result, "link"), [], ending)

    def test_plain_text_part_is_not_read_as_html(self):
        for opening in ("<div><style>", "<div><!--", "the <table> tag <"):
            text = email_text(f"{opening}\nyour password http://10.0.0.1/login>",
                              extra="Content-Type: text/plain\n")
            result = scan(text)
            self.assertTrue(found(result, "wording", "password"), opening)
            self.assertTrue(found(result, "link", "IP"), opening)

    def test_hosting_anyone_can_use_is_not_trusted(self):
        result = scan(email_text("http://ec2-1-2-3-4.compute-1.amazonaws.com:8080/login"))
        self.assertTrue(found(result, "link", "port"))

    def test_country_suffixes_and_brand_owned_domains(self):
        for host in ("google.com.tw", "amazon.com.cn", "google.co.id", "google.com.ua",
                     "www.youtube-nocookie.com", "www.google-analytics.com", "www.google.org"):
            self.assertEqual(details(scan(email_text(f"https://{host}/x")), "link"), [], host)
        result = scan(email_text("hi", sender="a@bank.com.cn", extra="Reply-To: x@evil.com.cn\n"))
        self.assertTrue(found(result, "header", "reply-to"))

    def test_trusted_sender_may_show_another_address(self):
        for sender in ('"jane@gmail.com (via Google Drive)" <drive-noreply@google.com>',
                       '"bob@acme.example via DocuSign" <dse@docusign.net>'):
            self.assertEqual(details(scan(email_text("hi", sender=sender)), "sender"), [], sender)

    def test_chained_redirects(self):
        inner = "https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttp%253A%252F%252F10.0.0.1%252Flogin"
        result = self.html(f'<a href="https://x.safelinks.protection.outlook.com/?url={inner}">a</a>')
        self.assertTrue(found(result, "link", "IP-based URL: http://10.0.0.1/login"))

    def test_encoded_attached_email_is_decoded(self):
        attached = b"From: x@evil.example\nSubject: s\n\nyour password http://10.0.0.1/"
        text = email_text(base64.b64encode(attached).decode(),
                          extra="Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n")
        result = scan(text)
        self.assertTrue(found(result, "wording", "password"))
        self.assertTrue(found(result, "link", "IP"))

    def test_do_nothing_script_link(self):
        for href in ("javascript:void(0)", "javascript:;", "JavaScript: void(0);"):
            self.assertEqual(details(self.html(f'<a href="{href}">Close</a>'), "link"), [], href)

    def test_punycode_charset_is_fast(self):
        body = base64.b64encode(b"aaaaaaaaaa-" + b"ba" * 500_000).decode()
        for encoding, payload in (("base64", body), ("quoted-printable", "ab" * 500_000)):
            extra = (f"Content-Type: text/plain; charset=punycode\n"
                     f"Content-Transfer-Encoding: {encoding}\n")
            started = time.perf_counter()
            scan(email_text(payload, extra=extra))
            self.assertLess(time.perf_counter() - started, 3, encoding)

    def test_attached_email_named_after_its_subject(self):
        text = email_text("From: a@b.example\n\nhi",
                          extra='Content-Type: message/rfc822; name="Your order at Amazon.com"\n')
        self.assertEqual(details(scan(text), "attachment"), [])


class EncodingEdgeTest(unittest.TestCase):
    def test_quoted_printable_attached_email(self):
        text = email_text(
            'From: a@evil.example\nContent-Type: multipart/mixed; boundary=3D"B"\n\n--B\n'
            'Content-Disposition: attachment; filename=3D"invoice.pdf.exe"\n\nMZ\n--B--',
            extra="Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n")
        self.assertTrue(found(scan(text), "attachment", "invoice.pdf.exe"))

    def test_unclosed_encoded_words_are_fast(self):
        junk = "=?a?q?x" * 30_000
        started = time.perf_counter()
        scan(f"From: a@b.example\nTo: {junk}\n\nTo: {junk}")
        scan(email_text("hi", extra=f"Content-Disposition: attachment; filename={junk}\n"))
        scan(f"From: a@b.example\nTo: {'=?utf-8?q?a?= ' * 60_000}\n\nhi")
        self.assertLess(time.perf_counter() - started, 3)

    def test_encoded_words_split_inside_a_character(self):
        data = "\u05e9\u05dc\u05d5\u05dd".encode()
        words = " ".join(f"=?utf-8?b?{base64.b64encode(data[i:i + 3]).decode()}?="
                         for i in range(0, len(data), 3))
        row = scan(email_text("hi", subject=f"Re: {words} !"))["scan"]
        self.assertEqual(row["subject"], "Re: \u05e9\u05dc\u05d5\u05dd !")

    def test_text_glued_to_a_url(self):
        for body in ("Read \ufffdhttps://www.google.com\ufffd or https://www.microsoft.com\ufffdtoday.",
                     "\u8bbf\u95eehttps://www.google.com\u67e5\u770b\u3002",
                     "see https://google.io\ufffd now"):
            result = scan(email_text(body))
            self.assertFalse(found(result, "link", "non-Latin"), (body, details(result)))
            self.assertFalse(found(result, "link", "imitates google: https://www.google.com"), body)

    def test_mixed_alphabet_host_is_still_caught(self):
        result = scan(email_text("http://www.payp\u0430l.com/login"))
        self.assertTrue(found(result, "link", "non-Latin"))

    def test_broken_uuencoded_part_does_not_crash(self):
        scan(email_text("begin 644 x\n\u05d0 broken", extra="Content-Transfer-Encoding: x-uuencode\n"))

    def test_two_at_signs_is_not_an_address(self):
        for sender in ("PayPal <service@paypal.com@evil.example>", "service@paypal.com@evil.example"):
            result = scan(email_text("hi", sender=sender))
            self.assertIsNone(result["scan"]["sender_address"], sender)
            self.assertIsNone(result["scan"]["sender_domain"], sender)
            self.assertTrue(found(result, "header", "no usable sender"), sender)

    def test_empty_comment_does_not_hide_links(self):
        for comment in ("<!-->", "<!--->"):
            text = email_text(f'{comment} <a href="http://10.0.0.1/x">go</a> <!-- -->',
                              extra="Content-Type: text/html\n")
            self.assertTrue(found(scan(text), "link", "IP"), comment)


class LastReviewTest(unittest.TestCase):
    def nested(self, levels):
        text = "From: x@evil.example\n"
        for depth in range(levels):
            text += f"Content-Type: multipart/mixed; boundary=b{depth}\n\n--b{depth}\n"
        return text + "\nhi"

    def test_deep_nesting_inside_an_encoded_attached_email(self):
        extra = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n"
        for body in (self.nested(300), base64.b64encode(self.nested(1500).encode()).decode()):
            self.assertTrue(found(scan(email_text(body, extra=extra)), "header", "could not be read"))

    def test_forwarded_recipient_in_decoded_body(self):
        plain = "To: <carol@corp.example>\nhttp://10.0.0.1/u/carol@corp.example\n"
        bodies = {
            "Content-Transfer-Encoding: base64\n": base64.b64encode(plain.encode()).decode(),
            "Content-Type: text/html\n": "<div>hi</div><b>To:</b> &lt;carol@corp.example&gt;<br>"
                                         "http://10.0.0.1/u/carol@corp.example",
            "Content-Transfer-Encoding: quoted-printable\n":
                "To: <carol@co=\nrp.example>\nhttp://10.0.0.1/u/carol@corp.example\n",
        }
        for extra, body in bodies.items():
            result = scan(email_text(body, extra=extra, subject="Fwd: carol@corp.example"))
            self.assertNotIn("carol@", json.dumps(result), extra)

    def test_slow_charset_aliases(self):
        body = base64.b64encode(b"aaaaaaaaaa-" + b"ba" * 500_000).decode()
        for charset in ("-punycode", "punycode-", "_idna", '"punycode"'):
            extra = (f"Content-Type: text/plain; charset={charset}\n"
                     "Content-Transfer-Encoding: base64\n")
            started = time.perf_counter()
            scan(email_text(body, extra=extra))
            self.assertLess(time.perf_counter() - started, 3, charset)

    def test_at_sign_in_a_name(self):
        result = scan(email_text("hi", sender='"Life@Acme" <news@acme.example>'))
        self.assertEqual(details(result, "sender"), [])

    def test_full_width_characters_in_a_link(self):
        for url in ("http://10.0.0.1\uff0fpaypal.com/x", "http://paypal.com\uff2010.0.0.1/x"):
            text = email_text(f'<a href="{url}">a</a>', extra="Content-Type: text/html\n")
            self.assertTrue(found(scan(text), "link", "IP"), url)

    def test_sender_cannot_fake_a_dmarc_pass(self):
        header = ('Authentication-Results: mx; spf=fail (bad; dmarc=pass) '
                  'smtp.mailfrom="x;dmarc=pass@evil.example"; smtp.helo=dmarc=pass@evil.example; '
                  "dkim=fail; dmarc=fail\n")
        self.assertTrue(found(scan(email_text("hi", extra=header)), "header", "DKIM, DMARC, SPF"))

    def test_lookalike_host_is_not_shortened(self):
        result = scan(email_text("https://secure.net\u0430pp.com/login"))
        self.assertTrue(found(result, "link", "non-Latin"))

    def test_styled_and_comment_display_names(self):
        full_width = "".join(chr(ord(c) + 0xFEE0) for c in "PayPal")
        for sender in (f"{full_width} <x@evil.example>", "x@evil.example (PayPal Support)"):
            result = scan(email_text("hi", sender=sender))
            self.assertTrue(found(result, "sender", "claims to be paypal"), sender)

    def test_blocklist_applies_under_a_trusted_domain(self):
        rules = detector.load_rules()
        rules["blocked_domains"] = ["sites.google.com"]
        result = scan(email_text("https://sites.google.com/view/x"), rules=rules)
        self.assertTrue(found(result, "link", "blocked"))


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
    def assert_hidden(self, result):
        self.assertIsNone(re.search(r"jane(@|%40|=)upwind", json.dumps(result).lower()))

    def test_recipient_hidden_everywhere(self):
        text = (
            'From: "jane@upwind.io" <bounce+jane=upwind.io@evil.example>\n'
            "To: =?utf-8?q?jane=40upwind=2Eio?=\n"
            "Delivered-To: jane@upwind.io\n"
            "Subject: for jane@upwind.io\n"
            "Content-Type: text/html\n\n"
            '<a href="http://10.0.0.1/jane%2540upwind%252Eio">jane@upwind.io</a>\n'
        )
        self.assert_hidden(scan(text))

    def test_envelope_sender_is_not_a_recipient(self):
        text = ("Received: from mx (envelope-from <billing@evil.example>) for <jane@upwind.io>;\n"
                "From: billing@evil.example\nTo: jane@upwind.io\n"
                "Subject: from billing@evil.example\n\nx")
        row = scan(text)["scan"]
        self.assertEqual(row["sender_address"], "billing@evil.example")
        self.assertEqual(row["subject"], "from billing@evil.example")

    def test_longer_address_is_not_the_recipient(self):
        text = "From: marijane@upwind.io\nTo: jane@upwind.io\nSubject: marijane@upwind.io\n\nx"
        row = scan(text)["scan"]
        self.assertEqual(row["sender_address"], "marijane@upwind.io")
        self.assertEqual(row["subject"], "marijane@upwind.io")

    def test_forwarded_to_header(self):
        text = "From: a@b.example\nX-Forwarded-To: jane@upwind.io\nSubject: jane@upwind.io\n\nx"
        self.assert_hidden(scan(text))

    def test_base64_address_in_link_path(self):
        encoded = base64.b64encode(b"Jane@upwind.io").decode()
        result = scan(email_text(f"http://10.0.0.1/u/{encoded}"))
        self.assertNotIn(encoded.rstrip("="), json.dumps(result))
        self.assertTrue(found(result, "link", "http://10.0.0.1/u/"))

    def test_quoted_reply_headers_do_not_erase_the_sender(self):
        text = ("From: alice@partner.example\nTo: jane@upwind.io\n"
                "Reply-To: alice@partner.example\nSubject: re: alice@partner.example\n\n"
                "> From: jane@upwind.io\n> To: Alice <alice@partner.example>\n")
        row = scan(text)["scan"]
        self.assertEqual(row["sender_address"], "alice@partner.example")
        self.assertEqual(row["reply_to"], "alice@partner.example")
        self.assertEqual(row["subject"], "re: alice@partner.example")

    def test_recipient_of_attached_email_is_hidden(self):
        text = ("From: jane@upwind.io\nTo: soc@upwind.io\nSubject: fwd for bob@upwind.io\n"
                "Content-Type: message/rfc822\n\nFrom: x@evil.example\nTo: bob@upwind.io\n\nhi")
        self.assertNotIn("bob@", json.dumps(scan(text)))

    def test_base64_address_after_a_prefix(self):
        encoded = base64.b64encode(b"jane@upwind.io").decode().rstrip("=")
        result = scan(email_text(f"http://10.0.0.1/track_{encoded}"))
        self.assertNotIn(encoded, json.dumps(result))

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
