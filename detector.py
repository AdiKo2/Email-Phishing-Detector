"""Phishing detection logic and command-line script (see docs/app-structure.md).

    python detector.py email.eml [--json]

analyze() is pure: it takes the email text, the HMAC key and the sender's history.
The only file it reads is the rules file. Nothing is written or logged.
The output follows docs/data-model.md.
"""
import argparse
import base64
import codecs
import hashlib
import hmac
import ipaddress
import json
import os
import quopri
import re
import stat
import sys
import time
import unicodedata
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from email import message_from_string
from email.errors import HeaderParseError
from email.header import decode_header
from email.message import Message
from email.parser import HeaderParser
from email.utils import collapse_rfc2231_value, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Literal, Optional, Union
from urllib.parse import SplitResult, parse_qsl, urlsplit
# Renamed: Message.get_param() below has a parameter called "unquote".
from urllib.parse import unquote as percent_decode

RULES_FILE = Path(__file__).resolve().with_name("detector_keywords.json")

# For command-line scans without RECIPIENT_HMAC_KEY. Never use it for stored data.
DEV_ONLY_HMAC_KEY = b"dev-only-insecure-recipient-hmac-key"

# Placeholders: the database assigns real ids, and the web app knows its instance id.
PLACEHOLDER_ID = 1
PLACEHOLDER_INSTANCE_ID = "i-0000000000000000"

MAX_DETAIL_LENGTH = 300
MAX_URL_LENGTH = 2048
MAX_HEADER_LENGTH = 10_000
MAX_SUBJECT_LENGTH = 1000
MAX_REDIRECTS = 3

Verdict = Literal["phishing", "suspicious", "clean"]
Source = Literal["upload", "gmail"]
IndicatorType = Literal["link", "sender", "wording", "attachment", "history", "header"]
Severity = Literal["low", "medium", "high"]


# ---------------------------------------------------------------------------
# Output: one dataclass per table in docs/data-model.md. Timestamps are ISO 8601.
# ---------------------------------------------------------------------------

@dataclass
class ScanRow:                          # table: scans
    id: int
    created_at: str
    sender_address: Optional[str]
    sender_domain: Optional[str]
    reply_to: Optional[str]
    subject: Optional[str]
    claimed_sent_at: Optional[str]      # from the Date: header, untrusted
    recipient_domain: Optional[str]
    recipient_hash: Optional[str]       # 64 hex characters
    verdict: Verdict
    risk_score: int                     # 0-100
    source: Source
    served_by: str
    duration_ms: int


@dataclass
class ScanIndicatorRow:                 # table: scan_indicators
    id: int
    scan_id: int
    type: IndicatorType
    severity: Severity
    points: int
    detail: str                         # never contains a recipient address


@dataclass
class SenderReputationRow:              # table: sender_reputation
    sender_domain: str
    times_seen: int
    times_flagged: int
    first_seen: str
    last_seen: str


@dataclass
class ScanResult:
    scan: ScanRow
    indicators: list[ScanIndicatorRow]
    sender_reputation: Optional[SenderReputationRow]   # None if history was not checked


def never_seen(sender_domain: str) -> SenderReputationRow:
    """History for a domain that was looked up and has no earlier scans."""
    return SenderReputationRow(sender_domain, 0, 0, "", "")


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

REQUIRED_RULES = (
    "thresholds", "points", "brands", "trusted_domains", "free_mail_domains",
    "blocked_domains", "suspicious_tlds", "url_shorteners", "max_subdomains",
    "attachment_extensions", "wording", "wording_max_points",
)


def load_rules(path: Optional[str] = None) -> dict:
    """Read the rules file. A broken file is an error, never a silent "everything is clean"."""
    rules_path = Path(path) if path else RULES_FILE
    if os.stat(rules_path).st_mode & stat.S_IWOTH:
        print(f"warning: {rules_path} is writable by others", file=sys.stderr)
    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    missing = [name for name in REQUIRED_RULES if name not in rules]
    if missing:
        raise ValueError(f"rules file {rules_path} is missing: {', '.join(missing)}")
    return rules


# ---------------------------------------------------------------------------
# Text and header decoding
# ---------------------------------------------------------------------------

# Control, invisible and surrogate characters. They split words to dodge matching,
# break database inserts (NUL) and inject terminal escape codes.
HIDDEN_CHARACTERS_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad​-‏‪-‮"
    "⁠-⁤⁦-⁩﻿\ud800-\udfff]"
)


def clean_text(text: str) -> str:
    return HIDDEN_CHARACTERS_RE.sub("", text)


def usable_charset(name: Optional[str]) -> str:
    """The codec to decode with, judged by what Python resolves the name to."""
    try:
        codec = codecs.lookup(name or "utf-8").name
    except (LookupError, ValueError):
        return "utf-8"
    # UTF-8 covers ASCII; punycode and idna take minutes to decode large input.
    return "utf-8" if codec in ("ascii", "punycode", "idna") else codec


def decode_bytes(data: bytes, charset: Optional[str]) -> str:
    try:
        return data.decode(usable_charset(charset), "replace")
    except (LookupError, ValueError):       # unknown or unusable charset name
        return data.decode("utf-8", "replace")


_ENCODED_WORD = r"=\?[^?\s]*\?[bqBQ]\?[^?\s]*\?="
# Runs of neighbouring words are decoded together (a character may be split across two).
# decode_header() is quadratic on long or unfinished input, so it only gets short runs.
ENCODED_RUN_RE = re.compile(rf"{_ENCODED_WORD}(?:\s*{_ENCODED_WORD}){{0,50}}")


def decode_run(match: re.Match) -> str:
    try:
        chunks = decode_header(match.group())
    except (HeaderParseError, ValueError):  # e.g. broken base64
        return match.group()
    return "".join(decode_bytes(chunk, charset) for chunk, charset in chunks)


def decode_words(value: str) -> str:
    """Decode RFC 2047 words such as =?utf-8?b?...?= inside a header value."""
    return ENCODED_RUN_RE.sub(decode_run, value)


def one_line(text: str) -> str:
    return " ".join(clean_text(text).split())


def header_text(message: Message, name: str) -> Optional[str]:
    """A header as one decoded line, or None if it is missing or empty."""
    value = message.get(name)
    if value is None:
        return None
    return one_line(decode_words(str(value)[:MAX_HEADER_LENGTH])) or None


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

_TOKEN_CHARS = r"[^\s<>()\[\],;:\"]"
_ADDRESS_CHARS = r"[^\s<>()\[\],;:\"@]"
# A match must be a whole token: that rejects "a@trusted.com@evil.com" instead of reading
# half of it, and keeps the search fast.
ADDRESS_RE = re.compile(rf"(?<!{_TOKEN_CHARS}){_ADDRESS_CHARS}+@{_ADDRESS_CHARS}+(?!{_TOKEN_CHARS})")
ANGLE_ADDRESS_RE = re.compile(rf"<\s*({_ADDRESS_CHARS}+@{_ADDRESS_CHARS}+)\s*>")
QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
# The older "address (Display Name)" form.
TRAILING_NAME_RE = re.compile(r"\s*>?\s*\(([^()]*)\)")
DOMAIN_RE = re.compile(r"[\w.-]+")


def normalise_address(address: str) -> Optional[str]:
    """Lowercase an address; None if it is not usable."""
    local, _, domain = clean_text(address).lower().strip("'").rpartition("@")
    domain = domain.strip(".'")
    if not local or not DOMAIN_RE.fullmatch(domain) or len(domain) > 253:
        return None
    result = f"{local}@{domain}"
    return result if len(result) <= 320 else None


def first_mailbox(header_value: str) -> tuple[str, Optional[str]]:
    """(display name, address) for the first address in a From/To/Reply-To value."""
    raw = header_value[:MAX_HEADER_LENGTH]
    # The address is normally outside encoded words; decode only if none is found.
    for value in (raw, decode_words(raw)):
        # Blank out quoted names so an address inside them is not taken as the real one.
        masked = QUOTED_RE.sub(lambda match: "_" * len(match.group()), value)
        angle = ANGLE_ADDRESS_RE.search(masked)
        bare = ADDRESS_RE.search(masked)
        if bare and (angle is None or "," in masked[bare.end():angle.start()]):
            start, end = bare.span()
        elif angle:
            start, end = angle.span(1)
        else:
            continue
        display_name = value[:start].strip().rstrip("<").strip()
        trailing = TRAILING_NAME_RE.match(value, end)
        if not display_name and trailing:
            display_name = trailing.group(1)
        display_name = decode_words(display_name)
        return one_line(display_name).strip("\"' "), normalise_address(value[start:end])
    return one_line(decode_words(raw)), None


def mailbox(message: Message, header: str) -> tuple[str, Optional[str]]:
    return first_mailbox(str(message.get(header, "")))


def domain_of(address: Optional[str]) -> Optional[str]:
    return address.rpartition("@")[2] if address else None


# ---------------------------------------------------------------------------
# Email parsing
# ---------------------------------------------------------------------------

KNOWN_HEADERS = (
    "From", "To", "Subject", "Date", "Reply-To", "Content-Type", "MIME-Version", "Received",
    "Return-Path", "Message-ID", "Delivered-To",
)
# A URL in running text ends at spaces, quotes and typographic punctuation (curly quotes,
# dashes, ellipsis, guillemets, CJK punctuation, undecodable bytes).
_URL_END = (r"""\s<>"'`|\u00ab\u00bb\u2013\u2014\u2018\u2019\u201c\u201d\u2026"""
            r"""\u3001\u3002\u300c-\u3011\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\ufffd""")
URL_RE = re.compile(rf"(?:https?://|(?<![\w@./-])www\.)[^{_URL_END}]+", re.IGNORECASE)
DECODED_ENCODINGS = ("base64", "quoted-printable", "uuencode", "x-uuencode")
# Endings after which a link is certainly complete or a bare word is certainly a web address.
COMMON_ENDINGS = ("com", "net", "org", "gov", "edu", "il", "uk", "de")
# Chinese, Japanese and Korean text may follow a URL with no space. Other non-Latin letters
# are kept: they are how look-alike domains are built.
GLUED_TEXT_RE = re.compile(
    rf"((?:https?://|www\.)[a-z0-9.-]+\.(?:{'|'.join(COMMON_ENDINGS)}))"
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]", re.IGNORECASE)
LOOKS_LIKE_HTML_RE = re.compile(r"<(?:html|body|div|table|a\s)", re.IGNORECASE)


@dataclass(frozen=True)
class Link:
    url: str
    shown_text: str = ""        # what an HTML email displays for the link


@dataclass
class Email:
    headers: Message
    has_headers: bool           # False for a plain text file that is not an email
    fully_parsed: bool          # False if the MIME structure could not be read
    parts: list[Message]        # the message and everything inside it
    text: str                   # visible text of all text parts
    links: list[Link]
    attachments: list[tuple[str, bytes]]    # (file name, first bytes of its content)


class TolerantMessage(Message):
    """The standard library crashes on some malformed header parameters; read those by hand."""

    fully_parsed = True         # set to False when the structure inside could not be read

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        try:
            value = super().get_param(param, failobj, header, unquote)
            if not isinstance(value, tuple):
                return value
            # Applying an RFC 2231 charset can fail or be very slow, so do it here.
            charset, language, text = value
            return collapse_rfc2231_value((usable_charset(charset), language, text))
        except (TypeError, ValueError):
            pattern = rf"""\b{param}[*0-9]*\s*=\s*"?(?:[\w-]*'[\w-]*')?([^";\r\n]+)"""
            match = re.search(pattern, str(self.get(header, "")), re.IGNORECASE)
            return percent_decode(match.group(1)) if match else failobj


def html_link(url: str, shown_text: str = "") -> Link:
    """A link from an HTML attribute, cleaned and bounded in length."""
    url = re.sub(r"[\t\r\n]", "", clean_text(url))      # browsers drop these inside a URL
    return Link(url.strip()[:MAX_URL_LENGTH],
                " ".join(clean_text(shown_text).split())[:MAX_URL_LENGTH])


class HtmlReader(HTMLParser):
    """Collects the visible text and the link targets of an HTML body."""

    BREAKING_TAGS = {"br", "p", "div", "tr", "td", "li", "table", "h1", "h2", "h3", "h4"}

    def __init__(self) -> None:
        super().__init__()
        self.text: list[str] = []
        self.text_outside_links: list[str] = []
        self.links: list[Link] = []
        self._href: Optional[str] = None
        self._link_text: list[str] = []
        self._inside_script_or_style = False

    def handle_starttag(self, tag, pairs):
        attributes = {}
        for name, value in pairs:
            attributes.setdefault(name, value)     # browsers use the first of a duplicate
        if tag in ("script", "style"):
            self._inside_script_or_style = True
        elif tag == "a":
            self._finish_link()
            self._href = attributes.get("href")
        elif tag == "area" and attributes.get("href"):     # has no end tag and no text
            self.links.append(html_link(attributes["href"]))
        elif tag == "form" and attributes.get("action"):
            self.links.append(html_link(attributes["action"]))
        if tag in self.BREAKING_TAGS:
            self._add_text("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._inside_script_or_style = False
        elif tag == "a":
            self._finish_link()
        if tag in self.BREAKING_TAGS:
            self._add_text("\n")

    def handle_data(self, data):
        if not self._inside_script_or_style:
            self._add_text(data)

    def close(self):
        super().close()
        self._finish_link()

    def _add_text(self, data: str) -> None:
        self.text.append(data)
        if self._href is None:
            self.text_outside_links.append(data)
        else:
            self._link_text.append(data)

    def _finish_link(self) -> None:
        if self._href is not None:
            self.links.append(html_link(self._href, "".join(self._link_text)))
        self._href = None
        self._link_text = []


def trim_url(url: str) -> str:
    """Remove sentence punctuation and words that follow a URL in running text."""
    url = url[:MAX_URL_LENGTH]
    glued = GLUED_TEXT_RE.match(url)
    if glued:
        url = glued.group(1)
    while url and url[-1] in ".,;:!?*)]}":
        opening = {")": "(", "]": "["}.get(url[-1])
        if opening and url.count(opening) >= url.count(url[-1]):
            break                       # the bracket belongs to the URL, e.g. http://[::1]
        url = url[:-1]
    return url


def urls_in(text: str) -> list[Link]:
    return [Link(trim_url(url)) for url in URL_RE.findall(text)]


def read_html(html: str) -> tuple[str, list[Link]]:
    """(visible text, links) of an HTML body."""
    reader = HtmlReader()
    html = re.sub(r"<!---?>", "", html)     # an empty comment to browsers, unclosed to Python
    try:
        reader.feed(html)
        reader.close()
    except (AssertionError, ValueError, NotImplementedError):   # HTMLParser on broken markup
        return html, urls_in(html)
    # URLs shown as the text of a link are not clickable targets, so skip those.
    links = reader.links + urls_in("".join(reader.text_outside_links))
    return "".join(reader.text), links


def parse_message(content: str) -> tuple[Message, bool]:
    """(message, has_headers). Plain text without email headers becomes the body."""
    try:
        message = message_from_string(content, _class=TolerantMessage)
    except RecursionError:              # absurdly deep multipart nesting
        message = HeaderParser(_class=TolerantMessage).parsestr(content)
        message.fully_parsed = False
    if any(name in message for name in KNOWN_HEADERS):
        return message, True
    plain = TolerantMessage()
    plain.set_payload(content)          # e.g. a note starting "Warning: ..." is not a header
    plain.fully_parsed = message.fully_parsed
    return plain, False


def all_parts(message: Message):
    """The message and every MIME part inside it, in order (without recursion)."""
    pending = [message]
    while pending:
        part = pending.pop()
        yield part
        if part.is_multipart():
            pending.extend(reversed(child_parts(part)))


def child_parts(part: Message) -> list[Message]:
    children = part.get_payload()
    encoding = transfer_encoding(part)
    if part.get_content_type() != "message/rfc822" or encoding not in DECODED_ENCODINGS:
        return children
    # The standard parser does not decode an encoded attached email, so do it here. It
    # has already read the encoded text as headers and body; join them again first.
    wrapper = Message()
    wrapper["Content-Transfer-Encoding"] = encoding
    try:
        wrapper.set_payload(children[0].as_string())
    except RecursionError:              # too deeply nested to join
        part.fully_parsed = False
        return children
    return [parse_message(clean_text(part_text(wrapper)).lstrip())[0]]


def decode_quoted_printable(text: str, charset: Optional[str]) -> str:
    """Like get_payload(decode=True), but keeps non-ASCII characters typed in unencoded."""
    charset = usable_charset(charset)
    try:
        data = text.encode(charset)
    except (LookupError, ValueError):
        data = text.encode("utf-8", "replace")
    return decode_bytes(quopri.decodestring(data), charset)


def transfer_encoding(part: Message) -> str:
    return str(part.get("Content-Transfer-Encoding", "")).strip().lower()


def part_text(part: Message) -> str:
    encoding = transfer_encoding(part)
    if encoding == "quoted-printable":
        return decode_quoted_printable(str(part.get_payload()), part.get_content_charset())
    if encoding in DECODED_ENCODINGS:
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:                   # older Pythons raise uu.Error on broken uuencode
            return str(part.get_payload())
        return decode_bytes(data, part.get_content_charset())
    return str(part.get_payload())      # already text; decoding again would damage it


def attachment_name(part: Message) -> Optional[str]:
    is_email = part.get_content_type() == "message/rfc822"
    if is_email and not part.get_param("filename", header="content-disposition"):
        return None             # often named after its subject, e.g. "Order at Amazon.com"
    name = part.get_filename()
    return one_line(decode_words(name)) if name else None


def prepare(text: str) -> str:
    return clean_text(text).lstrip("\r\n")


def parse_email(content: str) -> Email:
    message, has_headers = parse_message(content)
    parts: list[Message] = []
    texts: list[str] = []
    links: list[Link] = []
    attachments: list[tuple[str, bytes]] = []

    for part in all_parts(message):
        parts.append(part)
        name = attachment_name(part)
        if name:
            try:
                head = (part.get_payload(decode=True) or b"")[:4]
            except Exception:
                head = b""
            attachments.append((name, head))
        is_text = part.get_content_maintype() in ("text", "multipart", "message")
        if part.is_multipart() or not is_text:
            continue
        body = clean_text(part_text(part))
        # Mail clients show a declared text/plain part as text, tags and all.
        may_be_html = not has_headers or part.get_content_maintype() == "multipart"
        is_html = part.get_content_type() == "text/html"
        if is_html or (may_be_html and LOOKS_LIKE_HTML_RE.search(body)):
            body, body_links = read_html(body)
        else:
            body_links = urls_in(body)
        texts.append(clean_text(body))      # HTML entities can add invisible characters
        links.extend(body_links)

    fully_parsed = all(getattr(part, "fully_parsed", True) for part in parts)
    return Email(message, has_headers, fully_parsed, parts, "\n".join(texts), links, attachments)


def sender_domain_of(text: str) -> Optional[str]:
    """Lets the web app look up history before calling analyze()."""
    message = parse_message(prepare(text))[0]
    return domain_of(mailbox(message, "From")[1])


# ---------------------------------------------------------------------------
# Recipient privacy
# ---------------------------------------------------------------------------

RECIPIENT_HEADERS = (
    "To", "Cc", "Bcc", "Delivered-To", "X-Original-To", "Envelope-To", "X-Envelope-To",
    "Apparently-To", "Resent-To", "X-Forwarded-To", "X-Rcpt-To", "Original-Recipient",
)
# Recipient lines anywhere in the text, including folded and forwarded ones.
RECIPIENT_LINE_RE = re.compile(
    rf"^[ \t\xa0>*]*(?:{'|'.join(RECIPIENT_HEADERS)}):(.*(?:\n[ \t]+.*)*)",
    re.IGNORECASE | re.MULTILINE,
)
# Received headers also name the envelope sender, so take only the "for" address.
RECEIVED_FOR_RE = re.compile(r"\bfor\s+<?([^\s<>;]+@[^\s<>;]+)", re.IGNORECASE)


def addresses_in(values: list[str]) -> set[str]:
    found = set()
    for value in values:
        decoded = decode_words(value) if "=?" in value else value
        for text in (value, decoded):
            found.update(normalise_address(match) for match in ADDRESS_RE.findall(text))
    found.discard(None)
    return found


def recipient_addresses(content: str, email: Email,
                        correspondents: set[Optional[str]]) -> list[str]:
    """Every recipient address in the email, so it can be kept out of the output.

    correspondents are the sender and reply-to. A "To:" line quoted in the body can
    name them without making them recipients of this email.
    """
    headers = []
    for part in email.parts:                        # includes attached emails
        for name in RECIPIENT_HEADERS:
            headers.extend(str(value) for value in part.get_all(name, []))
        for received in part.get_all("Received", []):
            headers.extend(RECEIVED_FOR_RE.findall(str(received)))

    # Search the raw content and the decoded text (base64 or HTML forwards).
    lines = RECIPIENT_LINE_RE.findall(content) + RECIPIENT_LINE_RE.findall(email.text)
    quoted = addresses_in(lines) - correspondents
    # Longest first, so one address inside another does not leave a remainder.
    return sorted(addresses_in(headers) | quoted, key=len, reverse=True)


def redact(text: str, recipients: list[str]) -> str:
    """Replace recipient addresses (plain, %40 or bounce-style "=") with a marker."""
    lowered = text.lower()
    for address in recipients:
        local, _, domain = address.rpartition("@")
        if domain not in lowered or local not in lowered:   # cheap skip for long To lists
            continue
        # The edges stop "dan@x.co" from matching inside "jordan@x.co" or "dan@x.com".
        pattern = (rf"(?<![A-Za-z0-9]){re.escape(local)}(?:@|%40|=)"
                   rf"{re.escape(domain)}(?![A-Za-z0-9])")
        text = re.sub(pattern, "[recipient]", text, flags=re.IGNORECASE)
    return text


def unless_recipient(address: Optional[str], recipients: list[str]) -> Optional[str]:
    """None for a sender or reply-to that gives away a recipient (self-spoofing)."""
    if address is None or address in recipients:
        return None
    if redact(address, recipients) != address:     # e.g. bounce+jane=upwind.io@evil.com
        return None
    return address


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

# Characters attackers swap for letters that look alike.
LOOKALIKE_CHARACTERS = str.maketrans("013457", "oleast")


def is_listed(domain: str, listed: list[str]) -> bool:
    """True if the domain, or a parent of it, is in the list."""
    return any(domain == entry or domain.endswith("." + entry) for entry in listed)


# Second levels that countries share between many owners: co.uk, com.tw, gov.il ...
SHARED_SECOND_LEVELS = ("ac", "co", "com", "edu", "gov", "ne", "net", "or", "org")


def registrable_domain(host: str) -> str:
    """'mail.google.co.uk' -> 'google.co.uk', 'a.b.google.com' -> 'google.com'."""
    labels = host.split(".")
    shared = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SHARED_SECOND_LEVELS
    return ".".join(labels[-3:] if shared else labels[-2:])


def is_one_typo_apart(word: str, other: str) -> bool:
    """One letter changed, added, removed, or two neighbours swapped."""
    if word == other or abs(len(word) - len(other)) > 1:
        return False
    if len(word) == len(other):
        wrong = [i for i in range(len(word)) if word[i] != other[i]]
        if len(wrong) == 1:
            return True
        return (len(wrong) == 2 and wrong[1] == wrong[0] + 1
                and word[wrong[0]] == other[wrong[1]] and word[wrong[1]] == other[wrong[0]])
    shorter, longer = sorted((word, other), key=len)
    return any(longer[:i] + longer[i + 1:] == shorter for i in range(len(longer)))


def plain_letters(word: str) -> str:
    return word.translate(LOOKALIKE_CHARACTERS).replace("rn", "m").replace("vv", "w")


def has_suspicious_tld(host: str, rules: dict) -> bool:
    return host.rsplit(".", 1)[-1] in rules["suspicious_tlds"]


def is_misspelling(word: str, brand: str) -> bool:
    # Only long brands with the same first letter: "mail" and "cloud" are real words,
    # not misspellings of "gmail" and "icloud".
    return len(brand) >= 6 and word[:1] == brand[:1] and is_one_typo_apart(word, brand)


def is_country_domain(domain: str, rules: dict) -> bool:
    return len(domain.rsplit(".", 1)[-1]) == 2 and not has_suspicious_tld(domain, rules)


def names_a_brand(subdomains: str, rules: dict) -> bool:
    """True for paypal.evil.com or microsoftonline.com.evil.com style prefixes."""
    if set(re.split(r"[.-]", subdomains)) & set(rules["brands"]):
        return True
    return any(f".{trusted}." in f".{subdomains}." for trusted in rules["trusted_domains"])


def imitated_brand(domain: str, rules: dict) -> Optional[str]:
    """The brand an untrusted domain pretends to be, e.g. paypa1-alerts.xyz -> paypal."""
    if is_listed(domain, rules["trusted_domains"]):
        return None
    name = registrable_domain(domain).split(".")[0]
    if name in rules["brands"] and is_country_domain(domain, rules):
        return None                                 # e.g. amazon.de
    for word in [name, *name.split("-")]:
        for brand in rules["brands"]:
            if plain_letters(word) == brand or is_misspelling(word, brand):
                return brand
    return None


def is_punycode(host: str) -> bool:
    return not host.isascii() or any(label.startswith("xn--") for label in host.split("."))


# ---------------------------------------------------------------------------
# Checks. Each returns findings; findings with the same rule become one indicator.
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    type: IndicatorType
    rule: str
    points: int
    detail: str
    severity: Optional[Severity] = None     # derived from the points unless set


def finding(kind: IndicatorType, rule: str, detail: str, rules: dict) -> Finding:
    return Finding(kind, rule, rules["points"][rule], detail)


def check_sender_domain(domain: str, rules: dict) -> list[Finding]:
    found = []

    def add(rule: str, description: str) -> None:
        found.append(finding("sender", rule, f"{description}: {domain}", rules))

    if is_listed(domain, rules["blocked_domains"]):
        add("sender_blocked_domain", "Sender domain is blocked")
    brand = imitated_brand(domain, rules)
    if brand:
        add("sender_lookalike", f"Sender domain imitates {brand}")
    if is_punycode(domain):
        add("sender_punycode", "Sender domain uses non-Latin characters")
    if has_suspicious_tld(domain, rules):
        add("sender_suspicious_tld", "Sender domain has a high-risk ending")
    return found


def check_display_name(display_name: str, address: str, rules: dict) -> list[Finding]:
    """A display name that claims to be someone the sender domain is not."""
    domain = domain_of(address)
    anyone_can_register = is_listed(domain, rules["free_mail_domains"])
    if is_listed(domain, rules["trusted_domains"]) and not anyone_can_register:
        return []           # e.g. Google Drive writes "jane@gmail.com (via Google Drive)"
    found = []
    display_name = unicodedata.normalize("NFKC", display_name)    # full-width, bold ...

    shown = ADDRESS_RE.search(display_name)
    if shown:
        shown_domain = shown.group().rpartition("@")[2].lower().strip(".'")
        looks_real = "." in shown_domain                    # not a name such as "Life@Acme"
        if looks_real and registrable_domain(shown_domain) != registrable_domain(domain):
            found.append(finding(
                "sender", "sender_display_address",
                f"Display name shows {shown.group()} but the sender is {address}", rules))

    words = re.findall(r"[a-z0-9]+", ADDRESS_RE.sub(" ", display_name).lower())
    claimed = {plain_letters(word) for word in words}
    if is_country_domain(domain, rules):                    # amazon.de may call itself Amazon
        claimed.discard(registrable_domain(domain).split(".")[0])
    named = [brand for brand in rules["brands"] if brand in claimed]
    if named:
        found.append(finding(
            "sender", "sender_display_brand",
            f"Display name claims to be {named[0]} but the sender domain is {domain}", rules))
    return found


def check_sender(display_name: str, address: Optional[str], rules: dict) -> list[Finding]:
    if not address:
        return []
    return [*check_sender_domain(domain_of(address), rules),
            *check_display_name(display_name, address, rules)]


def parse_sent_at(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    try:
        sent_at = parsedate_to_datetime(value)
        if sent_at.tzinfo is None:
            sent_at = sent_at.replace(tzinfo=timezone.utc)
        sent_at.astimezone(timezone.utc)    # overflows for dates at the very edge
        # No real time zone is further than 14 hours, and PostgreSQL rejects large offsets.
        return sent_at if abs(sent_at.utcoffset()) <= timedelta(hours=14) else None
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


# A result such as "spf=fail", only where a clause of the header starts.
AUTH_RESULT_RE = re.compile(r"\s*(spf|dkim|dmarc)\s*=\s*(pass|fail)(?!\S)")


def failed_authentication(header: str) -> list[str]:
    """Methods that failed, from the topmost header (added by the receiving server)."""
    # Quoted text and comments can hold sender-chosen words such as "dmarc=pass".
    header = re.sub(r"\([^()]*\)", " ", QUOTED_RE.sub(" ", header.lower()))
    results = {match.groups() for match in map(AUTH_RESULT_RE.match, header.split(";")) if match}
    if ("dmarc", "pass") in results:
        return []               # forwarders and mailing services often break one signature
    return sorted(method for method, result in results
                  if result == "fail" and (method, "pass") not in results)


def check_headers(email: Email, sender: Optional[str], reply_to: Optional[str],
                  sent_at: Optional[datetime], now: datetime, rules: dict) -> list[Finding]:
    found = []

    def add(rule: str, detail: str) -> None:
        found.append(finding("header", rule, detail, rules))

    if not email.fully_parsed:
        add("header_unreadable_structure",
            "Email structure could not be read, so attachments may be hidden")
    if email.has_headers and not sender:
        add("header_missing_sender", "No usable sender address in the From header")
    if sender and reply_to:
        sender_domain, reply_domain = domain_of(sender), domain_of(reply_to)
        if registrable_domain(sender_domain) != registrable_domain(reply_domain):
            add("header_reply_to",
                f"Reply-To goes to {reply_domain}, not to the sender domain {sender_domain}")

    failed = failed_authentication(str(email.headers.get("Authentication-Results", "")))
    if failed:
        add("header_auth_failed",
            f"Sender authentication failed: {', '.join(failed).upper()}")

    if sent_at and sent_at - now > timedelta(days=1):
        add("header_date_future", "Date header is in the future")
    elif sent_at and now - sent_at > timedelta(days=365):
        add("header_date_old", "Date header is more than a year old")
    return found


SCRIPT_SCHEMES = ("javascript:", "data:", "vbscript:")
DOES_NOTHING_RE = re.compile(r"javascript:\s*(?:void\s*\(?\s*0\s*\)?)?\s*;?", re.IGNORECASE)
WEB_LINK_RE = re.compile(r"(https?:|//|www\.)", re.IGNORECASE)
# Link text that is itself a web address, e.g. "https://www.paypal.com/login".
SHOWN_ADDRESS_RE = re.compile(
    r"(https?://|www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?", re.IGNORECASE)
# Query parameters in which link-rewriting services carry the real destination.
REDIRECT_PARAMETERS = ("url", "q", "u", "target", "redirect")
# URL-safe base64 may contain "-" and "_", which also separate a prefix such as "track_".
BASE64_PATTERNS = (re.compile(r"[A-Za-z0-9+_-]{8,}={0,2}"), re.compile(r"[A-Za-z0-9+]{8,}={0,2}"))


def split_url(url: str) -> Optional[SplitResult]:
    """Parse a web link the way a browser would; None if it has no usable host."""
    url = unicodedata.normalize("NFKC", url)        # browsers fold full-width "/" and "@"
    url = url.replace("\\", "/")                    # browsers treat "\" as "/"
    if url.startswith("//"):
        url = "https:" + url
    if not url.lower().startswith(("http:", "https:")):
        url = "http://" + url
    url = re.sub(r"^(https?):/*", r"\1://", url, flags=re.IGNORECASE)
    try:
        parts = urlsplit(url)
        return parts if parts.hostname else None
    except ValueError:                              # e.g. an unclosed "["
        return None


def host_of(parts: SplitResult) -> str:
    host = percent_decode(parts.hostname).lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # Browsers also accept IPs written as plain or hex numbers, e.g. http://3109848632/
        number = r"(?:0x[0-9a-f]+|\d+)"
        return re.fullmatch(rf"{number}(?:\.{number}){{0,3}}", host) is not None


def has_odd_port(parts: SplitResult) -> bool:
    try:
        return parts.port not in (None, 80, 443)
    except ValueError:                              # e.g. "host:abc"
        return True


def hide_encoded_address(match: re.Match) -> str:
    """Phishing links often carry the victim's address base64-encoded in the path."""
    token = match.group().rstrip("=").replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("ascii")
    except ValueError:                              # not base64, or not text
        return match.group()
    return "[encoded address]" if ADDRESS_RE.search(decoded) else match.group()


def display_url(url: str) -> str:
    """A URL safe to show: no query or fragment (they often carry the victim's address)."""
    url = url.split("?", 1)[0].split("#", 1)[0]
    while percent_decode(url) != url:                      # so encoded addresses can be redacted
        url = percent_decode(url)
    for pattern in BASE64_PATTERNS:
        url = pattern.sub(hide_encoded_address, url)
    return url


def shown_domain_mismatch(link: Link, host: str, rules: dict) -> Optional[str]:
    """The domain displayed by the link text, if the link really goes somewhere else."""
    match = SHOWN_ADDRESS_RE.fullmatch(link.shown_text)
    if not match:
        return None
    prefix, shown = match.group(1), match.group(2).lower()
    # Without "http" or "www", other endings are usually file names (setup.py, Node.js).
    if not prefix and shown.rsplit(".", 1)[-1] not in COMMON_ENDINGS:
        return None
    if registrable_domain(shown) == registrable_domain(host):
        return None
    trusted = rules["trusted_domains"]
    if is_listed(shown, trusted) and is_listed(host, trusted):     # e.g. youtube.com -> youtu.be
        return None
    return shown


def redirect_target(url: str, rules: dict) -> Optional[str]:
    """The destination named by a redirect through a trusted site (Safe Links, google.com/url)."""
    parts = split_url(url) if WEB_LINK_RE.match(url) else None
    if parts is None or not is_listed(host_of(parts), rules["trusted_domains"]):
        return None
    for name, value in parse_qsl(parts.query):
        if name.lower() in REDIRECT_PARAMETERS and value.lower().startswith(("http:", "https:")):
            return value
    return None


def unwrap_redirect(link: Link, rules: dict) -> Link:
    """The link with its real target. Redirects can be chained, so follow a few."""
    url = link.url
    for _ in range(MAX_REDIRECTS):
        url = redirect_target(url, rules) or url
    return Link(url, link.shown_text)


def check_web_link(link: Link, parts: SplitResult, rules: dict) -> list[Finding]:
    host = host_of(parts)
    shown_url = display_url(link.url)
    found = []

    def add(rule: str, description: str) -> None:
        found.append(finding("link", rule, f"{description}: {shown_url}", rules))

    mismatch = shown_domain_mismatch(link, host, rules)
    if mismatch:                        # checked even for trusted hosts: they can redirect
        add("link_text_mismatch", f"Link text shows {mismatch} but opens")
    if is_listed(host, rules["blocked_domains"]):
        add("link_blocked_domain", "Link to a blocked domain")
    if is_listed(host, rules["trusted_domains"]):
        return found
    if "@" in parts.netloc:
        add("link_userinfo", "Link hides its real host behind an '@'")
    if link.url.lower().startswith("http:"):
        add("link_plain_http", "Unencrypted link")
    if has_odd_port(parts):
        add("link_odd_port", "Link uses an unusual port")

    if is_ip_address(host):
        add("link_ip_address", "IP-based URL")
        return found                    # the domain checks below make no sense for an IP

    if is_punycode(host):
        add("link_punycode", "Link domain uses non-Latin characters")
    if has_suspicious_tld(host, rules):
        add("link_suspicious_tld", "Link domain has a high-risk ending")
    if is_listed(host, rules["url_shorteners"]):
        add("link_shortener", "Shortened link hides the destination")

    base = registrable_domain(host)
    subdomains = host[:-len(base)].rstrip(".")
    if subdomains and subdomains.count(".") + 1 > rules["max_subdomains"]:
        add("link_many_subdomains", "Link has unusually many subdomains")
    if names_a_brand(subdomains, rules):
        add("link_brand_in_subdomain", f"Brand name placed in front of {base}")
    brand = imitated_brand(host, rules)
    if brand:
        add("link_lookalike", f"Link domain imitates {brand}")
    return found


def check_links(links: list[Link], rules: dict, sender_domain: Optional[str] = None) -> tuple[list[Finding], bool]:
    """(findings, whether any link leads to an untrusted place)."""
    found: list[Finding] = []
    has_untrusted_link = False
    for link in dict.fromkeys(links):               # unique, in order
        link = unwrap_redirect(link, rules)
        if DOES_NOTHING_RE.fullmatch(link.url):
            continue
        if link.url.lower().startswith(SCRIPT_SCHEMES):
            scheme = link.url.split(":", 1)[0].lower()
            found.append(finding("link", "link_script_or_data",
                                 f"Link runs code or embeds a page ({scheme}: link)", rules))
            has_untrusted_link = True
            continue
        if not WEB_LINK_RE.match(link.url):         # mailto:, cid:, #anchor ...
            continue
        parts = split_url(link.url)
        if parts is None:
            continue
        host = host_of(parts)
        if not is_listed(host, rules["trusted_domains"]) and not (
                sender_domain and registrable_domain(host) == registrable_domain(sender_domain)):
            has_untrusted_link = True
        found.extend(check_web_link(link, parts, rules))
    return found, has_untrusted_link


def contains_phrase(text: str, phrase: str) -> bool:
    """Whole-word match that tolerates line breaks between the words."""
    pattern = r"\s+".join(re.escape(word) for word in phrase.split())
    return re.search(rf"\b{pattern}\b", text, re.IGNORECASE) is not None


def check_wording(text: str, has_untrusted_link: bool, rules: dict) -> list[Finding]:
    text = unicodedata.normalize("NFKC", text)      # fold full-width and styled letters
    found = []
    asks_for_credentials = False
    for category, wording in rules["wording"].items():
        phrases = [p for p in wording["phrases"] if contains_phrase(text, p)]
        for phrase in phrases[:wording["max_hits"]]:
            found.append(Finding("wording", f"wording:{phrase}", wording["points"],
                                 f'{category.capitalize()} wording: "{phrase}"'))
        asks_for_credentials = asks_for_credentials or (category == "credentials" and bool(phrases))
    room = rules["wording_max_points"]              # wording alone must not make an email suspicious
    # The cap goes to the heaviest phrases first, not to whichever category is
    # listed first in the rules file (stable sort: ties keep their file order).
    for i in sorted(range(len(found)), key=lambda i: -found[i].points):
        allowed = min(found[i].points, room)
        if allowed < found[i].points:               # still shown, so the reader sees it was found
            found[i] = replace(found[i], points=allowed,
                               detail=f"{found[i].detail} (wording limit reached)")
        room -= allowed
    if asks_for_credentials and has_untrusted_link:
        found.append(finding("wording", "wording_with_link",
                             "Asks for credentials and includes an untrusted link", rules))
    return found


def attachment_finding(name: str, head: bytes, rules: dict) -> Optional[Finding]:
    # Windows ignores trailing dots and spaces, so "a.exe. " still runs.
    pieces = name.lower().rstrip(" .").split(".")
    if len(pieces) < 2:
        return None
    ending = pieces[-1]
    kinds = rules["attachment_extensions"]

    def make(rule: str, description: str) -> Finding:
        return finding("attachment", rule, f"{description}: {name}", rules)

    if head.startswith((b"MZ", b"\x7fELF")) and ending not in kinds["executable"]:
        return make("attachment_disguised", "Executable attachment disguised as a document")
    if ending in kinds["executable"]:
        if len(pieces) > 2 and pieces[-2].strip() in kinds["decoy"]:
            return make("attachment_disguised", "Executable attachment disguised as a document")
        return make("attachment_executable", "Executable attachment")
    if ending in kinds["macro"]:
        return make("attachment_macro", "Office attachment with macros")
    if ending in kinds["web_page"]:
        return make("attachment_web_page", "Web page attachment (can fake a login screen)")
    if ending in kinds["archive"]:
        return make("attachment_archive", "Archive attachment (contents not checked)")
    return None


def check_attachments(attachments: list[tuple[str, bytes]], rules: dict) -> list[Finding]:
    return [f for f in (attachment_finding(name, head, rules) for name, head in attachments) if f]


def check_history(sender_domain: Optional[str], history: Optional[SenderReputationRow],
                  rules: dict) -> Finding:
    """Always returns one finding, so the output says whether history was checked."""
    def note(detail: str) -> Finding:
        return Finding("history", "history", 0, detail)

    if not sender_domain:
        return note("not checked: no sender domain")
    if history is None:
        return note("not checked: no database")
    if history.times_seen == 0:
        return note("Sender domain not seen before")
    if history.times_flagged == 0:
        return note(f"Sender domain never flagged in {history.times_seen} earlier scans")

    detail = (f"Sender domain flagged as phishing in {history.times_flagged} "
              f"of {history.times_seen} earlier scans")
    if history.times_flagged * 2 >= history.times_seen:
        return Finding("history", "history", rules["points"]["history_mostly_flagged"],
                       detail, "high")
    return Finding("history", "history", rules["points"]["history_sometimes_flagged"], detail)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def severity_for(points: int) -> Severity:
    if points >= 30:
        return "high"
    return "medium" if points >= 10 else "low"


def build_indicators(findings: list[Finding], recipients: list[str]) -> list[ScanIndicatorRow]:
    """One indicator per rule, strongest first, so repeats cannot inflate the score."""
    by_rule: dict[str, list[Finding]] = {}
    for item in findings:
        by_rule.setdefault(item.rule, []).append(item)

    indicators = []
    strongest_first = sorted(by_rule.values(), key=lambda group: -group[0].points)
    for number, group in enumerate(strongest_first, start=1):
        first = group[0]
        # Redact before shortening, so a cut can never leave part of an address.
        detail = redact(one_line(first.detail), recipients)[:MAX_DETAIL_LENGTH]
        others = len({item.detail for item in group}) - 1
        if others:
            detail += f" (and {others} more)"
        indicators.append(ScanIndicatorRow(
            number, PLACEHOLDER_ID, first.type,
            first.severity or severity_for(first.points), first.points, detail))
    return indicators


def verdict_for(risk_score: int, rules: dict) -> Verdict:
    if risk_score >= rules["thresholds"]["phishing"]:
        return "phishing"
    return "suspicious" if risk_score >= rules["thresholds"]["suspicious"] else "clean"


def reputation_after(history: SenderReputationRow, sender_domain: str, verdict: Verdict,
                     scanned_at: str) -> SenderReputationRow:
    return SenderReputationRow(
        sender_domain=sender_domain,
        times_seen=history.times_seen + 1,
        times_flagged=history.times_flagged + (verdict == "phishing"),
        first_seen=history.first_seen or scanned_at,
        last_seen=scanned_at,
    )


def hash_recipient(address: str, hmac_key: Union[bytes, str]) -> str:
    key = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    return hmac.new(key, address.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


def analyze(text: str, hmac_key: Union[bytes, str],
            history: Optional[SenderReputationRow] = None,
            source: Source = "upload", rules: Optional[dict] = None) -> ScanResult:
    """Analyze one email held in memory.

    history is the sender domain's stored reputation (never_seen() if it has none),
    or None when there is no database to ask.
    """
    if not hmac_key:
        raise ValueError("an HMAC key is required: without one the recipient hash is guessable")
    if source not in ("upload", "gmail"):
        raise ValueError("source must be 'upload' or 'gmail'")
    started = time.perf_counter()
    now = datetime.now(timezone.utc)
    rules = rules or load_rules()

    content = prepare(text)
    email = parse_email(content)
    display_name, sender = mailbox(email.headers, "From")
    reply_to = mailbox(email.headers, "Reply-To")[1]
    recipients = recipient_addresses(content, email, {sender, reply_to})
    recipient = mailbox(email.headers, "To")[1]
    sender_domain = domain_of(sender)
    # The recipient's own organisation is a brand too, for this scan only.
    own = registrable_domain(domain_of(recipient) or "")
    if own and not is_listed(own, rules["free_mail_domains"]):
        rules = {**rules, "brands": [*rules["brands"], own.split(".")[0]],
                 "trusted_domains": [*rules["trusted_domains"], own]}
    subject = header_text(email.headers, "Subject") or ""
    sent_at = parse_sent_at(header_text(email.headers, "Date"))

    link_findings, has_untrusted_link = check_links(email.links + urls_in(subject), rules, sender_domain)
    findings = [
        *check_sender(display_name, sender, rules),
        *check_headers(email, sender, reply_to, sent_at, now, rules),
        *link_findings,
        *check_wording(f"{subject}\n{email.text}", has_untrusted_link, rules),
        *check_attachments(email.attachments, rules),
        check_history(sender_domain, history, rules),
    ]
    indicators = build_indicators(findings, recipients)
    risk_score = min(100, sum(item.points for item in indicators))
    verdict = verdict_for(risk_score, rules)

    reputation = None
    if sender_domain and history is not None:
        reputation = reputation_after(history, sender_domain, verdict, now.isoformat())

    scan = ScanRow(
        id=PLACEHOLDER_ID,
        created_at=now.isoformat(),
        sender_address=unless_recipient(sender, recipients),
        sender_domain=sender_domain,
        reply_to=unless_recipient(reply_to, recipients),
        # Redact before shortening, so a cut can never leave part of an address.
        subject=redact(subject, recipients)[:MAX_SUBJECT_LENGTH] or None,
        claimed_sent_at=sent_at.isoformat() if sent_at else None,
        recipient_domain=domain_of(recipient),
        recipient_hash=hash_recipient(recipient, hmac_key) if recipient else None,
        verdict=verdict,
        risk_score=risk_score,
        source=source,
        served_by=PLACEHOLDER_INSTANCE_ID,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return ScanResult(scan, indicators, reputation)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

VERDICT_HEADLINES = {
    "phishing": "LIKELY PHISHING",
    "suspicious": "SUSPICIOUS - treat with care",
    "clean": "NOT LIKELY PHISHING",
}


def read_email_file(path: str) -> str:
    """Read an email file in whatever encoding it is; bad bytes never stop a scan."""
    data = Path(path).read_bytes()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def format_summary(result: ScanResult) -> str:
    scan = result.scan
    lines = [
        f"Verdict:    {VERDICT_HEADLINES[scan.verdict]}",
        f"Risk score: {scan.risk_score}/100",
        f"From:       {scan.sender_address or scan.sender_domain or '-'}",
        f"Subject:    {scan.subject or '-'}",
        "",
        "Indicators:",
    ]
    for item in result.indicators:
        lines.append(f"  +{item.points:<3} {item.severity:<7} {item.type:<11} {item.detail}")
    return "\n".join(lines)


def main(argv: list[str], hmac_key: Union[bytes, str]) -> int:
    parser = argparse.ArgumentParser(description="Check an email file for signs of phishing.")
    parser.add_argument("file_path", help="email text file (.eml or .txt)")
    parser.add_argument("--json", action="store_true", help="print the full result as JSON")
    parser.add_argument("-c", "--config", help="alternative rules file")
    args = parser.parse_args(argv)

    try:
        rules = load_rules(args.config)
        text = read_email_file(args.file_path)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    result = analyze(text, hmac_key, rules=rules)
    print(json.dumps(asdict(result), indent=2) if args.json else format_summary(result))
    return 0


if __name__ == "__main__":
    # A terminal that cannot show a character in the subject must not crash the scan.
    sys.stdout.reconfigure(errors="replace")
    sys.exit(main(sys.argv[1:], os.getenv("RECIPIENT_HMAC_KEY") or DEV_ONLY_HMAC_KEY))
