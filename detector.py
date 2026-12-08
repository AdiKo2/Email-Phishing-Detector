import argparse
import re
import json
from urllib.parse import urlparse
from pathlib import Path
import os
import stat
import sys
import ipaddress
import difflib
import hashlib
import hmac
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email import message_from_string
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
from typing import Literal, Optional, Union


# Minimal fallback so the script still works if the config file is
# missing or broken. The real lists live in phish_config.json.
DEFAULT_CONFIG = {
    "trusted_domains": [],
    "blocked_domains": [],
    "suspicious_tlds": ["zip", "mov", "xyz", "top", "click", "tk", "ml", "gq"],
    "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl"],
    "multi_part_suffixes": ["co.il", "co.uk", "com.au"],
    "max_subdomains": 3,
    "suspicious_threshold": 3,
    "email_threshold": 6,
    "weights": {
        "blocked_domain": 5, "ip_address_host": 3, "userinfo_at_sign": 3,
        "lookalike_domain": 4, "display_text_mismatch": 4,
        "trusted_brand_in_subdomain": 3, "punycode": 2, "suspicious_tld": 2,
        "url_shortener": 1, "many_subdomains": 1, "non_standard_port": 1,
        "plain_http": 1, "unknown_domain": 1,
    },
}

DEFAULT_KEYWORDS = {
    "categories": {
        "urgency": {"weight": 2, "max_hits": 2, "phrases": ["urgent", "immediately", "action required"]},
        "threats": {"weight": 3, "max_hits": 2, "phrases": ["account will be suspended", "suspicious activity"]},
        "credentials": {"weight": 3, "max_hits": 2, "phrases": ["password", "verify your account"]},
    },
    "combo_bonus": {"credentials+link": 3},
}

DEFAULT_DETECTOR_DATA = {"domains": DEFAULT_CONFIG, "keywords": DEFAULT_KEYWORDS}
URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"')\]]+""", re.IGNORECASE)
DOMAINISH_RE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)

# Any recipient header line (with folded continuation lines), wherever it appears.
RECIPIENT_LINE_RE = re.compile(
    r"^[ \t>]*(?:To|Cc|Bcc|Delivered-To|X-Original-To):(.*(?:\n[ \t]+.*)*)",
    re.IGNORECASE | re.MULTILINE,
)

# Placeholders until the app runs on AWS. The instance ID will come from IMDSv2;
# the real ids are assigned by the DB (api.py/db.py replace the placeholder ids).
# The HMAC key is supplied by the caller (see analyze_text); this module never reads secrets.
PLACEHOLDER_INSTANCE_ID = "i-0000000000000000"
PLACEHOLDER_ID = 1

Verdict = Literal["phishing", "suspicious", "clean"]
Source = Literal["upload", "gmail"]
IndicatorType = Literal["link", "sender", "wording", "attachment", "history", "header"]
Severity = Literal["low", "medium", "high"]


# Result tables (see docs/data-model.md). Each instance is one row.
# Timestamps are ISO 8601 strings.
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
    scan_id: int                        # foreign key -> scans.id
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
    sender_reputation: Optional[SenderReputationRow]   # None without a sender domain

def warn_if_writable_by_others(path: str) -> None:
    if os.stat(path).st_mode & stat.S_IWOTH:
        print(f"warning: {path} is writable by others", file=sys.stderr)

def load_json_file(path_arg, env_path, filename, default, label):
    """Return the first readable JSON file among: option, env_path (resolved by the caller), file next to script."""
    fallback = str(Path(__file__).resolve().with_name(filename))
    for path in filter(None, (path_arg, env_path, fallback)):
        if not os.path.isfile(path):
            if path != fallback:
                print(f"warning: {label} file {path} not found; trying next location", file=sys.stderr)
            continue
        warn_if_writable_by_others(path)
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"warning: could not read {label} {path}: {e}; using defaults", file=sys.stderr)
            return default
    print(f"warning: no {label} file found; using built-in defaults", file=sys.stderr)
    return default


def extract_links(text: str) -> list[str]:
    raw_links = URL_RE.findall(text)
    return [link.rstrip(".,;:!?)'\"") for link in raw_links]

def extract_domain_from_link(raw_link: str) -> str:
    if not raw_link.lower().startswith(("http://", "https://")):
        raw_link = "http://" + raw_link

    hostname = (urlparse(raw_link).hostname or "").lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    return hostname

def is_trusted_domain(domain: str, trusted_domains: list[str]) -> bool:
    domain = domain.lower().rstrip(".")
    for trusted in trusted_domains:
        trusted = trusted.lower().lstrip(".")
        if domain == trusted or domain.endswith(f".{trusted}"):
            return True
    return False


def registrable_domain(host: str, multi_part_suffixes: list[str]) -> str:
    """'mail.google.co.uk' -> 'google.co.uk', 'a.b.google.com' -> 'google.com'."""
    labels = host.split(".")
    for suffix in multi_part_suffixes:
        if host == suffix or host.endswith("." + suffix):
            return ".".join(labels[-(suffix.count(".") + 2):])
    return ".".join(labels[-2:])


def score_link(link: str, domain_config: dict) -> tuple[int, list[str]]:
    """Return (score, reasons) for one link, using the weights from the config."""
    weights = domain_config.get("weights", {})
    trusted = domain_config.get("trusted_domains", [])
    blocked = domain_config.get("blocked_domains", [])
    suffixes = domain_config.get("multi_part_suffixes", [])
    score = 0
    reasons: list[str] = []

    def add(reason: str) -> None:
        nonlocal score
        score += weights.get(reason, 0)
        reasons.append(reason)

    full = link if link.lower().startswith(("http://", "https://")) else "http://" + link
    parsed = urlparse(full)
    host = extract_domain_from_link(link)

    if is_trusted_domain(host, trusted):
        return 0, []                      # trusted links add nothing

    if is_trusted_domain(host, blocked):
        add("blocked_domain")
    if "@" in parsed.netloc:
        add("userinfo_at_sign")
    if link.lower().startswith("http://"):
        add("plain_http")
    try:
        port = parsed.port
    except ValueError:                    # e.g. "host:abc"
        port = -1
    if port is not None and port not in (80, 443):
        add("non_standard_port")

    try:
        ipaddress.ip_address(host)
        add("ip_address_host")
        return score, reasons             # domain checks below make no sense for an IP
    except ValueError:
        pass

    if any(label.startswith("xn--") for label in host.split(".")):
        add("punycode")
    if host.rsplit(".", 1)[-1] in domain_config.get("suspicious_tlds", []):
        add("suspicious_tld")
    if is_trusted_domain(host, domain_config.get("url_shorteners", [])):
        add("url_shortener")

    base = registrable_domain(host, suffixes)
    subdomain = host[: -len(base)].rstrip(".")
    if subdomain and subdomain.count(".") + 1 > domain_config.get("max_subdomains", 3):
        add("many_subdomains")

    base_name = base.split(".")[0]
    for t in trusted:
        brand = registrable_domain(t.lower(), suffixes).split(".")[0]
        if brand in subdomain.split("."):
            add("trusted_brand_in_subdomain")       # e.g. paypal.com.evil.xyz
            break
    for t in trusted:
        brand = registrable_domain(t.lower(), suffixes).split(".")[0]
        if base_name != brand and difflib.SequenceMatcher(None, base_name, brand).ratio() >= 0.8:
            add("lookalike_domain")                 # e.g. gooogle.com, paypa1.com
            break

    add("unknown_domain")
    return score, reasons

def detect_phishy_keywords(text: str, keywords_config: dict) -> tuple[int, dict[str, list[str]]]:
    """Scan text for phishing phrases using per-category weights and max_hits."""
    categories = keywords_config.get("categories", {})
    total_score = 0
    matched_by_category: dict[str, list[str]] = {}

    for category, rules in categories.items():
        weight = rules.get("weight", 1)
        max_hits = rules.get("max_hits", 1)
        phrases = rules.get("phrases", [])

        hits: list[str] = []
        for phrase in phrases:
            # \b ensures whole-word/phrase matching (e.g., "password" won't match subwords)
            pattern = rf"\b{re.escape(phrase)}\b"
            matches = re.findall(pattern, text, flags=re.IGNORECASE)
            if matches:
                hits.extend([phrase] * len(matches))

        if hits:
            capped_hits = hits[:max_hits]
            matched_by_category[category] = capped_hits
            total_score += len(capped_hits) * weight

    return total_score, matched_by_category


def header_text(message: Message, name: str) -> Optional[str]:
    """Return a header as one decoded line, or None if it is missing or empty."""
    value = message.get(name)
    if value is None:
        return None
    try:
        value = str(make_header(decode_header(value)))
    except (ValueError, LookupError):   # broken encoded word or unknown charset
        value = str(value)
    return " ".join(value.split()) or None


def header_addresses(values: list) -> list[str]:
    """Lowercase addresses found in header values; unparseable entries are skipped."""
    addresses = (address.lower() for _, address in getaddresses([str(v) for v in values]))
    return [a for a in addresses if "@" in a.strip("@")]


def first_address(message: Message, name: str) -> Optional[str]:
    return next(iter(header_addresses(message.get_all(name, [])[:1])), None)


def recipient_addresses(content: str, message: Message) -> list[str]:
    """Every recipient address in the email, so it can be kept out of the output."""
    values = RECIPIENT_LINE_RE.findall(content)
    for name in ("To", "Cc", "Bcc", "Delivered-To", "X-Original-To"):
        values.extend(message.get_all(name, []))
    # Longest first, so one address inside another does not leave a remainder.
    return sorted(set(header_addresses(values)), key=len, reverse=True)


def redact(text: Optional[str], recipients: list[str]) -> Optional[str]:
    """Replace recipient addresses, plain or URL-encoded, with a marker."""
    if text is None:
        return None
    for address in recipients:
        local, _, domain = address.rpartition("@")
        pattern = f"{re.escape(local)}(?:@|%40){re.escape(domain)}"
        text = re.sub(pattern, "[recipient]", text, flags=re.IGNORECASE)
    return text


def parse_sent_at(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    try:
        sent_at = parsedate_to_datetime(value)
        if sent_at.tzinfo is None:
            sent_at = sent_at.replace(tzinfo=timezone.utc)
        return sent_at.isoformat()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def severity_for(points: int) -> Severity:
    if points >= 4:
        return "high"
    return "medium" if points >= 2 else "low"


def analyze_text(content: str, domain_config: dict, keywords_config: dict,
                 hmac_key: Union[bytes, str],
                 source: Source = "upload",
                 reputation: Optional[SenderReputationRow] = None,
                 history_checked: bool = False) -> ScanResult:
    """Analyze one email held in memory. Nothing is written anywhere.

    The caller (api.py) may pass the sender's stored reputation and set
    history_checked=True; the detector then adds a `history` indicator.
    Without history_checked (the CLI) no history indicator is added.
    """
    started = time.perf_counter()
    created_at = datetime.now(timezone.utc).isoformat()
    content = content.lstrip("\ufeff\r\n")
    message = message_from_string(content)
    recipients = recipient_addresses(content, message)

    suspicious_threshold = domain_config.get("suspicious_threshold", 3)
    email_threshold = domain_config.get("email_threshold", 6)
    weights = domain_config.get("weights", {})
    indicators: list[ScanIndicatorRow] = []

    def add_indicator(kind: IndicatorType, points: int, detail: str) -> None:
        indicators.append(ScanIndicatorRow(len(indicators) + 1, PLACEHOLDER_ID, kind,
                                           severity_for(points), points,
                                           redact(detail, recipients)))

    # 1. Link & domain check
    links = extract_links(content)
    max_link_score = 0
    for link in links:
        link_score, reasons = score_link(link, domain_config)
        max_link_score = max(max_link_score, link_score)
        for reason in reasons:
            add_indicator("link", weights.get(reason, 0), f"{reason}: {link}")

    # 2. Phishy keyword check
    keyword_score, matched_keywords = detect_phishy_keywords(content, keywords_config)
    categories = keywords_config.get("categories", {})
    for category, phrases in matched_keywords.items():
        for phrase in phrases:
            add_indicator("wording", categories[category].get("weight", 1), f"{category}: {phrase}")

    # Apply combo_bonus if credentials phrases appear alongside at least one link
    if links and "credentials" in matched_keywords:
        combo_bonus = keywords_config.get("combo_bonus", {}).get("credentials+link", 0)
        if combo_bonus:
            keyword_score += combo_bonus
            add_indicator("wording", combo_bonus, "credentials wording together with a link")

    # 2b. History (placeholder logic): prior scans of this sender domain from the caller.
    sender_for_history = first_address(message, "From")
    if history_checked and sender_for_history and sender_for_history not in recipients:
        if reputation is None:
            add_indicator("history", 0, "first time this sender domain is seen")
        elif reputation.times_flagged > 0:
            history_points = min(3, reputation.times_flagged)
            add_indicator("history", history_points,
                          f"sender domain flagged as phishing {reputation.times_flagged} "
                          f"of {reputation.times_seen} earlier scans")
            keyword_score += history_points
        else:
            add_indicator("history", 0, f"sender domain seen {reputation.times_seen} earlier scans, never flagged")

    # 3. Final score and verdict (placeholder scaling to 0-100)
    total_score = max_link_score + keyword_score
    risk_score = max(0, min(100, total_score * 10))
    if total_score >= email_threshold:
        verdict: Verdict = "phishing"
    elif max_link_score >= suspicious_threshold or total_score > 0:
        verdict = "suspicious"
    else:
        verdict = "clean"

    # 4. Headers. A sender or reply-to that is also a recipient (self-spoofing)
    # is left out, because recipient addresses must never be stored.
    sender = first_address(message, "From")
    sender_domain = sender.rpartition("@")[2] if sender else None
    reply_to = first_address(message, "Reply-To")
    recipient = first_address(message, "To")
    recipient_domain = recipient_hash = None
    key = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
    if recipient:
        recipient_domain = recipient.rpartition("@")[2]
        recipient_hash = hmac.new(key, recipient.encode("utf-8", "replace"),
                                  hashlib.sha256).hexdigest()

    scan = ScanRow(
        id=PLACEHOLDER_ID,
        created_at=created_at,
        sender_address=None if sender in recipients else sender,
        sender_domain=sender_domain,
        reply_to=None if reply_to in recipients else reply_to,
        subject=redact(header_text(message, "Subject"), recipients),
        claimed_sent_at=parse_sent_at(header_text(message, "Date")),
        recipient_domain=recipient_domain,
        recipient_hash=recipient_hash,
        verdict=verdict,
        risk_score=risk_score,
        source=source,
        served_by=PLACEHOLDER_INSTANCE_ID,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )

    # Projected reputation after this scan; db.save_scan returns the stored row.
    new_reputation = None
    if sender_domain:
        seen = reputation.times_seen if reputation else 0
        flagged = reputation.times_flagged if reputation else 0
        new_reputation = SenderReputationRow(
            sender_domain, seen + 1, flagged + int(verdict == "phishing"),
            reputation.first_seen if reputation else created_at, created_at)

    return ScanResult(scan, indicators, new_reputation)


def analyze_file(file_path: str, domain_config: dict, keywords_config: dict,
                 hmac_key: Union[bytes, str]) -> Optional[ScanResult]:
    try:
        content = Path(file_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        print(f"Error: Could not find the file at '{file_path}'", file=sys.stderr)
        return None
    return analyze_text(content, domain_config, keywords_config, hmac_key)


def main() -> ScanResult:
    parser = argparse.ArgumentParser(description="Scan a text file for links and phishing keywords.")
    parser.add_argument("file_path", help="Path to the text file to scan")
    parser.add_argument(
        "-c", "--config",
        default=None,
        help="Optional path to detector_keywords.json",
    )
    args = parser.parse_args()

    detector_data = load_json_file(
        path_arg=args.config,
        env_path=None,
        filename="detector_keywords.json",
        default=DEFAULT_DETECTOR_DATA,
        label="detector keywords",
    )
    domain_config = detector_data.get("domains", {})
    keywords_config = detector_data.get("keywords", {})

    # Standalone run has no secret source: fixed dev-only key (use cli.py or the API for real use).
    result = analyze_file(args.file_path, domain_config, keywords_config,
                          b"dev-only-standalone-detector-key")

    if result is None:
        sys.exit(2)
    #print_result(result)
    return result

if __name__ == "__main__":
    main()