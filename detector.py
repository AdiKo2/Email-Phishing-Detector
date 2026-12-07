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
from dataclasses import dataclass, fields
from typing import Optional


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

RECEIVER_RE = re.compile(r"^\s*To:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
SENDER_RE = re.compile(r"^\s*From:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)

# Result tables. Each class is one table, each instance is one row.
@dataclass
class EmailRow:                 # table: emails
    email_id: int               # primary key
    file: str
    sender: Optional[str]       # NULL when the text has no "From:" line
    receiver: Optional[str]     # NULL when the text has no "To:" line
    link_score: int             # highest single link score
    keyword_score: int          # wording score, combo bonus included
    total_score: int
    verdict: str                # "SUSPICIOUS" or "OK"


@dataclass
class LinkRow:                  # table: links
    link_id: int                # primary key
    email_id: int               # foreign key -> emails.email_id
    url: str
    domain: str
    status: str                 # TRUSTED / UNTRUSTED / SUSPICIOUS
    score: int


@dataclass
class IndicatorRow:             # table: indicators
    indicator_id: int           # primary key
    email_id: int               # foreign key -> emails.email_id
    link_id: Optional[int]      # foreign key -> links.link_id, NULL for wording
    source: str                 # "link", "keyword" or "combo"
    indicator: str              # e.g. "lookalike_domain", "credentials"
    value: str                  # the link or phrase that triggered it
    points: int


@dataclass
class ScanResult:
    email: EmailRow
    links: list[LinkRow]
    indicators: list[IndicatorRow]

def warn_if_writable_by_others(path: str) -> None:
    if os.stat(path).st_mode & stat.S_IWOTH:
        print(f"warning: {path} is writable by others", file=sys.stderr)

def load_json_file(path_arg, env_var, filename, default, label):
    """Return the first readable JSON file among: option, env var, file next to script."""
    fallback = str(Path(__file__).resolve().with_name(filename))
    for path in filter(None, (path_arg, os.getenv(env_var), fallback)):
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


def extract_receiver(text: str) -> Optional[str]:
    """Return the value of the first 'To:' line, or None if there is none."""
    match = RECEIVER_RE.search(text)
    return match.group(1) if match else None

def extract_sender(text: str) -> Optional[str]:
    """Return the value of the first 'From:' line, or None if there is none."""
    match = SENDER_RE.search(text)
    return match.group(1) if match else None


def analyze_file(file_path: str, domain_config: dict, keywords_config: dict) -> Optional[ScanResult]:
    try:
        content = Path(file_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        print(f"Error: Could not find the file at '{file_path}'", file=sys.stderr)
        return None

    email_id = 1                  # one email per run for now
    trusted_domains = domain_config.get("trusted_domains", [])
    weights = domain_config.get("weights", {})
    suspicious_threshold = domain_config.get("suspicious_threshold", 3)
    email_threshold = domain_config.get("email_threshold", 6)
    link_rows: list[LinkRow] = []
    indicator_rows: list[IndicatorRow] = []

    def add_indicator(link_id, source, indicator, value, points):
        indicator_rows.append(IndicatorRow(len(indicator_rows) + 1, email_id, link_id,
                                           source, indicator, value, points))

    # 1. Link & domain check
    links = extract_links(content)
    for link_id, link in enumerate(links, start=1):
        domain = extract_domain_from_link(link)
        link_score, reasons = score_link(link, domain_config)
        if is_trusted_domain(domain, trusted_domains):
            status = "TRUSTED"
        elif link_score >= suspicious_threshold:
            status = "SUSPICIOUS"
        else:
            status = "UNTRUSTED"
        link_rows.append(LinkRow(link_id, email_id, link, domain, status, link_score))
        for reason in reasons:
            add_indicator(link_id, "link", reason, link, weights.get(reason, 0))
    max_link_score = max((row.score for row in link_rows), default=0)

    # 2. Phishy keyword check
    keyword_score, matched_keywords = detect_phishy_keywords(content, keywords_config)
    categories = keywords_config.get("categories", {})
    for category, phrases in matched_keywords.items():
        for phrase in phrases:
            add_indicator(None, "keyword", category, phrase, categories[category].get("weight", 1))

    # Apply combo_bonus if credentials phrases appear alongside at least one link
    if links and "credentials" in matched_keywords:
        combo_bonus = keywords_config.get("combo_bonus", {}).get("credentials+link", 0)
        if combo_bonus:
            keyword_score += combo_bonus
            add_indicator(None, "combo", "credentials+link", "", combo_bonus)

    # 3. Final score and verdict
    total_score = max_link_score + keyword_score
    suspicious = max_link_score >= suspicious_threshold or total_score >= email_threshold
    email_row = EmailRow(email_id, file_path, extract_sender(content) , extract_receiver(content), max_link_score,
                         keyword_score, total_score, "SUSPICIOUS" if suspicious else "OK")

    return ScanResult(email_row, link_rows, indicator_rows)


def print_table(name: str, row_type, rows: list) -> None:
    """Print rows like an SQL client does: header, separator, one line per row."""
    columns = [f.name for f in fields(row_type)]
    cells = [["NULL" if getattr(r, c) is None else str(getattr(r, c)) for c in columns] for r in rows]
    widths = [max([len(c)] + [len(row[i]) for row in cells]) for i, c in enumerate(columns)]
    print(f"{name} ({len(rows)} row{'s' if len(rows) != 1 else ''})")
    print(" | ".join(c.ljust(w) for c, w in zip(columns, widths)))
    print("-+-".join("-" * w for w in widths))
    for row in cells:
        print(" | ".join(v.ljust(w) for v, w in zip(row, widths)))
    print()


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
        env_var="DETECTOR_KEYWORDS_FILE",
        filename="detector_keywords.json",
        default=DEFAULT_DETECTOR_DATA,
        label="detector keywords",
    )
    domain_config = detector_data.get("domains", {})
    keywords_config = detector_data.get("keywords", {})

    result = analyze_file(args.file_path, domain_config, keywords_config)

    if result is None:
        sys.exit(2)
    #print_result(result)
    return result

if __name__ == "__main__":
    main()