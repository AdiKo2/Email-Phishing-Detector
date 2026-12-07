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


def analyze_file(file_path: str, domain_config: dict, keywords_config: dict) -> None:
    try:
        content = Path(file_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        print(f"Error: Could not find the file at '{file_path}'")
        return

    # 1. Link & domain check
    trusted_domains = domain_config.get("trusted_domains", [])
    suspicious_threshold = domain_config.get("suspicious_threshold", 3)
    links = extract_links(content)
    max_link_score = 0
    if not links:
       print("No links found.")
    else:
       print(f"Found {len(links)} link(s):")
       for link in links:
           domain = extract_domain_from_link(link)
           link_score, reasons = score_link(link, domain_config)
           if is_trusted_domain(domain, trusted_domains):
               status = "TRUSTED"
           elif link_score >= suspicious_threshold:
               status = "SUSPICIOUS"
           else:
               status = "UNTRUSTED"
           max_link_score = max(max_link_score, link_score)
           detail = f" ({', '.join(reasons)})" if reasons else ""
           print(f"- {link} -> {domain} [{status}] score: {link_score}{detail}")
    # 2. Phishy keyword check
    keyword_score, matched_keywords = detect_phishy_keywords(content, keywords_config)

    # Apply combo_bonus if credentials phrases appear alongside at least one link
    combo_bonus = 0
    if links and "credentials" in matched_keywords:
        combo_bonus = keywords_config.get("combo_bonus", {}).get("credentials+link", 0)
        keyword_score += combo_bonus

    print()
    if not matched_keywords:
        print("No phishy keywords found.")
    else:
        print(f"Phishy keywords detected (score: {keyword_score}):")
        for category, phrases in matched_keywords.items():
            print(f"- {category}: {', '.join(phrases)}")
        if combo_bonus:
            print(f"- combo bonus (credentials+link): +{combo_bonus}")

    # 3. Final score and verdict
    email_threshold = domain_config.get("email_threshold", 6)
    total_score = max_link_score + keyword_score

    print()
    print(f"Total score: {total_score} (highest link: {max_link_score}, wording: {keyword_score})")
    if max_link_score >= suspicious_threshold or total_score >= email_threshold:
        print(f"Verdict: SUSPICIOUS (threshold: {email_threshold})")
    else:
        print(f"Verdict: looks OK (threshold: {email_threshold})")



def main() -> None:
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

    analyze_file(args.file_path, domain_config, keywords_config)

if __name__ == "__main__":
    main()