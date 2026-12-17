#!/usr/bin/env python3
"""Preview or apply source-backed updates to the six IP/domain lists."""

from __future__ import annotations

import argparse
import difflib
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Iterable


ROOT = Path(__file__).resolve().parent
MAX_SOURCE_BYTES = 16 * 1024 * 1024
REQUEST_TIMEOUT = 30
USER_AGENT = "ip-domain-list-updater/1.0"

ASNS_BY_FILE = {
    "Apple_IPV4_List.txt": (714, 6185),
    "Meta_IPV4_List.txt": (32934, 63293, 54115, 11917),
    "Telegram_IPV4_List.txt": (62014, 59930, 62041, 44907, 211157),
}

EXPECTED_ASN_NAMES = {
    714: ("apple",),
    6185: ("apple",),
    32934: ("meta",),
    63293: ("meta",),
    54115: ("facebook", "meta"),
    11917: ("whatsapp", "meta"),
    62014: ("telegram",),
    59930: ("telegram",),
    62041: ("telegram",),
    44907: ("telegram",),
    211157: ("telegram",),
}

DOMAIN_URLS = {
    "whatsapp_feed": (
        "https://raw.githubusercontent.com/"
        "Bundy01/meta-blocklists/main/meta-domains.txt"
    ),
    "apple_guide": "https://support.apple.com/en-us/101555",
    "apple_telemetry": (
        "https://raw.githubusercontent.com/"
        "j3n0v4/apple-telemetry-blocklist/main/blocklist.txt"
    ),
    "telegram_geosite": (
        "https://raw.githubusercontent.com/"
        "v2fly/domain-list-community/master/data/telegram"
    ),
    "telegram_downloads": "https://telegram.org/dl",
    "telegram_api": "https://core.telegram.org/api",
    "telegram_bot_api": "https://core.telegram.org/bots/api",
}

TELEGRAM_CIDR_URL = "https://core.telegram.org/resources/cidr.txt"
IPVERSE_ASN_URL = (
    "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/"
    "as/{asn}/aggregated.json"
)
RIPESTAT_ASN_URL = (
    "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
)

WHATSAPP_SUFFIXES = (
    "whatsapp.net",
    "whatsapp.com",
    "whatsapp.org",
    "whatsapp.biz",
    "wa.me",
)

APPLE_DOMAIN_ROOTS = (
    "apple.com",
    "apple.com.cn",
    "apple.news",
    "apple-cloudkit.com",
    "apple-dns.net",
    "apple-livephotoskit.com",
    "apple-mapkit.com",
    "appleschoolcontent.com",
    "appattest.apple.com",
    "apps-marketplace.apple.com",
    "cdn-apple.com",
    "icloud.com",
    "icloud.com.cn",
    "icloud-content.com",
    "icloud.apple.com",
    "itunes.com",
    "mac.com",
    "me.com",
    "mzstatic.com",
    "apzones.com",
    "vertexsmb.com",
)

DOMAIN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_@-])(?:\*\.)?"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9_-])"
)

IPV4_FILES = tuple(ASNS_BY_FILE)
DOMAIN_FILES = (
    "Meta_WhatsApp_Domains_List.txt",
    "Apple_Domains_List.txt",
    "Telegram_Domains_List.txt",
)
ALL_FILES = IPV4_FILES + DOMAIN_FILES


class UpdateError(Exception):
    """Raised when a source or a list fails validation."""


@dataclass(frozen=True)
class Proposal:
    filename: str
    current_lines: tuple[str, ...]
    proposed_lines: tuple[str, ...]
    source_count: int
    additions: tuple[str, ...]
    preserved_unlisted: tuple[str, ...]

    @property
    def changed(self) -> bool:
        return self.current_lines != self.proposed_lines


def fetch_text(url: str) -> str:
    """Fetch a bounded UTF-8 document over HTTPS."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise UpdateError(f"Refusing non-HTTPS source: {url}")

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json,text/plain,text/html,*/*",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            final_url = urllib.parse.urlsplit(response.geturl())
            if final_url.scheme != "https":
                raise UpdateError(f"Source redirected away from HTTPS: {url}")
            content = response.read(MAX_SOURCE_BYTES + 1)
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise UpdateError(f"Unable to fetch {url}: {exc}") from exc

    if len(content) > MAX_SOURCE_BYTES:
        raise UpdateError(f"Source exceeds the {MAX_SOURCE_BYTES}-byte limit: {url}")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UpdateError(f"Source is not valid UTF-8: {url}") from exc


def fetch_json(url: str, fetcher: Callable[[str], str]) -> dict:
    try:
        value = json.loads(fetcher(url))
    except json.JSONDecodeError as exc:
        raise UpdateError(f"Invalid JSON from {url}: {exc}") from exc
    if not isinstance(value, dict):
        raise UpdateError(f"Expected a JSON object from {url}")
    return value


def normalize_domain(value: str) -> str:
    value = value.strip().strip("\"'").lower()
    if value.startswith("||"):
        value = value[2:]
        if value.endswith("^"):
            value = value[:-1]
    value = value.rstrip(".")

    if value.startswith("*."):
        value = value[2:]
    if not value or "*" in value or any(char.isspace() for char in value):
        raise ValueError(f"invalid domain name: {value!r}")

    labels = value.split(".")
    if len(labels) < 2:
        raise ValueError(f"domain needs at least two labels: {value!r}")
    ascii_labels = []
    for label in labels:
        try:
            label = label.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"invalid IDN label in {value!r}") from exc
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
        ):
            raise ValueError(f"invalid domain label in {value!r}")
        ascii_labels.append(label)
    if not re.fullmatch(
        r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})", ascii_labels[-1]
    ):
        raise ValueError(f"invalid top-level domain in {value!r}")

    normalized = ".".join(ascii_labels)
    if len(normalized) > 253:
        raise ValueError(f"domain exceeds 253 characters: {value!r}")
    return normalized


def is_under_suffix(domain: str, suffixes: Iterable[str]) -> bool:
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in suffixes)


def is_apple_related(domain: str) -> bool:
    return "apple" in domain or is_under_suffix(domain, APPLE_DOMAIN_ROOTS)


def _domain_fields(line: str) -> list[str]:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("!", ";")):
        return []
    fields = line.split()
    try:
        ipaddress.ip_address(fields[0])
    except ValueError:
        return fields[:1]
    return fields[1:]


def parse_whatsapp_feed(text: str) -> set[str]:
    domains: set[str] = set()
    for line in text.splitlines():
        for field in _domain_fields(line):
            candidate = field.lower().rstrip(".")
            if not any(
                candidate == suffix or candidate.endswith("." + suffix)
                for suffix in WHATSAPP_SUFFIXES
            ):
                continue
            try:
                domains.add(normalize_domain(candidate))
            except ValueError as exc:
                raise UpdateError(
                    f"Invalid WhatsApp hostname in Bundy01 feed: {field!r}"
                ) from exc
    if len(domains) < 1000:
        raise UpdateError(
            "Bundy01 WhatsApp feed produced fewer than 1,000 validated domains; "
            "source format or suffix coverage may have changed."
        )
    return domains


class VisibleTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_depth = 0
        self.text: list[str] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "noscript"):
            self._ignored_depth += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript") and self._ignored_depth:
            self._ignored_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._ignored_depth and data.strip():
            self.text.append(" ".join(data.split()))


def domain_tokens(text: str) -> set[str]:
    found = set()
    for match in DOMAIN_TOKEN_RE.finditer(text):
        try:
            found.add(normalize_domain(match.group(0)))
        except ValueError:
            continue
    return found


def parse_apple_guide(html: str) -> set[str]:
    parser = VisibleTextParser()
    parser.feed(html)
    domains = domain_tokens("\n".join(parser.text))
    if len(domains) < 20:
        raise UpdateError(
            "Apple enterprise host guide yielded fewer than 20 domain patterns."
        )
    return domains


def parse_apple_telemetry(text: str) -> set[str]:
    domains = set()
    for line in text.splitlines():
        for field in _domain_fields(line):
            try:
                domain = normalize_domain(field)
            except ValueError as exc:
                raise UpdateError(
                    f"Invalid domain in Apple telemetry feed: {field!r}"
                ) from exc
            if is_apple_related(domain):
                domains.add(domain)
    if len(domains) < 10:
        raise UpdateError(
            "Apple telemetry feed yielded fewer than 10 Apple-related domains."
        )
    return domains


def parse_v2fly_domains(text: str) -> set[str]:
    domains = set()
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if value.startswith("include:"):
            raise UpdateError(
                "V2Fly Telegram feed now contains an include directive; "
                "review before enabling recursive source expansion."
            )
        try:
            domains.add(normalize_domain(value))
        except ValueError as exc:
            raise UpdateError(f"Invalid V2Fly Telegram domain: {value!r}") from exc
    if len(domains) < 10:
        raise UpdateError("V2Fly Telegram feed yielded fewer than 10 domains.")
    return domains


def parse_telegram_page(html: str, base_url: str) -> set[str]:
    parser = VisibleTextParser()
    parser.feed(html)
    domains = {
        domain
        for domain in domain_tokens("\n".join(parser.text))
        if domain == "telegram.org" or domain.endswith(".telegram.org")
    }
    for href in parser.hrefs:
        host = urllib.parse.urlsplit(urllib.parse.urljoin(base_url, href)).hostname
        if not host:
            continue
        host = host.lower().rstrip(".")
        if host == "telegram.org" or host.endswith(".telegram.org"):
            try:
                domains.add(normalize_domain(host))
            except ValueError as exc:
                raise UpdateError(
                    f"Invalid Telegram hostname in official link: {host!r}"
                ) from exc
    return domains


def _parse_ipv4_networks(
    lines: Iterable[str], source: str, allow_ipv6: bool = False
) -> list[ipaddress.IPv4Network]:
    networks = []
    for line_number, line in enumerate(lines, start=1):
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise UpdateError(
                f"Invalid IPv4 CIDR at {source}:{line_number}: {value!r}"
            ) from exc
        if network.version == 6:
            if allow_ipv6:
                continue
            raise UpdateError(
                f"Unexpected IPv6 prefix in IPv4 source {source}:{line_number}"
            )
        networks.append(network)
    return networks


def collapse_ipv4(networks: Iterable[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    try:
        return list(ipaddress.collapse_addresses(networks))
    except (TypeError, ValueError) as exc:
        raise UpdateError(f"Unable to collapse IPv4 networks: {exc}") from exc


def _asn_networks(asn: int, fetcher: Callable[[str], str]) -> list[ipaddress.IPv4Network]:
    ipverse_url = IPVERSE_ASN_URL.format(asn=asn)
    payload = fetch_json(ipverse_url, fetcher)
    if payload.get("asn") != asn:
        raise UpdateError(f"IPverse returned the wrong ASN for AS{asn}")
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        raise UpdateError(f"IPverse metadata missing for AS{asn}")
    description = str(metadata.get("description", "")).lower()
    handle = str(metadata.get("handle", "")).lower()
    expected = EXPECTED_ASN_NAMES[asn]
    if not any(marker in description or marker in handle for marker in expected):
        raise UpdateError(
            f"IPverse identity mismatch for AS{asn}: "
            f"{metadata.get('description')!r} / {metadata.get('handle')!r}"
        )
    all_prefixes = payload.get("prefixes")
    if not isinstance(all_prefixes, dict):
        raise UpdateError(f"IPverse prefix data missing for AS{asn}")
    raw_prefixes = all_prefixes.get("ipv4")
    if not isinstance(raw_prefixes, list) or not raw_prefixes:
        raise UpdateError(f"IPverse has no IPv4 prefixes for AS{asn}")
    ipverse_networks = _parse_ipv4_networks(raw_prefixes, f"IPverse AS{asn}")

    ripe_url = RIPESTAT_ASN_URL.format(asn=asn)
    ripe_payload = fetch_json(ripe_url, fetcher)
    try:
        ripe_prefixes = ripe_payload["data"]["prefixes"]
    except (KeyError, TypeError) as exc:
        raise UpdateError(f"RIPEstat response has no prefix data for AS{asn}") from exc
    ripe_lines = [
        item["prefix"]
        for item in ripe_prefixes
        if isinstance(item, dict) and isinstance(item.get("prefix"), str)
    ]
    ripe_networks = _parse_ipv4_networks(
        ripe_lines, f"RIPEstat AS{asn}", allow_ipv6=True
    )
    if not ripe_networks:
        raise UpdateError(f"RIPEstat has no IPv4 routes for AS{asn}")

    if collapse_ipv4(ipverse_networks) != collapse_ipv4(ripe_networks):
        raise UpdateError(
            f"IPverse and RIPEstat IPv4 coverage differs for AS{asn}; "
            "refusing to build an update."
        )
    return ipverse_networks


def parse_telegram_cidr_file(text: str) -> list[ipaddress.IPv4Network]:
    networks = _parse_ipv4_networks(
        text.splitlines(), "Telegram official CIDR file", allow_ipv6=True
    )
    if not networks:
        raise UpdateError("Telegram official CIDR file contained no IPv4 networks.")
    return networks


def _read_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise UpdateError(f"Unable to read {path}: {exc}") from exc
    return text.splitlines()


def _domain_proposal(
    filename: str, current_lines: list[str], sources: set[str]
) -> Proposal:
    current_order = []
    current = set()
    for line_number, line in enumerate(current_lines, start=1):
        if not line.strip():
            continue
        try:
            domain = normalize_domain(line)
        except ValueError as exc:
            raise UpdateError(
                f"Invalid domain in {filename}:{line_number}: {line!r}"
            ) from exc
        if domain not in current:
            current.add(domain)
            current_order.append(domain)
    additions = tuple(sorted(sources - current))
    return Proposal(
        filename=filename,
        current_lines=tuple(current_lines),
        proposed_lines=tuple(current_order) + additions,
        source_count=len(sources),
        additions=additions,
        preserved_unlisted=tuple(sorted(current - sources)),
    )


def _ipv4_proposal(
    filename: str,
    current_lines: list[str],
    sources: list[ipaddress.IPv4Network],
) -> Proposal:
    current = []
    for line_number, line in enumerate(current_lines, start=1):
        if not line.strip():
            continue
        try:
            network = ipaddress.ip_network(line.strip(), strict=True)
        except ValueError as exc:
            raise UpdateError(
                f"Invalid CIDR in {filename}:{line_number}: {line!r}"
            ) from exc
        if network.version != 4:
            raise UpdateError(f"IPv6 prefix found in IPv4 list {filename}:{line_number}")
        current.append(network)

    current_union = collapse_ipv4(current)
    source_union = collapse_ipv4(sources)
    proposed = collapse_ipv4(current + sources)
    additions = [
        network
        for network in source_union
        if not any(network.subnet_of(existing) for existing in current_union)
    ]
    unlisted = [
        network
        for network in current_union
        if not any(network.subnet_of(source) for source in source_union)
    ]
    return Proposal(
        filename=filename,
        current_lines=tuple(current_lines),
        proposed_lines=tuple(network.with_prefixlen for network in proposed),
        source_count=len(source_union),
        additions=tuple(network.with_prefixlen for network in additions),
        preserved_unlisted=tuple(network.with_prefixlen for network in unlisted),
    )


def collect_domain_sources(fetcher: Callable[[str], str]) -> dict[str, set[str]]:
    whatsapp = parse_whatsapp_feed(fetcher(DOMAIN_URLS["whatsapp_feed"]))
    apple_guide = parse_apple_guide(fetcher(DOMAIN_URLS["apple_guide"]))
    apple_telemetry = parse_apple_telemetry(
        fetcher(DOMAIN_URLS["apple_telemetry"])
    )

    telegram_domains = parse_v2fly_domains(
        fetcher(DOMAIN_URLS["telegram_geosite"])
    )
    official_pages = (
        ("telegram_downloads", "desktop.telegram.org"),
        ("telegram_api", "core.telegram.org"),
        ("telegram_bot_api", "api.telegram.org"),
    )
    for source_name, required_domain in official_pages:
        url = DOMAIN_URLS[source_name]
        found = parse_telegram_page(fetcher(url), url)
        if required_domain not in found:
            raise UpdateError(
                f"Telegram official page {url} no longer contains "
                f"the expected host {required_domain!r}."
            )
        telegram_domains.update(found)

    return {
        "Meta_WhatsApp_Domains_List.txt": whatsapp,
        "Apple_Domains_List.txt": apple_guide | apple_telemetry,
        "Telegram_Domains_List.txt": telegram_domains,
    }


def collect_ipv4_sources(fetcher: Callable[[str], str]) -> dict[str, list[ipaddress.IPv4Network]]:
    collected: dict[str, list[ipaddress.IPv4Network]] = {}
    for filename, asns in ASNS_BY_FILE.items():
        networks = []
        for asn in asns:
            networks.extend(_asn_networks(asn, fetcher))
        if filename == "Telegram_IPV4_List.txt":
            networks.extend(parse_telegram_cidr_file(fetcher(TELEGRAM_CIDR_URL)))
        collected[filename] = networks
    return collected


def build_proposals(
    root: Path = ROOT,
    fetcher: Callable[[str], str] = fetch_text,
) -> list[Proposal]:
    domain_sources = collect_domain_sources(fetcher)
    ipv4_sources = collect_ipv4_sources(fetcher)

    proposals = []
    for filename in IPV4_FILES:
        proposals.append(
            _ipv4_proposal(
                filename,
                _read_lines(root / filename),
                ipv4_sources[filename],
            )
        )
    for filename in DOMAIN_FILES:
        proposals.append(
            _domain_proposal(
                filename,
                _read_lines(root / filename),
                domain_sources[filename],
            )
        )
    return proposals


def _write_staged(path: Path, content: bytes, mode: int) -> Path:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
        os.chmod(temporary, mode)
    except OSError:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    return temporary


def apply_proposals(root: Path, proposals: list[Proposal]) -> list[str]:
    changed = [proposal for proposal in proposals if proposal.changed]
    staged: dict[Path, Path] = {}
    originals: dict[Path, tuple[bytes, int]] = {}
    replaced: list[Path] = []
    try:
        for proposal in changed:
            target = root / proposal.filename
            original = target.read_bytes()
            mode = stat.S_IMODE(target.stat().st_mode)
            originals[target] = (original, mode)
            content = ("\n".join(proposal.proposed_lines) + "\n").encode("utf-8")
            staged[target] = _write_staged(target, content, mode)

        for target, temporary in staged.items():
            os.replace(temporary, target)
            replaced.append(target)
    except OSError as exc:
        rollback_errors = []
        for target in reversed(replaced):
            original, mode = originals[target]
            restore = None
            try:
                restore = _write_staged(target, original, mode)
                os.replace(restore, target)
            except OSError as rollback_exc:
                rollback_errors.append(f"{target.name}: {rollback_exc}")
            finally:
                if restore is not None:
                    try:
                        restore.unlink()
                    except FileNotFoundError:
                        pass
        detail = f"Unable to apply list updates: {exc}"
        if rollback_errors:
            detail += "; rollback also failed for " + "; ".join(rollback_errors)
        raise UpdateError(detail) from exc
    finally:
        for temporary in staged.values():
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
    return [proposal.filename for proposal in changed]


def print_sources() -> None:
    print("IPv4 sources:")
    for filename, asns in ASNS_BY_FILE.items():
        print(f"  {filename}: IPverse + RIPEstat for AS{', AS'.join(map(str, asns))}")
    print(f"  Telegram official CIDRs: {TELEGRAM_CIDR_URL}")
    print("Domain sources:")
    for filename, keys in (
        ("Meta_WhatsApp_Domains_List.txt", ("whatsapp_feed",)),
        ("Apple_Domains_List.txt", ("apple_guide", "apple_telemetry")),
        (
            "Telegram_Domains_List.txt",
            ("telegram_geosite", "telegram_downloads", "telegram_api", "telegram_bot_api"),
        ),
    ):
        print(f"  {filename}:")
        for key in keys:
            print(f"    {DOMAIN_URLS[key]}")
    print(
        "Ownership references used in the prior audits: "
        "https://www.peeringdb.com/ and https://rdap.org/. "
        "They are not used to delete existing entries."
    )


def print_preview(proposals: list[Proposal], show_diff: bool = False) -> None:
    changed_count = sum(proposal.changed for proposal in proposals)
    print(
        "Preview only; no files written. "
        "Use --apply after reviewing the proposed changes."
    )
    for proposal in proposals:
        state = "changes" if proposal.changed else "up to date"
        print(
            f"\n{proposal.filename}: {state}; "
            f"{len(proposal.current_lines)} current lines, "
            f"{proposal.source_count} unique source entries, "
            f"{len(proposal.additions)} source additions, "
            f"{len(proposal.preserved_unlisted)} existing entries/ranges "
            "not corroborated by current feeds (preserved)."
        )
        if proposal.additions and not show_diff:
            print("  Proposed additions:")
            for value in proposal.additions[:12]:
                print(f"    + {value}")
            if len(proposal.additions) > 12:
                print(f"    ... and {len(proposal.additions) - 12} more")
        if proposal.preserved_unlisted and not show_diff:
            for value in proposal.preserved_unlisted[:5]:
                print(f"  Preserved, not in current feeds: {value}")
            if len(proposal.preserved_unlisted) > 5:
                print(
                    "  ... and "
                    f"{len(proposal.preserved_unlisted) - 5} more preserved entries"
                )
        if show_diff and proposal.changed:
            diff = difflib.unified_diff(
                proposal.current_lines,
                proposal.proposed_lines,
                fromfile=f"{proposal.filename} (current)",
                tofile=f"{proposal.filename} (proposed)",
                lineterm="",
            )
            print("\n".join(diff))
    if not changed_count:
        print("\nAll six files already include the fetched source entries.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch audited sources and propose additive updates to all six lists. "
            "By default, this is a read-only preview."
        )
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--apply",
        action="store_true",
        help="write validated changes (all sources are checked before any write)",
    )
    actions.add_argument(
        "--diff",
        action="store_true",
        help="show full unified diffs without writing",
    )
    actions.add_argument(
        "--sources",
        action="store_true",
        help="list configured sources and exit without network access",
    )
    args = parser.parse_args(argv)
    if args.sources:
        print_sources()
        return 0

    try:
        proposals = build_proposals()
        if args.apply:
            changed = apply_proposals(ROOT, proposals)
            if changed:
                print("Updated: " + ", ".join(changed))
            else:
                print("All six files are already up to date.")
            return 0
        print_preview(proposals, show_diff=args.diff)
        return 0
    except UpdateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
