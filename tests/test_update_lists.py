import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import update_lists


class DomainParsingTests(unittest.TestCase):
    def test_domain_normalization_and_validation(self):
        self.assertEqual(update_lists.normalize_domain(" *.Example.COM. "), "example.com")
        self.assertEqual(
            update_lists.normalize_domain("xn--bcher-kva.example"),
            "xn--bcher-kva.example",
        )
        for value in ("example", "bad..example.com", "example.com/path", "a.*.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                update_lists.normalize_domain(value)

    def test_whatsapp_feed_scopes_to_whatsapp_suffixes(self):
        lines = [f"0.0.0.0 node{i}.whatsapp.net" for i in range(1000)]
        lines.extend(
            (
                "0.0.0.0 whatsapp.com",
                "0.0.0.0 whatsapp.net.attacker.invalid",
                "# ignored.example",
            )
        )
        result = update_lists.parse_whatsapp_feed("\n".join(lines))
        self.assertEqual(len(result), 1001)
        self.assertIn("whatsapp.com", result)
        self.assertNotIn("whatsapp.net.attacker.invalid", result)

    def test_apple_guide_ignores_scripts_and_removes_wildcards(self):
        visible = "".join(f"<td>host{i}.example.com</td>" for i in range(20))
        html = (
            "<html><script>hidden.evil.example</script>"
            "<p>*.apple.com</p>"
            f"{visible}</html>"
        )
        result = update_lists.parse_apple_guide(html)
        self.assertIn("apple.com", result)
        self.assertNotIn("*.apple.com", result)
        self.assertNotIn("hidden.evil.example", result)
        self.assertIn("host19.example.com", result)

    def test_apple_telemetry_selects_apple_related_entries(self):
        lines = [f"host{i}.apple.com" for i in range(10)]
        lines.extend(("api.icloud.com", "login.microsoft.com"))
        result = update_lists.parse_apple_telemetry("\n".join(lines))
        self.assertIn("api.icloud.com", result)
        self.assertNotIn("login.microsoft.com", result)

    def test_telegram_page_only_accepts_telegram_hosts(self):
        html = """
        <html>
          <a href="https://api.telegram.org/bot">API</a>
          <a href="https://example.com/">external</a>
          <p>https://core.telegram.org/api</p>
        </html>
        """
        result = update_lists.parse_telegram_page(html, "https://telegram.org/dl")
        self.assertEqual(result, {"api.telegram.org", "core.telegram.org"})

    def test_v2fly_include_directive_fails_closed(self):
        with self.assertRaises(update_lists.UpdateError):
            update_lists.parse_v2fly_domains("include:telegram-other\n")


class IPv4AndMergeTests(unittest.TestCase):
    def test_cidr_collapse_preserves_exact_union(self):
        result = update_lists.collapse_ipv4(
            (
                update_lists.ipaddress.ip_network("192.0.2.0/25"),
                update_lists.ipaddress.ip_network("192.0.2.128/25"),
                update_lists.ipaddress.ip_network("198.51.100.0/24"),
            )
        )
        self.assertEqual(
            [network.with_prefixlen for network in result],
            ["192.0.2.0/24", "198.51.100.0/24"],
        )

    def test_asn_routes_must_match_ripe_coverage(self):
        asn = 62014
        ipverse_url = update_lists.IPVERSE_ASN_URL.format(asn=asn)
        ripe_url = update_lists.RIPESTAT_ASN_URL.format(asn=asn)
        payloads = {
            ipverse_url: json.dumps(
                {
                    "asn": asn,
                    "metadata": {
                        "handle": "TELEGRAM",
                        "description": "Telegram Messenger Inc",
                    },
                    "prefixes": {"ipv4": ["203.0.113.0/24"]},
                }
            ),
            ripe_url: json.dumps(
                {
                    "data": {
                        "prefixes": [
                            {"prefix": "203.0.113.0/25"},
                            {"prefix": "203.0.113.128/25"},
                        ]
                    }
                }
            ),
        }
        fetcher = lambda url: payloads[url]
        result = update_lists._asn_networks(asn, fetcher)
        self.assertEqual([network.with_prefixlen for network in result], ["203.0.113.0/24"])

        payloads[ripe_url] = json.dumps(
            {"data": {"prefixes": [{"prefix": "203.0.113.0/25"}]}}
        )
        with self.assertRaises(update_lists.UpdateError):
            update_lists._asn_networks(asn, fetcher)

    def test_merge_adds_sources_and_preserves_unlisted_entries(self):
        domain = update_lists._domain_proposal(
            "example.txt",
            ["old.example.com"],
            {"new.example.com"},
        )
        self.assertEqual(
            domain.proposed_lines, ("old.example.com", "new.example.com")
        )
        self.assertEqual(domain.preserved_unlisted, ("old.example.com",))
        repeated_domain = update_lists._domain_proposal(
            "example.txt", list(domain.proposed_lines), {"new.example.com"}
        )
        self.assertFalse(repeated_domain.changed)
        self.assertEqual(repeated_domain.additions, ())

        ipv4 = update_lists._ipv4_proposal(
            "example.txt",
            ["192.0.2.0/24"],
            [update_lists.ipaddress.ip_network("198.51.100.0/24")],
        )
        self.assertEqual(
            ipv4.proposed_lines, ("192.0.2.0/24", "198.51.100.0/24")
        )
        self.assertEqual(ipv4.preserved_unlisted, ("192.0.2.0/24",))
        repeated = update_lists._ipv4_proposal(
            "example.txt",
            list(ipv4.proposed_lines),
            [update_lists.ipaddress.ip_network("198.51.100.0/24")],
        )
        self.assertFalse(repeated.changed)
        self.assertEqual(repeated.additions, ())

    def test_apply_stages_and_writes_only_changed_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "example.txt"
            target.write_text("old.example.com\n", encoding="utf-8")
            proposal = update_lists.Proposal(
                filename="example.txt",
                current_lines=("old.example.com",),
                proposed_lines=("new.example.com", "old.example.com"),
                source_count=1,
                additions=("new.example.com",),
                preserved_unlisted=("old.example.com",),
            )
            changed = update_lists.apply_proposals(root, [proposal])
            self.assertEqual(changed, ["example.txt"])
            self.assertEqual(
                target.read_text(encoding="utf-8"),
                "new.example.com\nold.example.com\n",
            )

    def test_apply_rolls_back_if_a_replacement_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            targets = (root / "one.txt", root / "two.txt")
            for target in targets:
                target.write_text("old.example.com\n", encoding="utf-8")
            proposals = [
                update_lists.Proposal(
                    filename=target.name,
                    current_lines=("old.example.com",),
                    proposed_lines=("new.example.com",),
                    source_count=1,
                    additions=("new.example.com",),
                    preserved_unlisted=(),
                )
                for target in targets
            ]
            original_replace = os.replace
            calls = 0

            def replace_with_one_failure(source, target):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("simulated replace failure")
                return original_replace(source, target)

            with mock.patch.object(
                update_lists.os, "replace", side_effect=replace_with_one_failure
            ):
                with self.assertRaises(update_lists.UpdateError):
                    update_lists.apply_proposals(root, proposals)

            self.assertEqual(
                [target.read_text(encoding="utf-8") for target in targets],
                ["old.example.com\n", "old.example.com\n"],
            )


if __name__ == "__main__":
    unittest.main()
