# Apple, Meta, and Telegram IP and Domain Lists

This repository contains six plain-text lists of IPv4 CIDR ranges and domain
names for Apple, Meta/WhatsApp, and Telegram. `update_lists.py` checks
configured sources, validates candidate entries, and previews additive
updates. It uses only Python's standard library.

## Updating the IP and domain lists

`update_lists.py` fetches the audited sources for the six list files, validates
them, and proposes additive updates.

```sh
python3 update_lists.py            # read-only preview
python3 update_lists.py --diff     # full unified diff; still read-only
python3 update_lists.py --apply    # write validated changes
python3 update_lists.py --sources  # print source URLs without network access
python3 -B -m unittest discover -s tests -v
```

The updater fetches and validates every configured source before writing any
file. `--apply` stages changed files beside their targets and replaces them
only after staging succeeds; if a replacement fails, it attempts to restore any
files already replaced. Existing entries not found in current feeds are kept
and reported, not silently deleted. IPv4 prefixes are collapsed only when that
preserves the exact address union.

## Architecture and tests

`update_lists.py` fetches configured sources, parses and validates their domain
names or IPv4 ranges, then compares them with the six local list files to build
additive proposals. Existing entries are preserved, and IPv4 ranges are
collapsed only when the exact address coverage stays the same. The default
preview and `--diff` do not write files; `--apply` writes validated proposals.

[`tests/test_update_lists.py`](tests/test_update_lists.py) uses Python's
standard `unittest` framework to check parsing and normalization, source
validation, CIDR merging, preservation of existing entries, and safe writes
including rollback behavior. Tests use sample data and temporary files; they
do not fetch live sources or modify the six project lists. Run them with:

```sh
python3 -B -m unittest discover -s tests -v
```

## Configured sources

### IPv4 lists

- `Apple_IPV4_List.txt`: IPverse and RIPEstat announcements for AS714 and
  AS6185.
- `Meta_IPV4_List.txt`: IPverse and RIPEstat announcements for AS32934,
  AS63293, AS54115, and AS11917.
- `Telegram_IPV4_List.txt`: Telegram's published
  [`cidr.txt`](https://core.telegram.org/resources/cidr.txt), plus IPverse and
  RIPEstat announcements for AS62014, AS59930, AS62041, AS44907, and AS211157.

### Domain lists

- `Meta_WhatsApp_Domains_List.txt`:
  [`Bundy01/meta-blocklists`](https://github.com/Bundy01/meta-blocklists/blob/main/meta-domains.txt),
  restricted to valid names under the WhatsApp suffixes already in scope:
  `whatsapp.net`, `whatsapp.com`, `whatsapp.org`, `whatsapp.biz`, and `wa.me`.
- `Apple_Domains_List.txt`: Apple's
  [enterprise network host guide](https://support.apple.com/en-us/101555) and
  Apple-related entries from
  [`j3n0v4/apple-telemetry-blocklist`](https://github.com/j3n0v4/apple-telemetry-blocklist/blob/main/blocklist.txt).
  The official guide can include third-party service hosts.
- `Telegram_Domains_List.txt`: [V2Fly's Telegram geosite
  data](https://github.com/v2fly/domain-list-community/blob/master/data/telegram)
  and Telegram's official download, API, and Bot API pages. Official-page
  extraction is limited to `telegram.org` hostnames.

IPVerse and RIPEstat IPv4 coverage must agree after exact CIDR collapse;
otherwise, the run stops. [PeeringDB](https://www.peeringdb.com/) and
[regional registry RDAP](https://rdap.org/) were used to validate
organization and ownership decisions during the original audits. The updater
does not use them to prune existing entries. Existing ranges that are not
currently announced are preserved and identified for review.

Domain entries already in a file retain their order; newly discovered domains
are appended in sorted order.

Leading `*.` markers from upstream domain feeds are removed because the
downstream domain matcher expects suffixes such as `example.com` rather than
`*.example.com`.

## Scope and limitations

- These lists represent the configured sources, not a guarantee of every IP or
  hostname a service may use. DNS answers, hosting/CDN dependencies, and
  historical entries can change independently.
- The WhatsApp feed is much broader than a small list of stable service
  endpoints. The updater intentionally imports only the configured WhatsApp
  suffixes and preserves other existing entries.
- Source repositories and web pages can change format. Fetch, identity, size,
  or parsing failures stop the run; no source content is executed.
- The updater never crawls arbitrary links or deletes entries merely because
  they are absent from a live feed. Review the preview before using `--apply`.

## License

This project is licensed under the [MIT License](LICENSE).
