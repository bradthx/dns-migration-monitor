# DNS Migration Monitor

A self-hosted PHP dashboard for monitoring a live DNS migration between two authoritative nameserver providers. Designed for environments with thousands of zones and hundreds of sampled records, it continuously queries both old and new nameservers, compares answers, and surfaces discrepancies in real time.

![Dark themed dashboard with summary cards, health bars, and an expandable per-domain record table](docs/screenshot.png)

---

## Overview

When migrating DNS from one provider to another, NS delegation records are updated at the registrar one zone at a time. During this window, both providers are authoritative, so queries may land on either. This tool monitors a sampled set of records across both providers and gives you a live view of:

- Whether both providers return the same answers
- Whether all nameservers within each provider agree with each other (SOA serial consistency)
- Latency, TCP fallback, DNSSEC presence, and public resolver behavior

No database is required. State is stored in a flat JSON file and refreshed on a schedule or whenever the records input file changes.

---

## Requirements

- PHP 8.1 or later (CLI + built-in web server)
- `dig` (bind-utils / dnsutils)
- `delv` (bind-utils, for DNSSEC validation)
- Linux (uses `proc_open`, `nohup`, `posix_kill`)

---

## Installation

```bash
git clone https://github.com/your-username/dns-migration-monitor.git
cd dns-migration-monitor
```

No Composer dependencies. No build step.

---

## Configuration

Three plain-text files drive the tool. Edit them at any time; the watcher and API auto-detect changes.

Both nameserver files use the same format. Each line starts with a hostname or IP address, with optional IPv4 and/or IPv6 addresses as additional whitespace-separated columns. Lines starting with `#` are treated as comments.

```
hostname [ipv4] [ipv6]
```

All of the following are valid:

```
ns1.example.com
ns1.example.com   203.0.113.1
ns1.example.com   203.0.113.1   2001:db8::1
198.51.100.10
```

### `dns_provider1_servers.txt`: Old provider nameservers

One server per line. The hostname is used for all DNS queries.

```
ns10.example.com    203.0.113.1    2001:db8::1
ns11.example.com    203.0.113.2    2001:db8::2
```

### `dns_provider2_servers.txt`: New provider nameservers

Same format. Hostnames, bare IPs, or a mix are all accepted.

```
ns1.newprovider.com
ns2.newprovider.com
198.51.100.10
```

### `records.txt`: Sampled DNS records to monitor

Tab-separated, one record per line: `domain`, `name`, `type`, `ttl`, `value`. A blank name field is treated as the zone apex (`@`).

```
example.com    www    A    300    203.0.113.50
example.com           MX   3600   10 mail.example.com.
```

Add or remove records at any time. The runner picks up changes automatically.

### `config.php`: Runtime options

Use this file to toggle parser and scan behavior.

```php
return [
	'ignore_spf_records' => true,
	'enable_axfr_check' => false,
	'allow_mx_appended_zone_correction' => true,
	'allow_srv_appended_zone_correction' => true,
	'allow_cname_appended_zone_correction' => true,
];
```

When `ignore_spf_records` is true, any record with type `SPF` is skipped during checks.
Default is true.

When `enable_axfr_check` is true, AXFR probe queries are sent to both providers.
Default is false.

When `allow_mx_appended_zone_correction` is true, MX targets that differ only because one side incorrectly has the zone appended to the end of the target are treated as a match.
Default is true.

When `allow_srv_appended_zone_correction` is true, SRV targets that differ only because one side incorrectly has the zone appended to the end of the target are treated as a match.
Default is true.

When `allow_cname_appended_zone_correction` is true, CNAME targets that differ only because one side incorrectly has the zone appended to the end of the target are treated as a match.
Default is true.

---

## Running

**Start the web server:**

```bash
php -S localhost:8080
```

**Run checks once manually:**

```bash
php runner.php
```

**Watch for file changes and re-run automatically:**

```bash
php watch.php
```

`watch.php` polls the three input files every 2 seconds. When any file's modification time changes, it spawns `runner.php` in the background. It also runs once on startup so the dashboard is immediately populated.

**Optional flags for `runner.php`:**

```bash
php runner.php --verbose              # print per-domain progress
php runner.php --domain example.com  # check one domain only
```

---

## How It Works

### Check runner (`runner.php`)

The runner iterates over every domain in the records file and performs the following checks in sequence. DNS queries are parallelised using `proc_open` where possible to keep total runtime manageable at scale.

| Step | What it checks | Servers queried |
|------|---------------|-----------------|
| Reachability | SOA query, NOERROR response, latency, AA flag | One representative per provider |
| Record answers | A, AAAA, MX, TXT, CNAME, SRV, etc., compared old vs new and sorted | One representative per provider |
| SOA serial consistency | All nameservers in each provider queried for SOA; serials compared within each provider | All old servers + all new servers |
| DNSSEC presence | DNSKEY and RRSIG records present; DS record at parent; `delv` full chain validation | New provider representative |
| TCP fallback | SOA query over TCP (`+tcp`) | One representative per provider |
| EDNS behavior | `+edns=0` and `+bufsize=1232` queries | One representative per provider |
| NS delegation | `dig +trace` and parent NS comparison | Public recursive |
| Public resolvers | SOA query via 8.8.8.8, 1.1.1.1, 9.9.9.9 | n/a |
| Zone transfer (optional) | `AXFR` attempt (expected to be refused, only when enabled) | One representative per provider |
| Lame delegation | Parent NS records compared against responding authority | Public recursive |

Results are written atomically to `data/status.json` and `data/issues.txt` (temp file + rename) on completion.

Each run also writes a timestamped CSV file in `data/` named like `issues_records_YYYYMMDD_HHMMSS.csv`.
It includes one row for each non matching record with these columns:
`Domain`, `Name`, `Type`, `DNS Provider 1 Answer`, `DNS Provider 2 Answer`.

### API (`api/status.php`)

A single PHP endpoint that serves `data/status.json` as JSON with appropriate cache headers. It also:

- Auto-spawns `runner.php` in the background when the records file is newer than the status file (new records added)
- Auto-spawns the runner when status data is older than 5 minutes (periodic refresh without cron)
- Uses a PID-based lock file (`data/.runner.lock`) so only one runner runs at a time; orphaned locks from crashed processes are detected via `posix_kill($pid, 0)` and cleared automatically

### Dashboard (`index.php` + `assets/`)

A single-page dashboard that polls `api/status.php` every 15 seconds. Implemented in vanilla JavaScript with no framework dependencies.

**Summary row (top):** 7 metric cards spanning full page width: total domains, fully matched, mismatched, errors, total alerts, DNS Provider 1 average latency, DNS Provider 2 average latency.

**Health bars:** Visual match percentage bar for each provider.

**Domain table:** One collapsible row per domain. Columns:

| Column | Description |
|--------|-------------|
| Domain | Zone name |
| Records | Count of monitored records |
| DNS Provider 1 | Reachability status badge |
| DNS Provider 2 | Reachability status badge |
| Match | All record answers identical across providers |
| SOA (DNS Provider 1/Provider 2) | Intra-provider SOA serial consistency (two independent indicators) |
| DNSSEC | DNSKEY + RRSIG present on new provider |
| TCP | TCP fallback success, both providers |
| Public DNS | 8.8.8.8, 1.1.1.1, 9.9.9.9 all return NOERROR |
| Latency | Average query time, old / new |
| Alerts | Count of active alerts for this domain |

Expanding a domain row shows a per-record subtable with old and new answers side by side, TTL comparison, per-record latency, AA flag, and TC (truncation) flag.

**SOA consistency:** Cross-provider serial differences are intentional and expected during migration; the SOA column only flags inconsistency *within* a provider (e.g., one of the six old nameservers lagging behind the others on a zone transfer).

**Stale data handling:** The status dot in the header turns blue and the "Refresh in" badge shows "Updating…" while the runner is active. The stale warning banner only appears if the runner is genuinely not running and data is more than 5 minutes old.

---

## Alerts

The runner adds alert strings to each domain result in `status.json`. Current alert conditions:

- SERVFAIL, REFUSED, NXDOMAIN, or empty response from either provider
- Answer mismatch between old and new provider
- SOA serial inconsistency across nameservers within the same provider
- Missing AA (Authoritative Answer) flag
- TCP fallback failure
- DNSSEC RRSIG or DNSKEY absent

TTL differences between providers are intentionally not alerted, as TTL lowering is a normal part of migration procedure.

---

## Project Structure

```
├── index.php                  Dashboard HTML shell
├── runner.php                 CLI check runner
├── watch.php                  File watcher — auto-reruns runner on changes
├── api/
│   └── status.php             JSON API endpoint
├── lib/
│   ├── DnsChecker.php         All DNS query and comparison logic
│   ├── RecordParser.php       Parses the records input file
│   └── ServerParser.php       Parses the nameserver list files
├── assets/
│   ├── css/dashboard.css      Dark theme stylesheet
│   └── js/dashboard.js        Polling, rendering, expand/collapse
├── data/                      Runtime state (gitignored)
│   ├── status.json            Latest check results
│   ├── issues.txt             Mismatched records export for spreadsheets
│   ├── issues_records_*.csv   Per run mismatch records export
│   └── .runner.lock           PID lock for the runner process
├── tests/
│   ├── test_parsers.php       Parser unit tests (31 assertions)
│   └── test_dns.php           DNS checker unit tests (36 assertions)
├── dns_provider1_servers.txt          Old provider nameserver list
├── dns_provider2_servers.txt       New provider nameserver list
└── records.txt                Sampled DNS records to monitor
```

---

## Running Tests

```bash
php tests/test_parsers.php
php tests/test_dns.php
```

Both test files exit with a non-zero code on failure and print a pass/fail summary.

---

## License

GNU General Public License v3.0. Copyright (c) 2026 Brad Boegler. See [LICENSE](LICENSE).
