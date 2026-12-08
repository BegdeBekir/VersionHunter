# VersionHunter

[![CI](https://github.com/BegdeBekir/VersionHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/VersionHunter/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find end-of-life software and versions with known critical CVEs from service banners — Apache, nginx, IIS, OpenSSH, OpenSSL, PHP, Tomcat, databases and more.**

Most internal findings are simply old software. VersionHunter takes the services PortProbe found (or fingerprints the
targets itself), splits every banner into its products — `Apache/2.4.29 (Ubuntu) OpenSSL/1.0.2k PHP/7.2.24` is three —
and checks each one against two curated tables: the vendor's end-of-support date for the branch, and a short list of
well-known, high-impact CVEs with exact affected version ranges (Heartbleed, CVE-2021-41773, regreSSHion, Ghostcat,
the vsftpd and ProFTPD backdoors, Exim and OpenSMTPD RCEs, RediShell, MongoBleed, Jenkins CVE-2024-23897 …).

It is deliberately not a full CVE database: every entry is one a tester would put in a report, with the condition
under which it applies. Distribution packages (`Ubuntu`, `Debian`, `el8` in the banner) are marked *backport possible*,
because distributions patch without changing the upstream version.

Step **5** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `eol-software` | medium | The product's branch no longer receives security updates (Apache 2.2, PHP 7.x, Tomcat 8.5, MySQL 5.7, PostgreSQL ≤ 14, SQL Server ≤ 2016, OpenSSL 1.x, MongoDB ≤ 6.0, Boa …) |
| `cve-…` | high / critical | The version is inside the affected range of a known high-impact CVE; the finding states the condition (module, config) it needs |

## How it works

Products covered: OpenSSH, Dropbear, Apache httpd, nginx, Microsoft IIS, PHP, Apache Tomcat, OpenSSL, vsftpd, ProFTPD,
Exim, OpenSMTPD, Webmin, Redis, MongoDB, MySQL, MariaDB, Microsoft SQL Server, PostgreSQL, Elasticsearch, Jenkins,
Samba, Grafana, ISC BIND, Boa, WU-FTPD.

Versions are compared component by component (`8.9p1`, `1.0.1f` and `0.94.14rc21` all order correctly). `--date`
re-evaluates the tables for a future date, useful for upgrade planning.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/VersionHunter
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/VersionHunter/releases/latest) and `pip install` it. Without installing: `python -m versionhunter …` from a checkout.

## Usage

```bash
# from PortProbe results
versionhunter --from scan.json -o versions.md

# fingerprint directly
versionhunter 10.0.0.0/24 -p 21,22,80,443,8080

# full software inventory as CSV
versionhunter --from scan.json --all --format csv > inventory.csv
```

Example output (from the [test lab](#tested-against)):

```text
HOST        PORT   PRODUCT        VERSION      STATUS       SUPPORT ENDS  KNOWN CVEs                                                    BACKPORT?
----------  -----  -------------  -----------  -----------  ------------  ------------------------------------------------------------  ---------
10.77.0.30  6379   Redis          6.0.20       end-of-life  2022-04-30    CVE-2025-49844                                                no
10.77.0.41  80     nginx          1.18.0       end-of-life  2022-05-24    CVE-2021-23017                                                no
10.77.0.40  80     Apache httpd   2.4.49       supported                  CVE-2021-41773, CVE-2021-42013, CVE-2021-44790, CVE-2023-25…  no
10.77.0.50  22     OpenSSH        9.6p1        supported                  CVE-2024-6387                                                 yes
10.77.0.34  3306   MySQL          5.7.44       end-of-life  2023-10-31                                                                  no
10.77.0.42  8080   Apache Tomcat  8.5.100      end-of-life  2024-03-31                                                                  no
10.77.0.50  8081   Boa            0.94.14rc21  end-of-life                                                                              no

SEVERITY  TARGET            FINDING
--------  ----------------  ---------------------------------------------------------------------------------
CRITICAL  10.77.0.40:80     Apache httpd 2.4.49: Path traversal and RCE (mod_cgi) in 2.4.49 (CVE-2021-41773)
CRITICAL  10.77.0.30:6379   Redis 6.0.20: RediShell: Lua use-after-free, remote code execution (CVE-2025-49844)
HIGH      10.77.0.50:22     OpenSSH 9.6p1: regreSSHion: unauthenticated RCE as root (CVE-2024-6387)
MEDIUM    10.77.0.34:3306   End-of-life software: MySQL 5.7.44
…
```

### Tool options

| Option | Meaning |
|---|---|
| `-p LIST` | ports to fingerprint for direct targets (default: 25 common service ports) |
| `--all` | list every recognised product, not only outdated or vulnerable ones |
| `--date YYYY-MM-DD` | evaluate support status as of this date |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -o scan.json
versionhunter --from scan.json -o versions.json -o versions.md
```

## Safety

Passive analysis of banners PortProbe already collected; with direct targets it only performs the same protocol greetings. No exploit is attempted to confirm a CVE.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. VersionHunter reported Apache 2.4.49 (CVE-2021-41773/42013), nginx 1.18, OpenSSH 9.6p1 (regreSSHion, backport flagged), Redis 6.0 (RediShell), MySQL 5.7, MongoDB 4.4, Tomcat 8.5 and Boa as end-of-life.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | **VersionHunter** | End-of-life software and versions with known critical CVEs |

## License

MIT — see [LICENSE](LICENSE).
