"""VersionHunter — end-of-life software and versions with known critical CVEs, from service banners.

Reads PortProbe results (``--from scan.json``) or fingerprints the given targets itself, splits every banner into its
components (``Apache/2.4.49 (Unix) OpenSSL/1.0.2k PHP/7.2.24`` is three products) and checks each against a lifecycle
and vulnerability table."""
from __future__ import annotations

import asyncio
import functools
import re
from datetime import date

from . import __version__
from . import _core as core
from . import _eol as eol
from . import _services as svc

DEFAULT_PORTS = [21, 22, 23, 25, 80, 81, 443, 445, 587, 1433, 2222, 3000, 3306, 5432, 6379, 8000, 8008, 8009, 8080, 8081, 8443,
                 8888, 9200, 10000, 27017]

_EXTRA = [(re.compile(r"OpenSSL/([\w.]+)"), "OpenSSL"), (re.compile(r"PHP/([\d.]+)"), "PHP"), (re.compile(r"MiniServ/([\d.]+)"), "Webmin"),
          (re.compile(r"Samba ([\d.]+)"), "Samba"), (re.compile(r"Grafana v?([\d.]+)"), "Grafana"),
          (re.compile(r"ESMTP Exim ([\d.]+)"), "Exim"), (re.compile(r"OpenSMTPD"), "OpenSMTPD")]


def components(row: dict) -> list[tuple]:
    """(product, version, source) found in one service row."""
    out = []
    if row.get("product"):
        out.append((row["product"], str(row.get("version") or ""), "banner"))
    text = " ".join(str(row.get(k) or "") for k in ("banner", "powered_by", "native_lanman", "title"))
    for rx, name in _EXTRA:
        m = rx.search(text)
        if m and not any(name.lower() in p.lower() for p, _, _ in out):
            out.append((name, m.group(1) if m.groups() else "", "banner"))
    pw = str(row.get("powered_by") or "")
    m = re.match(r"PHP ([\d.]+)", pw)
    if m and not any(p == "PHP" for p, _, _ in out):
        out.append(("PHP", m.group(1), "X-Powered-By"))
    app = str(row.get("app") or "")
    m = re.match(r"Jenkins ([\d.]+)", app)
    if m:
        out.append(("Jenkins", m.group(1), "X-Jenkins header"))
    return out


def assess_row(row: dict, today: date) -> list[dict]:
    res = []
    for product, version, source in components(row):
        a = eol.assess(product, version, today, str(row.get("banner") or ""))
        if not a:
            continue
        res.append({"host": row["host"], "port": row.get("port"), "service": row.get("service", ""), "product": a.product,
                    "version": version or "?", "status": a.status, "support_ends": a.eol_date.isoformat() if a.eol_date else "",
                    "cves": [v.cve for v in a.vulns], "backport_possible": a.backport_possible, "source": source,
                    "reason": a.reason, "_a": a})
    return res


def findings_for(r: dict) -> list[core.Finding]:
    a: eol.Assessment = r.pop("_a")
    out = []
    caveat = (" The version comes from the banner of a distribution package; distributions backport security fixes, so "
              "confirm with the package version on the host.") if a.backport_possible else ""
    if a.status == "end-of-life":
        out.append(core.Finding(r["host"], r["port"], "eol-software", "End-of-life software: %s %s" % (a.product, r["version"]),
                                "medium", a.reason + ". No more security fixes are published for it." + caveat,
                                {"product": a.product, "version": r["version"], "support_ended": r["support_ends"], "source": r["source"]},
                                "Upgrade to a supported release of %s." % a.product))
    for v in a.vulns:
        out.append(core.Finding(r["host"], r["port"], v.cve.lower(), "%s %s: %s (%s)" % (a.product, r["version"], v.title, v.cve),
                                v.severity, "%s %s is in the affected range of %s.%s%s" % (a.product, r["version"], v.cve,
                                                                                         " Condition: " + v.note + "." if v.note else "", caveat),
                                {"cve": v.cve, "product": a.product, "version": r["version"], "backport_possible": a.backport_possible},
                                "Update %s to a fixed release (see the %s advisory)." % (a.product, v.cve)))
    return out


async def fingerprint(t: core.Target, timeout: float) -> dict | None:
    try:
        _, w = await core.tcp_open(t.host, t.port, min(timeout, 2))
        await core.close(w)
    except (OSError, asyncio.TimeoutError):
        return None
    r = await svc.identify(t.host, t.port, timeout)
    r.update(host=t.host, port=t.port)
    return r


async def run(args) -> int:
    today = date.fromisoformat(args.date) if args.date else date.today()
    rows: list[dict] = []
    for path in args.from_results or []:
        import json
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        rows += [r for r in (doc.get("results", []) if isinstance(doc, dict) else doc) if isinstance(r, dict) and r.get("host")]
    direct = [t for t in core.build_targets(argparse_without_from(args))] if (args.targets or args.input_list) else []
    explicit = core.parse_ports(args.ports) if args.ports else None
    targets = core.with_ports(direct, DEFAULT_PORTS, explicit)
    report = core.Report("versionhunter", __version__)
    if targets:
        core.info("versionhunter: fingerprinting %d host:port pair(s)" % len(targets), args.quiet)
        rows += [r for r in await core.run_all(targets, functools.partial(fingerprint, timeout=args.timeout), args.concurrency,
                                               args.rate, not args.quiet, "services") if r]
    excluded = set()
    for e in args.exclude or []:
        excluded.update(x.strip() for x in e.split(","))
    rows = [r for r in rows if r["host"] not in excluded]
    report.targets = len({r["host"] for r in rows})
    results = []
    for r in rows:
        results += assess_row(r, today)
    for r in results:
        report.findings.extend(findings_for(r))
    if not args.all:
        results = [r for r in results if r["status"] == "end-of-life" or r["cves"]]
    results.sort(key=lambda r: (0 if r["cves"] else 1, 0 if r["status"] == "end-of-life" else 1, r["host"], r["port"] or 0))
    report.results = results
    core.write_report(report, args, COLUMNS)
    return 0


def argparse_without_from(args):
    import argparse
    a = argparse.Namespace(**vars(args))
    a.from_results = []
    return a


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("product", "PRODUCT"), ("version", "VERSION"), ("status", "STATUS"),
           ("support_ends", "SUPPORT ENDS"), ("cves", "KNOWN CVEs"), ("backport_possible", "BACKPORT?")]


def parser():
    p = core.base_parser("versionhunter", "Find end-of-life software and versions with known critical CVEs (Apache, nginx, IIS, "
                         "OpenSSH, OpenSSL, PHP, Tomcat, databases, FTP/SMTP servers, Jenkins …) from service banners.", __version__,
                         epilog="examples:\n  versionhunter --from scan.json\n  versionhunter 10.0.0.0/24 -p 21,22,80,443\n"
                                "  versionhunter --from scan.json --all --format csv > inventory.csv")
    g = p.add_argument_group("checks")
    g.add_argument("-p", "--ports", help="ports to fingerprint for direct targets (default: %d common service ports)" % len(DEFAULT_PORTS))
    g.add_argument("--all", action="store_true", help="list every recognised product, not only outdated / vulnerable ones")
    g.add_argument("--date", help="evaluate support status as of this date (YYYY-MM-DD)")
    p.set_defaults(concurrency=100)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
