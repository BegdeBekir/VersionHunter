import json
from datetime import date

from versionhunter import _eol as eol
from versionhunter import cli

TODAY = date(2026, 12, 8)


def test_vkey_ordering():
    assert eol.vkey("8.9p1") > eol.vkey("8.9")
    assert eol.vkey("9.8p1") >= eol.vkey("9.8")
    assert eol.vkey("1.0.1f") < eol.vkey("1.0.1g")
    assert eol.vkey("2.4.49") < eol.vkey("2.4.50") < eol.vkey("2.4.100")


def test_in_range():
    assert eol.in_range("8.5p1", "8.5", "9.8") and eol.in_range("9.7p1", "8.5", "9.8")
    assert not eol.in_range("9.8p1", "8.5", "9.8") and not eol.in_range("8.4p1", "8.5", "9.8")
    assert eol.in_range("4.3p2", "", "4.4")


def test_apache_2449():
    a = eol.assess("Apache httpd", "2.4.49", TODAY)
    cves = {v.cve for v in a.vulns}
    assert {"CVE-2021-41773", "CVE-2021-42013"} <= cves and a.status == "supported"
    assert not {v.cve for v in eol.assess("Apache httpd", "2.4.62", TODAY).vulns}


def test_apache_22_is_eol():
    a = eol.assess("Apache httpd", "2.2.34", TODAY)
    assert a.status == "end-of-life" and a.eol_date == date(2017, 7, 11)


def test_openssh_regresshion_and_backport_flag():
    a = eol.assess("OpenSSH", "8.9p1", TODAY, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
    assert [v.cve for v in a.vulns] == ["CVE-2024-6387"] and a.backport_possible
    assert eol.assess("OpenSSH", "7.4", TODAY).status == "end-of-life"
    assert eol.assess("OpenSSH", "9.9p1", TODAY).vulns == []


def test_branch_dates():
    assert eol.assess("PHP", "7.4.33", TODAY).status == "end-of-life"
    assert eol.assess("PHP", "8.3.10", TODAY).status == "supported"
    assert eol.assess("PostgreSQL", "14.10", TODAY).status == "end-of-life"  # ended 2026-11-12
    assert eol.assess("PostgreSQL", "16.1", TODAY).status == "supported"
    assert eol.assess("Microsoft SQL Server 2014", "12.0.6024", TODAY).status == "end-of-life"
    assert eol.assess("MariaDB", "10.11.6", TODAY).status == "supported"


def test_backdoors_and_heartbleed():
    assert eol.assess("vsftpd", "2.3.4", TODAY).vulns[0].cve == "CVE-2011-2523"
    assert eol.assess("vsftpd", "3.0.3", TODAY).vulns == []
    assert eol.assess("OpenSSL", "1.0.1f", TODAY).vulns[0].cve == "CVE-2014-0160"
    assert eol.assess("OpenSSL", "1.0.1g", TODAY).vulns == []


def test_unknown_product():
    assert eol.assess("SomethingElse", "1.0", TODAY) is None


def test_components_split_banner():
    row = {"host": "h", "port": 80, "product": "Apache httpd", "version": "2.4.29",
           "banner": "Apache/2.4.29 (Ubuntu) OpenSSL/1.0.2k PHP/7.2.24", "app": "Jenkins 2.150.1"}
    names = {(p, v) for p, v, _ in cli.components(row)}
    assert names == {("Apache httpd", "2.4.29"), ("OpenSSL", "1.0.2k"), ("PHP", "7.2.24"), ("Jenkins", "2.150.1")}


def test_findings_and_severity():
    rows = cli.assess_row({"host": "10.0.0.5", "port": 21, "service": "ftp", "product": "vsftpd", "version": "2.3.4",
                           "banner": "220 (vsFTPd 2.3.4)"}, TODAY)
    f = cli.findings_for(rows[0])
    assert [(x.check, x.severity) for x in f] == [("cve-2011-2523", "critical")]


def test_run_from_portprobe_json(tmp_path, capsys):
    scan = {"results": [{"host": "10.0.0.7", "port": 80, "service": "http", "product": "nginx", "version": "1.16.1",
                         "banner": "nginx/1.16.1"},
                        {"host": "10.0.0.8", "port": 22, "service": "ssh", "product": "OpenSSH", "version": "9.9p1"}]}
    p = tmp_path / "scan.json"
    p.write_text(json.dumps(scan))
    out = tmp_path / "vh.json"
    assert cli.main(["--from", str(p), "-q", "-o", str(out), "--date", "2026-12-08"]) == 0
    doc = json.loads(out.read_text())
    assert [r["host"] for r in doc["results"]] == ["10.0.0.7"]
    assert {f["check"] for f in doc["findings"]} == {"eol-software", "cve-2021-23017"}
