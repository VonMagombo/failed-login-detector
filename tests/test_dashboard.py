"""The HTML dashboard: numbers, time buckets, event capping, and injection safety."""
import base64
import hashlib
import json
import re
import shutil
import subprocess
from datetime import datetime

import pytest

import config
import src.dashboard as dashboard
import src.database as database
from src.analyzer import run_all_detections
from src.parser import parse_log_file
from tests.conftest import REFERENCE, make_line
from tests.test_end_to_end import ATTACK_LOG

DATA_BLOCK = re.compile(r'<script[^>]*type="application/json"[^>]*>(.*?)</script>', re.S)
CSP_META = re.compile(r'http-equiv="Content-Security-Policy" content="([^"]*)"')


def run(db_dir, text):
    log = db_dir / "auth.log"
    log.write_text(text)
    result = parse_log_file(str(log), REFERENCE)
    run_all_detections()
    return result, str(log)


def embedded_data(html):
    """What the page's JavaScript gets back from JSON.parse()."""
    blocks = DATA_BLOCK.findall(html)
    assert len(blocks) == 1
    return json.loads(blocks[0])


# --- time buckets --------------------------------------------------------------

@pytest.mark.parametrize("span_minutes, expected", [
    (0, 1),
    (95, 1),          # 96 one-minute bars fit
    (96, 5),          # 97 would not
    (8 * 60, 15),
    (24 * 60, 30),
    (40 * 24 * 60, 720),
    (10 * 365 * 24 * 60, 80640),   # past a week the width doubles until it fits: 8 weeks
])
def test_choose_bucket_minutes(span_minutes, expected):
    first = datetime(2026, 4, 25, 0, 0, 0)
    last = first + (datetime(2026, 4, 25, 0, 1) - first) * span_minutes
    assert dashboard.choose_bucket_minutes(first, last) == expected


def test_floor_time_aligns_to_bucket_boundaries():
    dt = datetime(2026, 4, 25, 10, 23, 59)
    assert dashboard.floor_time(dt, 1) == datetime(2026, 4, 25, 10, 23)
    assert dashboard.floor_time(dt, 15) == datetime(2026, 4, 25, 10, 15)
    assert dashboard.floor_time(dt, 1440) == datetime(2026, 4, 25)


def rows(*specs):
    """rows(("2026-04-25 10:00:00", "FAILED"), ...) -> minimal log rows."""
    return [{"timestamp": t, "status": s} for t, s in specs]


def test_timeline_is_dense_and_counts_every_attempt():
    logs = rows(("2026-04-25 10:00:10", "FAILED"),
                ("2026-04-25 10:00:50", "FAILED"),
                ("2026-04-25 10:03:00", "SUCCESS"))
    timeline = dashboard.build_timeline(logs)
    assert timeline["bucket_minutes"] == 1
    assert timeline["buckets"] == [
        {"start": "2026-04-25 10:00:00", "failed": 2, "success": 0},
        {"start": "2026-04-25 10:01:00", "failed": 0, "success": 0},   # quiet minutes stay visible
        {"start": "2026-04-25 10:02:00", "failed": 0, "success": 0},
        {"start": "2026-04-25 10:03:00", "failed": 0, "success": 1},
    ]


def test_timeline_never_exceeds_max_buckets():
    # one attempt every 7 hours for a month: worst case for bucket alignment
    logs = rows(*[(f"2026-04-{1 + h // 24:02d} {h % 24:02d}:00:00", "FAILED") for h in range(0, 30 * 24, 7)])
    timeline = dashboard.build_timeline(logs)
    assert len(timeline["buckets"]) <= dashboard.MAX_BUCKETS
    assert sum(b["failed"] for b in timeline["buckets"]) == len(logs)


def test_timeline_empty():
    assert dashboard.build_timeline([]) == {"bucket_minutes": None, "buckets": []}


# --- collected data ------------------------------------------------------------

def test_data_matches_pipeline(db):
    result, log_path = run(db, ATTACK_LOG)
    data = dashboard.collect_dashboard_data(result, log_path, generated_at="2026-04-25 12:00:00")

    assert data["schema"] == 1
    assert data["source"] == {"path": log_path, "lines": 10, "parsed": 9, "skipped": 1}
    assert data["summary"] == {
        "attempts": 12, "failed": 10, "success": 2, "invalid_user": 5,
        "alerts": 3, "compromises": 1, "ips": 3, "flagged_ips": 2,
        "first_seen": "2026-04-25 10:30:00", "last_seen": "2026-04-25 11:00:00",
    }
    assert data["thresholds"] == {"failed_login": 5, "window_minutes": 10,
                                  "unique_usernames": 3, "lookback_days": 7}

    # alerts: most severe first, usernames as a list, firewall rule per IP version
    assert data["alerts"][0]["type"] == "POSSIBLE_COMPROMISE"
    assert data["alerts"][0]["usernames"] == ["support", "ubuntu", "git", "deploy-bot", "postgres"]
    # the compromise names the account that got in; other alerts don't have one
    assert (data["alerts"][0]["account"], data["alerts"][0]["account_method"]) == ("git", "password")
    assert [a["account"] for a in data["alerts"][1:]] == [None, None]
    assert {a["ip"]: a["block_command"] for a in data["alerts"]} == {
        "45.33.32.156": "iptables -I INPUT -s 45.33.32.156 -j DROP",
        "2001:db8::bad": "ip6tables -I INPUT -s 2001:db8::bad -j DROP",
    }
    assert data["block_commands"] == ["iptables -I INPUT -s 45.33.32.156 -j DROP",
                                      "ip6tables -I INPUT -s 2001:db8::bad -j DROP"]

    ips = {r["ip"]: r for r in data["ips"]}
    assert ips["45.33.32.156"]["alert_types"] == ["POSSIBLE_COMPROMISE", "CREDENTIAL_STUFFING"]
    assert ips["10.0.0.5"]["flagged"] is False and ips["10.0.0.5"]["block_command"] is None
    # every attempt is on the page, so no IP needs the grep fallback
    assert {ip: r["grep_command"] for ip, r in ips.items()} == dict.fromkeys(ips)

    # every attempt is in the event list and the chart
    assert len(data["events"]) == data["events_total"] == 12
    assert data["events_truncated"] is False
    assert sum(b["failed"] + b["success"] for b in data["timeline"]["buckets"]) == 12
    assert data["events"][0] == {"id": 1, "time": "2026-04-25 10:30:00", "ip": "45.33.32.156", "user": "support",
                                 "status": "FAILED", "method": "password", "invalid": True, "port": 40000}

    top = {u["username"]: u for u in data["usernames"]}
    assert top["root"] == {"username": "root", "failed": 5, "success": 0, "invalid": False, "ips": 1}
    assert top["support"]["invalid"] is True
    assert "alice" not in top     # never failed, not a target


def test_data_for_an_empty_log(db):
    result, log_path = run(db, "")
    data = dashboard.collect_dashboard_data(result, log_path)
    assert data["summary"]["attempts"] == 0
    assert data["summary"]["first_seen"] is None
    assert data["alerts"] == data["ips"] == data["events"] == data["usernames"] == []
    assert data["block_commands"] == []
    assert data["timeline"]["buckets"] == []
    html = dashboard.render_dashboard(data)
    assert embedded_data(html) == data


def test_missing_parse_stats_are_null_not_errors(db):
    run(db, ATTACK_LOG)
    data = dashboard.collect_dashboard_data()
    assert data["source"] == {"path": None, "lines": None, "parsed": None, "skipped": None}


def test_events_capped_keep_the_compromise_login(db, monkeypatch):
    # An attacker gets in, then floods the log from the same IP. Recency alone
    # would keep only the flood and drop the login and the burst before it.
    lines = [make_line(f"Apr 25 09:00:0{i}", "Failed password for root from 6.6.6.6 port 22 ssh2") for i in range(5)]
    lines.append(make_line("Apr 25 09:01:00", "Accepted password for deploy from 6.6.6.6 port 22 ssh2"))
    lines += [make_line(f"Apr 25 1{i // 60}:{i % 60:02d}:00", "Failed password for x from 6.6.6.6 port 22 ssh2")
              for i in range(20)]
    run(db, "\n".join(lines) + "\n")
    monkeypatch.setattr(dashboard, "MAX_EVENTS", 8)

    events = dashboard.collect_dashboard_data()["events"]
    assert len(events) == 8
    assert events[:6] == [e for e in events if e["time"] < "2026-04-25 09:02:00"]   # burst + login all kept
    assert events[5]["status"] == "SUCCESS" and events[5]["user"] == "deploy"
    # then the flood's own brute-force window (10:00-10:10), newest first
    assert [e["time"] for e in events[6:]] == ["2026-04-25 10:09:00", "2026-04-25 10:10:00"]


def test_events_capped_keep_every_compromise_login(db, monkeypatch):
    # Tier 0. One login is always the newest row in its own window, so this
    # only shows with two: B's newer, bigger burst must not crowd out A's login.
    lines = [make_line(f"Apr 25 09:00:0{i}", "Failed password for root from 1.1.1.1 port 22 ssh2") for i in range(5)]
    lines.append(make_line("Apr 25 09:00:30", "Accepted password for alice from 1.1.1.1 port 22 ssh2"))
    lines += [make_line(f"Apr 25 10:00:{i:02d}", "Failed password for root from 2.2.2.2 port 22 ssh2") for i in range(20)]
    lines.append(make_line("Apr 25 10:01:00", "Accepted password for bob from 2.2.2.2 port 22 ssh2"))
    run(db, "\n".join(lines) + "\n")
    monkeypatch.setattr(dashboard, "MAX_EVENTS", 8)

    logins = [(e["ip"], e["user"]) for e in dashboard.collect_dashboard_data()["events"] if e["status"] == "SUCCESS"]
    assert logins == [("1.1.1.1", "alice"), ("2.2.2.2", "bob")]


def test_compromise_names_the_login_after_the_burst_not_an_earlier_one(db):
    # Same second: a key login, the burst, then the password login that got in.
    # Matching by (ip, time) picked alice; report.txt said root.
    lines = [make_line("Apr 25 10:00:00", "Accepted publickey for alice from 6.6.6.6 port 22 ssh2: ED25519 SHA256:x")]
    lines += [make_line("Apr 25 10:00:00", "Failed password for root from 6.6.6.6 port 22 ssh2") for _ in range(5)]
    lines.append(make_line("Apr 25 10:00:00", "Accepted password for root from 6.6.6.6 port 22 ssh2"))
    run(db, "\n".join(lines) + "\n")

    data = dashboard.collect_dashboard_data()
    comp = [a for a in data["alerts"] if a["type"] == "POSSIBLE_COMPROMISE"][0]
    assert (comp["account"], comp["account_method"]) == ("root", "password")
    login = [e for e in data["events"] if e["id"] == comp["login_id"]][0]
    assert (login["user"], login["method"]) == ("root", "password")


def test_ip_list_capped_keeps_flagged_ips_first(db, monkeypatch):
    # 130,000 one-attempt scanners made a 43 MB page; the cap keeps the attacker
    lines = [make_line(f"Apr 25 09:00:0{i}", "Failed password for root from 6.6.6.6 port 22 ssh2") for i in range(5)]
    lines += [make_line("Apr 25 10:00:00", f"Failed password for x from 10.0.0.{n} port 22 ssh2") for n in range(1, 4)]
    lines += [make_line("Apr 25 10:00:01", "Failed password for x from 10.0.0.9 port 22 ssh2")] * 3
    run(db, "\n".join(lines) + "\n")
    monkeypatch.setattr(dashboard, "MAX_IPS", 2)

    data = dashboard.collect_dashboard_data()
    assert [r["ip"] for r in data["ips"]] == ["6.6.6.6", "10.0.0.9"]   # flagged, then most failures
    assert (data["ips_total"], data["ips_truncated"]) == (5, True)
    assert data["summary"]["ips"] == 5


def test_events_capped_keep_the_attacker(db, monkeypatch):
    # 10 noisy-but-harmless failures AFTER a 5-failure brute force; room for 7 events
    lines = [make_line(f"Apr 25 09:00:0{i}", "Failed password for root from 6.6.6.6 port 22 ssh2") for i in range(5)]
    lines += [make_line(f"Apr 25 1{i}:00:00", "Failed password for bob from 10.0.0.9 port 22 ssh2") for i in range(10)]
    run(db, "\n".join(lines) + "\n")
    monkeypatch.setattr(dashboard, "MAX_EVENTS", 7)

    data = dashboard.collect_dashboard_data()
    events = data["events"]
    assert data["events_total"] == 15 and data["events_truncated"] is True
    assert [e["ip"] for e in events].count("6.6.6.6") == 5       # all the evidence
    assert [e["time"] for e in events if e["ip"] == "10.0.0.9"] == ["2026-04-25 18:00:00", "2026-04-25 19:00:00"]
    assert [e["time"] for e in events] == sorted(e["time"] for e in events)
    # the chart still counts everything, not just the embedded sample
    assert sum(b["failed"] for b in data["timeline"]["buckets"]) == 15


# --- rendering and injection safety -----------------------------------------------

EVIL_USERS = [
    "</script><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "__CSP__",
    "__DASHBOARD_DATA__",
    "a\u2028b\u2029c",
    "&lt;amp&amp;",
    '"quoted" \\back',
]


def test_attacker_usernames_cannot_break_out_of_the_page(db):
    # sshd logs whatever username the client sends; these all reach the page
    lines = [make_line(f"Apr 25 10:00:0{i}", f"Failed password for invalid user {u} from 6.6.6.6 port 22 ssh2")
             for i, u in enumerate(EVIL_USERS)]
    run(db, "\n".join(lines) + "\n")
    data = dashboard.collect_dashboard_data()
    html = dashboard.render_dashboard(data)

    # nothing the attacker typed appears as markup
    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert html.count("</script>") == 2          # the data block's and the code's, nothing else
    # the placeholders were filled once and the usernames survive byte for byte
    assert embedded_data(html) == data
    assert [e["user"] for e in embedded_data(html)["events"]] == EVIL_USERS
    assert "\u2028" not in html and "\u2029" not in html


def test_a_username_with_commas_cannot_forge_the_accounts_list(db):
    # One attacker username that reads like three accounts. Joined with ", "
    # and split again, it came back as x / root / admin.
    from src.reporter import generate_report
    lines = [make_line(f"Apr 25 10:00:0{i}", f"Failed password for invalid user {u} from 6.6.6.6 port 22 ssh2")
             for i, u in enumerate(["x, root, admin", "bob", "carol", "dave ", "eve"])]
    run(db, "\n".join(lines) + "\n")

    data = dashboard.collect_dashboard_data()
    assert data["alerts"][0]["usernames"] == ["x, root, admin", "bob", "carol", "dave ", "eve"]

    generate_report()
    report = open(config.REPORT_PATH, encoding="utf-8").read()
    assert 'Usernames  : "x, root, admin", bob, carol, "dave ", eve' in report


def test_csp_pins_the_page_script_and_blocks_the_network(db):
    run(db, ATTACK_LOG)
    html = dashboard.render_dashboard(dashboard.collect_dashboard_data())
    csp = CSP_META.search(html).group(1)

    scripts = dashboard.SCRIPT_PATTERN.findall(html)
    assert scripts, "template has no executable script"
    for body in scripts:
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp
    assert "default-src 'none'" in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    # no remote resources anywhere in the page
    assert not re.search(r'(src|href)\s*=\s*["\']?(https?:)?//', html)


def test_template_never_parses_data_as_html():
    # The page builds DOM nodes and sets textContent. These sinks would turn an
    # attacker's username back into markup, and inline handlers would need
    # 'unsafe-inline', which the CSP refuses.
    template = open(dashboard.TEMPLATE_PATH, encoding="utf-8").read()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                 "eval(", "new Function", "javascript:"):
        assert sink not in template, sink
    assert not re.search(r'<[a-z][^>]*\son[a-z]+\s*=', template), "inline event handler"


@pytest.mark.parametrize("source", ["evil;rm -rf ~", "$(reboot)", "`id`", "a'b"])
def test_grep_command_quotes_hostile_sources(source):
    # sshd UseDNS logs a hostname, and the attacker controls its PTR record
    import shlex
    cmd = dashboard.grep_command([source], "/var/log/auth.log")
    argv = shlex.split(cmd)
    assert argv[:3] == ["grep", "-E", "--"] and argv[4:] == ["/var/log/auth.log"]
    assert dashboard.grep_command([source], None) is None
    assert dashboard.grep_command(None, "/var/log/auth.log") is None


@pytest.mark.skipif(not shutil.which("grep"), reason="needs grep")
def test_grep_command_finds_exactly_this_sources_lines(db):
    lines = [
        make_line("Apr 25 10:00:00", "Failed password for root from 6.6.6.6 port 22 ssh2"),
        make_line("Apr 25 10:00:01", "message repeated 2 times: [ Failed password for root from 6.6.6.6 port 22 ssh2]"),
        make_line("Apr 25 10:00:02", "Accepted publickey for ops from ::ffff:6.6.6.6 port 22 ssh2: ED25519 SHA256:abc"),
        make_line("Apr 25 10:00:03", "Failed password for 6.6.6.6 from 7.7.7.7 port 22 ssh2"),     # username, not source
        make_line("Apr 25 10:00:04", "Failed password for root from 16.6.6.6 port 22 ssh2"),       # different IP
        make_line("Apr 25 10:00:05", "Failed password for root from 2001:DB8::0001 port 22 ssh2"),
    ]
    log, log_path = db / "auth.log", str(db / "auth.log")
    log.write_text("\n".join(lines) + "\n")
    parse_log_file(log_path, REFERENCE)
    run_all_detections()
    spellings = dashboard.logged_spellings(database.get_all_logs())

    def grep(ip):
        cmd = dashboard.grep_command(spellings[ip], log_path)
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.splitlines()

    assert grep("6.6.6.6") == lines[:3]          # both spellings, repeat line, publickey suffix
    assert grep("7.7.7.7") == [lines[3]]
    assert grep("2001:db8::1") == [lines[5]]     # the log's own spelling, not the normalized one


def test_page_exposes_invisible_characters_but_keeps_newlines():
    # The page shows "\u202Etoor" as "[U+202E]toor", so a username can't
    # display reversed or pass for another account. The character class is
    # plain \uXXXX ranges, which Python's re reads the same way JavaScript does.
    template = open(dashboard.TEMPLATE_PATH, encoding="utf-8").read()
    js_class = re.search(r"const INVISIBLE = /(\[.*?\])/gu;", template).group(1)
    # JavaScript's \u{XXXXX} (valid with the u flag) is Python's \UXXXXXXXX
    invisible = re.compile(re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: "\\U" + m.group(1).rjust(8, "0"), js_class))
    for char in ("\u202e", "\u202d", "\u2066", "\u200b", "\u200d", "\u200f", "\ufeff", "\u00ad",
                 "\u0000", "\u001b", "\r", "\u061c", "\u2028", "\U000e0041", "\U000e0100"):
        assert invisible.match(char), repr(char)
    # newline and tab lay out the page's own command lists ("Copy all")
    for char in "\n\t aZ0.:-_/\u00e9\u0627\u4e2d":
        assert not invisible.match(char), repr(char)


def test_template_never_spreads_arrays_into_math_max_or_min():
    # Math.max(...IPS.map(...)) throws RangeError past ~125,000 IPs and the
    # rest of the page never renders. Comments may mention the pattern.
    template = open(dashboard.TEMPLATE_PATH, encoding="utf-8").read()
    code = [line for line in template.splitlines() if not line.strip().startswith("//")]
    spreads = [line.strip() for line in code if re.search(r"Math\.(max|min)\([^)]*\.\.\.", line)]
    assert spreads == []


def test_compromise_alerts_carry_a_kill_command(db):
    run(db, ATTACK_LOG)
    alerts = dashboard.collect_dashboard_data()["alerts"]
    assert {a["type"]: a["kill_command"] for a in alerts} == {
        "POSSIBLE_COMPROMISE": "ss -K dst 45.33.32.156", "CREDENTIAL_STUFFING": None, "BRUTE_FORCE": None}


def test_template_needs_both_placeholders():
    with pytest.raises(ValueError):
        dashboard.render_dashboard({}, template="<html>__CSP__</html>")
    with pytest.raises(ValueError):
        dashboard.render_dashboard({}, template="__CSP__ __DASHBOARD_DATA__ __DASHBOARD_DATA__")


def test_generate_dashboard_writes_the_file(db):
    result, log_path = run(db, ATTACK_LOG)
    path = dashboard.generate_dashboard(result, log_path)
    assert path == config.DASHBOARD_PATH
    html = open(path, encoding="utf-8").read()
    assert embedded_data(html)["summary"]["alerts"] == 3
    assert database.get_all_alerts()   # dashboard is read-only: the db is untouched


# --- Gaps found by mutation testing ------------------------------------------

def test_events_capped_keep_both_ends_of_the_alert_window(db, monkeypatch):
    lines = [make_line(f"Apr 25 09:00:0{i}", "Failed password for root from 6.6.6.6 port 22 ssh2") for i in range(5)]
    lines += [make_line(f"Apr 25 1{h}:00:00", "Failed password for root from 6.6.6.6 port 22 ssh2") for h in (2, 3)]
    run(db, "\n".join(lines) + "\n")
    monkeypatch.setattr(dashboard, "MAX_EVENTS", 5)
    events = dashboard.collect_dashboard_data()["events"]
    assert [e["time"] for e in events] == [f"2026-04-25 09:00:0{i}" for i in range(5)]


def test_top_usernames_ties_are_alphabetical():
    rows = [{"username": u, "status": "FAILED", "invalid_user": 0, "ip_address": "1.1.1.1"}
            for u in ("bob", "alice")]
    assert [u["username"] for u in dashboard.build_usernames(rows)] == ["alice", "bob"]


def test_logged_spellings_trust_the_last_source_in_the_line():
    # The username "x from 6.6.6.6 port 22" is attacker text; sshd's own source comes last
    raw = "Apr 25 10:00:00 server sshd[1]: Failed password for x from 6.6.6.6 port 22 from 7.7.7.7 port 22 ssh2"
    assert dashboard.logged_spellings([{"ip_address": "7.7.7.7", "raw_line": raw}]) == {"7.7.7.7": ["7.7.7.7"]}


@pytest.mark.parametrize("host", ["attacker.example", "x;touch${IFS}pwned", "a'b$(id)"])
def test_block_command_for_a_hostname_is_inert_in_any_shell(host):
    # zsh runs pasted text with interactive_comments off, so "# <host>" would
    # execute the hostname. ": '<note>'" is a no-op in every shell.
    import shlex
    from src.reporter import block_command
    argv = shlex.split(block_command(host))
    assert argv[0] == ":" and len(argv) == 2 and argv[1].startswith(host + " is a hostname")


@pytest.mark.skipif(not shutil.which("zsh"), reason="needs zsh")
def test_block_command_for_a_hostname_runs_nothing_in_zsh(tmp_path):
    from src.reporter import block_command
    cmd = block_command("x;touch${IFS}pwned;#.example")
    subprocess.run(["zsh", "-f", "-c", cmd], cwd=tmp_path, check=True)
    assert not (tmp_path / "pwned").exists()


def test_kill_command_only_for_ips():
    from src.reporter import kill_command
    assert kill_command("6.6.6.6") == "ss -K dst 6.6.6.6"
    assert kill_command("2001:db8::1") == "ss -K dst 2001:db8::1"
    assert kill_command("attacker.example") is None
