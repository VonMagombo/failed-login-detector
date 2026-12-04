# src/dashboard.py
# Builds reports/dashboard.html: one self-contained page, no server, no network.
#
# Split in two on purpose:
#   collect_dashboard_data()  -> plain dict, all the numbers (tested directly)
#   render_dashboard(data)    -> HTML string (template + data + security headers)
# The page's JavaScript only draws; every count, bucket and firewall rule is
# computed here, so the browser can't disagree with report.txt.
import base64
import hashlib
import json
import os
import re
import shlex
from collections import Counter
from datetime import datetime, timedelta

import config
import src.database as database
from src.safe_files import write_private
from src.reporter import block_command, kill_command, unique_ips

SCHEMA_VERSION = 1
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard_template.html")
DATA_PLACEHOLDER = "__DASHBOARD_DATA__"
CSP_PLACEHOLDER = "__CSP__"

# Candidate bar widths for the activity chart, smallest first. The first one
# that fits the whole log into MAX_BUCKETS bars wins.
BUCKET_MINUTES = (1, 5, 15, 30, 60, 180, 360, 720, 1440, 10080)
MAX_BUCKETS = 96

# A real auth.log can hold millions of attempts; the page embeds at most this
# many. Attempts from alerted IPs go in first, then the most recent of the rest.
MAX_EVENTS = 5000

# Same for the IP table: 130,000 one-attempt scanners made a 43 MB page. Flagged
# IPs always go in, then the most failures. Summary counts still cover all of them.
MAX_IPS = 2000
TOP_USERNAMES = 15

# Inline <script> blocks that the browser executes. The JSON data block has
# type="application/json", so it is data, not code, and is skipped.
SCRIPT_PATTERN = re.compile(r'<script(?![^>]*type="application/json")[^>]*>(.*?)</script>', re.S)


def bucket_count(first, last, minutes):
    """How many bars first..last needs at this width, after aligning both ends."""
    return (floor_time(last, minutes) - floor_time(first, minutes)) // timedelta(minutes=minutes) + 1


def choose_bucket_minutes(first, last):
    """
    Smallest bar width (minutes) that fits first..last into MAX_BUCKETS bars.
    Counted after alignment, so an unaligned first timestamp can't add a 97th
    bar. Past a week, the width keeps doubling: a log spanning years (or one
    bad timestamp in 0001) still gets at most MAX_BUCKETS bars.
    """
    for minutes in BUCKET_MINUTES:
        if bucket_count(first, last, minutes) <= MAX_BUCKETS:
            return minutes
    minutes = BUCKET_MINUTES[-1]
    while bucket_count(first, last, minutes) > MAX_BUCKETS:
        minutes *= 2
    return minutes


# A Monday at midnight: day and week bars start where people expect them.
# (Any width that divides a day aligns the same from either epoch.)
BUCKET_EPOCH = datetime(1970, 1, 5)


def floor_time(dt, minutes):
    """Rounds dt down to a multiple of `minutes` counted from BUCKET_EPOCH."""
    elapsed = int((dt - BUCKET_EPOCH).total_seconds() // 60)
    return BUCKET_EPOCH + timedelta(minutes=elapsed - elapsed % minutes)


# sshd ends every auth line with "from <source> port <n>"; the parser trusts
# the LAST occurrence, because the username before it is attacker text.
SOURCE_IN_LINE = re.compile(r' from (\S+) port \d+')
ERE_SPECIAL = re.compile(r'([.\[\]()*+?{}|^$\\])')


def logged_spellings(rows):
    """{ip: sorted source strings exactly as written in the log} ("2001:DB8::0001", "::ffff:1.2.3.4")."""
    spellings = {}
    for r in rows:
        found = SOURCE_IN_LINE.findall(r['raw_line'] or "")
        if found:
            spellings.setdefault(r['ip_address'], set()).add(found[-1])
    return {ip: sorted(s) for ip, s in spellings.items()}


def grep_command(spellings, log_path):
    """
    A command printing every log line where sshd recorded one source, for
    when the page only embeds some of its attempts.

    It matches sshd's own trailing "from <source> port <n>", in every
    spelling the log used, so a username of "6.6.6.6" doesn't pull in
    another IP's lines and "2001:DB8::0001" is found for 2001:db8::1.
    A username crafted to end like an sshd line (": ...") can still add
    lines; it can't hide real ones.
    The pattern and path are shell-quoted: a hostname source is
    attacker-chosen text that will be pasted into a root shell.
    """
    if not log_path or not spellings:
        return None
    sources = "|".join(ERE_SPECIAL.sub(r"\\\1", s) for s in spellings)
    pattern = f" from ({sources}) port [0-9]+( ssh[0-9])?(\\]|:.*)?[[:space:]]*$"
    return f"grep -E -- {shlex.quote(pattern)} {shlex.quote(log_path)}"


def build_timeline(logs):
    """
    Failed / successful attempts per time bucket, for the activity chart.

    Dense on purpose: quiet buckets are included as zeros, so a burst at 3am
    looks like a spike next to silence instead of sitting beside the next
    busy hour as if no time had passed.
    """
    if not logs:
        return {"bucket_minutes": None, "buckets": []}

    times = [datetime.strptime(r['timestamp'], TIME_FORMAT) for r in logs]
    minutes = choose_bucket_minutes(min(times), max(times))
    step = timedelta(minutes=minutes)

    counts = {}
    for row, dt in zip(logs, times):
        key = floor_time(dt, minutes)
        failed, success = counts.get(key, (0, 0))
        if row['status'] == 'FAILED':
            failed += 1
        else:
            success += 1
        counts[key] = (failed, success)

    buckets = []
    current, end = floor_time(min(times), minutes), floor_time(max(times), minutes)
    while current <= end:
        failed, success = counts.get(current, (0, 0))
        buckets.append({"start": current.strftime(TIME_FORMAT), "failed": failed, "success": success})
        current += step
    return {"bucket_minutes": minutes, "buckets": buckets}


def build_usernames(logs):
    """The most targeted accounts: failed attempts per username, top TOP_USERNAMES."""
    failed = Counter(r['username'] for r in logs if r['status'] == 'FAILED')
    success = Counter(r['username'] for r in logs if r['status'] == 'SUCCESS')
    invalid = {r['username'] for r in logs if r['invalid_user']}
    sources = {}
    for r in logs:
        if r['status'] == 'FAILED':
            sources.setdefault(r['username'], set()).add(r['ip_address'])

    ranked = sorted(failed, key=lambda u: (-failed[u], u))[:TOP_USERNAMES]
    return [{
        "username": u,
        "failed":   failed[u],
        "success":  success[u],
        "invalid":  u in invalid,      # sshd said the account doesn't exist
        "ips":      len(sources[u]),
    } for u in ranked]


def select_events(logs, alerts, login_ids):
    """
    The attempts embedded in the page, in time order.
    Keeps everything when it fits. Otherwise, in priority order:
      0. the successful logins behind compromise alerts (login_ids)
      1. attempts inside a compromise alert's window (the attack that got in)
      2. attempts inside any other alert's first..last window, from its IP
      3. any other attempt from an alerted IP
      4. everything else
    and the most recent first within each tier. An IP flooding the log
    after it got in can't push its own login off the page.
    """
    if len(logs) <= MAX_EVENTS:
        chosen = list(logs)
    else:
        windows = {}   # ip -> [(tier, first_seen, last_seen)]
        for a in alerts:
            rank = 1 if a['alert_type'] == 'POSSIBLE_COMPROMISE' else 2
            windows.setdefault(a['ip_address'], []).append((rank, a['first_seen'], a['last_seen']))

        def tier(r):
            if r['id'] in login_ids:
                return 0
            spans = windows.get(r['ip_address'])
            if spans is None:
                return 4
            return min((rank for rank, lo, hi in spans if lo <= r['timestamp'] <= hi), default=3)

        # logs arrive sorted by (timestamp, id); reversed() makes "most recent first" stable
        ranked = sorted(reversed(logs), key=tier)
        chosen = sorted(ranked[:MAX_EVENTS], key=lambda r: (r['timestamp'], r['id']))
    return [{
        "id":      r['id'],          # matches alert login_id
        "time":    r['timestamp'],
        "ip":      r['ip_address'],
        "user":    r['username'],
        "status":  r['status'],
        "method":  r['auth_method'],
        "invalid": bool(r['invalid_user']),
        "port":    r['port'],
    } for r in chosen]


def collect_dashboard_data(parse_results=None, log_path=None, generated_at=None):
    """
    Everything the page shows, as JSON-ready Python values.
    parse_results is what parse_log_file() returned (None if unknown).
    """
    logs       = database.get_all_logs()
    alerts     = database.get_all_alerts()
    ip_summary = database.get_ip_summary()

    alert_types = {}
    for a in alerts:
        types = alert_types.setdefault(a['ip_address'], [])
        if a['alert_type'] not in types:
            types.append(a['alert_type'])

    # The analyzer records the exact login behind each compromise alert.
    login_ids = {a['login_id'] for a in alerts if a['login_id'] is not None}

    failed    = sum(1 for r in logs if r['status'] == 'FAILED')
    events    = select_events(logs, alerts, login_ids)
    embedded  = Counter(e['ip'] for e in events)
    # ip_summary is already ordered by failures; a stable sort puts flagged IPs first
    ip_rows   = sorted(ip_summary, key=lambda r: not r['is_flagged'])[:MAX_IPS]
    # A grep only where the page holds part of an IP's attempts. Absolute, so it
    # works from any directory.
    partial   = {r['ip_address'] for r in ip_rows if embedded[r['ip_address']] < r['total_attempts']}
    spellings = logged_spellings(r for r in logs if r['ip_address'] in partial)
    log_abs   = os.path.abspath(log_path) if log_path else None

    def alert_entry(a):
        return {
            "severity":       a['severity'],
            "type":           a['alert_type'],
            "ip":             a['ip_address'],
            "failed_count":   a['failed_count'],
            "usernames":      json.loads(a['usernames_tried']) if a['usernames_tried'] else [],
            "first_seen":     a['first_seen'],
            "last_seen":      a['last_seen'],
            "details":        a['details'],
            "block_command":  block_command(a['ip_address']),
            # the login behind a POSSIBLE_COMPROMISE; None for other alerts
            "account":        a['account'],
            "account_method": a['account_method'],
            "login_id":       a['login_id'],
            "kill_command":   kill_command(a['ip_address']) if a['alert_type'] == 'POSSIBLE_COMPROMISE' else None,
        }

    return {
        "schema":       SCHEMA_VERSION,
        "generated_at": generated_at or datetime.now().strftime(TIME_FORMAT),
        "source": {
            "path":     log_path,
            "lines":    parse_results['total'] if parse_results else None,
            "parsed":   parse_results['parsed'] if parse_results else None,
            "skipped":  parse_results['skipped'] if parse_results else None,
        },
        "thresholds": {
            "failed_login":       config.FAILED_LOGIN_THRESHOLD,
            "window_minutes":     config.TIME_WINDOW_MINUTES,
            "unique_usernames":   config.UNIQUE_USERNAMES_THRESHOLD,
            "lookback_days":      config.COMPROMISE_LOOKBACK_DAYS,
        },
        "summary": {
            "attempts":       len(logs),
            "failed":         failed,
            "success":        len(logs) - failed,
            "invalid_user":   sum(1 for r in logs if r['invalid_user']),
            "alerts":         len(alerts),
            "compromises":    sum(1 for a in alerts if a['alert_type'] == 'POSSIBLE_COMPROMISE'),
            "ips":            len(ip_summary),
            "flagged_ips":    sum(1 for r in ip_summary if r['is_flagged']),
            "first_seen":     logs[0]['timestamp'] if logs else None,
            "last_seen":      logs[-1]['timestamp'] if logs else None,
        },
        "alerts":           [alert_entry(a) for a in alerts],
        "ips": [{
            "ip":             r['ip_address'],
            "total":          r['total_attempts'],
            "failed":         r['failed_attempts'],
            "success":        r['success_attempts'],
            "usernames":      r['unique_usernames'],
            "first_seen":     r['first_seen'],
            "last_seen":      r['last_seen'],
            "flagged":        bool(r['is_flagged']),
            "alert_types":    alert_types.get(r['ip_address'], []),
            "block_command":  block_command(r['ip_address']) if r['is_flagged'] else None,
            "grep_command":   grep_command(spellings.get(r['ip_address']), log_abs),
        } for r in ip_rows],
        "ips_total":        len(ip_summary),
        "ips_truncated":    len(ip_rows) < len(ip_summary),
        "block_commands":   [block_command(ip) for ip in unique_ips(alerts)],
        "timeline":         build_timeline(logs),
        "usernames":        build_usernames(logs),
        "events":           events,
        "events_total":     len(logs),
        "events_truncated": len(events) < len(logs),
    }


def embed_json(data):
    """
    JSON that is safe inside <script type="application/json">.

    Usernames come from the attacker. A username of "</script><script>..."
    would end the data block and run code, so every <, > and & is written as
    a \\u escape. JSON.parse turns them back into the same characters.
    U+2028/U+2029 are escaped too: they are valid in JSON but end lines in JS.
    """
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for char, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                          ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(char, escaped)
    return text


def content_security_policy(html):
    """
    A CSP that allows only this page's own inline scripts (pinned by hash)
    and forbids every network request. Even if an injection slipped past the
    escaping, the browser would refuse to run it or send data anywhere.
    """
    hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode() + "'"
        for body in SCRIPT_PATTERN.findall(html)
    ]
    script_src = " ".join(hashes) or "'none'"
    return ("default-src 'none'; "
            f"script-src {script_src}; "
            "style-src 'unsafe-inline'; img-src data:; "
            "base-uri 'none'; form-action 'none'")


def render_dashboard(data, template=None):
    """Fills the template with a matching CSP and the data. Returns the HTML."""
    if template is None:
        with open(TEMPLATE_PATH, encoding="utf-8") as f:
            template = f.read()
    if template.count(DATA_PLACEHOLDER) != 1 or template.count(CSP_PLACEHOLDER) != 1:
        raise ValueError("dashboard template needs exactly one data and one CSP placeholder")

    # CSP first, data last. The hashed scripts never contain the data, and the
    # data is attacker text: a username of "__CSP__" must stay a username.
    html = template.replace(CSP_PLACEHOLDER, content_security_policy(template))
    return html.replace(DATA_PLACEHOLDER, embed_json(data))


def generate_dashboard(parse_results=None, log_path=None):
    """Writes config.DASHBOARD_PATH. Returns the path."""
    html = render_dashboard(collect_dashboard_data(parse_results, log_path))
    write_private(config.DASHBOARD_PATH, html)
    print(f"[DASHBOARD] Saved to: {config.DASHBOARD_PATH}")
    return config.DASHBOARD_PATH
