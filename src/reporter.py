# src/reporter.py
import ipaddress
import json
import shlex
import config
import src.database as database
from datetime import datetime
from src.safe_files import write_private
from src.safe_text import terminal_safe


def get_severity_symbol(severity):
    symbols = {
        "LOW":      "[!]  ",
        "MEDIUM":   "[!!] ",
        "HIGH":     "[!!!]",
        "CRITICAL": "[***]"
    }
    return symbols.get(severity, "[?]")


def format_usernames(stored):
    """
    The usernames_tried column (a JSON list) as one readable line.
    Plain names print as-is. A name that would read as something else
    (contains a comma or quote, has edge whitespace, is empty) is printed
    JSON-quoted, so "x, root, admin" can't pass for three accounts.
    """
    names = json.loads(stored) if stored else []
    def show(name):
        if not name or name != name.strip() or any(c in name for c in ',"\\'):
            return json.dumps(name)
        return name
    return ", ".join(show(n) for n in names)


def unique_ips(alerts):
    """IPs from the alerts, once each, in alert order (most severe first)."""
    return list(dict.fromkeys(a['ip_address'] for a in alerts))


def block_command(source):
    """
    The firewall rule for one source: iptables for IPv4, ip6tables for IPv6.

    -I (insert at the top), not -A: an appended DROP lands after the host's
    existing "ACCEPT port 22" or ufw rules and never matches.

    A hostname (sshd UseDNS) comes from a PTR record the attacker controls, so
    resolving it can return anyone's address. Instead of a rule, emit a note
    as `: '...'`, a no-op in every shell. A `# ...` comment is not: zsh runs
    pasted text with interactive_comments off, and the hostname is attacker text.
    """
    try:
        version = ipaddress.ip_address(source).version
    except ValueError:
        note = (f"{source} is a hostname from sshd UseDNS; its DNS is attacker-controlled, so don't "
                "resolve it. Take the IP from sshd's 'Connection from' lines (LogLevel VERBOSE).")
        return f": {shlex.quote(note)}"
    tool = "iptables" if version == 4 else "ip6tables"
    return f"{tool} -I INPUT -s {source} -j DROP"


def kill_command(source):
    """Ends the live SSH sessions from an IP (the block only stops new ones). None for hostnames."""
    try:
        ipaddress.ip_address(source)
    except ValueError:
        return None
    return f"ss -K dst {source}"


def generate_report():
    """Generates a full security report and saves it to a file."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []

    lines.append("=" * 60)
    lines.append("       FAILED LOGIN DETECTOR — SECURITY REPORT")
    lines.append(f"       Generated: {timestamp}")
    lines.append("=" * 60)

    # --- Section 1: Summary ---
    all_logs   = database.get_all_logs()
    all_alerts = database.get_all_alerts()
    ip_summary = database.get_ip_summary()

    total      = len(all_logs)
    failed     = sum(1 for r in all_logs if r['status'] == 'FAILED')
    successful = sum(1 for r in all_logs if r['status'] == 'SUCCESS')

    lines.append("\n[1] SUMMARY")
    lines.append("-" * 40)
    lines.append(f"  Total login attempts : {total}")
    lines.append(f"  Failed attempts      : {failed}")
    lines.append(f"  Successful logins    : {successful}")
    lines.append(f"  Alerts generated     : {len(all_alerts)}")
    lines.append(f"  Unique IPs seen      : {len(ip_summary)}")

    # --- Section 2: Alerts ---
    lines.append("\n[2] ALERTS")
    lines.append("-" * 40)

    if all_alerts:
        for alert in all_alerts:
            symbol = get_severity_symbol(alert['severity'])
            lines.append(f"\n  {symbol} {alert['severity']} ALERT")
            lines.append(f"     Type       : {alert['alert_type']}")
            lines.append(f"     IP Address : {alert['ip_address']}")
            lines.append(f"     Failures   : {alert['failed_count']}")
            lines.append(f"     Usernames  : {format_usernames(alert['usernames_tried'])}")
            lines.append(f"     First seen : {alert['first_seen']}")
            lines.append(f"     Last seen  : {alert['last_seen']}")
            if alert['details']:
                lines.append(f"     Details    : {alert['details']}")
    else:
        lines.append("  No alerts generated.")

    # --- Section 3: IP Summary ---
    lines.append("\n[3] IP ADDRESS SUMMARY")
    lines.append("-" * 40)
    lines.append(
        f"  {'IP Address':<18} {'Total':>6} "
        f"{'Failed':>7} {'Success':>8} {'Usernames':>10}"
    )
    lines.append("  " + "-" * 52)

    for row in ip_summary:
        flagged = " << FLAGGED" if row['is_flagged'] else ""
        lines.append(
            f"  {row['ip_address']:<18} "
            f"{row['total_attempts']:>6} "
            f"{row['failed_attempts']:>7} "
            f"{row['success_attempts']:>8} "
            f"{row['unique_usernames']:>10}"
            f"{flagged}"
        )

    # --- Section 4: Recommendations ---
    lines.append("\n[4] RECOMMENDATIONS")
    lines.append("-" * 40)

    if all_alerts:
        lines.append("  Based on the analysis, consider:")
        lines.append("  - Block the following IP addresses at firewall:")
        for ip in unique_ips(all_alerts):
            lines.append(f"      {block_command(ip)}")
        compromised = [a for a in all_alerts if a['alert_type'] == 'POSSIBLE_COMPROMISE']
        if compromised:
            lines.append("  - URGENT: treat these logins as compromised. Kill their sessions,")
            lines.append("    reset the passwords, and check the accounts for persistence:")
            for a in compromised:
                lines.append(f"      {a['ip_address']}: {a['details']}")
                if kill_command(a['ip_address']):
                    lines.append(f"      {kill_command(a['ip_address'])}")
        lines.append("  - Enable account lockout after 5 failed attempts")
        lines.append("  - Consider deploying fail2ban on SSH service")
        lines.append("  - Disable password auth (PasswordAuthentication no) and use keys")
    else:
        lines.append("  No immediate action required.")

    lines.append("\n" + "=" * 60)
    lines.append("                    END OF REPORT")
    lines.append("=" * 60)

    # Print to terminal
    # Escaped once, on the final text, so no field can slip past: the analyst
    # reviews the same commands on screen that the file contains.
    report_text = terminal_safe("\n".join(lines))
    print(report_text)

    # Save to file
    write_private(config.REPORT_PATH, report_text)

    print(f"\n[REPORT] Saved to: {config.REPORT_PATH}")