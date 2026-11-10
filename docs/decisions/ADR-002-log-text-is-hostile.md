# ADR-002: Treat every string from the log as hostile at every output

## Status
Accepted

## Date
2026-11-10

## Context
Much of what this tool displays is chosen by the attacker:
- The username in `Failed password for <username>` is whatever the SSH client sent.
- With sshd `UseDNS yes`, the source is a hostname from a PTR record the attacker controls.
- Any local user can write a fake sshd line with `logger` (see README, Known limitations).

That text now reaches four places that can be attacked: an HTML page, a text report, and two kinds
of commands an analyst pastes into a root shell (`iptables` block rules and `grep`).
Attacks tested during review:
- a username of `</script><script>...` ending the data block (defended from the start; test kept);
- `‮toor` displaying as reversed text, and zero-width characters making two accounts look
  identical (a real bug, fixed);
- a username of `x, root, admin` reading as three accounts (a real bug, fixed; see ADR-004);
- a username of `6.6.6.6` pulling another IP's lines into a `grep` (a real bug, fixed).

## Decision
Defend at each output, not once at input (the parser must keep the raw text as evidence):

| Output | Defence | Where |
|---|---|---|
| JSON in the page | `<`, `>`, `&`, U+2028, U+2029 written as `\uXXXX` | `embed_json()` |
| DOM | text only through `textContent` / `setAttribute`; no `innerHTML`, `eval`, inline handlers (a test fails if any appear) | `el()`, `svg()` in the template |
| Execution | CSP `default-src 'none'`, scripts allowed only by SHA-256 hash, so injected script would not run and nothing can be fetched or sent | `content_security_policy()` |
| Look-alikes | control, zero-width, bidi-override and tag characters shown as `[U+XXXX]`; empty and edge-whitespace usernames marked | `visible()`, `userText()` |
| Shell commands | `grep` pattern and path `shlex.quote`d; a hostname source becomes a `#` comment, never a block rule | `grep_command()`, `block_command()` |

## Alternatives Considered

### Sanitize usernames in the parser
- Rejected: the database and `report.txt` are evidence. Rewriting what the attacker sent loses it,
  and each output needs a different escape anyway.

### HTML-escape strings in Python and insert them with `innerHTML`
- Rejected: one missed call is an XSS. Building DOM nodes from data makes the safe path the only path.

### CSP with `'unsafe-inline'` scripts
- Rejected: the inline script is fixed at build time, so pinning it by hash costs nothing and removes
  the fallback an injection would need.

## Consequences
- Usernames with invisible characters show as `[U+202E]toor` rather than as typed. That is intended.
- Adding an inline script, or changing it, changes its hash; `render_dashboard()` recomputes the CSP
  from the template on every run, so nothing is maintained by hand.
- A crafted username can still add lines to a `grep` result (it can't hide real ones). Documented in
  `grep_command()`.
- Not covered: forged sshd lines from local users. That needs journald metadata (README, Known limitations).
