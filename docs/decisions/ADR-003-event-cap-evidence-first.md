# ADR-003: Cap the embedded event log at 5,000 attempts, evidence first

## Status
Accepted

## Date
2026-11-10

## Context
A real `auth.log` can hold millions of attempts. Embedding all of them makes the page too large to
open and the event table too slow to filter. Some cap is needed (`MAX_EVENTS = 5000` in
`src/dashboard.py`).

What gets dropped matters. The first version kept attempts from alerted IPs, then the most recent.
Review showed an attacker who gets in and then floods the log from the same IP pushes their own
login off the page: the most recent attempts from an alerted IP were all flood.

## Decision
Counts, the activity chart and the alerts always cover every attempt. Only the event list is capped,
filled in this order, most recent first within each tier (`select_events()`):

0. the successful logins behind compromise alerts;
1. attempts inside a compromise alert's window (the attack that got in);
2. attempts inside any other alert's window, from that alert's IP;
3. any other attempt from an alerted IP;
4. everything else.

The page says when it holds a sample. When an IP filter shows only part of that IP's attempts, it
says how many of how many, and gives a `grep` command for every line sshd logged for that source.

In the browser, the event table draws 200 rows per "Show more" and appends them instead of
redrawing the table, with fixed column widths, so each click costs one page of layout (measured
33-100 ms per click on 5,000 events). Every embedded row is reachable: an earlier 1,000-row
display cap was removed after review showed it hid a compromise login behind the hero's own
"Show attempts" button. The hero also has "Show the login", which filters to the IP's
successful logins in one click.

## Alternatives Considered

### Embed everything
- Rejected: an 8,000-attempt log already makes a 0.8 MB page; real logs are orders of magnitude bigger.

### Most recent N only
- Rejected: loses the evidence for exactly the alerts the page leads with (the flood case above).

### Random sample
- Rejected: non-deterministic output for the same log, and still drops evidence.

### Virtual scrolling for the table
- Not chosen yet: more code than appending pages needs at 5,000 rows. Revisit if MAX_EVENTS grows.

## Consequences
- An alert whose window alone holds more than 5,000 attempts is still sampled (newest first). The
  partial note and `grep` command cover the rest.
- Tests: `test_events_capped_keep_the_compromise_login`, `test_events_capped_keep_the_attacker`.
