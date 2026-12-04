# ADR-004: Store `alerts.usernames_tried` as a JSON list

## Status
Accepted

## Date
2026-11-10

## Context
The analyzer stored the usernames an alerting IP tried as `', '.join(names)` in a TEXT column, and
readers split on `', '`. sshd logs usernames verbatim, commas and spaces included. A client that
sends the username `x, root, admin` made the alert list `x`, `root` and `admin` as three accounts
tried, and inflated the count. The detection itself was correct; the record of it was not.

## Decision
`run_all_detections()` writes `json.dumps(names)` to `usernames_tried`. Readers `json.loads` it:
- `src/dashboard.py` passes the list through unchanged.
- `src/reporter.py` (`format_usernames()`) prints plain names as before, and JSON-quotes any name
  that would read ambiguously: one containing a comma, quote or backslash, with leading or trailing
  whitespace, or empty. `"x, root, admin", bob` cannot be read as four accounts.

## Alternatives Considered

### A child table `alert_usernames(alert_id, position, username)`
- Pros: queryable in SQL.
- Cons: more schema for data nothing queries; every reader needs a join.
- Rejected for now. Revisit if a feature needs to query by username.

### A different separator (tab, NUL)
- Rejected: still a separator an attacker can try to include; JSON has no such gap.

## Consequences
- No migration: `reset_database()` drops and recreates every table at the start of each run, so no
  old rows survive.
- `report.txt` output is unchanged for ordinary usernames, so the README sample still holds.
- Test: `test_a_username_with_commas_cannot_forge_the_accounts_list` checks the dashboard data and
  the `report.txt` line.
