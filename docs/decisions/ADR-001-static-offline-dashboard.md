# ADR-001: Dashboard is one static, offline HTML file generated per run

## Status
Accepted

## Date
2026-11-10

## Context
The tool's only output was `reports/report.txt`. Analysts need to answer five questions quickly
(was anyone compromised, what do I block, when did attacks happen, which accounts are targeted,
what did one IP do), which a text report makes slow. The README listed "Web dashboard (Flask)"
as a future improvement.

Constraints:
- The tool is standard-library only, so it runs on any server with Python 3.10+ and nothing to install.
- It is often run with `sudo` on a production host. Opening a listening port there is a new attack
  surface and something a SOC would have to approve.
- The output should travel: attached to a ticket, copied off the box, opened on a laptop.

## Decision
`src/dashboard.py` writes `reports/dashboard.html` on every run, next to `report.txt`. The page is a
single file: data embedded as JSON, all CSS and JavaScript inline, no network access at all.

The work is split so the page cannot disagree with the text report:
- `collect_dashboard_data()` computes every number, bucket, firewall rule and grep command in Python,
  from the same database `report.txt` reads. It is unit-tested directly.
- `src/dashboard_template.html` only draws. Its JavaScript does no counting that the report also does.

## Alternatives Considered

### Flask (or any HTTP server)
- Pros: live data, could re-run analysis from the browser.
- Cons: a third-party dependency; a listening port on the host being investigated; a process to run
  and secure; nothing to attach to a ticket.
- Rejected: the cost lands on exactly the hosts this tool is run on.

### Charting library from a CDN (Chart.js, D3)
- Pros: less chart code.
- Cons: a network request from an incident artifact (leaks that the file was opened, fails offline,
  a supply-chain dependency), and the CSP would have to allow a remote origin.
- Rejected: the chart is a stacked bar series; inline SVG covers it.

### Render the HTML entirely in Python (no JavaScript)
- Pros: no client code.
- Cons: no sorting, filtering or IP drill-down, which is most of the value over `report.txt`.
- Rejected.

## Consequences
- No new dependencies; `pip install` is still only for the tests.
- The page is a snapshot. Re-run `main.py` to refresh it.
- The JavaScript has no test runner. Pytest covers what can be checked statically
  (no HTML sinks, CSP hashes match, the invisible-character regex) and the data contract;
  behavior in the browser was verified with headless Chrome during review.
- The embedded data has a size limit; see ADR-003.
