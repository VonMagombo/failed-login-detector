# ADR-005: Output files are private, symlink-safe, and anchored to the project

## Status
Accepted

## Date
2026-11-10

## Context
The tool is usually run as `sudo python3 main.py /var/log/auth.log`. A security review found three
problems with how it wrote `database/security.db`, `reports/report.txt` and `reports/dashboard.html`:

- **Paths were relative to the current directory.** Run from `/tmp`, it created and wrote
  `/tmp/reports/report.txt`. A local user who pre-created `/tmp/reports/report.txt` as a symlink to
  a root-owned file got root to overwrite that file with the report, whose usernames are attacker
  text. Pointed at a shell rc file, that became code execution (proof of concept in the review).
- **Outputs were world-readable.** `auth.log` is 0640 `root:adm` on Ubuntu, but under sudo's umask
  the database and reports came out 0644. The database keeps each raw log line, and people
  regularly type their password at the username prompt.
- **A missing permission was a traceback.** Running without sudo on `/var/log/auth.log` crashed
  with `PermissionError`.

## Decision
- `config.py` builds every path from `BASE_DIR`, the directory holding `config.py`. The current
  directory no longer matters.
- `main()` sets `umask(0o077)` before anything is created.
- `src/safe_files.py` `write_private()` writes the report and dashboard to a new 0600 temp file in
  the same directory, then `os.replace()`s it into place. `os.replace` swaps out a symlink planted
  at the destination instead of following it. A symlinked output directory is refused.
- `reset_database()` removes the old database file (and any symlink at its path) and creates it
  again, so it gets this run's mode and owner.
- Under sudo (`SUDO_UID`/`SUDO_GID` set, effective uid 0), files are chowned to the user who ran
  sudo. They stay 0600, so other users can't read them, but the analyst can open
  `dashboard.html` in their own browser without root.
- An unreadable log prints `Permission denied reading <path>` with the sudo command to use.

## Alternatives Considered

### Refuse to run as root
- Rejected: reading `/var/log/auth.log` needs root or the `adm` group on most systems, and this is
  the main use.

### Write outputs owned by root, 0600
- Rejected: the analyst would need `sudo` to open the dashboard in a browser, which pushes people
  toward `chmod 644`, undoing the protection.

### Check every output directory's permissions (owner, no group/world write)
- Not chosen: a typical checkout is 0775 with a private user group, so a strict check would
  refuse normal setups. Anchoring to the project and refusing symlinks closes the attack that
  was demonstrated.

## Consequences
- Running from another directory no longer leaves `data/`, `database/` or `reports/` there.
- Files from older runs (0644) become 0600 on the next run.
- If a different user runs the tool on the same checkout, the outputs belong to whoever ran it last.
- Tests: `tests/test_safe_files.py`.
