"""Output files: private, never written through a symlink, anchored to the project."""
import os
import stat

import pytest

import config
import src.database as database
from src.parser import parse_log_file
from src.safe_files import write_private
from tests.conftest import REFERENCE


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_write_private_creates_a_0600_file(tmp_path):
    target = tmp_path / "report.txt"
    write_private(str(target), "hello")
    assert target.read_text() == "hello"
    assert mode(target) == 0o600


def test_write_private_replaces_an_existing_world_readable_file(tmp_path):
    # report.txt from an older run was 0644; rewriting must not keep that mode
    target = tmp_path / "report.txt"
    target.write_text("old")
    os.chmod(target, 0o644)
    write_private(str(target), "new")
    assert (target.read_text(), mode(target)) == ("new", 0o600)


def test_write_private_replaces_a_planted_symlink_instead_of_following_it(tmp_path):
    # Under sudo, a link at reports/report.txt -> ~/.bashrc would have let any
    # user who can write reports/ overwrite root's files with attacker text.
    victim = tmp_path / "victim_bashrc"
    victim.write_text("original")
    target = tmp_path / "report.txt"
    target.symlink_to(victim)
    write_private(str(target), "report")
    assert victim.read_text() == "original"
    assert not target.is_symlink() and target.read_text() == "report"


def test_write_private_refuses_a_symlinked_directory(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (tmp_path / "reports").symlink_to(real)
    with pytest.raises(SystemExit):
        write_private(str(tmp_path / "reports" / "report.txt"), "x")
    assert list(real.iterdir()) == []


def test_reset_database_removes_a_planted_symlink(db, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("original")
    os.remove(config.DATABASE_PATH)
    os.symlink(victim, config.DATABASE_PATH)
    database.reset_database()
    assert victim.read_text() == "original"
    assert not os.path.islink(config.DATABASE_PATH)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read anything")
def test_unreadable_log_says_to_use_sudo(db, capsys):
    log = db / "auth.log"
    log.write_text("x\n")
    os.chmod(log, 0)
    try:
        assert parse_log_file(str(log), REFERENCE) is None
    finally:
        os.chmod(log, 0o600)
    assert "Permission denied" in capsys.readouterr().out


def test_under_sudo_files_go_back_to_the_user_who_ran_it(tmp_path, monkeypatch):
    # 0600 root-owned files would stop the analyst opening dashboard.html in their browser
    import src.safe_files as safe_files
    chowned = []
    monkeypatch.setattr(safe_files.os, "geteuid", lambda: 0)
    monkeypatch.setattr(safe_files.os, "chown", lambda path, uid, gid: chowned.append((uid, gid)))
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1001")
    write_private(str(tmp_path / "dashboard.html"), "x")
    assert chowned == [(1000, 1001)]


def test_without_sudo_ownership_is_left_alone(tmp_path, monkeypatch):
    import src.safe_files as safe_files
    monkeypatch.setattr(safe_files.os, "chown", lambda *a: pytest.fail("chown without sudo"))
    monkeypatch.delenv("SUDO_UID", raising=False)
    write_private(str(tmp_path / "dashboard.html"), "x")


def test_output_paths_do_not_depend_on_the_current_directory():
    for path in (config.LOG_FILE_PATH, config.DATABASE_PATH, config.REPORT_PATH, config.DASHBOARD_PATH):
        assert os.path.isabs(path) and path.startswith(config.BASE_DIR + os.sep)
