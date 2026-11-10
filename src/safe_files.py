# src/safe_files.py
# Output files are written as root (sudo) and hold raw auth.log lines, which
# often contain passwords typed at the username prompt. So they are private
# (0600), owned by the person who ran sudo, and never written through a symlink.
import os
import stat
import tempfile


def hand_back(path):
    """Under sudo, give the file to the user who ran sudo, so they can open the dashboard without root."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if hasattr(os, "geteuid") and os.geteuid() == 0 and uid and gid:
        os.chown(path, int(uid), int(gid))


def check_directory(path):
    """Refuses a symlinked output directory: under sudo it could point root's writes anywhere."""
    directory = os.path.dirname(os.path.abspath(path))
    if stat.S_ISLNK(os.lstat(directory).st_mode):
        raise SystemExit(f"[ERROR] Refusing to write into {directory}: it is a symlink.")


def write_private(path, text):
    """
    Writes text to path as a new 0600 file, then renames it into place.
    os.replace() replaces a symlink at `path` instead of following it, so a
    link planted at reports/report.txt can't redirect the write.
    """
    check_directory(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        hand_back(tmp)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
