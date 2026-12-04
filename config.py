# config.py
# Central configuration for the entire system
# Change these values to tune your detection sensitivity
import os

# --- Detection Thresholds ---
FAILED_LOGIN_THRESHOLD = 5      # alert if IP fails this many times
TIME_WINDOW_MINUTES = 10        # within this many minutes
UNIQUE_USERNAMES_THRESHOLD = 3  # alert if IP tries this many different usernames
COMPROMISE_LOOKBACK_DAYS = 7    # a success this long after a burst is a possible compromise

# --- Input limits ---
# rsyslog's "message repeated N times" line stands for N attempts, and each one
# becomes a row. Any local user can forge that line with `logger`, so N is capped:
# without a cap, one 120-byte line claiming a billion repeats exhausts memory.
MAX_REPEAT_COUNT = 1000

# --- File Paths ---
# Anchored to the project, not the current directory: `sudo python3 /path/to/main.py`
# run from /tmp must not create (or follow symlinks in) /tmp/reports.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE_PATH = os.path.join(BASE_DIR, "data", "auth.log")
DATABASE_PATH = os.path.join(BASE_DIR, "database", "security.db")
REPORT_PATH = os.path.join(BASE_DIR, "reports", "report.txt")
DASHBOARD_PATH = os.path.join(BASE_DIR, "reports", "dashboard.html")

# --- Alert Severity Levels ---
SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"

# --- Thresholds for severity ---
# How many failed attempts = what severity
SEVERITY_THRESHOLDS = {
    SEVERITY_LOW: 3,
    SEVERITY_MEDIUM: 5,
    SEVERITY_HIGH: 10,
    SEVERITY_CRITICAL: 20
}