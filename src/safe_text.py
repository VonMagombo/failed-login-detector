# src/safe_text.py
# Text from the log is attacker-chosen. Before it reaches a terminal or report.txt,
# characters that don't print are shown as escapes.
import re

# C0 controls except tab and newline (the report's own layout), DEL and C1
# (ESC and CSI start terminal escape sequences), line/paragraph separators,
# bidi controls and zero-width characters. The dashboard escapes the same set
# in its JavaScript visible().
NONPRINTABLE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028\u2029"
    "\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\U000e0000-\U000e007f]"
)


def _escape(match):
    code = ord(match.group())
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def terminal_safe(text):
    """
    Returns text with every NONPRINTABLE character written as a Python-style
    escape: an ESC byte becomes the four characters \\x1b, shown, not run.

    Without this, a username carrying ESC sequences can move the cursor and
    rewrite the suggested iptables commands on the analyst's screen, so the
    command they review is not the one in the output.
    """
    return NONPRINTABLE.sub(_escape, text)
