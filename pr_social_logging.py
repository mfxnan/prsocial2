# -*- coding: utf-8 -*-
"""Central, secret-safe logging for the reconstructed prsocial package.

Added 2026-12-26 at the user's request ("tambah logging nya juga agar tau
error nya kenapa secara detail"). This module is new code, not part of the
reconstruction of the original binary.

Design:
- One logger tree: ``pr_social`` with children ``pr_social.follow`` and
  ``pr_social.tui``.
- File-first: a rotating file handler (default ``pr_social_debug.log`` in
  the current working directory, 2 MiB x 5 backups) so the TUI dashboard
  rendering is never corrupted by log output. A console (stderr) handler
  is opt-in and only enabled by the CLI executor, never by the dashboard.
- Every formatted record passes through :func:`redact_text`, so cookie /
  token / session values can never reach the log file even if a caller
  accidentally includes them in a message or a response snippet.
- Level control: ``--verbose``/``--debug`` flags, ``--log-file PATH``,
  and the ``PR_SOCIAL_LOG_LEVEL`` / ``PR_SOCIAL_LOG_FILE`` env vars.
  Default level is INFO.
"""

import logging
import collections
import logging.handlers
import os
import re
import sys
import time
from urllib.parse import urlparse

ROOT_NAME = "pr_social"
DEFAULT_LOG_FILE = "pr_social_debug.log"
MAX_BYTES = 2 * 1024 * 1024
BACKUP_COUNT = 5
REDACTED = "***REDACTED***"

_FORMAT = ("%(asctime)s %(levelname)-7s %(name)s "
           "[%(threadName)s] %(funcName)s: %(message)s")
_DATEFMT = "%Y-%m-%d %H:%M:%S"

# Keys whose values must never appear in a log line.
_SECRET_KEYS = (
    "sessionid", "csrftoken", "csrf_token", "x-csrftoken", "token",
    "new_token", "door", "fb_dtsg", "lsd", "x-fb-lsd", "authorization",
    "cookie", "set-cookie", "password", "passwd", "secret",
    "x-ig-www-claim", "www_claim", "jazoest", "__hs", "haste_session",
)
_KEY_ALT = "|".join(re.escape(k) for k in _SECRET_KEYS)
# "key": "value" / 'key': 'value' (JSON-ish)
_RE_JSON_KV = re.compile(
    r'(?i)(["\'](?:' + _KEY_ALT + r')["\']\s*:\s*["\'])(?:[^"\']*)(["\'])')
# key=value / key: value (cookie header, form body, header dump)
_RE_KV = re.compile(
    r'(?i)\b(' + _KEY_ALT + r')(\s*[:=]\s*)([^\s;,&"\']+)')
# JWT (three base64url segments, header starts with eyJ)
_RE_JWT = re.compile(r'\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}'
                     r'\.[A-Za-z0-9_-]{2,}\b')
# Bearer tokens
_RE_BEARER = re.compile(r'(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+')
# user:password@ in URLs (proxy credentials)
_RE_URL_CREDS = re.compile(r'(://[^/\s:@]+:)([^/\s@]+)(@)')


def redact_text(text):
    """Return *text* with every known secret shape masked.

    Applied by the formatter to the fully rendered record (message +
    traceback), and usable directly before printing to the console.
    """
    if text is None:
        return ""
    s = str(text)
    s = _RE_JSON_KV.sub(r"\g<1>" + REDACTED + r"\g<2>", s)
    s = _RE_KV.sub(r"\g<1>\g<2>" + REDACTED, s)
    s = _RE_JWT.sub(REDACTED, s)
    s = _RE_BEARER.sub(r"\g<1>" + REDACTED, s)
    s = _RE_URL_CREDS.sub(r"\g<1>" + REDACTED + r"\g<3>", s)
    return s


class RedactingFormatter(logging.Formatter):
    """Formatter that redacts secrets from the whole rendered record."""

    def format(self, record):
        return redact_text(super().format(record))


class SessionBufferHandler(logging.Handler):
    """Keep this session's formatted (redacted) lines in memory.

    Lets the program print the complete session log to the terminal when
    it stops, so the user does not have to open the log file to see what
    happened. Capped so a long session cannot grow without bound; lines
    dropped by the cap are counted and reported in the dump header.
    """

    def __init__(self, capacity=10000):
        super().__init__()
        self.lines = collections.deque(maxlen=capacity)
        self.dropped = 0
        self._dumped = 0

    def emit(self, record):
        try:
            if len(self.lines) >= self.lines.maxlen:
                self.dropped += 1
                if self._dumped:
                    self._dumped -= 1
            self.lines.append(self.format(record))
        except Exception:
            self.handleError(record)


# Until setup_logging() runs, stay silent (no last-resort stderr handler).
_root = logging.getLogger(ROOT_NAME)
_root.addHandler(logging.NullHandler())
_root.propagate = False

_buffer_handler = None
_log_file_path = ""
_show_log_on_exit = True


def get_logger(name=""):
    """Child logger under the pr_social tree ('' -> root pr_social)."""
    return logging.getLogger(ROOT_NAME + ("." + name if name else ""))


def _resolve_level(level=None, debug=False, verbose=False):
    if debug or verbose:
        return logging.DEBUG
    raw = level if level is not None else os.getenv("PR_SOCIAL_LOG_LEVEL", "")
    if isinstance(raw, int):
        return raw
    raw = str(raw or "").strip().upper()
    if not raw:
        return logging.INFO
    resolved = logging.getLevelName(raw)
    return resolved if isinstance(resolved, int) else logging.INFO


def default_log_path():
    return os.getenv("PR_SOCIAL_LOG_FILE", "") or os.path.join(
        os.getcwd(), DEFAULT_LOG_FILE)


def setup_logging(level=None, log_file=None, console=False,
                  debug=False, verbose=False):
    """Configure the pr_social logger tree. Idempotent/reconfigurable.

    Returns the absolute path of the log file in use.
    """
    global _buffer_handler, _log_file_path
    root = get_logger()
    root.setLevel(_resolve_level(level, debug=debug, verbose=verbose))
    root.propagate = False
    for handler in list(root.handlers):
        if getattr(handler, "_pr_social_handler", False):
            root.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
    path = os.path.abspath(log_file or default_log_path())
    _log_file_path = path
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    formatter = RedactingFormatter(_FORMAT, datefmt=_DATEFMT)
    file_handler = logging.handlers.RotatingFileHandler(
        path, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT,
        encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler._pr_social_handler = True
    root.addHandler(file_handler)
    _buffer_handler = SessionBufferHandler()
    _buffer_handler.setFormatter(formatter)
    _buffer_handler._pr_social_handler = True
    root.addHandler(_buffer_handler)
    if console:
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setFormatter(formatter)
        console_handler._pr_social_handler = True
        root.addHandler(console_handler)
    root.debug("logging configured level=%s file=%s console=%s",
               logging.getLevelName(root.level), path, console)
    return path


def add_logging_args(parser):
    """Add --verbose/--debug/--log-file to an argparse parser."""
    parser.add_argument("--verbose", action="store_true",
                        help="log DEBUG detail ke file log")
    parser.add_argument("--debug", action="store_true",
                        help="sama dengan --verbose (log DEBUG detail)")
    parser.add_argument("--no-show-log-on-exit", action="store_true",
                        help="jangan tampilkan log sesi lengkap di terminal "
                             "saat program berhenti (default: ditampilkan; "
                             "env PR_SOCIAL_NO_SHOW_LOG_ON_EXIT=1 juga bisa)")
    parser.add_argument("--log-file", default="",
                        help="path file log (default: pr_social_debug.log "
                             "di folder kerja, atau env PR_SOCIAL_LOG_FILE)")
    return parser


def setup_from_args(args, console=False):
    """Configure logging from parsed CLI args; returns the log file path."""
    global _show_log_on_exit
    env_off = os.getenv("PR_SOCIAL_NO_SHOW_LOG_ON_EXIT", "").strip().lower()
    _show_log_on_exit = not (
        getattr(args, "no_show_log_on_exit", False)
        or env_off in ("1", "true", "yes", "on"))
    return setup_logging(
        log_file=getattr(args, "log_file", "") or None,
        console=console,
        debug=bool(getattr(args, "debug", False)),
        verbose=bool(getattr(args, "verbose", False)))


def cookie_field_names(cookies):
    """Sorted names of cookie fields that have a non-empty value.

    Names only -- values are never logged.
    """
    if not isinstance(cookies, dict):
        return []
    return sorted(str(k) for k, v in cookies.items() if v not in ("", None))


def safe_url(url):
    """scheme://host/path only (query/fragment dropped: may hold secrets)."""
    try:
        p = urlparse(str(url or ""))
        if p.netloc:
            return "%s://%s%s" % (p.scheme or "https", p.netloc, p.path or "/")
    except Exception:
        pass
    return redact_text(str(url or ""))[:200]


def http_call(logger, session, method, url, context="", **kwargs):
    """Perform session.<method>(url, **kwargs) with detailed logging.

    Logs method + host/path, status, elapsed seconds and response size;
    at DEBUG also a truncated, redacted response snippet. On exception
    logs the full traceback (logger.exception) and re-raises, so callers
    keep their existing error handling.
    """
    method = method.upper()
    target = safe_url(url)
    label = (" [%s]" % context) if context else ""
    logger.debug("HTTP -> %s %s%s", method, target, label)
    started = time.time()
    try:
        response = getattr(session, method.lower())(url, **kwargs)
    except Exception as exc:
        logger.exception("HTTP !! %s %s%s gagal setelah %.2fs: %s: %s",
                         method, target, label, time.time() - started,
                         type(exc).__name__, redact_text(exc))
        raise
    elapsed = time.time() - started
    body = getattr(response, "text", "") or ""
    status = getattr(response, "status_code", "?")
    level = logging.INFO if isinstance(status, int) and status < 400 \
        else logging.WARNING
    logger.log(level, "HTTP <- %s %s%s status=%s elapsed=%.2fs bytes=%d",
               method, target, label, status, elapsed, len(body))
    if logger.isEnabledFor(logging.DEBUG) and body:
        logger.debug("HTTP body %s %s%s (truncated): %s",
                     method, target, label, redact_text(body[:500]))
    return response


def get_session_log_lines():
    """Redacted log lines recorded this session (oldest first)."""
    if _buffer_handler is None:
        return []
    return list(_buffer_handler.lines)


def print_session_log(stream=None, log_file=None):
    """Print the session log lines not yet shown, with header/footer.

    Returns True if anything was printed. Lines already dumped by an
    earlier call are not repeated. Works on non-TTY streams (plain text,
    no colour codes). Output is redacted again as a final guard.
    """
    if _buffer_handler is None:
        return False
    lines = list(_buffer_handler.lines)
    new_lines = lines[_buffer_handler._dumped:]
    if not new_lines:
        return False
    _buffer_handler._dumped = len(lines)
    out = stream if stream is not None else sys.stdout
    path = log_file or _log_file_path or default_log_path()
    dropped = _buffer_handler.dropped
    header = ("=" * 72 + "\nLOG SESI LENGKAP (%d baris%s) - file: %s\n"
              + "=" * 72) % (
        len(new_lines),
        ", %d baris awal terpotong dari buffer" % dropped if dropped else "",
        path)
    try:
        out.write(redact_text(header) + "\n")
        for line in new_lines:
            out.write(redact_text(line) + "\n")
        out.write("=" * 72 + "\nAKHIR LOG SESI - file lengkap: %s\n"
                  % path + "=" * 72 + "\n")
        out.flush()
    except Exception:
        return False
    return True


def maybe_show_session_log_on_exit(stream=None):
    """Dump the session log unless opted out via flag/env."""
    if not _show_log_on_exit:
        return False
    return print_session_log(stream=stream)
