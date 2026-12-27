# Reconstruction from static analysis (REA/Ghidra pseudocode + recovered
# Cython string table) of pr_social_tui.cpython-314-aarch64-linux-android.so.
# This is NOT the original source. Lines marked RECONSTRUCTION-UNCERTAIN are
# plausible implementations where the evidence does not pin down exact detail.
"""PR.SOCIAL TUI — terminal dashboard (reconstruction)."""

import argparse
import json
import os
import queue
import re
import sys
import threading
import time
from datetime import datetime

try:
    import termios
    import tty
    import select
    HAS_TERMIOS = True
except ImportError:  # pragma: no cover - non-POSIX fallback
    termios = tty = select = None
    HAS_TERMIOS = False

try:
    import requests
except ImportError:
    print("pip install requests")
    sys.exit(1)

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:
    print("pip install rich")
    sys.exit(1)

from pr_social_logging import (
    add_logging_args, cookie_field_names, get_logger, http_call,
    maybe_show_session_log_on_exit, redact_text, setup_from_args,
)

logger = get_logger("tui")

import botprsocial_core as core
from botprsocial_core import (
    Config,
    IGAccount,
    IGClient,
    PRSocialAPI,
    apply_proxy,
    decode_jwt_payload,
    default_proxy_from_env,
    load_accounts,
    load_pr_cookie,
    mask_proxy,
    normalize_proxy,
    run_executor,
)

# ---------------------------------------------------------------- constants
# RECONSTRUCTION-UNCERTAIN: exact colour->name assignment; hex values are all
# recovered strings, assignment inferred from names/semantics.
PINK = "#ff2d55"
PURPLE = "#a855f7"
ORANGE = "#f97316"
OK_COLOR = "#22c55e"
FAIL_COLOR = "#ef4444"
WARN_COLOR = "#eab308"
INFO_COLOR = "#22d3ee"
CHECK_COLOR = "#60a5fa"
REST_COLOR = "#e879f9"
DIM = "dim"
GRADIENT = ["#ff2d55", "#f43f5e", "#d946ef", "#a855f7", "#60a5fa", "#22d3ee"]

# RECONSTRUCTION-UNCERTAIN: which recovered version belongs to which name.
TUI_VERSION = "2.2.4"
CORE_VERSION = "16.1.3"
OWNER = "reverse-engineered with REA · by babu"
TAGLINE = "otomatisasi task Instagram · follow · like · comment"
PR_BASE = "https://pr.social"
# RECONSTRUCTION-UNCERTAIN: UA_WEB value not in recovered strings (may be
# core.UA_WEB in the original); generic desktop UA used as placeholder.
UA_WEB = getattr(core, "UA_WEB", "Mozilla/5.0 (X11; Linux x86_64) "
                 "AppleWebKit/537.36 (KHTML, like Gecko) "
                 "Chrome/131.0.0.0 Safari/537.36")

BANNER_BIG = r"""
 ____  ____     ____   ___   ____ ___    _    _     
|  _ \|  _ \   / ___| / _ \ / ___|_ _|  / \  | |    
| |_) | |_) |  \___ \| | | | |    | |  / _ \ | |    
|  __/|  _ < _  ___) | |_| | |___ | | / ___ \| |___ 
|_|   |_| \_(_) |____/ \___/ \____|___/_/   \_\_____|
""".strip("\n")

SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
ACT_LABEL = {"follow": "Follow", "like": "Like", "comment": "Comment"}
# RECONSTRUCTION-UNCERTAIN: exact label/badge text per stage/tag.
STAGE_LABEL = {
    "idle": "siaga", "fetching": "ambil task", "starting": "mulai",
    "executing": "jalan", "verifying": "cek server", "waiting": "menunggu",
    "resting": "istirahat", "feedback": "feedback", "done": "selesai",
    "cooldown": "cooldown server",
    "stopped": "berhenti",
}
STAGE_COLOR = {
    "idle": DIM, "fetching": INFO_COLOR, "starting": INFO_COLOR,
    "executing": OK_COLOR, "verifying": CHECK_COLOR, "waiting": WARN_COLOR,
    "resting": REST_COLOR, "feedback": ORANGE, "done": OK_COLOR,
    "cooldown": WARN_COLOR,
    "stopped": FAIL_COLOR,
}
ACTIVE_STAGES = {"fetching", "starting", "executing", "verifying"}
LOG_BADGE = {
    "ok": ("OK", OK_COLOR), "fail": ("GAGAL", FAIL_COLOR),
    "skip": ("SKIP", WARN_COLOR), "fetch": ("FETCH", INFO_COLOR),
    "task": ("TASK", PINK), "check": ("CEK", CHECK_COLOR),
    "rest": ("REST", REST_COLOR), "idle": ("TUNGGU", DIM),
    "feedback": ("FEEDBACK", ORANGE), "dry": ("DRY", WARN_COLOR),
    "done": ("SELESAI", OK_COLOR), "info": ("INFO", INFO_COLOR),
    "cooldown": ("COOLDOWN", WARN_COLOR), "wait": ("TUNGGU", WARN_COLOR),
}
_TAG_RE = re.compile(
    r"^\[(ok|fail|skip|fetch|task|check|rest|idle|feedback|dry|done|info|cooldown|wait)\]\s*(.*)$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------- formatting
def pstate_color(state):
    s = str(state or "").lower()
    if s in ("active", "ok"):
        return OK_COLOR
    if s in ("expired",):
        return WARN_COLOR
    if s in ("banned", "suspended", "disabled"):
        return FAIL_COLOR
    return DIM


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def fmt_money(v):
    if v is None:
        return "—"
    try:
        return f"${float(v):.4f}"
    except (TypeError, ValueError):
        return "—"


def fmt_count(v):
    if v is None:
        return "—"
    try:
        return f"{int(v):,}".replace(",", ".")
    except (TypeError, ValueError):
        return "—"


def fmt_duration(sec):
    try:
        sec = max(0, int(sec))
    except (TypeError, ValueError):
        return "—"
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d {h}j {m:02d}m"
    if h:
        return f"{h}j {m:02d}m"
    if m:
        return f"{m}m {s:02d} dtk"
    return f"{s} dtk"


def fmt_jwt(expires_at):
    """Sisa masa JWT dari epoch `exp`."""
    if not expires_at:
        return "—"
    try:
        left = float(expires_at) - time.time()
    except (TypeError, ValueError):
        return "—"
    if left <= 0:
        return "kedaluwarsa"
    if left < 3600:
        return "<1 jam"
    hours = left / 3600
    if hours >= 24:
        return f"{hours / 24:.1f} hari"
    return f"{hours:.1f} jam"


def gradient_text(text, bold=True):
    out = Text()
    n = max(1, len(text))
    for i, ch in enumerate(text):
        color = GRADIENT[min(len(GRADIENT) - 1, i * len(GRADIENT) // n)]
        out.append(ch, style=("bold " if bold else "") + color)
    return out


def print_banner(console):
    width = console.width
    if width >= max(len(line) for line in BANNER_BIG.splitlines()):
        for line in BANNER_BIG.splitlines():
            console.print(gradient_text(line.rstrip()))
    else:
        console.print(gradient_text("P R . S O C I A L"))
    console.print(Text(TAGLINE, style=DIM))
    console.print(Text("follow · like · comment", style=DIM))
    line = Text()
    line.append(f"TUI v{TUI_VERSION}", style=PURPLE)
    line.append("   ·   ", style=DIM)
    line.append(f"core v{CORE_VERSION}", style=DIM)
    line.append("   ·   ", style=DIM)
    line.append(OWNER, style=DIM)
    console.print(line)


# ---------------------------------------------------------------- cookies
def parse_cookie_input(raw):
    """Terima cookie header (k=v; k2=v2) atau JSON Cookie-Editor (array/objek)."""
    raw = (raw or "").strip()
    cookies = {}
    if not raw:
        logger.warning("parse_cookie_input: input kosong")
        return cookies
    if raw[0] in "[{":
        try:
            data = json.loads(raw)
        except ValueError:
            logger.exception("parse_cookie_input: JSON tidak valid "
                             "(len=%d)", len(raw))
            data = None
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and item.get("name"):
                    cookies[str(item["name"])] = str(item.get("value", ""))
            return cookies
        if isinstance(data, dict):
            inner = data.get("cookies")
            if isinstance(inner, list):
                for item in inner:
                    if isinstance(item, dict) and item.get("name"):
                        cookies[str(item["name"])] = str(item.get("value", ""))
                return cookies
            if isinstance(inner, dict):
                data = inner
            for k, v in data.items():
                if isinstance(v, dict) and "value" in v:
                    cookies[str(k)] = str(v["value"])
                else:
                    cookies[str(k)] = str(v)
            return cookies
    for part in raw.replace("\n", ";").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k, v = k.strip(), v.strip()
            if k:
                cookies[k] = v
    logger.info("parse_cookie_input fields=%s",
                ",".join(cookie_field_names(cookies)) or "-")
    return cookies


def cookie_summary(cookies, wanted=None, raw=""):
    """Ringkasan cookie tanpa menampilkan nilainya."""
    # RECONSTRUCTION-UNCERTAIN: parameter order (wanted/raw/cookies all seen).
    out = Text()
    wanted = list(wanted or [])
    for i, name in enumerate(wanted):
        if i:
            out.append("   ·   ", style=DIM)
        ok = bool((cookies or {}).get(name))
        out.append(name + " ", style=DIM)
        out.append("✓" if ok else "✗", style=OK_COLOR if ok else FAIL_COLOR)
    if wanted:
        out.append("  ", style=DIM)
    out.append(f"{len(cookies or {})} field · {len(raw or '')} karakter", style=DIM)
    return out


def save_pr_cookie(path, cookies):
    arr = [{"name": k, "value": v, "domain": "pr.social"}
           for k, v in cookies.items()]
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(arr, f)
    try:
        os.chmod(path, 0o600)
    except OSError:
        logger.exception("save_pr_cookie: chmod gagal path=%s", path)
    logger.info("save_pr_cookie path=%s fields=%s", path,
                ",".join(cookie_field_names(cookies)) or "-")
    return path


def save_ig_cookie(ig_dir, cookies, label="ig_utama"):
    os.makedirs(ig_dir, exist_ok=True)
    arr = [{"name": k, "value": v, "domain": ".instagram.com"}
           for k, v in cookies.items()]
    # RECONSTRUCTION-UNCERTAIN: target filename (ig_utama.json seen in strings;
    # may be chosen by load_accounts convention in core).
    path = os.path.join(ig_dir, f"{label}.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(arr))
    try:
        os.chmod(path, 0o600)
    except OSError:
        logger.exception("save_ig_cookie: chmod gagal path=%s", path)
    logger.info("save_ig_cookie path=%s fields=%s", path,
                ",".join(cookie_field_names(cookies)) or "-")
    return path


def _pr_session(token, door, proxy=""):
    s = requests.Session()
    apply_proxy(s, proxy)
    if token:
        s.cookies.set("token", token, domain="pr.social")
    if door:
        s.cookies.set("door", door, domain="pr.social")
    s.headers.update({
        "User-Agent": UA_WEB,
        "Accept": "application/json",
        "X-Requested-With": "XMLHttpRequest",
    })
    return s


def _auth_me(session):
    r = http_call(logger, session, "GET",
                  "https://pr.social/api/auth/me",
                  context="pr-auth-me", timeout=20)
    if r.status_code != 200:
        logger.warning("auth/me gagal status=%s", r.status_code)
        return None, f"auth/me HTTP {r.status_code}"
    try:
        data = r.json()
    except ValueError:
        logger.exception("auth/me: respons bukan JSON valid")
        return None, "bukan ok:true"
    if not isinstance(data, dict) or not data.get("ok"):
        logger.warning("auth/me: ok tidak true keys=%s",
                       ",".join(sorted(data)) if isinstance(data, dict)
                       else type(data).__name__)
        return None, "bukan ok:true"
    return data.get("user") or {}, ""


def check_pr_cookie_valid(path, proxy=""):
    """Return (ok, msg, token, door)."""
    if not os.path.exists(path):
        logger.warning("check_pr_cookie_valid: file tidak ada path=%s", path)
        return False, "cookies.json belum ada", "", ""
    try:
        token, door = load_pr_cookie(path)
    except Exception as e:  # noqa: BLE001 - message surfaced to user
        logger.exception("check_pr_cookie_valid: baca gagal path=%s", path)
        return False, f"baca gagal: {e}", "", ""
    logger.info("check_pr_cookie_valid path=%s fields=%s", path,
                ",".join(cookie_field_names(
                    {"token": token, "door": door})) or "-")
    if not token:
        logger.warning("check_pr_cookie_valid: token kosong path=%s", path)
        return False, "token kosong", "", door or ""
    try:
        user, err = _auth_me(_pr_session(token, door, proxy))
    except Exception as e:  # noqa: BLE001
        logger.exception("check_pr_cookie_valid: auth/me exception")
        return False, str(e), token, door
    if user is None:
        logger.warning("check_pr_cookie_valid gagal alasan=%s", err)
        return False, err, token, door
    label = "@" + str(user.get("username") or user.get("name") or "?")
    if user.get("status"):
        label += f" ({user['status']})"
    if str(user.get("status") or "active").lower() != "active":
        logger.warning("check_pr_cookie_valid: status tidak active %s",
                       user.get("status"))
        return False, f"status PR.SOCIAL: {user.get('status')}", token, door
    logger.info("check_pr_cookie_valid OK user=%s", label)
    return True, label, token, door


def check_ig_cookie_valid(ig_dir, proxy=""):
    """Return (ok, msg, ig_label)."""
    try:
        accounts = load_accounts(ig_dir)
    except Exception as e:  # noqa: BLE001
        logger.exception("check_ig_cookie_valid: load gagal dir=%s", ig_dir)
        return False, f"load gagal: {e}", ""
    if not accounts:
        logger.warning("check_ig_cookie_valid: tidak ada akun dir=%s",
                       ig_dir)
        return False, "belum ada ig_cookies/*.json", ""
    acc = accounts[0]
    try:
        ok = IGClient(acc, log_fn=lambda *a: None, proxy=proxy).verify_session()
    except Exception:  # noqa: BLE001
        logger.exception("check_ig_cookie_valid: verify exception "
                         "label=%s", acc.label)
        ok = False
    uid = (getattr(acc, "ds_user_id", "")
           or (getattr(acc, "cookies", {}) or {}).get("ds_user_id")
           or (getattr(acc, "web_cookies", {}) or {}).get("ds_user_id")
           or "?")
    label = "ds_user_id " + str(uid)
    logger.info("check_ig_cookie_valid label=%s ds_user_id=%s ok=%s",
                acc.label, uid, ok)
    if not ok:
        return False, "cookie IG invalid/kedaluwarsa", label
    return True, label, label


def validate_and_save_pr(path, cookies, proxy=""):
    token = (cookies or {}).get("token", "")
    logger.info("validate_and_save_pr path=%s fields=%s", path,
                ",".join(cookie_field_names(cookies)) or "-")
    if not token:
        logger.warning("validate_and_save_pr: token tidak ada")
        return False, "field 'token' (JWT) wajib ada"
    door = (cookies or {}).get("door", "")
    try:
        user, err = _auth_me(_pr_session(token, door, proxy))
    except Exception as e:  # noqa: BLE001
        logger.exception("validate_and_save_pr: auth/me exception")
        return False, str(e)
    if user is None:
        logger.warning("validate_and_save_pr gagal alasan=%s", err)
        return False, err
    if str(user.get("status") or "active").lower() != "active":
        return False, f"status {user.get('status')} — bukan active"
    save_pr_cookie(path, cookies)
    return True, "@" + str(user.get("username") or user.get("name") or "?")


def validate_and_save_ig(ig_dir, cookies, proxy="", label="ig_utama"):
    logger.info("validate_and_save_ig dir=%s fields=%s", ig_dir,
                ",".join(cookie_field_names(cookies)) or "-")
    if not (cookies or {}).get("sessionid"):
        logger.warning("validate_and_save_ig: sessionid tidak ada")
        return False, "field 'sessionid' wajib ada"
    os.makedirs(ig_dir, exist_ok=True)
    tmp = os.path.join(ig_dir, "_tmp_probe.json")
    arr = [{"name": k, "value": v, "domain": ".instagram.com"}
           for k, v in cookies.items()]
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(arr, f)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    try:
        acc = IGAccount(cookies=cookies, label="_probe")
    except TypeError:
        # RECONSTRUCTION-UNCERTAIN: IGAccount constructor signature (in core).
        acc = IGAccount("_probe", cookies)
    try:
        ok = IGClient(acc, log_fn=lambda *a: None, proxy=proxy).verify_session()
    except Exception:  # noqa: BLE001
        logger.exception("validate_and_save_ig: verify exception")
        ok = False
    finally:
        try:
            os.remove(tmp)
        except OSError:
            logger.exception("validate_and_save_ig: hapus tmp gagal")
    logger.info("validate_and_save_ig hasil ok=%s ds_user_id=%s", ok,
                cookies.get("ds_user_id", "?"))
    if not ok:
        return False, "cookie IG invalid / kedaluwarsa — export ulang ya"
    save_ig_cookie(ig_dir, cookies, label)
    return True, "ds_user_id " + str(cookies.get("ds_user_id", "?"))


# ---------------------------------------------------------------- prompts
def _login_panel(console, step, title, hint_lines):
    body = Group(*[Text(line, style=DIM) for line in hint_lines])
    console.print(Panel(body, title=f"langkah {step}/2 · {title}",
                        title_align="left", box=box.ROUNDED,
                        border_style=PINK))


def _ask_cookie(console, label, wanted):
    """Minta cookie (termasking), tampilkan ringkasan field. Return (raw, cookies)."""
    import getpass
    while True:
        # RECONSTRUCTION-UNCERTAIN: masked input mechanism (getpass vs rich
        # Prompt(password=True)); strings show prompt markup + 'batal' handling.
        console.print()
        prompt = f"{label} (paste, tidak tampil · ketik exit untuk batal): "
        try:
            raw = getpass.getpass(prompt)
        except (EOFError, KeyboardInterrupt, AttributeError):
            sys.exit(1)
        if raw.strip().lower() in ("exit", "batal", "quit", "q"):
            sys.exit(0)
        cookies = parse_cookie_input(raw)
        if not cookies:
            console.print(Text(
                "✗ format tidak dikenali — paste cookie header "
                "(token=...; door=...) atau JSON Cookie-Editor",
                style=FAIL_COLOR))
            continue
        console.print(cookie_summary(cookies, wanted, raw))
        return raw, cookies


def _ask_number(console, label, default, lo, hi, is_float=False):
    """Minta angka; Enter = default. exit/q = batal."""
    while True:
        console.print()
        shown = f"{default:g}" if isinstance(default, (int, float)) else str(default)
        prompt = f"[bold #3ddc84]{label}[/bold #3ddc84] " \
                 f"[dim]\\[{shown}] (Enter = pakai ini):[/dim] "
        try:
            raw = console.input(prompt).strip()
        except (EOFError, KeyboardInterrupt, AttributeError):
            sys.exit(1)
        if raw.lower() in ("exit", "batal", "quit", "q"):
            sys.exit(0)
        if not raw:
            return default
        try:
            val = float(raw.replace(",", ".")) if is_float else int(float(raw))
        except ValueError:
            console.print(Text("✗ isi angka saja", style=FAIL_COLOR))
            continue
        if val < lo or val > hi:
            console.print(Text(f"✗ harus antara {lo:g} dan {hi:g}",
                               style=FAIL_COLOR))
            continue
        return val


def settings_flow(console, daily_target, task_delay, rest_every, rest_minutes):
    """Menu pengaturan sebelum login. Return tuple 4 nilai."""
    body = Group(
        Text("Enter saja kalau mau pakai nilai bawaan.", style=DIM),
        Text("Target 0 = tanpa batas · jeda 0 = jeda bawaan acak "
             "(follow 55-85d, like 25-42d, comment 45-70d).", style=DIM),
        Text("Jeda yang diisi berlaku ±15% biar tidak kaku. "
             "Istirahat tiap 0 = tanpa istirahat berkala.", style=DIM),
    )
    console.print(Panel(body, title="pengaturan sesi", title_align="left",
                        box=box.ROUNDED, border_style=PINK))
    # RECONSTRUCTION-UNCERTAIN: numeric bounds for each prompt.
    daily_target = _ask_number(console, "target harian (task)",
                               daily_target, 0, 100000)
    task_delay = _ask_number(console, "jeda antar tugas (detik)",
                             task_delay, 0, 3600, is_float=True)
    rest_every = _ask_number(console, "istirahat tiap berapa task",
                             rest_every, 0, 100000)
    rest_minutes = _ask_number(console, "lama istirahat (menit)",
                               rest_minutes, 0, 1440, is_float=True)
    jeda = "bawaan acak" if not task_delay else f"~{task_delay:g} detik"
    target = "tanpa batas" if not daily_target else str(daily_target)
    istirahat = ("tanpa istirahat berkala" if not rest_every
                 else f"{rest_minutes:g} menit tiap {rest_every} task")
    console.print(Text(f"✓ target {target} · jeda {jeda} · istirahat {istirahat}",
                       style=OK_COLOR))
    return daily_target, task_delay, rest_every, rest_minutes


def login_flow(console, cookie_path, ig_dir, proxy=""):
    """Return (token, door, accounts) atau exit."""
    with console.status("[cyan]memeriksa cookie PR.SOCIAL…[/cyan]",
                        spinner="dots"):
        ok, msg, token, door = check_pr_cookie_valid(cookie_path, proxy)
    if ok:
        console.print(Text(f"✓ PR.SOCIAL terhubung — {msg}", style=OK_COLOR))
    else:
        _login_panel(console, 1, "login PR.SOCIAL", [
            "Login ke pr.social di browser, lalu salin cookie header-nya.",
            "https://pr.social/dashboard",
        ])
        while True:
            _raw, cookies = _ask_cookie(console, "cookie pr.social",
                                         ["token", "door"])
            with console.status("[cyan]memvalidasi ke pr.social…[/cyan]",
                                spinner="dots"):
                ok, msg = validate_and_save_pr(cookie_path, cookies, proxy)
            if ok:
                console.print(Text(f"✓ cookie PR.SOCIAL tersimpan — {msg}",
                                   style=OK_COLOR))
                token, door = load_pr_cookie(cookie_path)
                break
            console.print(Text(f"✗ {msg}", style=FAIL_COLOR))

    with console.status("[cyan]memeriksa cookie Instagram…[/cyan]",
                        spinner="dots"):
        ok, msg, _label = check_ig_cookie_valid(ig_dir, proxy)
    if ok:
        console.print(Text(f"✓ Instagram terhubung — {msg}", style=OK_COLOR))
    else:
        _login_panel(console, 2, "login Instagram", [
            "Login ke Instagram di browser, lalu salin cookie header-nya.",
            "https://www.instagram.com/accounts/login/",
        ])
        while True:
            _raw, cookies = _ask_cookie(
                console, "cookie instagram",
                ["sessionid", "ds_user_id", "csrftoken"])
            with console.status("[cyan]memvalidasi ke Instagram…[/cyan]",
                                spinner="dots"):
                ok, msg = validate_and_save_ig(ig_dir, cookies, proxy)
            if ok:
                console.print(Text(f"✓ cookie Instagram tersimpan — {msg}",
                                   style=OK_COLOR))
                break
            console.print(Text(f"✗ {msg}", style=FAIL_COLOR))

    # Rotasi akun: tawarkan tambah akun IG lain (ig_2, ig_3, ...).
    # Executor bergiliran memakai semua akun yang tersimpan.
    while True:
        existing = load_accounts(ig_dir)
        labels = ", ".join(a.label for a in existing) or "-"
        try:
            ans = console.input(
                f"[bold #3ddc84]akun IG tersimpan: {labels} — tambah akun "
                f"lain buat rotasi? (y/N):[/bold #3ddc84] ").strip().lower()
        except (EOFError, KeyboardInterrupt, AttributeError):
            break
        if ans not in ("y", "ya", "yes"):
            break
        _raw, cookies = _ask_cookie(
            console, "cookie instagram akun tambahan",
            ["sessionid", "ds_user_id", "csrftoken"])
        if any(str(a.ds_user_id) == str(cookies.get("ds_user_id"))
               for a in existing):
            console.print(Text("✗ akun itu sudah tersimpan, skip",
                               style=FAIL_COLOR))
            continue
        label = f"ig_{len(existing) + 1}"
        with console.status("[cyan]memvalidasi ke Instagram…[/cyan]",
                            spinner="dots"):
            ok, msg = validate_and_save_ig(ig_dir, cookies, proxy, label)
        if ok:
            console.print(Text(f"✓ akun {label} tersimpan — {msg}",
                               style=OK_COLOR))
        else:
            console.print(Text(f"✗ {msg}", style=FAIL_COLOR))

    accounts = load_accounts(ig_dir)
    if not accounts:
        logger.error("login_flow: tidak ada akun IG setelah login")
        console.print(Text("✗ tidak ada akun IG", style=FAIL_COLOR))
        sys.exit(1)
    logger.info("login_flow selesai accounts=%d labels=%s", len(accounts),
                ",".join(a.label for a in accounts))
    return token, door, accounts


# ---------------------------------------------------------------- platform
def fetch_platform_stats(pr_token, pr_door, proxy=""):
    counts = {"tugas": 0, "pending": 0, "approved": 0, "rejected": 0}
    try:
        s = _pr_session(pr_token, pr_door, proxy)
        r = http_call(logger, s, "GET",
                      "https://pr.social/api/cabinet/tasks/list",
                      context="pr-platform-stats",
                      params={"p": 1, "net": "instagram", "sort": "reward"},
                      timeout=20)
        if r.status_code != 200:
            logger.warning("fetch_platform_stats status=%s", r.status_code)
            return counts
        data = r.json()
    except Exception:  # noqa: BLE001 - stats are best-effort
        logger.exception("fetch_platform_stats gagal")
        return counts
    rows = []
    if isinstance(data, dict):
        inner = data.get("list")
        if isinstance(inner, dict):
            rows = inner.get("rows") or []
        elif isinstance(inner, list):
            rows = inner
        else:
            for key in ("tasks", "rows", "items", "data"):
                if isinstance(data.get(key), list):
                    rows = data[key]
                    break
    elif isinstance(data, list):
        rows = data
    if not isinstance(rows, list):
        rows = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        counts["tugas"] += 1
        st = str(row.get("status") or "").lower()
        if st in ("pending", "in_review", "reviewing"):
            counts["pending"] += 1
        elif st in ("approved", "completed", "done", "success"):
            counts["approved"] += 1
        elif st in ("rejected", "failed", "cancelled", "canceled"):
            counts["rejected"] += 1
    # RECONSTRUCTION-UNCERTAIN: 'networks'/'platform'/'headers' strings suggest
    # a fallback probe of other endpoints; not reproduced in detail.
    logger.debug("fetch_platform_stats counts=%s", counts)
    return counts


# ---------------------------------------------------------------- state
class State:
    def __init__(self, daily_target=0, task_delay=0, rest_every=0,
                 rest_minutes=0, dry_run=False, proxy_label=""):
        self.lock = threading.Lock()
        self.logs = []
        self.stage = "idle"
        self.current_task = ""
        self.current_action = ""
        self.current_user = ""
        self.current_reward = None
        self.stats_raw = {}
        self.processed = 0
        self.daily_target = daily_target
        self.task_delay = task_delay
        self.rest_every = rest_every
        self.rest_minutes = rest_minutes
        self.jwt_expires_at = None
        self.pr_user = ""
        self.pr_state = ""
        self.balance = "—"
        self.ig_uid = ""
        self.ig_verify = None
        self.rest_until = 0
        self.wait_until = 0
        self.cooldown_until = 0
        self.cooldown_label = ""
        self.dry_run = dry_run
        self.proxy_label = proxy_label
        self.started_at = time.time()
        self.platform_stats = {"tugas": 0, "pending": 0,
                               "approved": 0, "rejected": 0}
        self.session_successes = []
        self.total_success = 0
        self.session_earned = 0.0
        self.session_skips = 0

    def add_log(self, tag, text):
        ts = datetime.now().strftime("%H:%M:%S")
        with self.lock:
            self.logs.append((ts, tag, text))
            # RECONSTRUCTION-UNCERTAIN: log cap length.
            del self.logs[:-200]

    def snapshot(self, n=50):
        with self.lock:
            return list(self.logs[-n:])

    def stats_view(self):
        raw = self.stats_raw or {}
        # Executor writes completed/failed/start_failed/shield_feedback;
        # accept both those and the ok/verified/error/feedback spellings.
        completed = raw.get("completed", raw.get("ok", self.total_success))
        errors = raw.get("error")
        if errors is None:
            errors = (raw.get("failed", 0) + raw.get("start_failed", 0)
                      + raw.get("resolve_failed", 0))
        return {
            "ok": completed,
            "verified": raw.get("verified", completed),
            "unverified": raw.get("unverified", 0),
            "error": errors,
            "feedback": raw.get("feedback",
                                 raw.get("shield_feedback", 0)),
        }

    def elapsed(self):
        return time.time() - self.started_at

    def rate_per_hour(self):
        el = self.elapsed()
        return self.processed / el * 3600.0 if el > 0 else 0.0


# ---------------------------------------------------------------- log lines
def _parse_task_fields(text):
    fields = {}
    for key in ("act", "user", "url", "reward"):
        m = re.search(rf"(?:^|\s){key}=(\S+)", text or "")
        if m:
            fields[key] = m.group(1)
    if fields.get("reward", "").replace(".", "", 1).isdigit():
        fields["reward"] = float(fields["reward"])
    # Task id: leading number / '#123' (RECONSTRUCTION-UNCERTAIN).
    m = re.search(r"#?(\d+)", text or "")
    if m:
        fields.setdefault("tid", m.group(1))
    if "act" not in fields:
        m = re.search(r"\b(follow|like|comment)\b", text or "", re.I)
        if m:
            fields["act"] = m.group(1).lower()
    if "user" not in fields:
        m = re.search(r"@([A-Za-z0-9._]+)", text or "")
        if m:
            fields["user"] = m.group(1)
    return fields


def classify(line):
    """Return (tag, teks_tampilan)."""
    line = (line or "").strip()
    m = _TAG_RE.match(line)
    if m:
        tag, body = m.group(1).lower(), m.group(2)
        return tag, _prettify(tag, body)
    low = line.lower()
    if low.startswith("ok:"):
        return "ok", _prettify("ok", line[3:].strip())
    if low.startswith("fail:"):
        return "fail", _prettify("fail", line[5:].strip())
    if "[fetch]" in low or "fetch" in low:
        return "fetch", _prettify("fetch", line)
    if "task " in low and "act=" in low:
        return "task", _prettify("task", line)
    if "api-check" in low or "check" in low:
        return "check", _prettify("check", line)
    if "[rest]" in low or "rest" in low:
        return "rest", _prettify("rest", line)
    if "no task" in low or "wait 60" in low:
        return "idle", _prettify("idle", line)
    if "feedback" in low:
        return "feedback", _prettify("feedback", line)
    if "daily target" in low or "tercapai" in low or "selesai" in low:
        return "done", _prettify("done", line)
    return "info", _prettify("info", line)


def _prettify(tag, body):
    body = (body or "").strip()
    if tag == "fetch":
        return "mengambil task…"
    if tag == "idle":
        return "menunggu… (60 dtk)" if "60" in body else "menunggu…"
    if tag == "rest":
        return "istirahat" + (f" · {body}" if body else "")
    if "eligible=true" in body:
        return "eligible · " + body.replace("eligible=true", "").strip()
    m = re.search(r"status=(\S+)", body)
    if m and tag == "check":
        st = m.group(1)
        return ("eligible · " if st == "eligible" else "belum eligible · ") + st
    m = re.search(r"stats=(\{.*\})", body)
    if m:
        try:
            st = json.loads(m.group(1))
            return (f"selesai · ok {st.get('ok', 0)} · terverifikasi "
                    f"{st.get('verified', 0)} · gagal {st.get('error', 0)}")
        except ValueError:
            pass
    if tag in ("task", "ok", "dry"):
        f = _parse_task_fields(body)
        if f:
            act = ACT_LABEL.get(str(f.get("act", "")).lower(),
                                str(f.get("act", "")).title() or "Task")
            parts = [act]
            if f.get("tid"):
                parts.append(f"#{f['tid']}")
            text = " ".join(parts)
            if f.get("user"):
                text += f"  ·  @{str(f['user']).lstrip('@')}"
            if f.get("reward") is not None:
                text += f"  · +{fmt_money(f['reward'])}"
            return text
    return body


def apply_line(state, line):
    tag, display = classify(line)
    state.add_log(tag, display)
    body = (line or "").strip()
    if tag == "fetch":
        state.stage = "fetching"
    elif tag == "task":
        f = _parse_task_fields(body)
        state.current_task = str(f.get("tid", ""))
        state.current_action = ACT_LABEL.get(
            str(f.get("act", "")).lower(), str(f.get("act", "")).title())
        state.current_user = str(f.get("user", "")).lstrip("@")
        if f.get("reward") is not None:
            state.current_reward = f.get("reward")
        state.stage = "starting"
    elif tag in ("ok", "dry"):
        state.processed += 1
        state.total_success += 1
        f = _parse_task_fields(body)
        reward = f.get("reward") or state.current_reward or 0
        try:
            reward = float(reward)
        except (TypeError, ValueError):
            reward = 0.0
        with state.lock:
            state.session_earned += reward
            state.session_successes.append({
                "action": state.current_action or
                          ACT_LABEL.get(str(f.get("act", "")).lower(), "Follow"),
                "user": state.current_user or str(f.get("user", "")).lstrip("@"),
                "reward": reward,
            })
        state.stage = "executing"
    elif tag == "fail":
        state.processed += 1
        state.session_skips += 1
        state.stage = "executing"
    elif tag == "skip":
        state.session_skips += 1
    elif tag == "check":
        state.stage = "verifying"
    elif tag == "rest":
        state.stage = "resting"
        m = re.search(r"(\d+)m(?:(\d+)s)?", body)
        if m:
            state.rest_until = time.time() + int(m.group(1)) * 60 + \
                int(m.group(2) or 0)
    elif tag == "idle":
        state.stage = "waiting"
        m = re.search(r"(\d+)\s*s", body)
        state.wait_until = time.time() + (int(m.group(1)) if m else 60)
    elif tag in ("cooldown", "wait"):
        # Countdown real-time: dashboard render ulang ~8x/detik dan
        # menghitung sisa dari cooldown_until, jadi angkanya bergerak.
        state.stage = "cooldown"
        m = re.search(r"(\d+(?:\.\d+)?)\s*s", body)
        secs = float(m.group(1)) if m else 5.0
        state.cooldown_until = time.time() + secs
        state.cooldown_label = body
    elif tag == "feedback":
        state.stage = "feedback"
    elif tag == "done":
        if re.search(r"#\d+\s+selesai", body):
            state.processed += 1
            state.total_success += 1
            reward = state.current_reward or 0
            try:
                reward = float(reward)
            except (TypeError, ValueError):
                reward = 0.0
            with state.lock:
                state.session_earned += reward
                state.session_successes.append({
                    "action": state.current_action or "Follow",
                    "user": state.current_user,
                    "reward": reward,
                })
            state.stage = "executing"
        else:
            state.stage = "done"
    # RECONSTRUCTION-UNCERTAIN: exact stage transitions / counter semantics.


# ---------------------------------------------------------------- dashboard
class Dashboard:
    def __init__(self, console, state):
        self.console = console
        self.state = state

    @property
    def width(self):
        return self.console.width

    @property
    def height(self):
        return self.console.height

    def render(self):
        return Group(self._header(), self._task_panel(), self._progress(),
                     self._riwayat_sesi(), self._logs(), self._footer())

    def _header(self):
        st = self.state
        color = STAGE_COLOR.get(st.stage, "white")
        title = Text()
        title.append("PR.SOCIAL", style=f"bold {PINK}")
        if self.width >= 80:
            title.append("  ·  IG Task Executor", style=DIM)
        title.append("   ·   ", style=DIM)
        if st.stage in ACTIVE_STAGES:
            title.append(SPINNER[int(time.time() * 8) % len(SPINNER)] + " ",
                         style=color)
        title.append("● ", style=color)
        title.append(STAGE_LABEL.get(st.stage, st.stage).upper(),
                     style=f"bold {color}")
        title.append("   ·   ", style=DIM)
        title.append(st.balance or "—", style="bold white")
        if st.jwt_expires_at:
            title.append(f"   ·   JWT {fmt_jwt(st.jwt_expires_at)}",
                         style=WARN_COLOR)

        info = Text()
        info.append("PR  ", style=DIM)
        info.append("@" + st.pr_user if st.pr_user else "—", style="bold white")
        if st.pr_state:
            info.append(f" [{st.pr_state}]", style=pstate_color(st.pr_state))
        info.append("    ·    ", style=DIM)
        info.append("IG  ", style=DIM)
        info.append(f"uid {st.ig_uid}…" if st.ig_uid else "—")
        if st.ig_verify is True:
            info.append(" ✓", style=OK_COLOR)
        elif st.ig_verify is False:
            info.append(" ✗", style=FAIL_COLOR)

        ps = st.platform_stats or {}
        plat = Text()
        plat.append("Instagram   ", style=DIM)
        # RECONSTRUCTION-UNCERTAIN: narrow/wide label variants both recovered
        # (review/rev, pending, disetujui/setuju, ditolak/tolak).
        narrow = self.width < 80
        plat.append(f"{'rev' if narrow else 'review'} {fmt_count(ps.get('pending'))}",
                    style=WARN_COLOR)
        plat.append("  ·  ", style=DIM)
        plat.append(f"{'setuju' if narrow else 'disetujui'} "
                    f"{fmt_count(ps.get('approved'))}", style=OK_COLOR)
        plat.append("  ·  ", style=DIM)
        plat.append(f"{'tolak' if narrow else 'ditolak'} "
                    f"{fmt_count(ps.get('rejected'))}", style=FAIL_COLOR)
        if ps.get("feedback") is not None:
            plat.append("  ·  ", style=DIM)
            plat.append(f"feedback {fmt_count(ps.get('feedback'))}",
                        style=ORANGE)

        table = Table.grid(expand=True)
        table.add_column(justify="left")
        table.add_column(justify="right")
        table.add_row(title, plat)
        return Panel(Group(table, info), box=box.ROUNDED, border_style=PINK)

    def _task_panel(self):
        st = self.state

        def cell(label, value, style="bold white"):
            t = Text()
            t.append(label + "\n", style=DIM)
            t.append(str(value), style=style)
            return t

        if st.stage == "cooldown" and st.cooldown_until > time.time():
            sisa = st.cooldown_until - time.time()
            bar_len = 20
            head = Align.center(Text(
                f"⏳ cooldown server · lanjut dalam {sisa:.1f}s",
                style=f"bold {WARN_COLOR}"))
        elif st.stage == "resting" and st.rest_until > time.time():
            head = Align.center(Text(
                f"istirahat · lanjut dalam "
                f"{fmt_duration(st.rest_until - time.time())}",
                style=REST_COLOR))
        elif st.stage == "waiting" and st.wait_until > time.time():
            head = Align.center(Text(
                f"stok kosong · cek lagi dalam "
                f"{fmt_duration(st.wait_until - time.time())}",
                style=WARN_COLOR))
        elif st.current_task or st.current_user:
            head = Text()
            head.append("→ ", style=INFO_COLOR)
            head.append(st.current_action or "Task", style="bold white")
            if st.current_task:
                head.append(f" #{st.current_task}", style=DIM)
            if st.current_user:
                head.append(f"  @{st.current_user}", style="bold white")
            if st.current_reward is not None:
                head.append(f"   +{fmt_money(st.current_reward)}",
                            style=OK_COLOR)
        else:
            head = Align.center(Text("— belum ada task aktif —", style=DIM))

        sv = st.stats_view()
        cells = [
            cell("selesai", sv["ok"], f"bold {OK_COLOR}"),
            cell("terverifikasi", sv["verified"], f"bold {OK_COLOR}"),
            cell("menunggu cek", sv["unverified"], f"bold {WARN_COLOR}"),
            cell("gagal", sv["error"], f"bold {FAIL_COLOR}"),
            cell("feedback", sv["feedback"], f"bold {ORANGE}"),
        ]
        table = Table.grid(expand=True)
        for _ in cells:
            table.add_column(justify="center")
        table.add_row(*cells)

        sesi = Text()
        sesi.append("sesi  ", style=DIM)
        sesi.append("+" + fmt_money(st.session_earned), style=OK_COLOR)
        sesi.append(f"   ·   {st.rate_per_hour():.0f} task/jam", style=DIM)
        sesi.append(f"  ·  jalan {fmt_duration(st.elapsed())}", style=DIM)

        return Panel(Group(head, table, sesi), title="task aktif",
                     title_align="left", box=box.ROUNDED,
                     border_style=STAGE_COLOR.get(st.stage, PINK))

    def _progress(self):
        st = self.state
        head = Text()
        head.append("progress  ", style=DIM)
        if st.daily_target:
            pct = min(100.0, st.processed / st.daily_target * 100) \
                if st.daily_target else 0.0
            head.append(f"{st.processed} / {st.daily_target} task  ·  {pct:.0f}%",
                        style="bold white")
        else:
            head.append(f"{st.processed} task (tanpa target)",
                        style="bold white")
        head.append("  ·  jeda ", style=DIM)
        head.append("bawaan" if not st.task_delay else f"~{st.task_delay:g}d",
                    style="bold white")
        head.append("  ·  istirahat ", style=DIM)
        head.append("—" if not st.rest_every
                    else f"{st.rest_minutes:g}m/{st.rest_every} task",
                    style="bold white")
        if st.daily_target and st.rate_per_hour() > 0:
            remain = max(0, st.daily_target - st.processed)
            eta = remain / st.rate_per_hour() * 3600
            head.append(f"  ·  ETA {fmt_duration(eta)}", style=DIM)

        ratio = (min(1.0, st.processed / st.daily_target)
                 if st.daily_target else 0.0)
        bar_w = max(10, self.width - 8)
        filled = int(bar_w * ratio)
        bar = Text()
        bar.append("█" * filled, style=OK_COLOR)
        bar.append("░" * (bar_w - filled), style=INFO_COLOR)
        return Panel(Group(head, bar), box=box.ROUNDED, border_style=PINK)

    def _riwayat_sesi(self):
        st = self.state
        with st.lock:
            successes = list(st.session_successes)
        head = Text()
        head.append(f"{st.total_success} sukses · {st.session_skips} skip · +",
                    style=DIM)
        head.append(fmt_money(st.session_earned), style=OK_COLOR)
        lines = [head]
        if not successes:
            lines.append(Text("(belum ada aktivitas)", style=DIM))
        else:
            # RECONSTRUCTION-UNCERTAIN: how many rows fit by height.
            shown = successes[-max(1, min(8, self.height // 6)):]
            for i, item in enumerate(shown):
                prefix = "└─ " if i == len(shown) - 1 else "├─ "
                t = Text()
                t.append(prefix, style=DIM)
                t.append("✓ ", style=OK_COLOR)
                t.append(str(item.get("action", "")), style="bold white")
                if item.get("user"):
                    t.append(f"  @{item['user']}", style=DIM)
                t.append(f"  · +{fmt_money(item.get('reward'))}",
                         style=OK_COLOR)
                t.no_wrap = True
                t.overflow = "ellipsis"
                lines.append(t)
        return Panel(Group(*lines), title="riwayat sesi", title_align="center",
                     box=box.ROUNDED, border_style=PINK)

    def _logs(self):
        rows = self.state.snapshot(max(1, min(12, self.height // 4)))
        if not rows:
            body = Text("(log akan muncul di sini)", style=DIM)
        else:
            lines = []
            for ts, tag, text in rows:
                badge, color = LOG_BADGE.get(tag, ("INFO", INFO_COLOR))
                t = Text()
                t.append(ts + "  ", style=DIM)
                t.append(f"{badge:<9}", style=f"bold {color}")
                t.append(text, style="white" if tag == "task" else "")
                t.no_wrap = True
                t.overflow = "ellipsis"
                lines.append(t)
            body = Group(*lines)
        return Panel(body, title="log", title_align="left",
                     box=box.ROUNDED, border_style=PINK)

    def _footer(self):
        st = self.state
        left = Text()
        left.append(" q", style=f"bold {PINK}")
        left.append("/", style=DIM)
        left.append("Esc", style=f"bold {PINK}")
        left.append("/", style=DIM)
        left.append("Ctrl+C", style=f"bold {PINK}")
        left.append(" berhenti", style=DIM)
        left.append("  ● DRY-RUN " if st.dry_run else "  ● LIVE ",
                    style="bold black on #eab308" if st.dry_run
                    else "bold white on #16a34a")
        if self.width >= 80 and st.proxy_label:
            left.append("  proxy ", style=DIM)
            left.append(st.proxy_label, style=INFO_COLOR)
        right = Text(f"  TUI v{TUI_VERSION}  · core v{CORE_VERSION}  ·  {OWNER}",
                     style=DIM)
        table = Table.grid(expand=True)
        table.add_column(justify="left")
        table.add_column(justify="right")
        table.add_row(left, right)
        return table


# ---------------------------------------------------------------- keys
class KeyReader:
    def __init__(self):
        self.ok = False
        self._old = None

    def start(self):
        if not HAS_TERMIOS:
            return
        try:
            fd = sys.stdin.fileno()
            self._old = termios.tcgetattr(fd)
            tty.setcbreak(fd)
            self.ok = True
        except Exception:  # noqa: BLE001
            logger.exception("KeyReader.start gagal")
            self.ok = False

    def stop(self):
        if self.ok and self._old is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN,
                                  self._old)
            except Exception:  # noqa: BLE001
                logger.exception("KeyReader.stop gagal")
        self.ok = False

    def poll(self):
        if not self.ok:
            return None
        try:
            fd = sys.stdin.fileno()
            ready, _, _ = select.select([fd], [], [], 0)
            if not ready:
                return None
            data = os.read(fd, 32)
            return data.decode(errors="ignore") or None
        except Exception:  # noqa: BLE001
            logger.exception("KeyReader.poll gagal")
            return None


# ---------------------------------------------------------------- poller
def status_poller(state, token, door, stop_evt, proxy=""):
    api = PRSocialAPI(token, door, proxy=proxy) \
        if _accepts_proxy() else PRSocialAPI(token, door)
    while not stop_evt.is_set():
        try:
            s = getattr(api, "s", None) or getattr(api, "session", None)
            if s is not None:
                r = http_call(logger, s, "GET", PR_BASE + "/api/auth/me",
                              context="pr-status-poller", timeout=20)
            else:
                # RECONSTRUCTION-UNCERTAIN: original uses api session (`s`).
                r = http_call(logger, _pr_session(token, door, proxy),
                              "GET", PR_BASE + "/api/auth/me",
                              context="pr-status-poller", timeout=20)
            if r.status_code == 200:
                user = (r.json() or {}).get("user") or {}
                state.pr_user = user.get("username") or state.pr_user
                state.pr_state = user.get("status") or state.pr_state
                if user.get("balance") is not None:
                    state.balance = fmt_money(user["balance"])
            state.platform_stats = fetch_platform_stats(token, door, proxy)
            logger.debug("status_poller ok user=%s status=%s balance=%s",
                         state.pr_user, state.pr_state, state.balance)
        except Exception:  # noqa: BLE001 - poller is best-effort
            logger.exception("status_poller gagal (dicoba lagi)")
        # RECONSTRUCTION-UNCERTAIN: poll interval.
        stop_evt.wait(30)


def _accepts_proxy():
    # RECONSTRUCTION-UNCERTAIN: PRSocialAPI signature lives in core module.
    try:
        import inspect
        return "proxy" in inspect.signature(PRSocialAPI.__init__).parameters
    except (TypeError, ValueError):
        return False


def print_summary(console, state, stats=None):
    stats = stats or state.stats_raw or {}
    table = Table.grid(padding=(0, 2))
    table.add_column(style=DIM)
    table.add_column(justify="right", style="bold white")
    rows = [
        ("durasi", fmt_duration(state.elapsed())),
        ("selesai", str(stats.get("completed", state.processed))),
        ("terverifikasi", str(stats.get("verified",
                                        stats.get("completed", 0)))),
        ("menunggu cek", str(stats.get("unverified", 0))),
        ("gagal", str(stats.get("error", stats.get("start_failed", 0) +
                          stats.get("resolve_failed", 0)))),
        ("feedback", str(stats.get("feedback",
                                   stats.get("shield_feedback", 0)))),
        ("penghasilan sesi", "+" + fmt_money(state.session_earned)),
        ("saldo terakhir", state.balance or "—"),
    ]
    for label, value in rows:
        table.add_row(label, value)
    console.print(Panel(table, title=f"ringkasan sesi · {OWNER}",
                        title_align="left", box=box.ROUNDED,
                        border_style=PINK))


# ---------------------------------------------------------------- main
def _main_inner():
    ap = argparse.ArgumentParser(description=f"PR.SOCIAL TUI {OWNER}")
    ap.add_argument("--cookie", default="cookies.json")
    ap.add_argument("--ig-dir", default="ig_cookies")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--daily-target", type=int, default=0,
                    help="target task per sesi/hari (0 = tanpa batas)")
    ap.add_argument("--task-delay", type=float, default=0,
                    help="jeda antar tugas dalam detik, ±15%% "
                         "(0 = jeda bawaan acak per jenis task)")
    ap.add_argument("--rest-every", type=int, default=0)
    ap.add_argument("--rest-minutes", type=float, default=0)
    ap.add_argument("--no-settings", action="store_true",
                    help="lewati menu pengaturan, pakai nilai argumen/default")
    ap.add_argument("--max-pages", type=int, default=0)
    ap.add_argument("--inline", action="store_true")
    ap.add_argument("--proxy", default=default_proxy_from_env(),
                    help="http://user:pass@host:port atau socks5://host:port "
                         "(default: env PR_SOCIAL_PROXY)")
    ap.add_argument("--skip-login", action="store_true",
                    help="langsung masuk dashboard walau cookie belum valid")
    add_logging_args(ap)
    args = ap.parse_args()
    # File-first logging: no console handler, dashboard stays clean.
    # The full session log is printed after the dashboard closes.
    log_path = setup_from_args(args, console=False)
    logger.info("startup mode=tui cookie_file=%s ig_dir=%s dry_run=%s "
                "daily_target=%s task_delay=%s max_pages=%s "
                "skip_login=%s log_file=%s", args.cookie, args.ig_dir,
                args.dry_run, args.daily_target, args.task_delay,
                args.max_pages, args.skip_login, log_path)

    console = Console()
    try:
        proxy = normalize_proxy(args.proxy) if args.proxy else ""
    except ValueError as e:
        logger.exception("proxy tidak valid")
        console.print(Text(f"✗ proxy tidak valid: {e}", style=FAIL_COLOR))
        sys.exit(1)
    clear_screen()
    print_banner(console)
    proxy_label = mask_proxy(proxy) if proxy else "tanpa proxy (langsung)"
    line = Text()
    line.append("proxy: ", style=DIM)
    line.append(proxy_label, style=INFO_COLOR)
    console.print(line)
    console.print(Text(f"log detail: {log_path} "
                       "(ditampilkan lengkap saat program berhenti)",
                       style=DIM))

    daily_target, task_delay = args.daily_target, args.task_delay
    rest_every, rest_minutes = args.rest_every, args.rest_minutes
    if not args.no_settings:
        daily_target, task_delay, rest_every, rest_minutes = settings_flow(
            console, daily_target, task_delay, rest_every, rest_minutes)

    if args.skip_login:
        try:
            token, door = load_pr_cookie(args.cookie)
        except Exception:  # noqa: BLE001
            logger.exception("skip-login: baca cookie PR gagal path=%s",
                             args.cookie)
            token, door = "", ""
        accounts = load_accounts(args.ig_dir)
        if not accounts:
            console.print(Text("✗ tidak ada akun IG", style=FAIL_COLOR))
            sys.exit(1)
    else:
        token, door, accounts = login_flow(console, args.cookie,
                                           args.ig_dir, proxy)

    state = State(daily_target=daily_target, task_delay=task_delay,
                  rest_every=rest_every, rest_minutes=rest_minutes,
                  dry_run=args.dry_run,
                  proxy_label=mask_proxy(proxy) if proxy else "")
    payload = decode_jwt_payload(token) or {}
    state.jwt_expires_at = payload.get("exp")
    if accounts and hasattr(accounts[0], "cookies"):
        state.ig_uid = str(accounts[0].cookies.get("ds_user_id", ""))[:9]
    with console.status("[cyan]memverifikasi sesi Instagram…[/cyan]",
                        spinner="dots"):
        try:
            state.ig_verify = IGClient(
                accounts[0], log_fn=lambda *a: None,
                proxy=proxy).verify_session()
        except Exception:  # noqa: BLE001
            logger.exception("verifikasi IG awal exception")
            state.ig_verify = False
    logger.info("dashboard mulai accounts=%d ig_verify=%s dry_run=%s "
                "daily_target=%s proxy=%s", len(accounts), state.ig_verify,
                args.dry_run, daily_target, proxy_label)

    # RECONSTRUCTION-UNCERTAIN: exact Config kwargs (defined in core).
    cfg = Config(token=token, door=door, accounts=accounts,
                 ig_dir=args.ig_dir, dry_run=args.dry_run,
                 daily_target=daily_target, task_delay=task_delay,
                 rest_every=rest_every, rest_minutes=rest_minutes,
                 max_pages=args.max_pages or 10, proxy=proxy)
    log_q = queue.Queue()
    stop_evt = threading.Event()
    stats = {}
    def _worker():
        try:
            stats.update(run_executor(cfg, log_q, stats, stop_evt) or {})
        except Exception as e:  # noqa: BLE001 - surface in dashboard log
            logger.exception("executor thread exception")
            log_q.put(f"[fail] executor error: {e}")
            stop_evt.set()
    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    poller = threading.Thread(target=status_poller,
                              args=(state, token, door, stop_evt, proxy),
                              daemon=True)
    poller.start()

    dash = Dashboard(console, state)
    keyr = KeyReader()
    keyr.start()
    try:
        with Live(dash.render(), console=console, refresh_per_second=8,
                  screen=not args.inline) as live:
            while not stop_evt.is_set():
                try:
                    while True:
                        apply_line(state, log_q.get_nowait())
                except queue.Empty:
                    pass
                key = keyr.poll()
                if key and key.strip().lower() in ("q",) or \
                        key in ("\x1b", "\x03"):
                    state.stage = "stopped"
                    stop_evt.set()
                    break
                if not worker.is_alive():
                    break
                live.update(dash.render())
                time.sleep(0.12)
    except KeyboardInterrupt:
        logger.warning("dashboard dihentikan user (KeyboardInterrupt)")
        stop_evt.set()
    finally:
        stop_evt.set()
        keyr.stop()
        # Drain remaining log lines before summary.
        try:
            while True:
                apply_line(state, log_q.get_nowait())
        except queue.Empty:
            pass
    logger.info("dashboard berhenti stats=%s", stats)
    print_summary(console, state, stats)


def main():
    """Entry point: always show the full session log when stopping.

    Runs after the dashboard (Live screen) has closed, on normal exit,
    quit key, Ctrl+C, and unhandled exceptions alike.
    """
    try:
        _main_inner()
    except KeyboardInterrupt:
        logger.warning("program dihentikan user (KeyboardInterrupt)")
        raise
    except SystemExit:
        raise
    except Exception:
        logger.exception("program berhenti karena exception tidak tertangani")
        raise
    finally:
        maybe_show_session_log_on_exit()


if __name__ == "__main__":
    main()
