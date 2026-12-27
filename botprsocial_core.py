# -*- coding: utf-8 -*-
"""PR.SOCIAL executor penuh (IGClient v15) -- reconstruction.

RECONSTRUCTION FROM STATIC ANALYSIS ONLY -- this is NOT the original source.
Recovered 2026-12-26 from the Cython 3.3.2 compiled module
``pr_social_follow.cpython-314-aarch64-linux-android.so`` by decoding its
LZSS string table (825 strings), mapping PyMethodDef entries to native
wrappers/impls, and reading Ghidra pseudocode annotated with those strings.
Constants, endpoints, headers, log strings and control-flow order are
preserved where the evidence shows them; anything the evidence could not
determine is marked ``# RECONSTRUCTION-UNCERTAIN:`` instead of being
invented silently.  The original was never executed for this reconstruction.
"""

import argparse
import logging
import base64
import glob
import json
import os
import queue
import random
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime  # noqa: F401  (imported in original; use unclear)
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from pr_social_logging import (  # noqa: E402
    add_logging_args, cookie_field_names, get_logger, http_call,
    maybe_show_session_log_on_exit, redact_text, setup_from_args,
)

logger = get_logger("follow")

try:
    import requests
except ImportError:
    print("pip install requests")
    sys.exit(1)

# --------------------------------------------------------------------------
# Module constants (values read directly from module-exec pseudocode)
# --------------------------------------------------------------------------

PR_BASE = "https://pr.social"
UA_WEB = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36")
IG_WWW = "https://www.instagram.com"
IG_APP_ID_DEFAULT = "1217981644879628"
ASBD_DEFAULT = "359341"

# Order as built in module exec (5 entries each).
FALLBACK_MODELS = ["SM-G973F", "Pixel 6", "Redmi Note 10", "SM-S918B",
                   "SM-G991B"]
UA_FALLBACKS = [
    "Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 12; Redmi Note 10) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 15; SM-S918B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 11; SM-G973F) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 6) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/135.0.0.0 Mobile Safari/537.36",
]

DEFAULT_DOC_ID_FOLLOW = "26508036048874888"
DEFAULT_DOC_ID_LIKE = ""      # empty in original: must be resolved live
DEFAULT_DOC_ID_COMMENT = ""   # empty in original: must be resolved live

DOC_ID_CACHE: Dict[str, str] = {}
BUNDLE_CACHE: List[str] = []

# Regexes recovered verbatim from the string table (used via _rx below).
_RX_JS_BUNDLE = (r"https://static\.cdninstagram\.com/rsrc\.php/"
                 r"[^\"'\\\s]+\.js[^\"'\\\s]*")
_RX_MEDIA_PATH = r"/(?:p|reel|reels|tv)/([A-Za-z0-9_-]+)"
_RX_IG_USER = r"instagram\.com/([A-Za-z0-9._]+)"


def log(msg: str) -> None:
    # RECONSTRUCTION-UNCERTAIN: wrapper body had no string refs; a plain
    # flushed print is consistent with CLI use (TUI passes its own log_fn).
    # Detailed-logging addition: mirror every user-facing line (redacted)
    # into the session log file / exit dump.
    text = redact_text(msg)
    logger.info("%s", text)
    print(text, flush=True)


def _wrap_log_fn(log_fn):
    """Mirror a caller-supplied log_fn into the detailed session log."""
    base = log_fn or log
    if base is log:
        return log

    def wrapped(msg: str) -> None:
        text = redact_text(msg)
        level = (logging.WARNING if text.startswith(("[fail]", "[feedback]"))
                 else logging.INFO)
        logger.log(level, "%s", text)
        base(text)

    return wrapped


# --------------------------------------------------------------------------
# Proxy helpers
# --------------------------------------------------------------------------

def normalize_proxy(raw: str) -> str:
    """Validate/normalize a proxy URL; '' stays ''. Raises ValueError."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        # RECONSTRUCTION-UNCERTAIN: 'http://' string suggests a bare
        # host:port gets the http scheme prepended rather than rejected.
        raw = "http://" + raw
    p = urlparse(raw)
    scheme = (p.scheme or "").lower()
    try:
        port = p.port
    except ValueError:
        raise ValueError("proxy harus format skema://[user:pass@]host:port")
    if not p.hostname or not port:
        raise ValueError("proxy harus format skema://[user:pass@]host:port")
    if scheme not in ("http", "https", "socks5", "socks5h", "socks4"):
        raise ValueError("skema proxy harus http/https/socks5/socks5h/socks4")
    return raw


def mask_proxy(proxy: str) -> str:
    """Label proxy aman ditampilkan: tanpa user/password."""
    raw = (proxy or "").strip()
    if not raw:
        return "proxy aktif"
    try:
        p = urlparse(normalize_proxy(raw))
    except Exception:
        logger.debug("mask_proxy: proxy tidak bisa diparse", exc_info=True)
        return "proxy aktif"
    return f"{p.scheme}://{p.hostname}:{p.port}"


def apply_proxy(session: requests.Session, proxy: str) -> None:
    proxy = normalize_proxy(proxy or "")
    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})
        session.trust_env = False


def default_proxy_from_env() -> str:
    # RECONSTRUCTION-UNCERTAIN: exact precedence; env names recovered are
    # PR_SOCIAL_PROXY, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY (+ lowercase forms
    # http_proxy/https_proxy/all_proxy appear as identifiers).
    for name in ("PR_SOCIAL_PROXY", "HTTPS_PROXY", "https_proxy",
                 "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        val = os.getenv(name, "")
        if val and val.strip():
            return val.strip()
    return ""


# --------------------------------------------------------------------------
# Browser-identity synthesis (UA <-> sec-ch-ua* must agree)
# --------------------------------------------------------------------------

def parse_chrome_ua(ua: str) -> Dict[str, Any]:
    """Derive sec-ch-ua* header values from a Chrome Android UA string."""
    m_ver = re.search(r"Chrome/(\d+)\.([\d.]+)", ua or "")
    major = m_ver.group(1) if m_ver else "131"
    full_ver = (major + "." + m_ver.group(2)) if m_ver else "131.0.0.0"

    m_and = re.search(r"Android\s+(\d+(?:\.\d+)?)", ua or "")
    and_raw = m_and.group(1) if m_and else ""
    and_ver = (and_raw + ".0.0") if and_raw else "14.0.0"
    # RECONSTRUCTION-UNCERTAIN: exact padding of e.g. '13' vs '13.0.0'.

    model = ""
    m_paren = re.search(r"\(([^)]+)\)", ua or "")
    if m_paren:
        for part in m_paren.group(1).split(";"):
            part = part.strip()
            low = part.lower()
            if low.startswith("android") or low in ("linux", "u", "i", "n",
                                                     "mobile"):
                continue
            model = re.sub(r"\s+Build/.*$", "", part).strip()
            break
    if not model or model.upper() == "K":
        model = random.choice(FALLBACK_MODELS)

    sec_ch_ua = (f'"Chromium";v="{major}", "Not_A Brand";v="24", '
                 f'"Google Chrome";v="{major}"')
    sec_ch_ua_full = (f'"Chromium";v="{full_ver}", '
                      f'"Not_A Brand";v="24.0.0.0", '
                      f'"Google Chrome";v="{full_ver}"')
    return {
        "ua": ua,
        "sec_ch_ua": sec_ch_ua,
        "sec_ch_ua_full": sec_ch_ua_full,
        "sec_ch_ua_platform_ver": f'"{and_ver}"',
        "sec_ch_ua_model": f'"{model}"',
        "model": model,
        "major": major,
    }


def build_synced_identity() -> Dict[str, Any]:
    """Pick a fallback UA and derive matching client-hint headers."""
    return parse_chrome_ua(random.choice(UA_FALLBACKS))


# --------------------------------------------------------------------------
# JWT helpers (PR 'token' cookie is a JWT)
# --------------------------------------------------------------------------

def decode_jwt_payload(tok: str) -> Dict[str, Any]:
    try:
        parts = (tok or "").split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if isinstance(data, dict) else {}
    except Exception:
        logger.debug("decode_jwt_payload: token bukan JWT valid",
                     exc_info=True)
        return {}


def jwt_remaining(tok: str) -> float:
    """Seconds until JWT exp; <=0 if expired/unknown."""
    # RECONSTRUCTION-UNCERTAIN: return unit; main() prints it as 'jam'
    # (hours), so it may already return hours. Kept as seconds here and
    # converted at the call site -- see notes-follow.md.
    exp = decode_jwt_payload(tok).get("exp")
    if not exp:
        return 0.0
    return float(exp) - time.time()


# --------------------------------------------------------------------------
# Small text helpers
# --------------------------------------------------------------------------

def strip_for_prefix(text: str) -> str:
    """Strip Facebook's anti-JSON-hijacking 'for (;;);' prefix."""
    text = text or ""
    if text.startswith("for (;;);"):
        return text[len("for (;;);"):]
    return text


def is_feedback_text(text: str) -> bool:
    low = (text or "").lower()
    return any(k in low for k in (
        "feedback_required", '"spam":true', "try again later",
        "we limit how often", "action_blocked", "action blocked",
    ))


def _rx(pattern: str, text: str, group: int = 1) -> str:
    m = re.search(pattern, text or "")
    return m.group(group) if m else ""


# --------------------------------------------------------------------------
# GraphQL doc_id resolution from IG JS bundles
# --------------------------------------------------------------------------

def _fetch_js_bundles(session: requests.Session,
                      log_fn=log) -> List[str]:
    """Collect static.cdninstagram.com JS bundle URLs from the IG home page.

    RECONSTRUCTION-UNCERTAIN: exact signature; string order shows
    BUNDLE_CACHE check, GET IG_WWW + '/instagram/', findall bundle regex,
    dict.fromkeys dedupe, '[info] js bundles: ' + count log.
    """
    if BUNDLE_CACHE:
        return BUNDLE_CACHE
    try:
        r = http_call(logger, session, "GET", IG_WWW + "/instagram/",
                      context="js-bundles", timeout=30)
        urls = re.findall(_RX_JS_BUNDLE, r.text or "")
        BUNDLE_CACHE.extend(dict.fromkeys(urls))
        log_fn(f"[info] js bundles: {len(BUNDLE_CACHE)}")
    except Exception as e:
        logger.exception("fetch JS bundles gagal")
        log_fn(f"[info] js bundle err: {e}")
    return BUNDLE_CACHE


def resolve_doc_id(session: requests.Session, friendly_name: str,
                   log_fn=log, fallback: str = "") -> str:
    """Find the Relay doc_id for a mutation in IG's JS bundles (cached)."""
    if friendly_name in DOC_ID_CACHE:
        logger.debug("doc_id cache hit friendly=%s", friendly_name)
        return DOC_ID_CACHE[friendly_name]
    # e.g. __d("usePolarisFollowMutation_instagramRelayOperation",[],
    #          (function(...){x.exports="26508036048874888"}))
    pattern = re.compile(
        r'__d\("' + re.escape(friendly_name) +
        r'_instagramRelayOperation",\[\],'
        r'\(function\([^)]*\)\{\w+\.exports="(\d+)"\}\)')
    for url in _fetch_js_bundles(session, log_fn):
        try:
            r = http_call(logger, session, "GET", url,
                          context="doc-id-bundle", timeout=30)
            if r.status_code != 200:
                continue
            m = pattern.search(r.text or "")
            if m:
                DOC_ID_CACHE[friendly_name] = m.group(1)
                log_fn(f"[info] doc_id {friendly_name} -> {m.group(1)}")
                return m.group(1)
        except Exception:
            logger.exception("doc_id: gagal ambil bundle untuk %s",
                             friendly_name)
            continue
    if fallback:
        DOC_ID_CACHE[friendly_name] = fallback
        log_fn(f"[info] doc_id {friendly_name} -> fallback {fallback}")
        return fallback
    logger.warning("doc_id tidak ditemukan friendly=%s, tanpa fallback",
                   friendly_name)
    log_fn(f"[info] doc_id {friendly_name} -> fallback ")
    return ""


# --------------------------------------------------------------------------
# Dataclasses (field names/types/order from module-exec annotations)
# --------------------------------------------------------------------------

@dataclass
class IGAccount:
    label: str = ""
    cookies: dict = field(default_factory=dict)
    web_cookies: dict = field(default_factory=dict)
    cooldown_until: float = 0.0
    banned: bool = False
    blocked: bool = False
    ig_username: str = ""
    ig_pk: str = ""
    ds_user_id: str = ""


@dataclass
class Config:
    token: str = ""
    door: str = ""
    accounts: list = field(default_factory=list)
    ig_dir: str = "ig_cookies"
    dry_run: bool = False
    daily_target: int = 0
    task_delay: float = 0.0
    # RECONSTRUCTION-UNCERTAIN: numeric defaults below were not recoverable
    # from pseudocode (float/int constants live in .data); values are
    # plausible and flagged in notes-follow.md.
    rest_every: int = 50
    rest_minutes: int = 30
    poll_interval: float = 5.0
    poll_timeout: float = 180.0
    max_pages: int = 10
    proxy: str = ""


# --------------------------------------------------------------------------
# Instagram web client
# --------------------------------------------------------------------------

class IGClient:
    """Acts on instagram.com with the account's web cookies.

    Return convention for follow/like/comment (inferred from run_executor
    string refs 'ok'/'error' and the success/failure log strings):
    ``(ok: bool, message: str)``; message may be 'FeedbackRequired' or
    'already' for the executor's special handling.
    """

    def __init__(self, acc: IGAccount, log_fn=log, proxy: str = ""):
        self.acc = acc
        self.log = _wrap_log_fn(log_fn)
        self.proxy = normalize_proxy(proxy or "")
        self.ident = build_synced_identity()
        self.mobile_ua = self.ident["ua"]
        cookies = acc.web_cookies or acc.cookies or {}
        self.cookies = {str(k): str(v) for k, v in cookies.items()}
        self.raw_cookie = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        self.csrf = self.cookies.get("csrftoken", "")
        self.uid_self = self.cookies.get("ds_user_id", "") or acc.ds_user_id
        self.ig_app_id = IG_APP_ID_DEFAULT
        self.asbd_id = ASBD_DEFAULT
        self.www_claim = ""
        self.dpr = "2.3687500953674316"
        self._gql_req_seq = 0
        self.s_web = requests.Session()
        apply_proxy(self.s_web, self.proxy)
        self.s_web.headers.update({
            "User-Agent": self.mobile_ua,
            "sec-ch-ua": self.ident["sec_ch_ua"],
            "sec-ch-ua-mobile": "?1",
            "sec-ch-ua-platform": '"Android"',
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
        })
        for k, v in self.cookies.items():
            self.s_web.cookies.set(k, v, domain=".instagram.com")
        logger.info(
            "IGClient init label=%s ds_user_id=%s cookie_fields=%s "
            "proxy=%s app_id=%s asbd=%s",
            acc.label, self.uid_self or "-",
            ",".join(cookie_field_names(self.cookies)) or "-",
            mask_proxy(self.proxy) if self.proxy else "langsung",
            self.ig_app_id, self.asbd_id)

    # -- header builders ---------------------------------------------------

    def _mobile_html_headers(self, host: str = "www.instagram.com") -> dict:
        return {
            "host": host,
            "sec-ch-ua": self.ident["sec_ch_ua"],
            "sec-ch-ua-mobile": "?1",
            "sec-ch-ua-platform": '"Android"',
            "sec-ch-ua-platform-version":
                self.ident["sec_ch_ua_platform_ver"],
            "sec-ch-ua-model": self.ident["sec_ch_ua_model"],
            "sec-ch-ua-full-version-list": self.ident["sec_ch_ua_full"],
            "sec-ch-prefers-color-scheme": "dark",
            "upgrade-insecure-requests": "1",
            "user-agent": self.mobile_ua,
            "accept": ("text/html,application/xhtml+xml,application/xml;"
                       "q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                       "application/signed-exchange;v=b3;q=0.7"),
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "navigate",
            "sec-fetch-user": "?1",
            "sec-fetch-dest": "document",
            "accept-language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
            "cookie": self.raw_cookie,
            # RECONSTRUCTION-UNCERTAIN: 'dpr' string appears in this
            # function; likely a 'dpr' header with self.dpr.
            "dpr": self.dpr,
        }

    def _mobile_api_headers(self, referer: str = "", csrf_tok: str = "",
                            lsd_tok: str = "",
                            friendly_name: str = "") -> dict:
        headers = {
            "host": "www.instagram.com",
            "sec-ch-ua-full-version-list": self.ident["sec_ch_ua_full"],
            "sec-ch-ua-platform": '"Android"',
            "x-csrftoken": csrf_tok or self.csrf,
            "sec-ch-ua": self.ident["sec_ch_ua"],
            "x-ig-max-touch-points": "5",
            "sec-ch-ua-mobile": "?1",
            "x-ig-app-id": self.ig_app_id,
            "sec-ch-ua-model": self.ident["sec_ch_ua_model"],
            "x-asbd-id": self.asbd_id,
            "sec-ch-prefers-color-scheme": "dark",
            "user-agent": self.mobile_ua,
            "content-type": "application/x-www-form-urlencoded",
            "sec-ch-ua-platform-version":
                self.ident["sec_ch_ua_platform_ver"],
            "accept": "*/*",
            "origin": IG_WWW,
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "accept-language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
            "cookie": self.raw_cookie,
        }
        if referer:
            headers["referer"] = referer
        if lsd_tok:
            headers["x-fb-lsd"] = lsd_tok
        if self.www_claim:
            headers["x-ig-www-claim"] = self.www_claim
        if friendly_name:
            headers["x-fb-friendly-name"] = friendly_name
        return headers

    # -- page-token extraction ----------------------------------------------

    def _extract_page_tokens(self, html: str) -> Dict[str, str]:
        """Pull fb_dtsg/lsd/spin/csrf/app-id etc. out of IG page HTML.

        Also updates self.uid_self/csrf/ig_app_id/asbd_id/www_claim/dpr
        when found (those attribute names appear in this function).
        """
        html = html or ""
        tok: Dict[str, str] = {}
        tok["av"] = _rx(r'"actorID":"(\d+)"', html) or self.uid_self or "0"
        tok["__hs"] = _rx(r'"haste_session":"([^"]+)"', html)
        tok["__ccg"] = (_rx(r'"connectionClass":"([^"]+)"', html)
                        or "EXCELLENT")
        tok["__rev"] = _rx(r'"(?:rev|client_revision)":(\d+)', html)
        tok["__hsi"] = _rx(r'"hsi":"(\d+)"', html)
        tok["__comet_req"] = _rx(r"__comet_req=(\d+)", html) or "7"
        tok["fb_dtsg"] = (
            _rx(r'"DTSGInitData",\[\],\{"token":"([^"]+)"', html)
            or _rx(r'"DTSGInitialData"[^}]*?"token":"([^"]+)"', html)
            or _rx(r'name="fb_dtsg"\s+value="([^"]+)"', html))
        tok["jazoest"] = (_rx(r"jazoest=(\d+)", html)
                          or _rx(r'name="jazoest"\s+value="(\d+)"', html))
        tok["lsd"] = (
            _rx(r'"LSD",\[\],\{"token":"([^"]+)"', html)
            or _rx(r'"LSD"[^}]*?"token":"([^"]+)"', html)
            or _rx(r'name="lsd"\s+value="([^"]+)"', html))
        tok["__spin_r"] = _rx(r'"__spin_r":(\d+)', html)
        tok["__spin_b"] = _rx(r'"__spin_b":"([^"]+)"', html) or "trunk"
        tok["__spin_t"] = _rx(r'"__spin_t":(\d+)', html)
        dpr = _rx(r'"dpr"\s*:\s*([0-9.]+)', html)
        if dpr:
            self.dpr = dpr
        tok["dpr"] = self.dpr or "3"
        csrf = _rx(r'"csrf_token":"([^"]+)"', html)
        if csrf:
            self.csrf = csrf
        tok["csrf"] = self.csrf
        app_id = _rx(r'"(?:X-IG-App-ID|appId|igAppId)"\s*:\s*"(\d{10,20})"',
                     html)
        if app_id:
            self.ig_app_id = app_id
        asbd = _rx(r'"(?:X-ASBD-ID|asbd_id|asbdId)"\s*:\s*"(\d{4,10})"',
                   html)
        if asbd:
            self.asbd_id = asbd
        claim = _rx(r'"(?:x-ig-www-claim|claim)"\s*:\s*"(hmac\.[^"]+)"',
                    html)
        if claim:
            self.www_claim = claim
        if tok["av"] and tok["av"] != "0":
            self.uid_self = tok["av"]
        # Drop empties (genexpr in original filters falsy values).
        return {k: v for k, v in tok.items() if v}

    def _build_gql_payload(self, tok: Dict[str, str], crn: str,
                           friendly_name: str, variables: dict,
                           doc_id: str) -> Dict[str, str]:
        self._gql_req_seq += 1
        chars = "0123456789abcdefghijklmnopqrstuvwxyz"
        # RECONSTRUCTION-UNCERTAIN: __req is a base36-ish sequence value;
        # exact encoding (seq -> base36) not recoverable.
        n, req_b36 = self._gql_req_seq, ""
        while n:
            n, r = divmod(n, 36)
            req_b36 = chars[r] + req_b36
        payload = {
            "av": tok.get("av") or self.uid_self or "0",
            "__d": "www",
            "__user": "0",
            "__a": "1",
            "__req": req_b36 or "1",
            "__hs": tok.get("__hs", ""),
            "dpr": tok.get("dpr") or "3",
            "__ccg": tok.get("__ccg") or "EXCELLENT",
            "__rev": tok.get("__rev", ""),
            "__s": "",
            "__hsdp": "",
            "__hblp": "",
            "__sjsp": "",
            "__comet_req": tok.get("__comet_req") or "7",
            "fb_dtsg": tok.get("fb_dtsg", ""),
            "jazoest": tok.get("jazoest", ""),
            "lsd": tok.get("lsd", ""),
            "__spin_r": tok.get("__spin_r", ""),
            "__spin_b": tok.get("__spin_b") or "trunk",
            "__spin_t": tok.get("__spin_t", ""),
            "__crn": crn,
            "fb_api_caller_class": "RelayModern",
            "fb_api_req_friendly_name": friendly_name,
            "variables": json.dumps(variables, separators=(",", ":")),
            "server_timestamps": "true",
            "doc_id": doc_id,
        }
        return {k: v for k, v in payload.items() if v != ""}

    # -- page fetches --------------------------------------------------------

    def _fetch_profile_html(self, username: str) -> Tuple[str, dict]:
        username = (username or "").strip().lstrip("@")
        self.log(f"[info] profile @{username}")
        try:
            r = http_call(logger, self.s_web, "GET",
                          f"{IG_WWW}/{username}/",
                          context="ig-profile",
                          headers=self._mobile_html_headers(), timeout=30)
            if r.status_code != 200:
                self.log(f"[info] profile @{username} HTTP {r.status_code}")
                return "", {}
            html = r.text or ""
            return html, self._extract_page_tokens(html)
        except Exception as e:
            logger.exception("fetch profil IG gagal username=%s", username)
            self.log(f"[info] profile @{username} err: {e}")
            return "", {}

    def _fetch_media_html(self, url: str) -> Tuple[str, dict]:
        self.log(f"[info] media {url}")
        try:
            r = http_call(logger, self.s_web, "GET", url,
                          context="ig-media",
                          headers=self._mobile_html_headers(), timeout=30)
            if r.status_code != 200:
                return "", {}
            html = r.text or ""
            return html, self._extract_page_tokens(html)
        except Exception as e:
            logger.exception("fetch media IG gagal url=%s", url)
            self.log(f"[info] media {url} err: {e}")
            return "", {}

    def verify_session(self) -> bool:
        try:
            r = http_call(logger, self.s_web, "GET", IG_WWW + "/",
                          context="ig-verify",
                          headers=self._mobile_html_headers(), timeout=30)
            if r.status_code != 200:
                logger.warning("verify_session gagal: HTTP %s label=%s",
                               r.status_code, self.acc.label)
                return False
            html = r.text or ""
            if "not-logged-in" in html:
                logger.warning(
                    "verify_session gagal: halaman not-logged-in "
                    "(cookie kedaluwarsa?) label=%s", self.acc.label)
                return False
            # _extract_page_tokens falls back to cookie values for av/csrf,
            # so require an actorID actually present in the page; otherwise
            # an expired session would still verify as True.
            actor = _rx(r'"actorID":"(\d+)"', html)
            tok = self._extract_page_tokens(html)
            ok = bool(actor and tok.get("csrf"))
            logger.info("verify_session label=%s actor=%s csrf=%s -> %s",
                        self.acc.label, bool(actor), bool(tok.get("csrf")),
                        ok)
            return ok
        except Exception:
            logger.exception("verify_session error label=%s", self.acc.label)
            return False

    # -- actions --------------------------------------------------------------

    def follow(self, username: str) -> Tuple[bool, str]:
        username = (username or "").strip().lstrip("@").rstrip("/")
        if not username:
            return False, "Username target kosong"
        prof_url = f"{IG_WWW}/{username}/"
        html, tok = self._fetch_profile_html(username)
        if not html:
            return False, f"Gagal ambil profil @{username}"
        html = html.replace("\\\"", '"')
        target_id = (_rx(r'"target_id":"(\d+)"', html)
                     or _rx(r'"profilePage_(\d+)"', html)
                     or _rx(r'"userID":"(\d+)"', html))
        logger.info("follow mulai username=%s target_id=%s token_fields=%s",
                    username, target_id or "-",
                    ",".join(sorted(tok)) or "-")
        if not target_id or not tok.get("fb_dtsg"):
            if "not-logged-in" in html:
                return False, "Cookie IG expired"
            return False, f"Gagal ekstrak token profil @{username}"
        # RECONSTRUCTION-UNCERTAIN: sleep range (random.uniform) not
        # recoverable; 1-3s is a plausible humanizing pause.
        time.sleep(random.uniform(1.0, 3.0))
        friendly = "usePolarisFollowMutation"
        doc_id = resolve_doc_id(self.s_web, friendly, self.log,
                                DEFAULT_DOC_ID_FOLLOW)
        if not doc_id:
            return False, "doc_id follow nggak dapat"
        variables = {
            "target_user_id": target_id,
            "container_module": "profile",
            "nav_chain": "PolarisProfilePostsTabRoot:profilePage:1:"
                         "via_cold_start",
        }
        payload = self._build_gql_payload(
            tok, "comet.igweb.PolarisProfilePostsTabRoute", friendly,
            variables, doc_id)
        headers = self._mobile_api_headers(
            referer=prof_url, csrf_tok=tok.get("csrf", ""),
            lsd_tok=tok.get("lsd", ""), friendly_name=friendly)
        try:
            r = http_call(logger, self.s_web, "POST",
                          IG_WWW + "/api/graphql", context="ig-graphql",
                          data=payload, headers=headers, timeout=30)
        except Exception as e:
            logger.exception("follow GraphQL error username=%s", username)
            return False, f"follow err: {e}"
        text = strip_for_prefix(r.text or "")
        if is_feedback_text(text):
            logger.warning("follow feedback/rate-limit username=%s",
                           username)
            return False, "FeedbackRequired"
        if r.status_code == 429:
            logger.warning("follow rate limit HTTP 429 username=%s",
                           username)
            return False, f"IG rate limit follow @{username}"
        self.log(f"[info] follow @{username}: HTTP {r.status_code}")
        if re.search(r'"following"\s*:\s*true', text):
            return True, f"Follow @{username} sukses"
        if re.search(r'"outgoing_request"\s*:\s*true', text):
            return True, f"Follow @{username} (requested) sukses"
        if "already" in text.lower():
            return True, f"Udah follow @{username}"
        return False, f"Gagal follow @{username} HTTP {r.status_code}: {text[:200]}"

    def _media_id_and_tokens(self, url: str):
        """Shared like/comment preamble. Returns (media_id, tok, err)."""
        html, tok = self._fetch_media_html(url)
        if not html:
            return "", {}, f"Gagal ambil media {url}"
        html = html.replace("\\\"", '"')
        media_id = (_rx(r'"media_id":"(\d+)"', html)
                    or _rx(r'"id":"(\d{10,})"', html)
                    or _rx(r"instagram://media\?id=(\d+)", html))
        if not media_id or not tok.get("fb_dtsg"):
            return "", tok, f"Gagal ekstrak media_id/token {url}"
        time.sleep(random.uniform(1.0, 3.0))  # range uncertain, see follow()
        return media_id, tok, ""

    def _rest_headers(self, referer: str, tok: dict) -> dict:
        return {
            "User-Agent": self.mobile_ua,
            "X-Instagram-AJAX": "1",
            "X-CSRFToken": tok.get("csrf") or self.csrf,
            "X-IG-App-ID": self.ig_app_id,
            "X-ASBD-ID": self.asbd_id,
            "X-FB-LSD": tok.get("lsd", ""),
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": referer,
            "Origin": IG_WWW,
            "cookie": self.raw_cookie,
        }

    def like(self, url: str) -> Tuple[bool, str]:
        if not url:
            return False, "URL kosong"
        media_id, tok, err = self._media_id_and_tokens(url)
        if err:
            return False, err
        # REST first (string order: REST block precedes GraphQL block).
        try:
            logger.info("like jalur=REST media_id=%s", media_id)
            r = http_call(logger, self.s_web, "POST",
                          f"{IG_WWW}/api/v1/web/likes/{media_id}/like/",
                          context="ig-like-rest",
                          headers=self._rest_headers(url, tok), timeout=30)
            text = r.text or ""
            self.log(f"[info] like REST HTTP {r.status_code}: {text[:200]}")
            if is_feedback_text(text):
                logger.warning("like REST feedback media_id=%s", media_id)
                return False, "FeedbackRequired"
            if re.search(r'"status"\s*:\s*"ok"', text) or "media_like" in text:
                logger.info("like sukses jalur=REST media_id=%s", media_id)
                return True, "Like REST sukses"
            logger.warning("like REST tidak sukses status=%s, "
                           "coba GraphQL media_id=%s",
                           r.status_code, media_id)
        except Exception as e:
            logger.exception("like REST error media_id=%s", media_id)
            self.log(f"like err: {e}")
        # GraphQL fallback.
        friendly = "PolarisAPILikePostMutation"
        doc_id = resolve_doc_id(self.s_web, friendly, self.log,
                                DEFAULT_DOC_ID_LIKE)
        if not doc_id:
            return False, "Gagal like"
        variables = {"input": {"media_id": media_id}}
        # RECONSTRUCTION-UNCERTAIN: exact variables shape for like/comment.
        payload = self._build_gql_payload(
            tok, "comet.igweb.PolarisPostPageRoute", friendly, variables,
            doc_id)
        headers = self._mobile_api_headers(
            referer=url, csrf_tok=tok.get("csrf", ""),
            lsd_tok=tok.get("lsd", ""), friendly_name=friendly)
        try:
            r = http_call(logger, self.s_web, "POST",
                          IG_WWW + "/api/graphql", context="ig-graphql",
                          data=payload, headers=headers, timeout=30)
        except Exception as e:
            logger.exception("like GraphQL error media_id=%s", media_id)
            return False, f"like err: {e}"
        text = strip_for_prefix(r.text or "")
        logger.info("like jalur=GraphQL media_id=%s status=%s",
                    media_id, r.status_code)
        if is_feedback_text(text):
            logger.warning("like GraphQL feedback media_id=%s", media_id)
            return False, "FeedbackRequired"
        low = text.lower()
        if "already" in low or '"has_liked":true' in text:
            return True, "Udah like"
        if "xdt_like_media" in text:
            return True, "Like sukses"
        self.log(f"[info] like gql err: {text[:200]}")
        return False, "Gagal like"

    def comment(self, url: str, text: str) -> Tuple[bool, str]:
        if not url or not text:
            return False, "URL/teks kosong"
        media_id, tok, err = self._media_id_and_tokens(url)
        if err:
            return False, err
        # GraphQL first for comment (string order), REST as fallback.
        # Friendly-name candidates recovered: PolarisCommentCreateMutation,
        # usePolarisCreateCommentMutation, PolarisCreateCommentMutation.
        # RECONSTRUCTION-UNCERTAIN: which is tried first / whether all three
        # are attempted in a loop.
        for friendly in ("PolarisCommentCreateMutation",
                         "usePolarisCreateCommentMutation",
                         "PolarisCreateCommentMutation"):
            doc_id = resolve_doc_id(self.s_web, friendly, self.log,
                                    DEFAULT_DOC_ID_COMMENT)
            if not doc_id:
                continue
            variables = {"input": {"media_id": media_id,
                                   "comment_text": text}}
            payload = self._build_gql_payload(
                tok, "comet.igweb.PolarisPostPageRoute", friendly,
                variables, doc_id)
            headers = self._mobile_api_headers(
                referer=url, csrf_tok=tok.get("csrf", ""),
                lsd_tok=tok.get("lsd", ""), friendly_name=friendly)
            try:
                r = http_call(logger, self.s_web, "POST",
                              IG_WWW + "/api/graphql", context="ig-graphql",
                              data=payload, headers=headers, timeout=30)
            except Exception as e:
                logger.exception("comment GraphQL error friendly=%s "
                                 "media_id=%s", friendly, media_id)
                self.log(f"[info] comment {friendly} err: {e}")
                continue
            body = strip_for_prefix(r.text or "")
            logger.info("comment jalur=GraphQL friendly=%s media_id=%s "
                        "status=%s", friendly, media_id, r.status_code)
            if is_feedback_text(body):
                logger.warning("comment GraphQL feedback media_id=%s",
                               media_id)
                return False, "FeedbackRequired"
            if '"comment' in body and '"pk"' in body:
                logger.info("comment sukses jalur=GraphQL media_id=%s",
                            media_id)
                return True, "Comment sukses"
            self.log(f"[info] comment {friendly} err: {body[:200]}")
        # REST fallback.
        try:
            logger.info("comment jalur=REST media_id=%s", media_id)
            r = http_call(logger, self.s_web, "POST",
                          f"{IG_WWW}/api/v1/web/comments/{media_id}/add/",
                          context="ig-comment-rest",
                          data={"comment_text": text},
                          headers=self._rest_headers(url, tok), timeout=30)
            body = r.text or ""
            self.log(f"[info] comment REST HTTP {r.status_code}: {body[:200]}")
            if is_feedback_text(body):
                logger.warning("comment REST feedback media_id=%s", media_id)
                return False, "FeedbackRequired"
            if re.search(r'"status"\s*:\s*"ok"', body):
                logger.info("comment sukses jalur=REST media_id=%s",
                            media_id)
                return True, "Comment REST sukses"
            logger.warning("comment REST tidak sukses status=%s media_id=%s",
                           r.status_code, media_id)
        except Exception as e:
            logger.exception("comment REST error media_id=%s", media_id)
            return False, f"comment err: {e}"
        return False, "Gagal comment"


# --------------------------------------------------------------------------
# pr.social API client
# --------------------------------------------------------------------------

class PRSocialAPI:
    def __init__(self, token: str, door: str, log_fn=log, proxy: str = ""):
        self.token = token
        self.door = door
        self.log = _wrap_log_fn(log_fn)
        self.proxy = normalize_proxy(proxy or "")
        self.s = requests.Session()
        apply_proxy(self.s, self.proxy)
        self.s.headers.update({
            "User-Agent": UA_WEB,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": PR_BASE + "/cabinet",
            "Origin": PR_BASE,
            "X-Requested-With": "XMLHttpRequest",
        })
        self.s.cookies.set("token", token, domain="pr.social")
        self.s.cookies.set("door", door, domain="pr.social")
        logger.info("PRSocialAPI init token_present=%s door_present=%s "
                    "proxy=%s", bool(token), bool(door),
                    mask_proxy(self.proxy) if self.proxy else "langsung")

    def fetch_all_tasks(self, platform: str = "instagram",
                        max_pages: int = 10) -> List[dict]:
        if not max_pages or max_pages < 1:
            max_pages = 10  # TUI default --max-pages 0 means "default"
        rows_all: List[dict] = []
        seen_ids = set()
        for page in range(1, max_pages + 1):
            # Original sends only p/net/sort, with net = platform argument
            # (confirmed from decompiled fetch_all_tasks).
            params = {"p": page, "net": platform, "sort": "reward"}
            try:
                r = http_call(logger, self.s, "GET",
                              PR_BASE + "/api/cabinet/tasks/list",
                              context="pr-tasks-list page=%d" % page,
                              params=params, timeout=30)
                if r.status_code != 200:
                    logger.warning("fetch_all_tasks berhenti page=%d "
                                   "status=%s", page, r.status_code)
                    break
                data = r.json()
            except Exception:
                logger.exception("fetch_all_tasks error page=%d", page)
                break
            # Original shape (decompiled): data["list"]["rows"], with
            # data["list"]["pages"] for pagination. Fallbacks keep other
            # plausible shapes working instead of silently yielding 0.
            pages = None
            if isinstance(data, list):
                rows = data
            elif isinstance(data, dict):
                inner = data.get("list")
                if isinstance(inner, dict):
                    rows = inner.get("rows") or []
                    pages = inner.get("pages")
                elif isinstance(inner, list):
                    rows = inner
                else:
                    rows = (data.get("rows") or data.get("tasks")
                            or data.get("items") or data.get("data") or [])
                    if isinstance(rows, dict):
                        pages = rows.get("pages")
                        rows = rows.get("rows") or []
                if pages is None:
                    pages = data.get("pages")
            else:
                rows = []
            if not isinstance(rows, list):
                rows = []
            logger.debug(
                "fetch_all_tasks page=%d keys=%s rows=%d pages=%s",
                page, sorted(data) if isinstance(data, dict) else type(data).__name__,
                len(rows), pages)
            if not rows:
                break
            new = [row for row in rows
                   if isinstance(row, dict) and row.get("id") not in seen_ids]
            for row in new:
                seen_ids.add(row.get("id"))
            rows_all.extend(new)
            if pages:
                try:
                    if page >= int(pages):
                        break
                except (TypeError, ValueError):
                    logger.debug("fetch_all_tasks: pages tidak numerik %r",
                                 pages, exc_info=True)
            time.sleep(random.uniform(0.3, 0.8))  # range uncertain
        # Highest reward first (lambda r: r.get(...) in original).
        def _reward(row):
            try:
                return float(row.get("reward") or 0)
            except (TypeError, ValueError):
                return 0.0
        rows_all.sort(key=_reward, reverse=True)
        logger.info("fetch_all_tasks selesai platform=%s total=%d",
                    platform, len(rows_all))
        return rows_all

    def wallet(self) -> Any:
        r = http_call(logger, self.s, "GET",
                      PR_BASE + "/api/cabinet/wallet/list",
                      context="pr-wallet", timeout=30)
        if r.status_code != 200:
            logger.warning("wallet gagal status=%s", r.status_code)
            return None
        try:
            return r.json()
        except Exception:
            logger.exception("wallet: respons bukan JSON valid")
            return None

    def task_start(self, tid: Any) -> requests.Response:
        logger.info("task_start tid=%s", tid)
        return http_call(logger, self.s, "POST",
                         f"{PR_BASE}/api/tasks/{tid}/start",
                         context="pr-task-start tid=%s" % tid, timeout=30)

    def task_check(self, tid: Any) -> requests.Response:
        logger.debug("task_check tid=%s", tid)
        return http_call(logger, self.s, "POST",
                         f"{PR_BASE}/api/tasks/{tid}/api-check",
                         context="pr-task-check tid=%s" % tid, timeout=30)

    def task_cancel(self, tid: Any) -> requests.Response:
        logger.info("task_cancel tid=%s", tid)
        return http_call(logger, self.s, "POST",
                         f"{PR_BASE}/api/tasks/{tid}/cancel",
                         context="pr-task-cancel tid=%s" % tid, timeout=30)


# --------------------------------------------------------------------------
# Task payload extraction
# --------------------------------------------------------------------------

def extract_ig_target(row: Any) -> Tuple[str, str, str]:
    """Return (action, username, url) for a task row.

    RECONSTRUCTION-UNCERTAIN: exact return shape/order. Evidence: nested
    walk() over dict/list, keys target_username/username/target/login/
    handle/screen_name, type/action/task_type/kind, instagram.com/<user>
    regex excluding p/reel/reels/tv/explore/stories, media-path regex,
    'follow' default action.
    """
    found_users: List[str] = []
    found_urls: List[str] = []
    found_acts: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if isinstance(v, str) and v.strip():
                    vs = v.strip()
                    if kl in ("target_username", "username", "target",
                              "login", "handle", "screen_name"):
                        found_users.append(vs.lstrip("@"))
                    elif kl in ("type", "action", "task_type", "kind"):
                        found_acts.append(vs.lower())
                    elif "instagram.com/" in vs:
                        found_urls.append(vs)
                walk(v)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(row)
    act = found_acts[0] if found_acts else "follow"
    # Normalize action synonyms (inferred).
    if "like" in act:
        act = "like"
    elif "comment" in act:
        act = "comment"
    elif "follow" in act or "sub" in act:
        act = "follow"

    url = found_urls[0] if found_urls else ""
    username = found_users[0] if found_users else ""
    if url and not username:
        m = re.search(_RX_IG_USER, url)
        if m and m.group(1).lower() not in ("p", "reel", "reels", "tv",
                                            "explore", "stories"):
            username = m.group(1)
    if username and not url:
        url = f"{IG_WWW}/{username}/"
    return act, username, url


def extract_comment_text(row_obj: Any, start_data: Any = None) -> str:
    """Find the required comment text in a task row / task_start response."""
    found: List[str] = []

    def walk(node: Any) -> None:
        if found:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and v.strip() and str(k).lower() in (
                        "comment_text", "comment", "comment_body", "text"):
                    found.append(v.strip())
                    return
                walk(v)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(start_data)
    if not found:
        walk(row_obj)
    return found[0] if found else ""


def pre_action_delay(cfg: Config, act: str = "follow") -> None:
    """Jeda sebelum aksi. task_delay>0: sekitar nilai itu (±15%).
    task_delay=0: jeda bawaan acak lo-hi detik per jenis task."""
    if cfg.task_delay and cfg.task_delay > 0:
        delay = random.uniform(cfg.task_delay * 0.85, cfg.task_delay * 1.15)
        logger.info("pre_action_delay act=%s delay=%.1fs (konfigurasi)",
                    act, delay)
        time.sleep(delay)
        return
    # Rentang sesuai teks pengaturan sesi original: follow 55-85d,
    # like 25-42d, comment 45-70d. (Live 2026-12-26: rentang rekonstruksi
    # 8-20d terlalu cepat, IG feedback setelah 11 follow.)
    lo, hi = {"follow": (55.0, 85.0), "like": (25.0, 42.0),
              "comment": (45.0, 70.0)}.get(act, (25.0, 42.0))
    delay = random.uniform(lo, hi)
    logger.info("pre_action_delay act=%s delay=%.1fs (bawaan %.0f-%.0fs)",
                act, delay, lo, hi)
    time.sleep(delay)


def classify_start_failure(status_code: int, text: str) -> Tuple[str, str]:
    """Klasifikasikan gagal task_start. Return (jenis, alasan_ringkas).
    jenis: places | already | limit | restricted | auth | fail"""
    raw = (text or "").strip()
    reason = ""
    try:
        data = json.loads(raw)
    except Exception:
        data = None

    def find(node: Any) -> str:
        if isinstance(node, dict):
            for k in ("message", "error", "detail", "reason"):
                v = node.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
            for v in node.values():
                got = find(v)
                if got:
                    return got
        elif isinstance(node, (list, tuple)):
            for item in node:
                got = find(item)
                if got:
                    return got
        return ""

    if data is not None:
        reason = find(data)
    if not reason:
        reason = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)).strip()
    low = (reason or raw).lower()
    # Live evidence 2026-12-26: HTTP 429 "Please wait 4s before taking a
    # new task." is a short cooldown, not a hard limit — caller should
    # wait and retry the same task instead of stopping the session.
    if "please wait" in low or "wait" in low and "before" in low:
        return "wait", reason or "please wait"
    # Live 2026-12-27: HTTP 403 "Your follows are being checked. Please
    # try again in a few minutes." = server sedang memverifikasi follow,
    # bukan auth gagal — tunggu lalu coba lagi, jangan berhenti.
    if "being checked" in low or "try again in a few minutes" in low:
        return "wait", reason or "being checked"
    # Task hilang/nonaktif di daftar = skip saja seperti places penuh.
    if status_code == 404 or "not found" in low or "inactive" in low:
        return "places", reason or "task tidak ditemukan"
    if status_code == 429:
        return "limit", reason or "rate limit (HTTP 429)"
    # RECONSTRUCTION-UNCERTAIN: keyword->kind grouping. All phrases below
    # are recovered strings; their assignment to kinds is inferred.
    if any(k in low for k in ("places are taken", "places taken",
                              "no places", "all places", "fully booked",
                              "tempat penuh")):
        return "places", reason or "tanpa keterangan"
    if any(k in low for k in ("already", "sudah dikerjakan")):
        return "already", reason or "tanpa keterangan"
    if any(k in low for k in ("limit reached", "limit pr.social",
                              "rate limit", "too many", "please wait",
                              "slow down")):
        return "limit", reason or "tanpa keterangan"
    if any(k in low for k in ("akun dibatasi", "not allowed", "banned",
                              "blocked", "suspended", "restriction",
                              "restricted")):
        return "restricted", reason or "tanpa keterangan"
    if status_code in (401, 403) or any(
            k in low for k in ("unauthorized", "invalid token",
                               "login required", "session expired",
                               "sesi tidak valid")):
        return "auth", reason or "tanpa keterangan"
    return "fail", reason or "tanpa keterangan"


# --------------------------------------------------------------------------
# Executor loop
# --------------------------------------------------------------------------

def run_executor(cfg: Config, log_q: "queue.Queue[str]", stats: dict,
                 stop_evt: threading.Event) -> None:
    """Main worker: fetch tasks, act on IG, report back to pr.social.

    Runs in a thread (main() spawns it); log lines go to log_q, counters
    are mutated in the shared ``stats`` dict, stop_evt requests shutdown.
    RECONSTRUCTION-UNCERTAIN: exact stats keys and some branch details;
    log strings, branch kinds and overall order follow the pseudocode
    string sequence.
    """
    def _log(msg: str) -> None:
        text = redact_text(msg)
        level = (logging.WARNING
                 if text.startswith(("[fail]", "[feedback]"))
                 else logging.INFO)
        logger.log(level, "executor %s", text)
        log_q.put(text)

    logger.info(
        "run_executor mulai dry_run=%s daily_target=%s task_delay=%s "
        "rest_every=%s rest_minutes=%s max_pages=%s accounts=%d proxy=%s "
        "pr_cookie_fields=%s",
        cfg.dry_run, cfg.daily_target, cfg.task_delay, cfg.rest_every,
        cfg.rest_minutes, cfg.max_pages, len(cfg.accounts),
        mask_proxy(cfg.proxy) if cfg.proxy else "langsung",
        ",".join(cookie_field_names(
            {"token": cfg.token, "door": cfg.door})) or "-")

    api = PRSocialAPI(cfg.token, cfg.door, _log, cfg.proxy)
    _log(f"[info] proxy: {mask_proxy(cfg.proxy) if cfg.proxy else 'tanpa proxy (langsung)'}")

    clients: List[Tuple[IGAccount, IGClient]] = []
    for acc in cfg.accounts:
        client = IGClient(acc, _log, cfg.proxy)
        if client.verify_session():
            _log(f"[info] [{acc.label}] IG siap (verify=True)")
            clients.append((acc, client))
        else:
            _log(f"[info] [{acc.label}] IG di-skip (verify=False)")
    if not clients:
        _log("[done] nggak ada akun IG valid — berhenti")
        return

    processed: set = set()
    consecutive_skips = 0
    done_count = 0
    rest_until = 0.0
    idle_until = 0.0
    client_idx = 0
    # Jeda permanen setelah tiap task selesai sebelum mulai task
    # berikutnya (server pr.social punya cooldown antar-task; live
    # 2026-12-26 balas 429 "Please wait 4s"). 5 detik biar aman,
    # berlaku apa pun jeda antar tugas yang dipilih user.
    POST_TASK_DELAY = 5.0
    next_start_not_before = 0.0
    consecutive_feedback = 0

    while not stop_evt.is_set():
        if cfg.daily_target and done_count >= cfg.daily_target:
            _log(f"[done] target harian {cfg.daily_target} tercapai — berhenti")
            break
        now = time.time()
        if now < rest_until:
            time.sleep(min(5.0, rest_until - now))
            continue
        if now < idle_until:
            time.sleep(min(5.0, idle_until - now))
            continue

        tasks = api.fetch_all_tasks("instagram", cfg.max_pages)
        fresh = [t for t in tasks if t.get("id") not in processed]
        _log(f"[fetch] {len(tasks)} task · {len(fresh)} baru")
        if not fresh:
            _log("[idle] stok kosong — tunggu 60s")
            idle_until = time.time() + 60
            continue

        for row in fresh:
            if stop_evt.is_set():
                break
            if cfg.daily_target and done_count >= cfg.daily_target:
                break
            tid = row.get("id")
            act, username, url = extract_ig_target(row)
            reward = row.get("reward")

            if cfg.dry_run:
                _log(f"[dry] #{tid} act={act} user={username} "
                     f"reward={reward} url={url}")
                processed.add(tid)
                continue

            # --- jeda permanen antar-task -------------------------------
            _remaining = next_start_not_before - time.time()
            if _remaining > 0:
                _log(f"[cooldown] jeda antar-task {_remaining:.0f}s")
                logger.info("jeda antar-task %.1fs sebelum tid=%s",
                            _remaining, tid)
                if stop_evt.wait(_remaining):
                    break

            # Istirahat berkala benar-benar ditunggu sebelum task
            # berikutnya (sebelumnya rest_until hanya dicek di loop
            # luar sehingga istirahat terlewat).
            if rest_until and time.time() < rest_until:
                wait_s = rest_until - time.time()
                _log(f"[cooldown] {wait_s:.0f}s istirahat berkala "
                     f"{cfg.rest_minutes:.0f} menit")
                logger.info("istirahat berkala %.0fs", wait_s)
                if stop_evt.wait(wait_s):
                    break
                rest_until = 0.0

            # --- claim the task -------------------------------------------
            # "Please wait Ns" (HTTP 429) = cooldown antar-task: tunggu
            # sesuai perintah server lalu coba task yang sama lagi,
            # jangan berhenti. Maksimal 10x tunggu per task.
            r = None
            for _wait_try in range(11):
                try:
                    r = api.task_start(tid)
                except Exception as e:
                    logger.exception("task_start exception tid=%s", tid)
                    _log(f"[fail] #{tid} HTTP ?: {e}")
                    stats["start_failed"] = stats.get("start_failed", 0) + 1
                    processed.add(tid)
                    r = None
                    break
                if r.status_code == 200:
                    break
                _kind, _reason = classify_start_failure(r.status_code,
                                                         r.text)
                if _kind != "wait" or _wait_try >= 10:
                    break
                m = re.search(r"wait\s+(\d+(?:\.\d+)?)\s*s", _reason,
                              re.IGNORECASE)
                wait_s = float(m.group(1)) if m else (
                    180.0 if "minute" in _reason.lower() else 10.0)
                wait_s = min(max(wait_s, 1.0), 300.0) + 1.0
                _log(f"[cooldown] {wait_s:.0f}s server #{tid}: {_reason} "
                     f"— lalu coba lagi")
                logger.info("task_start cooldown tid=%s wait=%.0fs "
                            "percobaan=%d", tid, wait_s, _wait_try + 1)
                if stop_evt.wait(wait_s):
                    break
            if r is None:
                continue
            if r.status_code != 200:
                kind, reason = classify_start_failure(r.status_code, r.text)
                logger.warning(
                    "task_start ditolak tid=%s status=%s klasifikasi=%s "
                    "alasan=%s", tid, r.status_code, kind, reason)
                if kind == "places":
                    stats["skipped"] = stats.get("skipped", 0) + 1
                    consecutive_skips += 1
                    _log(f"[skip] #{tid} {reason} (HTTP {r.status_code})")
                    processed.add(tid)
                    if consecutive_skips >= 8:
                        _log("[fetch] 8 skip beruntun — ambil daftar segar")
                        consecutive_skips = 0
                        break
                    continue
                if kind in ("already", "limit", "restricted"):
                    _log(f"[done] {reason} (HTTP {r.status_code}) — berhenti")
                    processed.add(tid)
                    stop_evt.set()
                    break
                if kind == "auth":
                    _log(f"[done] {reason} (HTTP {r.status_code}) — berhenti")
                    stop_evt.set()
                    break
                stats["start_failed"] = stats.get("start_failed", 0) + 1
                _log(f"[fail] #{tid} HTTP {r.status_code}: {reason}")
                processed.add(tid)
                continue
            consecutive_skips = 0
            try:
                start_data = r.json()
            except Exception:
                logger.exception("task_start tid=%s respons bukan JSON",
                                 tid)
                start_data = None
            # Re-extract from the start response if the row was sparse.
            if not username and not url:
                act, username, url = extract_ig_target(start_data or row)

            _log(f"[task] #{tid} {act} @{username} reward={reward} url={url}")

            # --- perform the IG action (rotate accounts) ------------------
            acc, client = clients[client_idx % len(clients)]
            client_idx += 1
            pre_action_delay(cfg, act)
            ok, msg = False, ""
            try:
                if act == "follow":
                    ok, msg = client.follow(username)
                elif act == "like":
                    ok, msg = client.like(url)
                elif act == "comment":
                    ctext = extract_comment_text(row, start_data)
                    if not ctext:
                        stats["resolve_failed"] = \
                            stats.get("resolve_failed", 0) + 1
                        ok, msg = False, "comment_text kosong"
                    else:
                        ok, msg = client.comment(url, ctext)
                else:
                    ok, msg = False, f"act tidak dikenal: {act}"
            except Exception as e:
                logger.exception("aksi IG exception tid=%s act=%s "
                                 "label=%s", tid, act, acc.label)
                ok, msg = False, f"error: {e}"

            if msg == "FeedbackRequired":
                _log(f"[feedback] #{tid} [{acc.label}] {act} feedback — cancel")
                stats["shield_feedback"] = stats.get("shield_feedback", 0) + 1
                try:
                    api.task_cancel(tid)
                except Exception:
                    logger.exception("task_cancel gagal tid=%s", tid)
                processed.add(tid)
                # Feedback IG sekali: akun itu langsung dipensiunkan
                # dari rotasi. Kalau tidak ada akun lain, sesi berhenti
                # (permintaan user 2026-12-26).
                consecutive_feedback += 1
                clients[:] = [(a, c) for a, c in clients
                              if a.label != acc.label]
                if not clients:
                    _log("[done] feedback IG — akun dibatasi dan tidak "
                         "ada akun rotasi lain, sesi berhenti demi "
                         "keamanan akun")
                    logger.warning("feedback IG, tidak ada akun lain, "
                                   "executor berhenti")
                    stop_evt.set()
                    break
                _log(f"[info] [{acc.label}] feedback — akun dipensiunkan, "
                     f"lanjut rotasi {len(clients)} akun lain")
                logger.warning("feedback IG label=%s dipensiunkan, sisa "
                               "akun=%d", acc.label, len(clients))
                continue
            if not ok:
                _log(f"[fail] #{tid} [{acc.label}] {act} {msg}")
                stats["failed"] = stats.get("failed", 0) + 1
                try:
                    api.task_cancel(tid)
                except Exception:
                    logger.exception("task_cancel gagal tid=%s", tid)
                processed.add(tid)
                continue
            consecutive_feedback = 0
            _log(f"[task] #{tid} [{acc.label}] {msg}")

            # --- poll task_check until eligible / terminal ----------------
            deadline = time.time() + cfg.poll_timeout
            final = ""
            while time.time() < deadline and not stop_evt.is_set():
                time.sleep(cfg.poll_interval)
                try:
                    rc = api.task_check(tid)
                    data = rc.json() if rc.status_code == 200 else {}
                except Exception:
                    logger.exception("task_check exception tid=%s", tid)
                    data = {}
                if not isinstance(data, dict):
                    data = {}
                eligible = data.get("eligible")
                status = str(data.get("status") or data.get("state")
                             or "?").lower()
                _log(f"[check] eligible={eligible} status={status}")
                if eligible or status in ("success", "completed", "done",
                                          "approved", "verified"):
                    final = "ok"
                    break
                if status in ("failed", "rejected", "cancelled",
                              "unverified"):
                    final = "fail"
                    break
            if final == "ok":
                stats["completed"] = stats.get("completed", 0) + 1
                done_count += 1
                next_start_not_before = time.time() + POST_TASK_DELAY
                _log(f"[done] #{tid} selesai ({done_count} task)")
                if cfg.rest_every and done_count % cfg.rest_every == 0:
                    _log(f"[rest] istirahat {cfg.rest_minutes}m setelah "
                         f"{done_count} task")
                    rest_until = time.time() + cfg.rest_minutes * 60
            else:
                stats["failed"] = stats.get("failed", 0) + 1
                _log(f"[fail] #{tid} check tidak eligible — "
                     f"task sudah dicoba — tunggu 60s")
                idle_until = time.time() + 60
            processed.add(tid)

    logger.info("run_executor berhenti stop=%s done=%d stats=%s",
                stop_evt.is_set(), done_count, json.dumps(stats))
    _log(f"[done] selesai. stats={json.dumps(stats)}")


# --------------------------------------------------------------------------
# Cookie / account loading
# --------------------------------------------------------------------------

def _cookies_from_json(data: Any) -> Dict[str, str]:
    """Accept {name: value}, {'cookies': {...}}, or Cookie-Editor list
    [{'name': ..., 'value': ...}, ...]. (Shapes inferred from the
    name/value/items string refs in load_pr_cookie/load_ig_account_file.)
    """
    out: Dict[str, str] = {}
    if isinstance(data, dict):
        inner = data.get("cookies") if isinstance(data.get("cookies"),
                                                  (dict, list)) else data
        if isinstance(inner, dict):
            for k, v in inner.items():
                if isinstance(v, (str, int, float)):
                    out[str(k)] = str(v)
            return out
        data = inner
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"])] = str(item.get("value", ""))
    return out


def load_pr_cookie(path: str) -> Tuple[str, str]:
    """Return (token, door) from a pr.social cookie JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    cookies = _cookies_from_json(data)
    logger.info("load_pr_cookie path=%s fields=%s", path,
                ",".join(cookie_field_names(cookies)) or "-")
    token = cookies.get("token", "")
    door = cookies.get("door", "")
    # RECONSTRUCTION-UNCERTAIN: 'new' string suggests a fallback key such
    # as 'new_token'/'door_new' is also tried.
    if not token:
        token = cookies.get("new_token", "")
    return token, door


def load_ig_account_file(path: str) -> Dict[str, str]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return _cookies_from_json(data)


def load_accounts(ig_dir: str) -> List[IGAccount]:
    """Load IG accounts from a directory of cookie JSON files.

    '<label>.json' = android cookies, '<label>.web.json' = web cookies
    for the same account; an account needs a sessionid somewhere.
    RECONSTRUCTION-UNCERTAIN: exact pairing/skip rules.
    """
    accounts: Dict[str, IGAccount] = {}
    if not os.path.isdir(ig_dir):
        logger.warning("load_accounts: folder IG tidak ada dir=%s", ig_dir)
        return []
    for path in sorted(glob.glob(os.path.join(ig_dir, "*.json"))):
        base = os.path.basename(path)
        is_web = base.endswith(".web.json")
        label = base[:-len(".web.json")] if is_web else base[:-len(".json")]
        try:
            cookies = load_ig_account_file(path)
        except Exception:
            logger.exception("load_accounts: gagal baca file=%s", path)
            continue
        logger.debug("load_accounts file=%s label=%s web=%s fields=%s",
                     base, label, is_web,
                     ",".join(cookie_field_names(cookies)) or "-")
        acc = accounts.setdefault(label, IGAccount(label=label))
        if is_web:
            acc.web_cookies = cookies
        else:
            acc.cookies = cookies
    out = []
    for acc in accounts.values():
        merged = {**acc.cookies, **acc.web_cookies}
        if not merged.get("sessionid"):
            logger.warning("load_accounts: akun di-skip tanpa sessionid "
                           "label=%s fields=%s", acc.label,
                           ",".join(cookie_field_names(merged)) or "-")
            continue
        acc.ds_user_id = merged.get("ds_user_id", "")
        logger.info("load_accounts: akun siap label=%s ds_user_id=%s "
                    "fields=%s", acc.label, acc.ds_user_id or "-",
                    ",".join(cookie_field_names(merged)) or "-")
        out.append(acc)
    return out


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _main_inner() -> None:
    ap = argparse.ArgumentParser(
        description="PR.SOCIAL executor reverse-engineered with REA · by babu")
    ap.add_argument("--cookie", default="cookies.json")
    ap.add_argument("--ig-dir", default="ig_cookies")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--daily-target", type=int, default=0,
                    help="target task per sesi/hari (0 = tanpa batas)")
    ap.add_argument("--task-delay", type=float, default=0,
                    help="jeda antar tugas dalam detik, ±15%% "
                         "(0 = jeda bawaan acak per jenis task)")
    # RECONSTRUCTION-UNCERTAIN: defaults for the next four flags.
    ap.add_argument("--rest-every", type=int, default=50)
    ap.add_argument("--rest-minutes", type=int, default=30)
    ap.add_argument("--max-pages", type=int, default=10)
    ap.add_argument("--follow", default="",
                    help="follow satu username lalu keluar")
    ap.add_argument("--proxy", default=default_proxy_from_env(),
                    help="http://user:pass@host:port atau socks5://host:port")
    add_logging_args(ap)
    args = ap.parse_args()
    log_path = setup_from_args(args, console=False)
    logger.info("startup mode=cli cookie_file=%s ig_dir=%s dry_run=%s "
                "probe=%s daily_target=%s task_delay=%s max_pages=%s "
                "log_file=%s", args.cookie, args.ig_dir, args.dry_run,
                args.probe, args.daily_target, args.task_delay,
                args.max_pages, log_path)

    try:
        proxy = normalize_proxy(args.proxy or "")
    except ValueError as e:
        logger.exception("proxy tidak valid")
        print(f"✗ proxy tidak valid: {e}")
        sys.exit(1)

    print("PR.SOCIAL v16.1.4 — executor penuh (IGClient v15) "
          "· reverse-engineered with REA · by babu")
    print(f"proxy: {mask_proxy(proxy) if proxy else 'tanpa proxy (langsung)'}")
    print("mode CLI · untuk dashboard jalankan pr_social_tui.py")

    try:
        token, door = load_pr_cookie(args.cookie)
    except Exception as e:
        logger.exception("gagal baca cookie PR path=%s", args.cookie)
        print(f"✗ gagal baca cookie PR.SOCIAL ({args.cookie}): {e}")
        sys.exit(1)
    if not token:
        print("✗ token PR.SOCIAL kosong di file cookie")
        sys.exit(1)
    accounts = load_accounts(args.ig_dir)
    if not accounts:
        print("✗ tidak ada akun IG")
        sys.exit(1)

    if args.follow:
        client = IGClient(accounts[0], log, proxy)
        ok, msg = client.follow(args.follow)
        print(("✓ " if ok else "✗ ") + msg)
        return

    if args.probe:
        rem = jwt_remaining(token)
        print(f"JWT sisa: {rem / 3600:.1f} jam")
        api = PRSocialAPI(token, door, log, proxy)
        tasks = api.fetch_all_tasks("instagram", args.max_pages)
        top = tasks[0].get("reward", "-") if tasks else "-"
        print(f"tasks sample: {len(tasks)} top={top}")
        for acc in accounts:
            client = IGClient(acc, log, proxy)
            verified = client.verify_session()
            print(f"[{acc.label}] ds_user_id={acc.ds_user_id} "
                  f"verify={verified} app_id={client.ig_app_id} "
                  f"asbd={client.asbd_id}")
        return

    cfg = Config(token=token, door=door, accounts=accounts,
                 ig_dir=args.ig_dir, dry_run=args.dry_run,
                 daily_target=args.daily_target,
                 task_delay=args.task_delay, rest_every=args.rest_every,
                 rest_minutes=args.rest_minutes, max_pages=args.max_pages,
                 proxy=proxy)
    log_q: "queue.Queue[str]" = queue.Queue()
    stats: dict = {}
    stop_evt = threading.Event()
    worker = threading.Thread(target=run_executor,
                              args=(cfg, log_q, stats, stop_evt),
                              daemon=True)
    worker.start()
    try:
        while worker.is_alive():
            try:
                print(log_q.get_nowait(), flush=True)
            except queue.Empty:
                time.sleep(0.2)
    except KeyboardInterrupt:
        stop_evt.set()
    while not log_q.empty():
        print(log_q.get_nowait(), flush=True)


def main() -> None:
    """Entry point: always show the full session log when stopping."""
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
