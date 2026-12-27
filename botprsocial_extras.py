"""Fitur tambahan hasil cek ulang peta fungsi original.

Implementasi sendiri: pool proxy (daftar URL teks), proxy per akun,
daftar proxy buruk dengan masa retry, persistensi config/history.
Tanpa lisensi dan tanpa konstanta terenkripsi original.
"""
import json
import os
import random
import time

CONFIG_FILE = "botprsocial_config.json"
HISTORY_FILE = "botprsocial_history.json"
DEFAULT_CONFIG = {"daily_target": 0, "task_delay": 0, "rest_every": 0,
                  "rest_minutes": 0, "proxy_urls": []}
PROXY_RETRY_AFTER = 1800  # detik sebelum proxy buruk dicoba lagi


def load_config(path=CONFIG_FILE):
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            cfg.update({k: v for k, v in data.items() if k in cfg})
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg, path=CONFIG_FILE):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    os.replace(tmp, path)


def append_history(entry, path=HISTORY_FILE, limit=200):
    hist = []
    try:
        with open(path, encoding="utf-8") as f:
            hist = json.load(f)
        if not isinstance(hist, list):
            hist = []
    except (OSError, ValueError):
        hist = []
    hist.append({"ts": int(time.time()), **entry})
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hist[-limit:], f, indent=1)


class ProxyPool:
    """Pool proxy: ambil dari daftar URL teks, petakan per akun,
    tandai yang buruk dan jangan pakai lagi sebelum masa retry lewat."""

    def __init__(self, proxies=None):
        self.pool = list(dict.fromkeys(proxies or []))
        self.bad = {}          # proxy -> waktu boleh dicoba lagi
        self.account_map = {}  # label akun -> proxy

    @classmethod
    def from_urls(cls, urls, fetch):
        proxies = []
        for url in urls:
            try:
                text = fetch(url)
            except Exception:
                continue
            for line in (text or "").splitlines():
                p = line.strip()
                if p and not p.startswith("#"):
                    proxies.append(p if "://" in p else "http://" + p)
        return cls(proxies)

    def _available(self):
        now = time.time()
        return [p for p in self.pool if self.bad.get(p, 0) <= now]

    def for_account(self, label, force_new=False):
        cur = self.account_map.get(label)
        if cur and not force_new and self.bad.get(cur, 0) <= time.time():
            return cur
        avail = [p for p in self._available() if p != cur]
        if not avail:
            return cur or ""
        chosen = random.choice(avail)
        self.account_map[label] = chosen
        return chosen

    def mark_bad(self, proxy):
        if proxy:
            self.bad[proxy] = time.time() + PROXY_RETRY_AFTER
            for label, p in list(self.account_map.items()):
                if p == proxy:
                    del self.account_map[label]
