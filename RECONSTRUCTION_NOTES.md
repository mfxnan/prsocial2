# Rekonstruksi botprsocial (arsitektural)

Tujuan user: rekonstruksi logika, bukan membongkar lisensi.
Berdasarkan FUNCTION_MAP.md (114 fungsi, .pyx ~2.534 baris).

Yang direkonstruksi:
- Kelas IG: verify_session, follow, like, comment, run_task,
  _resolve_gql_doc_id, _extract_page_tokens, _mobile_html_headers,
  _mobile_api_headers, _is_rate_limited, _fetch_media_context,
  _extract_ig_target, _safe_json, _write_debug.
- Executor: fetch task, rotasi akun, proxy per akun, dashboard rich,
  feedback berhenti per akun, cooldown antar-task.
- Konsol: banner + prompt perintah sederhana.

Yang SENGAJA tidak direkonstruksi:
- Sistem lisensi (Ed25519/HMAC/Firebase/paket) dan string terenkripsi
  original. Versi ini implementasi sendiri tanpa lisensi.
- Nilai konstanta persis original yang terkunci di string terenkripsi
  (URL endpoint memakai pola publik pr.social/instagram yang sudah
  terverifikasi dari rekonstruksi prsocial sebelumnya).

Status: kerangka arsitektural yang bisa dikembangkan, bukan salinan 1:1.

## Cek ulang 2026-12-27 (perbandingan identifier original vs rekonstruksi)

538 identifier global original dibandingkan. Yang memang belum ada di
rekonstruksi (di luar lisensi dan nama obfuskasi):
- Pool proxy dari GitHub + proxy per akun + daftar proxy buruk + retry
  (GITHUB_PROXY_URLS, PROXY_POOL, ACCOUNT_PROXY_MAP, BAD_PROXIES).
- Konsol prompt_toolkit (PromptSession, WordCompleter, history file).
- Persistensi config/history (CONFIG_FILE, DEFAULT_CONFIG, HISTORY_FILE).
- UA dari J4useragent + profil sec-ch (GenerateUseragent, SEC_CH_PROFILES).
- PR_CSRF_MAP, SESSION_PENDING_MAP, saved_wallets/wallet_addr,
  rotate_all, account fingerprint map.
