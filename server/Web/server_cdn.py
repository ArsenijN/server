#!/usr/bin/env python3
# =============================================================================
# MODULE INDEX
# Functions and classes are split across core/ modules.
# When asking for help, attach server_cdn.py + the relevant module(s) below.
#
# core/db.py
#   _db_connect()                  — SQLite context manager (WAL, 15s timeout)
#   init_db()                      — create/migrate all tables on startup
#   _get_chunk_lock(token)         — per-upload serialisation lock
#   _release_chunk_lock(token)     — release after assembly or purge
#   _assembly_progress_{set,get,clear}(token, ...) — in-process progress tracker
#   checksum_{get,put,is_fresh,rename,copy}(...)    — stored CRC-32 / SHA-256
#   catbox_{record_upload,owner,forget,user_bytes,user_count,expired_anonymous}(...)
#   integrity_{open,record}(...)   — corruption found by the integrity scrub
#
# core/rate_limit.py
#   _rate_limit(ip, bucket, max_hits) → bool  — sliding-window throttle
#
# core/notifications.py
#   _fire_upload_notification(user_id, path, message)  — webhook/email on upload
#
# core/auth.py
#   hash_password(password) → (hash, '')
#   send_verification_email(email, token, username, lang)
#   _mint_download_token(relative_path, user_id) → raw_token
#   _validate_download_token(relative_path, raw_token) → dict | None
#   _update_token_progress(token_id, bytes_confirmed)
#   _purge_expired_download_tokens()
#
# core/upload.py
#   _upload_init(...)  → session dict
#   _upload_get(token) → session dict | None
#   _upload_receive_chunk(token, index, data, expected_size) → session dict
#   _upload_assemble(token) → (dest_path, sha256_hex)
#   _upload_session_status(session) → dict
#   _purge_abandoned_upload_sessions()
#
# core/shares.py
#   _create_share(...) → token
#   _get_shares_for_user(user_id)
#   _get_share(token) → dict | None        — respects expiry
#   _get_share_raw(token) → dict | None    — ignores expiry
#   _update_share(token, owner_id, fields)
#   _delete_share(token, owner_id)
#   _log_share_access(token, user_id, action)
#   _get_share_stats(token, owner_id)
#
# core/trash.py
#   _move_to_trash(user_id, fs_path, original_path) → metadata dict
#   _trash_list(user_id)
#   _trash_restore(user_id, item_id) → original_path
#   _trash_delete_permanent(user_id, item_id)
#   _trash_purge_expired() → purge_count
#   _trash_size_used(user_id) → bytes
#
# core/quota.py
#   _compute_dynamic_quota() → bytes
#   _quota_updater_thread(interval_seconds)  — background daemon
#
# core/net_monitor.py
#   _net_monitor_worker()     — background daemon
#   _net_monitor_state        — shared dict {ok, latency_ms, outage_id, outage_since}
#   _net_state_lock           — lock for reading _net_monitor_state
#   _get_net_outages(days)
#   _get_net_history_by_day(days)
#
# core/status.py
#   _build_status_page() → HTML string
#   _record_status_snapshot(http_up, https_up, db_ok, mem_pct, disk_pct, ...)
#   _get_recent_incidents(limit)
#   _get_message_board(limit)
#   _get_status_history(days)
#
# core/snippets.py
#   _render_snippet(filename, lang, **kwargs) → str — {PLACEHOLDER} substitution,
#                                    {t:key} / {tjs:key} translations, {lang}
#   pick_lang(handler) → 'en'|'uk'… — ?lang=, fd_lang cookie, Accept-Language
#   tr(lang, key, **vars) → str     — one string from the app's locale files
#
# core/archive_tree.py
#   archive_tree_get(abs_path) → (status, body)  — cached listing; 202 while a
#                                    .tar(.gz) is read by the background worker
#   archive_tree_prewarm(abs_path)  — queue a listing right after an upload
#
# core/mailer.py
#   send_message(msg, to_addrs) / send_plain(to, subject, body) / smtp_configured()
#
# core/reports.py
#   create_report(...) / list_reports(status) / apply_action(id, action, note)
#
# core/accounts.py
#   delete_account / restore_account / purge_deleted_accounts / export_data …
#
# core/meta.py
#   SERVER_VERSION      — string read from VERSION file
#   _SERVER_START_TIME  — float unix timestamp of process start
# =============================================================================
import os
import math
import sys
import json
import ssl
from concurrent.futures import ThreadPoolExecutor as _ThreadPoolExecutor
import threading
import time
import logging
import re
import shutil
import secrets
import hashlib
import bcrypt
import sqlite3
from werkzeug.formparser import parse_form_data # For parsing multipart/form-data (cgi deprecated in Python 3.13+)
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer, HTTPServer
from urllib.parse import unquote, quote, urlparse, parse_qs
import gzip as _gzip_mod
from email.utils import formatdate as _formatdate
import datetime as _dt
import zlib     as _zl
import tarfile as _tf
import io as _io
import hashlib as _hl
import re as _re
import zipfile as _zf
import html as _html_mod
import struct  as _st
import time as _time
import urllib.parse as _up
from shared import PrefetchReader, CustomLogger, current_blacklist, blacklist_lock, load_blacklist_safely, update_blacklist, stop_update_event
from config import SERVE_DIRECTORY, DB_FILE, CERT_FILE, KEY_FILE, LOG_FILE_CDN, CDN_UPLOAD_DIR, BLACKLIST_FILE, PUBLIC_DOMAIN as _CONFIG_PUBLIC_DOMAIN
from config import SERVE_ROOT, HTTP_PORT, HTTPS_PORT, CATBOX_UPLOAD_DIR, HOST, SECRETS_DIR
from config import CATBOX_API_ENABLED
from config import HSTS_HEADER_VALUE as _HSTS_HEADER_VALUE
from config import PUBLIC_BASE_URL
from config import CONTACT_EMAIL, LOG_RETENTION_DAYS, DELETED_ACCOUNT_PURGE_DAYS
from core import accounts
from core.reports import (create_report, list_reports, count_open as _reports_count_open,
                          apply_action as _report_apply_action, prune_closed_reports,
                          REPORT_REASONS)

# Plain-HTTP loopback port used by server_https proxy to avoid double-TLS.
# Bound to 127.0.0.1 only — never reachable from outside the machine.
CDN_INTERNAL_PORT = int(os.getenv('CDN_INTERNAL_PORT', '64799'))
import socket as _socket
import mimetypes

# Importing core modules
from core.db import catbox_record_upload, catbox_owner, catbox_forget, integrity_open, integrity_record, \
                    catbox_user_bytes, catbox_user_count, catbox_expired_anonymous
from core.mailer import send_plain as _send_plain
from core.db import _db_connect, init_db, _get_chunk_lock, _release_chunk_lock, \
                    _assembly_progress_set, _assembly_progress_get, _assembly_progress_clear, \
                    checksum_get, checksum_put, checksum_is_fresh, checksum_rename, checksum_copy, \
                    copy_job_create, copy_job_get, copy_job_update_status, copy_jobs_reset_stale, \
                    checksum_job_create, checksum_job_get_latest, checksum_job_update_status, \
                    checksum_jobs_reset_stale, checksum_jobs_get_pending
from core.rate_limit import _rate_limit
from core.notifications import _fire_upload_notification, _is_safe_webhook_url, _EMAIL_RE
from core.upload import replace_temp_path, upload_hash_state
from core.upload import MAX_JSON_BODY, UPLOAD_CHUNK_SIZE, UPLOAD_SESSION_TTL, _upload_init, _upload_get, _upload_receive_chunk, \
    _upload_session_status, _upload_assemble, MAX_SHARE_UPLOAD_BYTES, MAX_UPLOAD_BYTES, _purge_abandoned_upload_sessions, UPLOAD_TMP_DIR, \
    _cancel_upload_session, compute_and_store_crc32, HashCancelled, dispatch_checksum_job
from core.shares import _get_share, _get_shares_for_user, _create_share, _update_share, _delete_share, _get_share_stats, _get_share_raw, \
    _is_share_expired, _log_share_access, _parse_expiry
from core.trash import _trash_size_used, _trash_list, _trash_retention_days, _move_to_trash, _trash_restore, _trash_delete_permanent, RestoreConflict, \
    _trash_purge_expired, _user_trash_root, trashed_roots, is_in_trash
from core.net_monitor import _get_net_history_by_day, _net_state_lock, _net_monitor_state, _get_net_outages, _net_monitor_worker, _reconcile_open_outages
from core.status import _build_status_page, _get_status_history, _compute_uptime, _get_recent_incidents, _get_message_board, _record_status_snapshot, _dir_cache_get, _dir_cache_get_ex, _probe_tcp, _probe_tls, _fmt_bytes
from core.quota import _compute_dynamic_quota, _quota_updater_thread, _check_server_space
from core.auth import _hash_session_token, _prepare_password, hash_password, check_password, issue_session, send_verification_email, _validate_download_token, \
    _mint_download_token, _purge_expired_download_tokens, DOWNLOAD_TOKEN_TTL_SECONDS, _update_token_progress
from core.meta import _SERVER_START_TIME, SERVER_VERSION
from config import DEBUG_LOGGING
from core.snippets import _render_snippet, pick_lang, load_locale, tr as _tr
from core.archive_tree import archive_tree_get, archive_tree_prewarm
from core import google_login, recovery

# Content-types that benefit from gzip (text-based, not already compressed).
# Binary / already-compressed types are explicitly excluded so we never waste
# CPU inflating data that can't shrink further.
_GZIP_COMPRESSIBLE = frozenset({
    'application/json',
    'text/html',
    'text/plain',
    'text/css',
    'application/javascript',
    'text/javascript',
    'application/xml',
    'text/xml',
    'text/csv',
    'text/markdown',
})
# Files larger than this are not gzip-buffered in _send_response to avoid
# holding a potentially huge compressed blob in RAM.  The streaming download
# handler has its own logic.
_GZIP_MAX_INLINE   = 16 * 1024 * 1024   # 16 MB
_GZIP_MIN_SIZE     = 512                # below this the header overhead isn't worth it

# ── Background copy job cancellation ────────────────────────────────────────
# job_id -> present means "cancel requested". Checked between chunks during
# the actual file copy (see _copy_file_cancellable) rather than only between
# whole files in a folder copy — shutil.copy2 copies a file in one
# uninterruptible call, so without this, cancelling a copy job mid-transfer
# on a single huge file would never actually take effect until it finished
# on its own.
_copy_job_cancel_flags = set()
_copy_job_cancel_lock  = threading.Lock()


def _delete_account(user_id: int, **kw) -> dict:
    """Stop the user's background copies (they would write into the old
    folder), then lock the account."""
    with _db_connect() as conn:
        jobs = [r[0] for r in conn.execute(
            "SELECT id FROM copy_jobs WHERE user_id = ? AND status IN ('pending', 'running')", (user_id,))]
    with _copy_job_cancel_lock:
        _copy_job_cancel_flags.update(jobs)
    return accounts.delete_account(user_id, **kw)


def _is_trash(path: str) -> bool:
    """Is this a user's trash folder (FluxDrop/<id>/.trash) or something in it?"""
    rel = os.path.relpath(os.path.realpath(path), os.path.realpath(os.path.join(SERVE_ROOT, 'FluxDrop')))
    return rel.split(os.sep)[1:2] == ['.trash'] and not rel.startswith('..')


def _skip_trash(dirpath: str, dirs: list) -> None:
    """Keep a user's trash out of a ZIP of their whole storage (os.walk)."""
    if '.trash' in dirs and _is_trash(os.path.join(dirpath, '.trash')):
        dirs.remove('.trash')

class _CopyCancelled(Exception):
    """Raised internally when a copy job's cancel flag is set mid-transfer."""
    pass

def _copy_file_cancellable(src, dst, job_id, chunk_size=8 * 1024 * 1024):
    """Like shutil.copy2, but copies in chunks and checks the job's cancel
    flag between each one, so a cancel request takes effect within seconds
    even on a multi-GB file instead of only being checked between whole
    files (which, for a single huge file, is never)."""
    def _check_cancelled():
        with _copy_job_cancel_lock:
            if job_id in _copy_job_cancel_flags:
                raise _CopyCancelled()

    _check_cancelled()
    with open(src, 'rb') as fsrc, open(dst, 'wb') as fdst:
        while True:
            _check_cancelled()
            buf = fsrc.read(chunk_size)
            if not buf:
                break
            fdst.write(buf)
    shutil.copystat(src, dst)  # preserve mtime/permissions, matching copy2
    return dst

def _cleanup_partial_copy(dest_path):
    """Remove a partial file/folder left behind by a cancelled or failed
    copy job — a half-written multi-GB copy shouldn't just sit there as
    unusable partial data taking up quota."""
    try:
        if os.path.isdir(dest_path):
            shutil.rmtree(dest_path, ignore_errors=True)
        elif os.path.exists(dest_path):
            os.remove(dest_path)
    except Exception:
        logging.exception("Failed to clean up partial copy destination: %r", dest_path)


def _is_within(root: str, candidate: str) -> bool:
    """True iff *candidate* resolves to *root* itself or something beneath it.

    A plain ``realpath(candidate).startswith(realpath(root))`` is wrong: with
    integer user ids, root ``.../FluxDrop/2`` is a string prefix of
    ``.../FluxDrop/20``, so ``dest_rel='../20/x'`` slips through. Anchoring the
    comparison on ``root + os.sep`` (and allowing exact equality) closes that.
    """
    root_r = os.path.realpath(root)
    cand_r = os.path.realpath(candidate)
    return cand_r == root_r or cand_r.startswith(root_r + os.sep)

# ==============================================================================
# --- CONFIGURATION ---
# ==============================================================================
# --- Server Settings ---
ALLOWED_ORIGINS = {
    'arseniusgen.uk.to',
    'www.arseniusgen.uk.to',
    'arsenius-gen.uk.to',
    'arsenius_gen.uk.to',
    # New domains (2025-06)
    'arseniusgen.dev',
    'www.arseniusgen.dev',
    'fluxdrop.me',
    'www.fluxdrop.me',
    '134.249.151.95',
    # 'localhost' removed — allows any page on the visitor's machine to make
    # credentialed cross-origin requests to the server. Not needed in production.
}

# Public domain and serve root
PUBLIC_DOMAIN = os.getenv('PUBLIC_DOMAIN', _CONFIG_PUBLIC_DOMAIN)

# Log & DB paths are imported from config
LOG_FILE = LOG_FILE_CDN

# --- Email Settings (FOR GMAIL APP PASSWORD) ---
# CRITICAL: Fill these out with your Gmail App Password credentials

# When the server starts we load any environment-style key/value pairs from a
# file in the secrets directory so that credentials can live on disk but never
# be checked in.  This is what you asked for:
#
#   /home/arsen/servers/self-host/site/Web/secrets/smtp.env
#
# The file should contain lines like "SMTP_SERVER=smtp.gmail.com" etc.  You can
# put additional variables there later for other secrets, they will all be
# injected into os.environ before we read them below.

def _load_env_file(path: str) -> None:
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, val = line.split('=', 1)
                # do not overwrite existing environment vars
                os.environ.setdefault(key.strip(), val.strip())
    except FileNotFoundError:
        # it's fine if the file does not exist yet
        pass

# try common names; user can create one locally
_load_env_file(os.path.join(SECRETS_DIR, 'smtp.env'))
_load_env_file(os.path.join(SECRETS_DIR, 'credentials_local.env'))

SMTP_SERVER = os.getenv('SMTP_SERVER', '')
SMTP_PORT = int(os.getenv('SMTP_PORT', os.getenv('SMTP_PORT', '587')))
SMTP_SENDER_EMAIL = os.getenv('SMTP_SENDER_EMAIL', '')
SMTP_SENDER_PASSWORD = os.getenv('SMTP_SENDER_PASSWORD', '')

# Path to the versions file — same directory as the policies folder
_POLICY_VERSIONS_FILE = os.getenv('POLICY_VERSIONS_FILE', str(os.path.dirname(os.path.abspath(__file__)) + 'policies\\versions.json'))

# ── Resumable ZIP session registry ────────────────────────────────────────────
# Maps session_id (uuid) → {
#   'files':    [(abs_path, arcname_bytes, file_size, crc32, dos_time, dos_date,
#                 lf_offset, data_offset, data_end, dd_end), ...],
#   'cd_entries': [bytes, ...],   # pre-built central-directory entry bytes
#   'total_size': int,            # exact Content-Length
#   'filename':   str,
#   'missing':    [str, ...],
#   'expires':    float,
#   'user_id':    str,
# }
# Sessions are built once (pre-walk + CRC32 scan) and stream directly to wire
# on each GET.  Range requests seek into the virtual stream using the offset
# table — no temp files, no /tmp usage.
import uuid as _uuid_mod
_zip_sessions: dict = {}
_zip_sessions_lock  = threading.Lock()
ZIP_SESSION_TTL     = int(os.getenv('ZIP_SESSION_TTL', str(20 * 60)))   # 20 min

# ── Async ZIP job registry ────────────────────────────────────────────────────
# zip_meta kicks off a background scan and returns a job_id immediately.
# The client polls /api/v1/zip_status/<job_id> every second until status='ready'.
# Job states: 'scanning' → 'ready' | 'error'
# Once ready the job entry also carries the full session payload (same keys as
# _zip_sessions) so zip_stream can serve it directly.
_zip_jobs: dict        = {}
_zip_jobs_lock         = threading.Lock()
ZIP_JOB_TTL            = int(os.getenv('ZIP_JOB_TTL', str(30 * 60)))    # 30 min
# A scanning job stops (keeping the hashes done so far) when its client hasn't
# polled zip_status for this long; the client polls every second. Polling the
# job again, or a new zip_meta for the same folder, continues it.
ZIP_JOB_IDLE_STOP      = int(os.getenv('ZIP_JOB_IDLE_STOP', '20'))

def _zip_sessions_cleanup():
    while True:
        time.sleep(60)
        now = time.time()
        with _zip_sessions_lock:
            expired = [k for k, v in _zip_sessions.items() if v['expires'] < now]
            for k in expired:
                del _zip_sessions[k]
        with _zip_jobs_lock:
            expired_jobs = [k for k, v in _zip_jobs.items() if v.get('expires', 0) < now]
            for k in expired_jobs:
                del _zip_jobs[k]
        if expired or expired_jobs:
            logging.debug('ZIP cleanup: sessions=%d jobs=%d evicted',
                          len(expired), len(expired_jobs))

threading.Thread(target=_zip_sessions_cleanup, daemon=True, name='ZipSessionCleanup').start()


# ── Background CRC32 integrity scanner ───────────────────────────────────────
# Walks every user's FluxDrop directory and hashes any file that has no stored
# checksum or whose mtime/size has changed since the last scan.
#
# Two ways a pass may run:
#   • Maintenance window (23:00–04:00 EEST = 20:00–01:00 UTC) — always allowed,
#     throttled to BG_SCAN_RATE_BYTES (~5 MB/s by default).
#   • Idle mode (BG_SCAN_IDLE=1, default) — outside the window the scanner
#     keeps going, but only while the machine isn't busy: before every read
#     chunk it checks the 1-min load average (per CPU core, so it also counts
#     tasks stuck on disk I/O) and pauses until it drops below
#     BG_SCAN_MAX_LOAD. Outside the window, a pass is paused instead of
#     aborted, so it picks up where it left off rather than re-walking.
#
# The scanner thread also lowers its own priority, like `nice -n 19` +
# `ionice -c3`: on Linux both apply per thread, so the request-serving
# threads of this process stay at normal priority.

_BG_SCAN_READ_BUF     = int(os.getenv('BG_SCAN_READ_BUF',   str(2 * 1024 * 1024)))
_BG_SCAN_RATE_BYTES_S = int(os.getenv('BG_SCAN_RATE_BYTES',  str(5 * 1024 * 1024)))
_BG_SCAN_WINDOW_START = int(os.getenv('BG_SCAN_START_UTC',  '20'))  # 23:00 EEST
_BG_SCAN_WINDOW_END   = int(os.getenv('BG_SCAN_END_UTC',     '1'))  # 04:00 EEST
_BG_SCAN_IDLE         = os.getenv('BG_SCAN_IDLE', '1').strip().lower() not in ('0', 'false', 'no', 'off')
_BG_SCAN_MAX_LOAD     = float(os.getenv('BG_SCAN_MAX_LOAD', '0.5'))   # 1-min loadavg per CPU core
_BG_SCAN_NICE         = int(os.getenv('BG_SCAN_NICE', '19'))
_BG_SCAN_IDLE_RESCAN_S = int(os.getenv('BG_SCAN_IDLE_RESCAN_S', str(6 * 3600)))  # gap between idle passes
_BG_SCAN_BUSY_SLEEP_S = 30   # how long to wait before re-checking a busy system
# Integrity scrub (part of the same scan): re-read a file whose checksum was
# last confirmed more than INTEGRITY_SCRUB_DAYS ago (0 = off) and compare its
# SHA-256 — a mismatch with unchanged size + mtime is silent corruption.
# At most INTEGRITY_SCRUB_MAX_GB is re-read per pass, so the whole storage is
# covered over several nights at the scanner's rate limit.
_SCRUB_DAYS      = int(os.getenv('INTEGRITY_SCRUB_DAYS', '30'))
_SCRUB_MAX_BYTES = int(float(os.getenv('INTEGRITY_SCRUB_MAX_GB', '20')) * 1024 ** 3)


# Daily volume of CatBox uploads without an account, per IP (memory only).
_catbox_anon_volume: dict = {}   # ip -> (date, bytes)
_catbox_anon_lock = threading.Lock()


def _catbox_anon_used(ip: str) -> int:
    today = _dt.date.today()
    with _catbox_anon_lock:
        day, used = _catbox_anon_volume.get(ip, (today, 0))
        return used if day == today else 0


def _catbox_anon_add(ip: str, n: int) -> None:
    today = _dt.date.today()
    with _catbox_anon_lock:
        if len(_catbox_anon_volume) > 10000:   # bound memory: drop other days
            for k in [k for k, (d, _) in _catbox_anon_volume.items() if d != today]:
                del _catbox_anon_volume[k]
        day, used = _catbox_anon_volume.get(ip, (today, 0))
        _catbox_anon_volume[ip] = (today, (used if day == today else 0) + n)


def _purge_expired_catbox_anonymous() -> None:
    """Delete anonymous CatBox uploads older than CATBOX_ANON_RETENTION_DAYS."""
    from config import CATBOX_ANON_RETENTION_DAYS
    if CATBOX_ANON_RETENTION_DAYS <= 0:
        return
    try:
        root = os.path.normpath(os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR))
        for name in catbox_expired_anonymous(CATBOX_ANON_RETENTION_DAYS):
            path = os.path.normpath(os.path.join(root, name))
            if os.path.dirname(path) != root:
                continue
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            catbox_forget(name)
            logging.info('CatBox: removed expired anonymous upload %s', name)
    except Exception:
        logging.exception('CatBox retention purge failed')


def _integrity_alert(uid: int, rel_path: str, size: int, expected: str, actual: str) -> None:
    """Email the operator and the file's owner (in their language) about a
    corrupted file. Off-thread; SMTP problems only get logged."""
    from config import REPORT_NOTIFY_EMAIL
    def _go():
        try:
            if REPORT_NOTIFY_EMAIL:
                _send_plain(REPORT_NOTIFY_EMAIL, f'[FluxDrop] Corrupted file: user {uid} {rel_path}',
                    f"The integrity scrub found a file whose content changed although its size "
                    f"and modification time didn't (disk or filesystem damage).\n\n"
                    f"User:     {uid}\nPath:     {rel_path}\nSize:     {size}\n"
                    f"Expected: {expected}\nActual:   {actual}\n")
            with _db_connect() as conn:
                row = conn.execute('SELECT email, lang FROM users WHERE id = ?', (uid,)).fetchone()
            if row and row[0]:
                lang = row[1] or 'en'
                _send_plain(row[0], _tr(lang, 'email_corrupt_subject'),
                            _tr(lang, 'email_corrupt_body', path=rel_path))
        except Exception:
            logging.exception('integrity alert failed for %s %s', uid, rel_path)
    threading.Thread(target=_go, name='IntegrityAlert', daemon=True).start()


_MAINTENANCE_LOG = os.getenv(
    'MAINTENANCE_LOG',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'maintenance.log')
)

def _rotate_maintenance_log() -> None:
    """Keep maintenance.log to one day per file and LOG_RETENTION_DAYS files.

    Called before each scan run opens the log. If the current file was last
    written on an earlier day, it's renamed maintenance.log.YYYY-MM-DD (that
    day); archives older than the retention period are deleted. It lists file
    paths per user id, so it falls under the Privacy Policy's 90-day limit.
    """
    try:
        if os.path.exists(_MAINTENANCE_LOG):
            mdate = _dt.date.fromtimestamp(os.path.getmtime(_MAINTENANCE_LOG))
            if mdate < _dt.date.today():
                dest = f'{_MAINTENANCE_LOG}.{mdate.isoformat()}'
                if not os.path.exists(dest):
                    os.rename(_MAINTENANCE_LOG, dest)
        cutoff = time.time() - LOG_RETENTION_DAYS * 86400
        log_dir  = os.path.dirname(_MAINTENANCE_LOG) or '.'
        prefix   = os.path.basename(_MAINTENANCE_LOG) + '.'
        for name in os.listdir(log_dir):
            if name.startswith(prefix):
                path = os.path.join(log_dir, name)
                if os.path.getmtime(path) < cutoff:
                    os.remove(path)
    except OSError as e:
        logging.warning('maintenance.log rotation failed: %s', e)


def _mlog(fh, msg: str) -> None:
    """Write a timestamped line to the open maintenance log file handle."""
    ts = _dt.datetime.now(_dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    fh.write(f'[{ts}] {msg}\n')
    fh.flush()


def _bg_scan_lower_priority() -> str:
    """Drop the calling thread to nice BG_SCAN_NICE and the idle I/O class.

    Returns a short description for the maintenance log. Every step is best
    effort — on non-Linux hosts or when a syscall is refused the scanner just
    keeps its current priority (the load gate and rate limit still apply).
    """
    parts = []
    tid = threading.get_native_id()
    try:
        os.setpriority(os.PRIO_PROCESS, tid, _BG_SCAN_NICE)
        parts.append(f'nice={os.getpriority(os.PRIO_PROCESS, tid)}')
    except (AttributeError, OSError) as e:
        parts.append(f'nice=unchanged ({e})')
    # ioprio_set(IOPRIO_WHO_PROCESS, tid, IOPRIO_CLASS_IDLE << 13) — the same
    # thing `ionice -c3` does. No stdlib wrapper, so call it via libc.
    nr = {'x86_64': 251, 'amd64': 251, 'i386': 289, 'i686': 289,
          'aarch64': 30, 'arm64': 30, 'armv7l': 315, 'armv6l': 315}.get(
          os.uname().machine if hasattr(os, 'uname') else '')
    if nr is None:
        parts.append('ionice=unsupported')
    else:
        try:
            import ctypes as _ct
            libc = _ct.CDLL(None, use_errno=True)
            if libc.syscall(nr, 1, tid, 3 << 13) == 0:
                parts.append('ionice=idle')
            else:
                parts.append(f'ionice=unchanged (errno {_ct.get_errno()})')
        except OSError as e:
            parts.append(f'ionice=unchanged ({e})')
    return '  '.join(parts)


def _bg_crc32_scanner():

    def _in_window() -> bool:
        h = _dt.datetime.now(_dt.timezone.utc).hour
        # Window crosses midnight (20 … 23 … 0)
        if _BG_SCAN_WINDOW_START > _BG_SCAN_WINDOW_END:
            return h >= _BG_SCAN_WINDOW_START or h < _BG_SCAN_WINDOW_END
        return _BG_SCAN_WINDOW_START <= h < _BG_SCAN_WINDOW_END

    _ncpu = os.cpu_count() or 1

    def _system_idle() -> bool:
        try:
            return os.getloadavg()[0] / _ncpu < _BG_SCAN_MAX_LOAD
        except (AttributeError, OSError):
            return False   # can't measure load → never treat as idle

    def _may_run() -> bool:
        return _in_window() or (_BG_SCAN_IDLE and _system_idle())

    time.sleep(300)          # let the server finish starting up
    prio_desc = _bg_scan_lower_priority()

    # Earliest time the next idle-mode pass may start. The window ignores it
    # (one nightly pass is always wanted), but a complete idle pass shouldn't
    # immediately re-walk 150k+ files just because the machine is still idle.
    next_idle_pass_ts = 0.0
    last_window_date  = None   # UTC date of the window a pass last ran in

    while True:
        while True:
            if _in_window():
                # One pass per window: the window spans midnight, so key it on
                # the date the window started (hours before END belong to the
                # previous day's window).
                now = _dt.datetime.now(_dt.timezone.utc)
                wdate = (now - _dt.timedelta(days=1)).date() \
                    if _BG_SCAN_WINDOW_START > _BG_SCAN_WINDOW_END and now.hour < _BG_SCAN_WINDOW_END \
                    else now.date()
                if wdate != last_window_date:
                    last_window_date = wdate
                    trigger = 'window'
                    break
            if _BG_SCAN_IDLE and time.time() >= next_idle_pass_ts and _system_idle():
                trigger = 'idle'
                break
            time.sleep(60)

        run_start    = _dt.datetime.now(_dt.timezone.utc)
        run_start_ts = time.time()
        scanned = skipped = errors = 0
        bytes_read = 0
        scrub_bytes = 0; scrubbed = corrupted = 0
        done       = False
        pauses     = 0
        paused_s   = 0.0
        # Rate-limit bucket: reset after every pause so time spent waiting on
        # a busy system doesn't turn into a burst of "saved up" budget.
        rl_start_ts = run_start_ts
        rl_bytes    = 0

        # Open maintenance log (append mode — one file per day, see rotation)
        _rotate_maintenance_log()
        try:
            mlog_fh = open(_MAINTENANCE_LOG, 'a', encoding='utf-8')
        except OSError as e:
            logging.error('BG CRC32 scanner: cannot open maintenance log %r: %s',
                          _MAINTENANCE_LOG, e)
            mlog_fh = None

        def _ml(msg: str) -> None:
            # maintenance.log always gets the full run detail; the main CDN log
            # only mirrors it when DEBUG_LOGGING is on, so routine hash-scan
            # chatter doesn't bloat the primary log every night.
            if mlog_fh:
                _mlog(mlog_fh, msg)
            if DEBUG_LOGGING:
                logging.info('BG CRC32: %s', msg)

        def _gate() -> bool:
            """Block until the scan may continue. False = stop this pass.

            Inside the window this never blocks. Outside it, window-only mode
            stops the pass (the old behaviour); idle mode waits for the load
            to drop instead, however long that takes.
            """
            nonlocal pauses, paused_s, rl_start_ts, rl_bytes
            if _may_run():
                return True
            if not _BG_SCAN_IDLE:
                _ml('WINDOW : maintenance window ended mid-scan — stopping early')
                return False
            t0 = time.time()
            while not _may_run():
                time.sleep(_BG_SCAN_BUSY_SLEEP_S)
            pauses   += 1
            paused_s += time.time() - t0
            rl_start_ts = time.time(); rl_bytes = 0
            return True

        SEP = '=' * 72
        _ml(SEP)
        _ml('MAINTENANCE WINDOW STARTED' if trigger == 'window'
            else 'IDLE HASH SCAN STARTED (system load below threshold)')
        _ml(f'Window : {_BG_SCAN_WINDOW_START:02d}:00–{_BG_SCAN_WINDOW_END:02d}:00 UTC'
            f'  |  idle mode: {"on, max load " + str(_BG_SCAN_MAX_LOAD) + "/core" if _BG_SCAN_IDLE else "off"}')
        _ml(f'Rate   : {_BG_SCAN_RATE_BYTES_S // 1024} KB/s  |  read buf: {_BG_SCAN_READ_BUF // 1024} KB')
        _ml(f'Prio   : {prio_desc}')
        _ml(SEP)

        try:
            user_root = os.path.join(SERVE_ROOT, 'FluxDrop')
            if not os.path.isdir(user_root):
                _ml(f'ERROR  : {user_root!r} not found — aborting scan')
                time.sleep(3600)
                if mlog_fh:
                    mlog_fh.close()
                continue

            for user_entry in os.scandir(user_root):
                if done:
                    break
                if not user_entry.is_dir():
                    continue
                try:
                    uid = int(user_entry.name)
                except ValueError:
                    continue

                user_scanned = user_skipped = user_errors = 0
                _ml(f'USER   : id={uid}  path={user_entry.path!r}')

                for dirpath, _dirs, filenames in os.walk(user_entry.path):
                    if done:
                        break
                    for fname in sorted(filenames):
                        if not _gate():
                            done = True; break
                        abs_path = os.path.join(dirpath, fname)
                        rel_path = ('/' +
                            os.path.relpath(abs_path, user_entry.path)
                               .replace(os.sep, '/'))
                        try:
                            st = os.stat(abs_path)
                        except OSError:
                            continue
                        stored = checksum_get(rel_path, uid)
                        scrub = False
                        if stored and checksum_is_fresh(stored, abs_path) and stored.get('sha256'):
                            # Integrity scrub: confirmed long ago → read it again
                            # (unless this exact state is already reported).
                            if (_SCRUB_DAYS > 0
                                    and time.time() - (stored.get('computed_at') or 0) > _SCRUB_DAYS * 86400
                                    and scrub_bytes + st.st_size <= _SCRUB_MAX_BYTES
                                    and not integrity_open(rel_path, uid, st.st_size, int(st.st_mtime_ns))):
                                scrub = True
                            else:
                                skipped += 1; user_skipped += 1
                                continue
                        # Compute CRC-32 + SHA-256 in a single read pass
                        crc = 0; h256 = _hl.sha256(); read_b = 0
                        try:
                            with open(abs_path, 'rb') as fh:
                                while True:
                                    # Re-check per chunk, not just per file —
                                    # one multi-GB file would otherwise be read
                                    # start to finish at full speed.
                                    if not _gate():
                                        done = True; break
                                    chunk = fh.read(_BG_SCAN_READ_BUF)
                                    if not chunk: break
                                    crc    = _zl.crc32(chunk, crc) & 0xFFFF_FFFF
                                    h256.update(chunk)
                                    read_b   += len(chunk)
                                    rl_bytes += len(chunk)
                                    if _BG_SCAN_RATE_BYTES_S > 0:
                                        budget = (time.time() - rl_start_ts + 0.001) * _BG_SCAN_RATE_BYTES_S
                                        if rl_bytes > budget:
                                            time.sleep((rl_bytes - budget) / _BG_SCAN_RATE_BYTES_S)
                            bytes_read += read_b
                            if done:
                                break   # partial read — don't store a checksum for it
                            sha256_hex = h256.hexdigest()
                            if scrub:
                                scrub_bytes += read_b
                                st2 = os.stat(abs_path)
                                if (st2.st_size, st2.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                                    continue   # changed while reading: a normal re-hash next pass
                                if sha256_hex == stored['sha256'].lower():
                                    checksum_put(rel_path, uid, crc, st.st_size,
                                                 int(st.st_mtime_ns), 'scrub', sha256=sha256_hex)
                                    scrubbed += 1
                                    _ml(f'  OK   : {rel_path}  verified')
                                else:
                                    # Keep the stored (good) checksum — it's the reference.
                                    corrupted += 1
                                    _ml(f'  BAD  : {rel_path}  expected sha256={stored["sha256"][:16]}…  '
                                        f'got {sha256_hex[:16]}…  (size/mtime unchanged)')
                                    logging.error('Integrity scrub: %s (user %s) is corrupted', rel_path, uid)
                                    if integrity_record(rel_path, uid, st.st_size, int(st.st_mtime_ns),
                                                        stored['sha256'].lower(), sha256_hex):
                                        _integrity_alert(uid, rel_path, st.st_size,
                                                         stored['sha256'].lower(), sha256_hex)
                                continue
                            checksum_put(rel_path, uid, crc, st.st_size,
                                         int(st.st_mtime_ns), 'background',
                                         sha256=sha256_hex)
                            scanned    += 1; user_scanned += 1
                            _ml(f'  HASH : {rel_path}  crc={crc:08x}  sha256={sha256_hex[:16]}…  size={st.st_size}')
                        except OSError as e:
                            logging.debug('BG CRC32: error %r: %s', abs_path, e)
                            _ml(f'  ERROR: {rel_path}  {e}')
                            errors += 1; user_errors += 1

                _ml(f'  DONE  user={uid}: hashed={user_scanned} '
                    f'skipped={user_skipped} errors={user_errors}')

        except Exception as e:
            logging.error('BG CRC32 scanner: unexpected error: %s', e)
            _ml(f'FATAL  : unexpected exception: {e}')

        elapsed_s = time.time() - run_start_ts
        _ml(SEP)
        _ml('SUMMARY')
        _ml(f'  Trigger  : {trigger}')
        _ml(f'  Started  : {run_start.strftime("%Y-%m-%d %H:%M:%S UTC")}')
        _ml(f'  Elapsed  : {int(elapsed_s // 60)}m {int(elapsed_s % 60)}s')
        _ml(f'  Paused   : {pauses} time(s), {int(paused_s // 60)}m {int(paused_s % 60)}s total (system busy)')
        _ml(f'  Hashed   : {scanned} file(s)  ({bytes_read / 1024 / 1024:.1f} MB read)')
        _ml(f'  Skipped  : {skipped} file(s)  (checksum already fresh)')
        _ml(f'  Scrubbed : {scrubbed} file(s) verified, {corrupted} corrupted  '
            f'({scrub_bytes / 1024 / 1024:.1f} MB re-read)')
        _ml(f'  Errors   : {errors}')
        _ml(f'  Complete : {"NO — window closed early" if done else "YES"}')
        _ml(SEP + '\n')

        if mlog_fh:
            try:
                mlog_fh.close()
            except OSError:
                pass

        # Next idle pass only after a rest period — the files just hashed stay
        # fresh, so re-walking right away would only burn stat()/DB lookups.
        next_idle_pass_ts = time.time() + _BG_SCAN_IDLE_RESCAN_S


threading.Thread(target=_bg_crc32_scanner, daemon=True, name='CRC32BgScanner').start()


def _zip_build_job(job_id: str, base_fs: str, folder_name: str, user_id) -> None:
    """Background thread: build a ZIP session for job_id.
    Updates _zip_jobs[job_id] with progress, then sets status='ready' or 'error'.
    """
    def _upd(**kw):
        with _zip_jobs_lock:
            if job_id in _zip_jobs:
                _zip_jobs[job_id].update(kw)

    def _should_stop() -> bool:
        # Stop when the job was cancelled/removed, or the client stopped
        # polling (closed tab, paused download). Checked between files and
        # between reads while hashing, so a big file doesn't keep hashing.
        with _zip_jobs_lock:
            job = _zip_jobs.get(job_id)
            if job is None or job.get('cancelled'):
                return True
            return time.time() - job.get('last_poll', 0) > ZIP_JOB_IDLE_STOP

    try:
        # Walk and hash progress lives on the job, so a stopped job that is
        # polled again continues where it stopped instead of re-walking.
        with _zip_jobs_lock:
            state = (_zip_jobs.get(job_id) or {}).get('_state')
        if state is None:
            # Pre-walk
            raw_files = []
            missing   = []

            def _on_walk_error(exc: OSError) -> None:
                # os.walk() silently skips any directory it can't list (permission
                # denied, or the folder got deleted out from under the scan by a
                # concurrent operation — this job can run for a while on large
                # folders) unless given an onerror callback. Without one, every
                # file inside that subtree would vanish from the ZIP with no
                # record anywhere — not even in `missing` — which is a strictly
                # worse and silent version of the per-file skip case below.
                # Record the directory itself so it surfaces through the same
                # missing-files list/modal the client already shows.
                try:
                    rel = os.path.relpath(exc.filename, base_fs).replace(os.sep, '/')
                except (TypeError, ValueError):
                    rel = exc.filename or '?'
                missing.append(rel + '/ (folder unreadable — skipped)')

            for dirpath, _dirs, filenames in os.walk(base_fs, onerror=_on_walk_error):
                _skip_trash(dirpath, _dirs)
                if _should_stop():
                    _upd(status='stopped')
                    return
                for fname in sorted(filenames):
                    if fname in ('.placeholder', '.create_marker'):
                        continue
                    abs_path = os.path.join(dirpath, fname)
                    arcname  = os.path.relpath(abs_path, base_fs).replace(os.sep, '/')
                    try:
                        st      = os.stat(abs_path)
                        lt      = time.localtime(st.st_mtime)
                        dos_t   = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec >> 1)
                        dos_d   = ((lt.tm_year - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
                        raw_files.append((abs_path, arcname, arcname.encode('utf-8'),
                                          st.st_size, dos_t, dos_d))
                    except OSError:
                        missing.append(arcname)
            state = {'raw_files': raw_files, 'missing': missing, 'scanned': [],
                     'actual_missing': [], 'needs_hashing': False}
            _upd(_state=state, total=len(raw_files))

        raw_files      = state['raw_files']
        missing        = state['missing']
        scanned        = state['scanned']
        actual_missing = state['actual_missing']

        # CRC32 scan (checksum cache + on-demand)
        _is_share  = user_id == 'share' or user_id is None
        _cs_uid    = None if _is_share else int(user_id)
        _cs_root   = None if _is_share else os.path.normpath(
            os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id))
        )
        for i in range(len(scanned), len(raw_files)):
            abs_path, arcname, arcname_bytes, fsz, dos_t, dos_d = raw_files[i]
            if _should_stop():
                _upd(status='stopped')
                return
            crc = None
            # Key must match what the background scanner stored:
            # relative to the user root, not to base_fs.
            if _cs_root:
                cs_key = '/' + os.path.relpath(abs_path, _cs_root).replace(os.sep, '/')
            else:
                cs_key = '/' + arcname if not arcname.startswith('/') else arcname
            stored = checksum_get(cs_key, _cs_uid)
            if stored and checksum_is_fresh(stored, abs_path):
                crc = stored['crc32']
                fsz = stored['file_size']
            if crc is None:
                state['needs_hashing'] = True
                try:
                    crc = compute_and_store_crc32(abs_path, cs_key, _cs_uid, 'on_demand',
                                                  should_stop=_should_stop)
                    fsz = os.stat(abs_path).st_size
                except HashCancelled:
                    # Files hashed before this one are already stored.
                    _upd(status='stopped')
                    return
                except OSError:
                    logging.warning('zip_build: CRC failed %r', abs_path)
                    actual_missing.append(arcname); crc = 0; fsz = 0
            scanned.append((abs_path, arcname, arcname_bytes, fsz, crc, dos_t, dos_d))
            _upd(progress=i + 1)
        needs_hashing = state['needs_hashing']

        # Build offset table and pre-render headers
        LFH_SIG            = b'PK\x03\x04'
        CDH_SIG            = b'PK\x01\x02'
        EOCD_SIG           = b'PK\x05\x06'
        ZIP64_EOCD_SIG     = b'PK\x06\x06'
        ZIP64_EOCD_LOCATOR = b'PK\x06\x07'
        FLAG_NONE = 0; METHOD_STORED = 0; UINT32_MAX = 0xFFFF_FFFF; UINT16_MAX = 0xFFFF
        FLAG_UTF8 = 0x0800   # ← add this
        offset = 0; files_built = []
        for abs_path, arcname, arcname_bytes, fsz, crc, dos_t, dos_d in scanned:
            fn_len      = len(arcname_bytes)
            lf_offset   = offset
            z64_lfh     = _st.pack('<HH QQ', 0x0001, 16, fsz, fsz)
            flag        = FLAG_UTF8 if any(b > 127 for b in arcname_bytes) else FLAG_NONE

            lfh         = _st.pack('<4sHHHHHIIIHH',
                LFH_SIG, 45, flag, METHOD_STORED, dos_t, dos_d,   # FLAG_NONE → flag
                crc, UINT32_MAX, UINT32_MAX, fn_len, len(z64_lfh),
            ) + arcname_bytes + z64_lfh
            offset     += len(lfh); data_offset = offset; offset += fsz
            z64_cdh     = _st.pack('<HH QQQ', 0x0001, 24, fsz, fsz, lf_offset)
            cdh         = _st.pack('<4sHHHHHHIIIHHHHHII',
                CDH_SIG, 45, 45, flag, METHOD_STORED, dos_t, dos_d, crc,  # FLAG_NONE → flag
                UINT32_MAX, UINT32_MAX, fn_len, len(z64_cdh), 0, 0, 0, 0, UINT32_MAX,
            ) + arcname_bytes + z64_cdh
            files_built.append({
                'abs_path': abs_path, 'arcname_bytes': arcname_bytes,
                'size': fsz, 'crc': crc, 'lf_offset': lf_offset,
                'data_offset': data_offset, 'lfh': lfh, 'cdh': cdh,
            })
        cd_start   = offset
        cd_bytes   = b''.join(e['cdh'] for e in files_built)
        offset    += len(cd_bytes); n = len(files_built); cd_size = len(cd_bytes)
        zip64_eocd = _st.pack('<4s Q HHII QQ QQ',
            ZIP64_EOCD_SIG, 44, 45, 45, 0, 0, n, n, cd_size, cd_start)
        zip64_loc  = _st.pack('<4s I Q I', ZIP64_EOCD_LOCATOR, 0, offset, 1)
        offset    += len(zip64_eocd) + len(zip64_loc)
        eocd       = _st.pack('<4s HH HH II H',
            EOCD_SIG, 0, 0,
            min(n, UINT16_MAX), min(n, UINT16_MAX),
            min(cd_size, UINT32_MAX), min(cd_start, UINT32_MAX), 0)
        offset    += len(eocd)

        all_missing = missing + actual_missing
        filename    = folder_name + '.zip'
        session_id  = str(_uuid_mod.uuid4())
        session     = {
            'files': files_built, 'cd_bytes': cd_bytes,
            'zip64_eocd': zip64_eocd, 'zip64_loc': zip64_loc, 'eocd': eocd,
            'cd_start': cd_start, 'total_size': offset,
            'filename': filename, 'missing': all_missing,
            'expires': time.time() + ZIP_SESSION_TTL, 'user_id': user_id,
        }
        with _zip_sessions_lock:
            _zip_sessions[session_id] = session

        logging.info(
            'zip_build: %s — %d files, %d bytes, %d missing, '
            'needs_hashing=%s session=%s\u2026',
            filename, len(files_built), offset, len(all_missing),
            needs_hashing, session_id[:8],
        )
        _upd(status='ready', session=session_id, filename=filename, _state=None,
             size=offset, missing=all_missing, needs_hashing=needs_hashing,
             expires=time.time() + ZIP_JOB_TTL)

    except Exception as e:
        logging.error('zip_build job %s failed: %s', job_id[:8], e)
        _upd(status='error', error=str(e))



def _zip_job_launch(job_id: str) -> None:
    """Start (or continue) the background worker of a job in _zip_jobs."""
    with _zip_jobs_lock:
        job = _zip_jobs.get(job_id)
        if not job:
            return
        args = (job_id, job['base_fs'], job['folder_name'], job['user_id'])
    threading.Thread(target=_zip_build_job, args=args, daemon=True,
                     name=f'ZipBuild-{job_id[:8]}').start()


def _get_policy_versions() -> dict:
    try:
        with open(_POLICY_VERSIONS_FILE, encoding='utf-8') as f:
            data = json.load(f)

        def _pick(val):
            # New multi-language shape: {"eng": "1.0", "ukr": "0.0.0"}
            # Old flat shape: "1.0"
            if isinstance(val, dict):
                return str(val.get('eng') or next(iter(val.values()), '0.0.0'))
            return str(val) if val else '0.0.0'

        return {
            'tos': _pick(data.get('tos', '0.0.0')),
            'pp':  _pick(data.get('pp',  '0.0.0')),
        }
    except FileNotFoundError:
        logging.warning(f'policies/versions.json not found — defaulting to 0.0.0. Got the file place value: {_POLICY_VERSIONS_FILE}')
        return {'tos': '0.0.0', 'pp': '0.0.0'}
    except Exception:
        logging.exception('Failed to read policies/versions.json — defaulting to 0.0.0')
        return {'tos': '0.0.0', 'pp': '0.0.0'}

def _version_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r'[.\-]', v))


def _policy_history() -> dict:
    """Published versions of each policy per language, newest first.

    Lists the v*.md files next to versions.json, but only up to the version
    that's current for that language — a newer file is an unpublished draft
    and must not show up in the version picker.
    """
    base = os.path.dirname(os.path.abspath(_POLICY_VERSIONS_FILE))
    try:
        with open(_POLICY_VERSIONS_FILE, encoding='utf-8') as f:
            current = json.load(f)
    except Exception:
        current = {}
    out = {}
    for doc, folder in (('tos', 'TOS'), ('pp', 'PP')):
        cur = current.get(doc) or {}
        if not isinstance(cur, dict):
            cur = {'eng': str(cur)}
        out[doc] = {}
        for lang, cur_ver in cur.items():
            d = os.path.join(base, folder, lang)
            try:
                names = os.listdir(d)
            except OSError:
                continue
            vers = [m.group(1) for m in (re.fullmatch(r'v([0-9][0-9A-Za-z.\-]*)\.md', n) for n in names) if m]
            vers = [v for v in vers if _version_key(v) <= _version_key(str(cur_ver))]
            out[doc][lang] = sorted(vers, key=_version_key, reverse=True)
    return out


# B17: a nickname is free text (any alphabet, spaces) minus control characters
# and the ones that are unsafe if a view ever forgets to HTML-escape it.
_USERNAME_RE = re.compile(r'[A-Za-z0-9_\-.]{3,64}\Z')
_NICKNAME_RE = re.compile(r'[^\x00-\x1f<>&"\']{1,64}\Z')


# ==============================================================================
# --- LOGGER SETUP (use shared CustomLogger) ---
# ==============================================================================
# Redirect print/stdout/stderr to our CustomLogger which writes to the log file
sys.stdout = CustomLogger(LOG_FILE)
sys.stderr = sys.stdout
# Do NOT use StreamHandler(sys.stderr) here — CustomLogger already writes to
# the file internally. A StreamHandler pointing back at CustomLogger would
# cause every logging.* call to hit the file twice.
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s [%(levelname)s] (%(threadName)s) %(message)s')

# ==============================================================================
# --- TRASH BIN HELPERS ---
# ==============================================================================


def _is_file_protected(relative_path):
    """Returns True if the file (relative to SERVE_ROOT, leading slash) is marked protected."""
    with _db_connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT protected FROM protected_files WHERE relative_path = ?", (relative_path,))
        r = cursor.fetchone()
        return bool(r and r[0])


def _check_token_for_file(relative_path, token):
    """Checks whether the provided token (plain) matches the stored hash for the file."""
    if not token:
        return False
    h = hashlib.sha256(token.encode('utf-8')).hexdigest()
    with _db_connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token_hash FROM protected_files WHERE relative_path = ? AND protected = 1", (relative_path,))
        r = cursor.fetchone()
        if not r or not r[0]:
            return False
        return h == r[0]


def _mark_file_protected(relative_path, created_by=None):
    """Marks a file as protected in the DB. Does not generate a token (token can be generated by admin CLI)."""
    with _db_connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO protected_files (relative_path, protected, created_by) VALUES (?, 1, ?) ON CONFLICT(relative_path) DO UPDATE SET protected=1, created_by=excluded.created_by",
            (relative_path, created_by)
        )
        conn.commit()

def _pending_dest_paths(user_id: int) -> set:
    """Return the set of dest_path values for in-progress direct-write sessions
    owned by *user_id*.  These files are pre-allocated but not yet complete and
    must not appear in directory listings.

    The index on (dest_path, upload_status, completed) makes this fast.
    """
    try:
        with _db_connect() as conn:
            rows = conn.execute(
                """SELECT dest_path FROM upload_sessions
                WHERE owner_ref = ? AND owner_type = 'user'
                    AND strategy = 'direct' AND completed = 0""",
                (str(user_id),)
            ).fetchall()
        return {r[0] for r in rows}
    except Exception:
        logging.exception('_pending_dest_paths failed')
        return set()


def _free_upload_dest(dest_path: str) -> str:
    """Return *dest_path*, or "name (1).ext", "name (2).ext", … when that
    name is already taken by a file/folder on disk or by another unfinished
    upload session.

    A direct-write session pre-allocates (O_TRUNC) its dest_path and a
    cancelled one deletes it, so uploading onto an existing name used to
    wipe the old file. Keeping both is the safe default.
    """
    try:
        with _db_connect() as conn:
            pending = {r[0] for r in conn.execute(
                'SELECT dest_path FROM upload_sessions WHERE completed = 0'
            ).fetchall()}
    except Exception:
        logging.exception('_free_upload_dest: pending lookup failed')
        pending = set()

    def _taken(p):
        return os.path.lexists(p) or p in pending

    if not _taken(dest_path):
        return dest_path
    folder, name = os.path.split(dest_path)
    stem, ext = os.path.splitext(name)
    if stem.endswith('.tar'):              # "a.tar.gz" → "a (1).tar.gz"
        stem, ext = stem[:-4], '.tar' + ext
    for n in range(1, 10000):
        cand = os.path.join(folder, f'{stem} ({n}){ext}')
        if not _taken(cand):
            return cand
    raise ValueError(f'Too many files named "{name}" in this folder.')

# ==============================================================================
# --- MAIN REQUEST HANDLER ---
# ==============================================================================
class _FastThreadingHTTPServer(HTTPServer):
    """HTTPServer backed by a fixed-size thread pool instead of ThreadingHTTPServer's
    unbounded one-thread-per-connection model.

    This server does the heaviest per-request work of the three FluxDrop
    processes — buffering upload bodies, computing checksums, running copy
    jobs — so it's the one most exposed to memory/thread exhaustion under a
    burst of concurrent activity. Mirrors server_https.py's
    _QuietPooledHTTPServer exactly (same reasoning: a bounded pool with a
    work queue means connections wait under load instead of the process
    spawning threads without limit or dropping connections outright — see
    the comment above that class for the full tradeoff discussion).
    """
    # 512 KB write buffer — reduces syscall count for large file transfers.
    # Raised from 256 KB: at 10 MB/s a 256 KB buffer flushes every ~25 ms;
    # at 512 KB every ~50 ms, which is still well within any keepalive window.
    wbufsize = 512 * 1024
    # Keep-alive: allow the OS to reuse address immediately on restart
    allow_reuse_address = True

    # socketserver's default backlog is 5, which is far too shallow for a
    # listener that fronts large multi-part uploads: five connections landing
    # while the accept loop is mid-dispatch is enough to start refusing the
    # sixth, including the status page's own liveness probe. 128 is the usual
    # server default and costs nothing when idle.
    request_queue_size = 128

    # Active worker threads. Kept lower than server_https.py's 100 — this
    # process buffers full request/response bodies in memory for several
    # operations (chunk uploads, checksum jobs), so each concurrent worker
    # can hold significantly more RAM than a pure-proxy connection does.
    # Tune based on actual available memory on the host.
    _MAX_WORKERS = 40

    # TimeoutError covers the deferred TLS handshake giving up after
    # AuthHandler.timeout on a peer that connected and sent nothing —
    # routine scanner behaviour, not worth a traceback per hit.
    _SILENT_ERRORS = (BrokenPipeError, ConnectionResetError, ssl.SSLError,
                      TimeoutError)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pool = _ThreadPoolExecutor(max_workers=self._MAX_WORKERS)

    def handle_error(self, request, client_address):
        """Silence harmless disconnect errors; log everything else normally."""
        if sys.exc_info()[0] in self._SILENT_ERRORS:
            return
        super().handle_error(request, client_address)

    def process_request(self, request, client_address):
        """Hand the accepted socket to the thread pool (never drops it — it
        queues if all workers are busy)."""
        self._pool.submit(self._handle_in_pool, request, client_address)

    def _handle_in_pool(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def server_bind(self):
        # 4 MB TCP send buffer: gives the kernel room to pipeline chunks
        # without blocking the Python write loop waiting for ACKs.
        self.socket.setsockopt(_socket.SOL_SOCKET, _socket.SO_SNDBUF, 4 * 1024 * 1024)
        super().server_bind()

    def server_close(self):
        self._pool.shutdown(wait=False)
        super().server_close()


# ── Notice validation helpers ────────────────────────────────────────────────
# Shared by POST /api/v1/board and PATCH /api/v1/board/<id> so the two paths
# can never drift into accepting different things.

_NOTICE_LANG_RE = re.compile(r'^[a-z]{2}(-[a-z]{2})?$')


def _parse_notice_i18n(raw):
    """Validate per-language overrides for a notice.

    Shape: {"uk": {"title": "...", "body": "..."}} — either field may be
    omitted for any language, in which case that language falls back to the
    row's base title/body. Returns (json_text_or_None, error_or_None); an
    empty/None input clears the overrides.
    """
    if raw is None or raw == '' or raw == {}:
        return None, None
    if not isinstance(raw, dict):
        return None, 'i18n must be an object keyed by language code.'
    if len(raw) > 16:
        return None, 'i18n: too many languages (max 16).'
    clean = {}
    for lang, val in raw.items():
        if not isinstance(lang, str) or not _NOTICE_LANG_RE.match(lang):
            return None, f'i18n: invalid language code {lang!r}.'
        if not isinstance(val, dict):
            return None, f'i18n[{lang}] must be an object.'
        entry = {}
        for field, limit in (('title', 200), ('body', 2000)):
            v = val.get(field)
            if v is None:
                continue
            v = str(v).strip()
            if len(v) > limit:
                return None, f'i18n[{lang}].{field} too long (max {limit}).'
            if v:
                entry[field] = v
        if entry:
            clean[lang] = entry
    return (json.dumps(clean, ensure_ascii=False) if clean else None), None


def _parse_notice_expiry(data):
    """Resolve expires_in_hours / expires_at into a UTC 'YYYY-MM-DD HH:MM:SS'.

    expires_in_hours is the ergonomic form ("up for the next 6 hours");
    expires_at is explicit UTC wall-clock, matching how SQLite stores
    CURRENT_TIMESTAMP so the comparison in the notice query is apples-to-apples.
    Returns (value_or_None, error_or_None); None means "no expiry".
    """
    hours = data.get('expires_in_hours')
    raw   = str(data.get('expires_at', '') or '').strip()
    if hours is not None and str(hours).strip() != '':
        try:
            hours = float(hours)
        except (TypeError, ValueError):
            return None, 'expires_in_hours must be a number.'
        if not (0 < hours <= 24 * 365):
            return None, 'expires_in_hours out of range (0 < h <= 8760).'
        return (datetime.now(timezone.utc)
                + timedelta(hours=hours)).strftime('%Y-%m-%d %H:%M:%S'), None
    if raw:
        for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M',
                    '%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M'):
            try:
                return datetime.strptime(raw, fmt).strftime('%Y-%m-%d %H:%M:%S'), None
            except ValueError:
                continue
        return None, 'expires_at must be UTC "YYYY-MM-DD HH:MM[:SS]".'
    return None, None


class AuthHandler(SimpleHTTPRequestHandler):
    server_version = "FluxDrop/4.0-Auth"

    # Idle-connection timeout — same reasoning as server_https.py RequestHandler.
    # Without this, zombie TCP connections (client gone but socket still open)
    # hold OS threads indefinitely, exhausting the thread pool over days.
    timeout = 45  # seconds

    # Route all HTTP access/error log lines through the logging module instead
    # of writing directly to sys.stderr (BaseHTTPRequestHandler's default).
    # This eliminates duplicate log lines that appear when both the HTTP and
    # HTTPS server threads share the same root logger handler — the base class
    # wrote to stderr once per request, and logging.basicConfig wrote the same
    # line again via its StreamHandler(sys.stderr).
    def log_message(self, fmt, *args):
        if not DEBUG_LOGGING:
            msg = fmt % args
            # In production, skip routine static-file GETs to reduce log I/O
            if not any(x in msg for x in ('/api/', '/auth/', '/share/', '/healthz')):
                return
        logging.info('%s - %s', self.address_string(), fmt % args)

    def log_error(self, fmt, *args):
        logging.warning('%s - %s', self.address_string(), fmt % args)

    # --- Route Patterns ---
    # Add mkdir to supported FluxDrop commands
    fluxdrop_api_pattern = re.compile(r'^/api/(v[1-3])/(list|download|upload|delete|rename|copy|mkdir|versions)(/.*)?$')
    download_token_pattern = re.compile(r'^/api/(v[1-3])/download_token$')
    shares_list_pattern = re.compile(r'^/api/(v[1-3])/shares$')
    shares_item_pattern = re.compile(r'^/api/(v[1-3])/shares/([A-Za-z0-9_\-]+)$')
    shares_stats_pattern = re.compile(r'^/api/(v[1-3])/shares/([A-Za-z0-9_\-]+)/stats$')
    public_share_pattern = re.compile(r'^/share/([A-Za-z0-9_\-]+)(/.*)?$')
    catbox_api_path = '/user/api.php'
    auth_api_pattern = re.compile(
        r'^/auth/(register|login|logout|verify|verify_cancel|config|forgot|reset|reset_check|'
        r'email|email_check|delete|delete_check|recover|recover_check|recover_send|google/(?:start|callback|finish|link|signup))$')
    zip_pattern          = re.compile(r'^/api/(v[1-3])/zip(/.*)?$')
    zip_meta_pattern     = re.compile(r'^/api/(v[1-3])/zip_meta(/.*)?$')
    zip_status_pattern   = re.compile(r'^/api/(v[1-3])/zip_status/([0-9a-f\-]{36})$')
    zip_stream_pattern   = re.compile(r'^/api/(v[1-3])/zip_stream/([0-9a-f\-]{36})$')
    zip_report_pattern   = re.compile(r'^/api/(v[1-3])/zip_stream/([0-9a-f\-]{36})/report$')
    foldersize_pattern   = re.compile(r'^/api/(v[1-3])/foldersize(/.*)?$')
    archive_tree_pattern = re.compile(r'^/api/(v[1-3])/archive_tree(/.*)?$')
    # Chunked resumable upload API:
    #   POST /api/v1/upload_session/init
    #   POST /api/v1/upload_session/<token>/chunk/<index>
    #   POST /api/v1/upload_session/<token>/complete
    #   GET  /api/v1/upload_session/<token>/status
    upload_session_init_pattern     = re.compile(r'^/api/(v[1-3])/upload_session/init$')
    upload_session_config_pattern   = re.compile(r'^/api/(v[1-3])/upload_session/config$')
    upload_speed_probe_pattern      = re.compile(r'^/api/(v[1-3])/upload_session/speed_probe$')
    upload_session_chunk_pattern    = re.compile(r'^/api/(v[1-3])/upload_session/([A-Za-z0-9_\-]+)/chunk/(\d+)$')
    upload_session_complete_pattern = re.compile(r'^/api/(v[1-3])/upload_session/([A-Za-z0-9_\-]+)/complete$')
    upload_session_status_pattern   = re.compile(r'^/api/(v[1-3])/upload_session/([A-Za-z0-9_\-]+)/status$')
    upload_session_cancel_pattern   = re.compile(r'^/api/(v[1-3])/upload_session/([A-Za-z0-9_\-]+)/cancel$')
    upload_session_assemble_progress_pattern = re.compile(r'^/api/(v[1-3])/upload_session/([A-Za-z0-9_\-]+)/assembly_progress$')
    board_list_pattern  = re.compile(r'^/api/(v[1-3])/board$')
    board_item_pattern  = re.compile(r'^/api/(v[1-3])/board/(\d+)$')
    incident_pattern    = re.compile(r'^/api/(v[1-3])/incident$')
    trash_list_pattern   = re.compile(r'^/api/(v[1-3])/trash$')
    trash_item_pattern   = re.compile(r'^/api/(v[1-3])/trash/(\d+)$')
    trash_restore_pattern= re.compile(r'^/api/(v[1-3])/trash/(\d+)/restore$')
    # Background copy job status poll — see the 'copy' command in
    # handle_fluxdrop_api_post() for why copying is async. Checked ahead of
    # fluxdrop_api_pattern in do_GET (which now also matches "copy" as a
    # command) so this specific sub-path gets its own handler instead of
    # being treated as a generic file path under the "copy" command.
    copy_status_pattern = re.compile(r'^/api/(v[1-3])/copy/status/(\d+)$')
    copy_cancel_pattern = re.compile(r'^/api/(v[1-3])/copy/cancel/(\d+)$')
    batch_tar_pattern = re.compile(r'^/api/(v[1-3])/upload_session/batch_tar$')
    
    # ── P2: Force HTTPS for sensitive paths ──────────────────────────────────
    # NOTE: _redirect_to_https_if_needed is defined ONCE below (~line 1099).
    # A second definition here was previously silently overwriting the lower one
    # (Python uses the last binding in a class body) and both had the Host-header
    # bug that produced Location: https://127.0.0.1:<port>/...
    # The canonical definition below always uses PUBLIC_DOMAIN.
    _HTTPS_ONLY_PREFIXES = ('/auth/', '/api/')

    def handle_batch_tar_upload(self):
        """POST /api/v1/upload_session/batch_tar

        Accepts an uncompressed tar stream (Content-Type: application/x-tar)
        and extracts each entry directly to the user\'s FluxDrop directory.
        No temporary archive file is written — entries land on disk as they
        stream in, keeping memory usage O(largest_single_file).

        Query / JSON body parameters
        ----------------------------
        dest_path  : destination folder relative to the user\'s root (required)
        mode       : \'write\'  — always overwrite existing files (default)
                     \'skip\'   — skip files that already exist on disk
                     \'sync\'   — overwrite only when the on-disk size differs
                                from the tar entry size; skip identical ones
        sha256_manifest : optional JSON object {arcname: sha256_hex, ...}
                         if provided, each extracted file is verified after write

        The server streams a newline-delimited JSON (NDJSON) progress log as it
        works, one object per line:
            {"type":"progress","done":N,"total":-1,"name":"path/to/file"}
            {"type":"skipped","name":"path/to/file","reason":"exists"}
            {"type":"done","extracted":N,"skipped":N,"errors":N}
            {"type":"error","name":"path/to/file","msg":"..."}

        Notification
        ------------
        On completion a notification is fired (see _fire_upload_notification).
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        if self._policy_denied(user_id):
            return

        # --- Parse parameters from query string or a leading JSON preamble ---
        parsed_qs = parse_qs(urlparse(self.path).query)
        dest_rel  = unquote(parsed_qs.get("dest_path", [""])[0]).strip("/")
        mode      = parsed_qs.get("mode", ["write"])[0].lower()
        if mode not in ("write", "skip", "sync"):
            mode = "write"

        sha256_manifest: dict = {}
        manifest_raw = parsed_qs.get("sha256_manifest", [None])[0]
        if manifest_raw:
            try:
                sha256_manifest = json.loads(manifest_raw)
            except Exception:
                pass

        # Resolve destination
        user_root = os.path.normpath(os.path.join(SERVE_ROOT, "FluxDrop", str(user_id)))
        dest_fs   = os.path.normpath(os.path.join(user_root, dest_rel)) if dest_rel else user_root
        if not _is_within(user_root, dest_fs):
            return self._send_response(400, json.dumps({"error": "Invalid dest_path."}))
        os.makedirs(dest_fs, exist_ok=True)

        # Quota check (rough: compare current usage vs quota before we start)
        try:
            with _db_connect() as _qc:
                _qrow = _qc.execute("SELECT quota_bytes FROM users WHERE id=?", (user_id,)).fetchone()
            _quota = (_qrow[0] if _qrow and _qrow[0] else _compute_dynamic_quota())
            _usage = _get_user_disk_usage(user_id)
            if _usage >= _quota:
                return self._send_response(507, json.dumps({"error": "Storage quota exceeded."}))
            # Streamed tar: size unknown up front, so only refuse when the
            # server is already at its reserve.
            try:
                _check_server_space(1)
            except ValueError as _full:
                return self._send_response(507, json.dumps({"error": str(_full)}))
        except Exception:
            logging.exception("batch_tar: quota check failed")

        content_length = int(self.headers.get("Content-Length", -1))

        # Stream the tar directly from the socket
        # tarfile.open() with fileobj=self.rfile and mode=\'r|\'  (pipe mode)
        # reads sequentially without seeking — perfect for streaming.
        self.send_response(200)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def _emit(obj: dict):
            line = (json.dumps(obj) + "\\n").encode()
            try:
                # HTTP/1.1 chunked encoding
                self.wfile.write(f"{len(line):x}\\r\\n".encode())
                self.wfile.write(line)
                self.wfile.write(b"\\r\\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        extracted = skipped = errors = 0
        READ_BUF = 4 * 1024 * 1024

        try:
            tf = _tf.open(fileobj=self.rfile, mode="r|")  # pipe (streaming) mode
            for member in tf:
                name = member.name
                # Security: prevent path traversal
                safe_name = os.path.normpath(name).lstrip("/")
                if safe_name.startswith(".."):
                    _emit({"type": "error", "name": name, "msg": "path traversal rejected"})
                    errors += 1
                    tf.members = []  # skip remaining data for this entry
                    continue

                dest_file = os.path.normpath(os.path.join(dest_fs, safe_name))
                if not _is_within(dest_fs, dest_file):
                    _emit({"type": "error", "name": name, "msg": "outside dest_path"})
                    errors += 1
                    tf.members = []
                    continue

                if member.isdir():
                    os.makedirs(dest_file, exist_ok=True)
                    continue

                if not member.isfile():
                    continue  # skip symlinks, devices, etc.

                # --- Merge mode logic ---
                if mode == "skip" and os.path.exists(dest_file):
                    _emit({"type": "skipped", "name": safe_name, "reason": "exists"})
                    skipped += 1
                    tf.members = []  # must consume the entry data
                    f_obj = tf.extractfile(member)
                    if f_obj:
                        while f_obj.read(READ_BUF):
                            pass
                    continue

                if mode == "sync" and os.path.exists(dest_file):
                    try:
                        on_disk_size = os.path.getsize(dest_file)
                    except OSError:
                        on_disk_size = -1
                    if on_disk_size == member.size:
                        _emit({"type": "skipped", "name": safe_name, "reason": "same_size"})
                        skipped += 1
                        f_obj = tf.extractfile(member)
                        if f_obj:
                            while f_obj.read(READ_BUF):
                                pass
                        continue

                # --- Extract ---
                os.makedirs(os.path.dirname(dest_file), exist_ok=True)
                f_obj = tf.extractfile(member)
                if f_obj is None:
                    continue  # empty regular file in some tar dialects
                try:
                    hasher = None
                    expected_sha = sha256_manifest.get(name) or sha256_manifest.get(safe_name)
                    if expected_sha:
                        try:
                            hasher = _hl.sha256(usedforsecurity=False)
                        except TypeError:
                            hasher = _hl.sha256()

                    with open(dest_file, "wb") as out:
                        while True:
                            chunk = f_obj.read(READ_BUF)
                            if not chunk:
                                break
                            out.write(chunk)
                            if hasher:
                                hasher.update(chunk)

                    if hasher:
                        actual = hasher.hexdigest()
                        if actual.lower() != expected_sha.lower():
                            os.remove(dest_file)
                            _emit({"type": "error", "name": safe_name,
                                   "msg": f"sha256 mismatch: expected {expected_sha[:12]}… got {actual[:12]}…"})
                            errors += 1
                            extracted -= 1  # will be corrected below
                            continue

                    extracted += 1
                    _emit({"type": "progress", "done": extracted + skipped,
                           "total": -1, "name": safe_name})
                except Exception as exc:
                    logging.exception(f"batch_tar: failed to extract {name}")
                    _emit({"type": "error", "name": safe_name, "msg": str(exc)})
                    errors += 1
                    try:
                        os.remove(dest_file)
                    except OSError:
                        pass

            tf.close()
        except Exception as exc:
            logging.exception("batch_tar: tar streaming failed")
            _emit({"type": "error", "name": "", "msg": f"tar read error: {exc}"})
            errors += 1

        _emit({"type": "done", "extracted": extracted,
               "skipped": skipped, "errors": errors})

        # Fire notification
        _fire_upload_notification(user_id, dest_rel or "/",
            f"Batch upload complete: {extracted} files extracted, "
            f"{skipped} skipped, {errors} errors."
        )

        # Terminate chunked response
        try:
            self.wfile.write(b"0\\r\\n\\r\\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

        logging.info(
            f"batch_tar: user={user_id} dest={dest_rel!r} mode={mode} "
            f"extracted={extracted} skipped={skipped} errors={errors}"
        )

    def _handle_notifications_list(self):
        """GET /api/v1/notifications — list the caller\'s notification subscriptions."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        try:
            with _db_connect() as conn:
                rows = conn.execute(
                    "SELECT id, type, target, enabled, created_at "
                    "FROM upload_notifications WHERE user_id=? ORDER BY id DESC",
                    (user_id,)
                ).fetchall()
            result = [
                {"id": r[0], "type": r[1],
                 "target": r[2], "enabled": bool(r[3]), "created_at": r[4]}
                for r in rows
            ]
            return self._send_response(200, json.dumps({"notifications": result}))
        except Exception as exc:
            logging.exception("notifications_list failed")
            return self._send_response(500, json.dumps({"error": str(exc)}))

    def _handle_notifications_subscribe(self):
        """POST /api/v1/notifications
        Body JSON: { type: "webhook"|"email", target: "<url_or_email>", secret?: "..." }
        Creates a new subscription.  Max 10 per user.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > MAX_JSON_BODY:
                return self._send_response(400, json.dumps({"error": "Invalid body."}))
            data = json.loads(self.rfile.read(length))
        except Exception:
            return self._send_response(400, json.dumps({"error": "Invalid JSON."}))

        notif_type = str(data.get("type", "")).strip()
        target     = str(data.get("target", "")).strip()
        secret     = str(data.get("secret", "") or "").strip() or None

        if notif_type not in ("webhook", "email"):
            return self._send_response(400, json.dumps({"error": "type must be 'webhook' or 'email'."}))
        if not target:
            return self._send_response(400, json.dumps({"error": "target is required."}))
        if len(target) > 512:
            return self._send_response(400, json.dumps({"error": "target too long."}))
        if notif_type == "webhook":
            if not target.startswith(("http://", "https://")):
                return self._send_response(400, json.dumps({"error": "Webhook target must be an http/https URL."}))
            # B13: reject targets that resolve to loopback/private/link-local
            # addresses up front — the real enforcement is the re-check at
            # delivery time (DNS can change), this just gives fast feedback.
            if not _is_safe_webhook_url(target):
                return self._send_response(400, json.dumps({
                    "error": "Webhook target must resolve to a public address (no loopback/private/internal hosts)."
                }))
        if notif_type == "email":
            if '\r' in target or '\n' in target or not _EMAIL_RE.match(target):
                return self._send_response(400, json.dumps({"error": "target must be a valid email address."}))

        try:
            with _db_connect() as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM upload_notifications WHERE user_id=?", (user_id,)
                ).fetchone()[0]
                if count >= 10:
                    return self._send_response(409, json.dumps({"error": "Max 10 notification subscriptions per user."}))
                cur = conn.execute(
                    "INSERT INTO upload_notifications (user_id, type, target, secret, created_at) "
                    "VALUES (?,?,?,?,?)",
                    (user_id, notif_type, target, secret, time.time())
                )
                conn.commit()
                new_id = cur.lastrowid
            return self._send_response(201, json.dumps({"id": new_id, "type": notif_type, "target": target}))
        except Exception as exc:
            logging.exception("notifications_subscribe failed")
            return self._send_response(500, json.dumps({"error": str(exc)}))

    def _handle_notifications_delete(self, notif_id: int):
        """DELETE /api/v1/notifications/<id> — remove a subscription."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        try:
            with _db_connect() as conn:
                cur = conn.execute(
                    "DELETE FROM upload_notifications WHERE id=? AND user_id=?",
                    (notif_id, user_id)
                )
                conn.commit()
            if cur.rowcount == 0:
                return self._send_response(404, json.dumps({"error": "Not found."}))
            return self._send_response(200, json.dumps({"ok": True}))
        except Exception as exc:
            logging.exception("notifications_delete failed")
            return self._send_response(500, json.dumps({"error": str(exc)}))

    def __init__(self, *args, **kwargs):
        # This is crucial for SimpleHTTPRequestHandler to serve files from the correct directory
        super().__init__(*args, directory=SERVE_ROOT, **kwargs)

    # --- Response Helpers ---
    @staticmethod
    def _content_disposition(filename: str) -> str:
        """RFC 5987/8187 Content-Disposition that handles any filename (Cyrillic, spaces, etc.)."""
        try:
            filename.encode('latin-1')
            return f'attachment; filename="{filename}"'
        except (UnicodeEncodeError, UnicodeDecodeError):
            from urllib.parse import quote as _q
            ascii_fallback = filename.encode('ascii', errors='replace').decode('ascii').replace('"', '_')
            return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{_q(filename, safe="")}'

    def _send_cors_headers(self):
        """Send CORS headers. If an Origin header is present and allowed, echo it and allow credentials.
        Otherwise fall back to wildcard for simple requests.
        """
        origin = self.headers.get('Origin')
        allowed = False
        if origin:
            try:
                parsed = urlparse(origin)
                origin_host = parsed.hostname
            except Exception:
                origin_host = None
            if origin_host and origin_host in ALLOWED_ORIGINS:
                self.send_header('Access-Control-Allow-Origin', origin)
                # Allow cookies/authorization headers when origin is explicit
                self.send_header('Access-Control-Allow-Credentials', 'true')
                allowed = True

        if not allowed:
            # Fallback (useful for simple anonymous requests)
            self.send_header('Access-Control-Allow-Origin', '*')

        self.send_header('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS, PUT, PATCH')
        self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type, Range, X-Chunk-SHA256, X-Anon-Device-Token')
        self.send_header('Access-Control-Max-Age', '86400')

    # Paths that carry credentials and must never be served over plain HTTP (B7)
    _HTTPS_ONLY_PREFIXES = ('/auth/', '/api/')

    def _redirect_to_https_if_needed(self) -> bool:
        """308-redirect auth/API paths from HTTP to HTTPS.

        ALWAYS uses PUBLIC_DOMAIN for the Location header.
        Never uses the Host request header — when requests arrive through the
        loopback proxy (server_http.py → CDN port), the Host header contains
        127.0.0.1 which would produce Location: https://127.0.0.1:<port>/...
        and break every login/API call.

        308 preserves the original HTTP method (POST stays POST, unlike 301).
        Returns True when a redirect was sent — caller must return immediately.
        No-ops when the socket is already TLS.
        """
        if isinstance(self.server.socket, ssl.SSLSocket):
            return False  # already on HTTPS, nothing to do
        parsed = urlparse(self.path)
        if any(parsed.path.startswith(p) for p in self._HTTPS_ONLY_PREFIXES):
            # Build the redirect URL from PUBLIC_DOMAIN, never from the Host header.
            # Omit the port when it's the standard HTTPS port (443) so the URL
            # stays clean; include it otherwise (e.g. 64800 for direct-CDN access).
            port_suffix = f':{HTTPS_PORT}' if HTTPS_PORT != 443 else ''
            location = f'https://{PUBLIC_DOMAIN}{port_suffix}{self.path}'
            self.send_response(308)
            self._send_cors_headers()
            self.send_header('Location', location)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return True
        return False

    # ── P3: Universal security headers ───────────────────────────────────────
    def end_headers(self):
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if isinstance(self.server.socket, ssl.SSLSocket):
            self.send_header('Strict-Transport-Security', _HSTS_HEADER_VALUE)
        # P7: Content-Security-Policy
        # All fonts/scripts/styles are now first-party (snippet pages load
        # /fluxdrop_pp/assets/*). 'unsafe-inline' is still required because the
        # snippet pages carry inline <script>/<style> blocks — drop it once those
        # are externalised too (audit B9).
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        # User uploads served as-is (CatBox, CDN folder) share this origin
        # with the app, and the policy above allows inline script: an
        # uploaded .html would run next to the FluxDrop login. A second
        # policy only tightens: 'sandbox' gives them an opaque origin.
        _p = urlparse(getattr(self, 'path', '') or '').path
        if _p.startswith(('/' + CATBOX_UPLOAD_DIR.strip('/') + '/', '/cdn/')):
            self.send_header('Content-Security-Policy', 'sandbox')
        super().end_headers()

    def _send_response(self, status_code, content, content_type='application/json', vary=None):
        """Send an HTTP response, transparently gzip-encoding when the client
        supports it and the payload is a compressible type ≤ _GZIP_MAX_INLINE.

        *content* may be a ``str`` (encoded to UTF-8 here) or ``bytes``.
        Gzip is opt-in via the client's ``Accept-Encoding: gzip`` header so
        existing callers without that header continue to receive plain text —
        no breaking change.
        """
        # Append charset for text responses so browsers don't guess the encoding
        if content_type.startswith('text/') and 'charset' not in content_type:
            content_type = content_type + '; charset=utf-8'

        if isinstance(content, str):
            body = content.encode('utf-8')
        else:
            body = content  # already bytes (e.g. pre-read file data)

        # Determine whether we can gzip this response.
        # Strip the charset suffix for the MIME lookup.
        mime_base = content_type.split(';')[0].strip()
        accept_enc = self.headers.get('Accept-Encoding', '')
        can_gzip = (
            'gzip' in accept_enc
            and mime_base in _GZIP_COMPRESSIBLE
            and _GZIP_MIN_SIZE <= len(body) <= _GZIP_MAX_INLINE
        )

        if can_gzip:
            try:
                body = _gzip_mod.compress(body, compresslevel=6)
                use_gzip = True
            except Exception:
                use_gzip = False
        else:
            use_gzip = False

        try:
            self.send_response(status_code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            if use_gzip:
                self.send_header('Content-Encoding', 'gzip')
            # vary: request headers that changed this response (beyond gzip)
            _vary = ', '.join(v for v in (vary, 'Accept-Encoding' if use_gzip else None) if v)
            if _vary:
                self.send_header('Vary', _vary)
            self._send_cors_headers()
            # Security headers (X-Frame-Options, HSTS, CSP, etc.) are sent
            # automatically by the end_headers() override — no duplicates needed here.
            self.end_headers()
            # HEAD must send the same headers a GET would (including this
            # Content-Length) but MUST NOT send a body. Writing the body
            # anyway would desync HTTP/1.1 keep-alive: the client won't read
            # body bytes for a HEAD response, so those bytes are left
            # unconsumed and corrupt the framing of whatever request that
            # connection serves next.
            if self.command != 'HEAD':
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
            # Client closed the connection before we finished writing.
            # (e.g. after a 460 chunk-hash mismatch). Not an error on our side.
            pass

    # ── B15: trusted client IP ───────────────────────────────────────────────
    def _client_ip(self) -> str:
        """The IP to use for rate-limiting, blacklisting, and access logging.

        server_http.py / server_https.py sit in front of this server and proxy
        over loopback, so self.client_address[0] is '127.0.0.1' for every
        request that came through the public entrypoint — rate limits and IP
        bans keyed on that are a single global bucket / a no-op. Those proxies
        set X-Forwarded-For to the real peer they saw, so trust it, but ONLY
        when the direct connection actually is the loopback proxy — otherwise
        a client hitting this port directly could spoof the header to dodge
        its own rate limit or blacklist entry.
        """
        peer = self.client_address[0]
        if peer in ('127.0.0.1', '::1'):
            forwarded = self.headers.get('X-Forwarded-For', '').split(',')[0].strip()
            if forwarded:
                return forwarded
        return peer

    # --- Authentication Middleware ---
    def _session_token(self):
        """The session token this request carries (header, else ?token=), or None."""
        auth_header = self.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            return auth_header.split(' ', 1)[1]
        return parse_qs(urlparse(self.path).query).get('token', [None])[0]

    def _check_token_auth(self):
        """Checks for a Bearer token and validates it.

        The token may be supplied either as an "Authorization: Bearer ..." header
        (preferred) or as a ``?token=...`` query parameter which is useful for
        downloads opened in a new tab where headers are not preserved.
        """
        token = self._session_token()
        if not token:
            return None # No token provided

        with _db_connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT user_id FROM sessions JOIN users ON users.id = user_id "
                "WHERE session_token = ? AND expires_at > CURRENT_TIMESTAMP AND deleted_at IS NULL",
                (_hash_session_token(token),)    # ← P1: compare hash, not raw
            )
            result = cursor.fetchone()
            if result:
                logging.debug(f"Token auth success for user_id '{result[0]}'")
                return result[0] # Return user_id

        logging.warning(f"Token auth failed for token '{token[:8]}…'")
        return None

    def _check_admin_auth(self) -> "dict | None":
        """Validate Bearer token and require is_admin=1. Sends 401/403 on failure."""
        auth_header = self.headers.get('Authorization')
        token = None
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1]
        if not token:
            self._send_response(401, json.dumps({'error': 'Authentication required.'}), 'application/json')
            return None
        with _db_connect() as conn:
            row = conn.execute(
                '''SELECT u.id, u.is_admin FROM sessions s
                   JOIN users u ON u.id = s.user_id
                   WHERE s.session_token = ? AND s.expires_at > CURRENT_TIMESTAMP AND u.deleted_at IS NULL''',
                (_hash_session_token(token),)   # ← P1: hash before comparing, same as _check_token_auth
            ).fetchone()
        if not row:
            self._send_response(401, json.dumps({'error': 'Invalid or expired token.'}), 'application/json')
            return None
        user_id, is_admin = row
        if not is_admin:
            self._send_response(403, json.dumps({'error': 'Admin access required.'}), 'application/json')
            return None
        return {'id': user_id, 'is_admin': True}

    def _handle_status_page(self):
        """GET /status — render the system status page."""
        try:
            html = _build_status_page()
            self._send_response(200, html, 'text/html')
        except Exception:
            logging.exception("Failed to render status page")
            self._send_response(500, '<h1>Status page error</h1>', 'text/html')

    def _handle_active_notice(self) -> None:
        """GET /api/v1/notice — the current site-wide notice, or null.

        Deliberately public and unauthenticated: the whole point is that a
        visitor sees "we are down for maintenance" BEFORE trying to sign in or
        start a 10 GB upload.

        Returns the newest non-expired message_board row with show_modal set,
        so posting a new notice supersedes the previous one without having to
        delete it first. Clearing is either DELETE /api/v1/board/<id> or simply
        letting expires_at pass.
        """
        try:
            with _db_connect() as conn:
                row = conn.execute(
                    """SELECT id, posted_at, level, title, body, expires_at, i18n
                         FROM message_board
                        WHERE show_modal = 1
                          AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)
                     ORDER BY id DESC
                        LIMIT 1"""
                ).fetchone()
        except Exception:
            logging.exception('Failed to fetch active notice')
            return self._send_response(
                500, json.dumps({'error': 'Internal server error.'}), 'application/json')
        if not row:
            return self._send_response(200, json.dumps({'notice': None}), 'application/json')
        nid, posted_at, level, title, body, expires_at, i18n_raw = row
        try:
            i18n = json.loads(i18n_raw) if i18n_raw else {}
        except Exception:
            i18n = {}   # corrupt blob must not break the notice for everyone
        return self._send_response(200, json.dumps({'notice': {
            'id':         nid,
            'posted_at':  posted_at,
            'level':      level,
            'title':      title,
            'body':       body,
            'expires_at': expires_at,
            'i18n':       i18n,
        }}), 'application/json')

    def _handle_status_json(self):
        """GET /api/v1/status.json — lightweight JSON snapshot for AJAX polling.

        Returns current live metrics (no auth required — same info as /status page)
        plus the 90-day daily uptime history from the DB.
        """
        # HTTPS gets a real TLS handshake, not a bare connect() — see
        # _probe_tls() for why a TCP connect cannot tell a serving listener
        # apart from one whose accept loop has stopped.
        http_up  = _probe_tcp(HTTP_PORT)
        https_up = _probe_tls(HTTPS_PORT)

        # Memory
        mem_pct = 0
        try:
            mem = {}
            with open('/proc/meminfo') as f:
                for line in f:
                    k, v = line.split(':', 1)
                    mem[k.strip()] = int(v.strip().split()[0]) * 1024
            tot = mem.get('MemTotal', 0)
            avail = mem.get('MemAvailable', 0)
            mem_pct = round((tot - avail) / tot * 100) if tot else 0
        except Exception:
            pass

        # Disk
        disk_pct = 0
        try:
            st = os.statvfs(SERVE_ROOT)
            total = st.f_frsize * st.f_blocks
            avail_b = st.f_frsize * st.f_bavail
            disk_pct = round((total - avail_b) / total * 100) if total else 0
        except Exception:
            pass

        # DB liveness
        db_ok = True
        try:
            with _db_connect() as conn:
                conn.execute("SELECT 1")
        except Exception:
            db_ok = False

        # DB stats (user/session/share counts) — the initial /status page render
        # (_build_status_page) has always computed these, but this polling
        # endpoint never returned them even though the client's refreshStatus()
        # was already written to expect them (by element id). Result: 30s after
        # page load, the correctly-rendered initial numbers got overwritten with
        # the literal text "undefined" — worse than just not updating.
        user_count = active_sessions = active_shares = total_share_views = 0
        try:
            with _db_connect() as conn:
                user_count        = conn.execute("SELECT COUNT(*) FROM users WHERE deleted_at IS NULL").fetchone()[0]
                active_sessions   = conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE expires_at > CURRENT_TIMESTAMP"
                ).fetchone()[0]
                active_shares     = conn.execute(
                    "SELECT COUNT(*) FROM shared_links WHERE (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)"
                ).fetchone()[0]
                total_share_views = conn.execute(
                    "SELECT COALESCE(SUM(access_count),0) FROM shared_links"
                ).fetchone()[0]
        except Exception:
            pass

        # File counts — same background cache _build_status_page() reads, so
        # this is O(1) and never blocks the request even on a cold cache.
        fluxdrop_files, _fluxdrop_size = _dir_cache_get(os.path.join(SERVE_ROOT, 'FluxDrop'))
        catbox_files,   _catbox_size   = _dir_cache_get(os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR))

        # CPU load
        loads = [0.0, 0.0, 0.0]
        try:
            with open('/proc/loadavg') as f:
                parts = f.read().split()
            loads = [float(parts[0]), float(parts[1]), float(parts[2])]
        except Exception:
            pass

        # Server uptime
        srv_uptime_secs = int(time.time() - _SERVER_START_TIME)

        if http_up and https_up and db_ok:
            overall = 'ok'
        elif not http_up or not https_up:
            overall = 'down'
        else:
            overall = 'degraded'

        history = _get_status_history(90)

        with _net_state_lock:
            _s_net_ok  = _net_monitor_state['ok']
            _s_net_lat = _net_monitor_state['latency_ms']
            _s_outage  = _net_monitor_state['outage_id'] is not None

        payload = {
            'server_version': SERVER_VERSION,
            'overall': overall,
            'http_up': http_up,
            'https_up': https_up,
            'db_ok': db_ok,
            'mem_pct': mem_pct,
            'disk_pct': disk_pct,
            'cpu_load_1': loads[0],
            'cpu_load_5': loads[1],
            'cpu_load_15': loads[2],
            'srv_uptime_secs': srv_uptime_secs,
            'user_count': user_count,
            'active_sessions': active_sessions,
            'active_shares': active_shares,
            'total_share_views': total_share_views,
            'fluxdrop_files': fluxdrop_files,
            'catbox_files': catbox_files,
            'history': history,
            'uptime': {k: v for k, v in _compute_uptime(90).items()
                       if not k.endswith('intervals')},
            'incidents': _get_recent_incidents(10),
            'board': _get_message_board(5),
            'net_ok':         _s_net_ok,
            'net_latency_ms': _s_net_lat,
            'net_outage_now': _s_outage,
            'net_outages':    _get_net_outages(days=7),
            'net_day_hist':   _get_net_history_by_day(days=90),
        }
        self._send_response(200, json.dumps(payload))

    def _handle_status_day_json(self, date_str: str) -> None:
        """GET /api/v1/status/day/<YYYY-MM-DD> — all raw samples for one day.

        Returns a list of sample objects sorted oldest-first, each with:
          sampled_at, status, http_up, https_up, db_ok, mem_pct, disk_pct, cause
        No auth required (same visibility as /status).
        """
        if not _re.match(r'^\d{4}-\d{2}-\d{2}$', date_str):
            self._send_response(400, json.dumps({'error': 'invalid date'}), 'application/json')
            return
        try:
            with _db_connect() as conn:
                rows = conn.execute(
                    """SELECT sampled_at, status, http_up, https_up,
                              db_ok, mem_pct, disk_pct, cause, net_ok
                       FROM status_snapshots
                       WHERE date(sampled_at, 'localtime') = ?
                       ORDER BY sampled_at ASC""",
                    (date_str,)
                ).fetchall()
        except Exception:
            self._send_response(500, json.dumps({'error': 'db error'}), 'application/json')
            return

        samples = []
        for r in rows:
            samples.append({
                'sampled_at': r[0],
                'status':     r[1],
                'http_up':    bool(r[2]),
                'https_up':   bool(r[3]),
                'db_ok':      bool(r[4]),
                'mem_pct':    r[5],
                'disk_pct':   r[6],
                'cause':      r[7],
                'net_ok':     bool(r[8]) if r[8] is not None else True,
            })

        # Fetch net outage windows that overlap with this day (localtime)
        # started_at/ended_at are Unix timestamps; convert to localtime ISO strings for the client
        day_start = datetime.strptime(date_str, '%Y-%m-%d')
        day_end   = day_start + timedelta(days=1)
        # time.mktime() treats naive datetime as local time — correct for any timezone/DST
        ts_start = time.mktime(day_start.timetuple())
        ts_end   = time.mktime(day_end.timetuple())
        net_windows = []
        try:
            with _db_connect() as conn2:
                net_rows = conn2.execute(
                    """SELECT started_at, COALESCE(ended_at, ?), duration_sec
                       FROM net_outages
                       WHERE started_at < ? AND (ended_at IS NULL OR ended_at > ?)
                       ORDER BY started_at ASC""",
                    (time.time(), ts_end, ts_start)
                ).fetchall()
            for nr in net_rows:
                net_windows.append({
                    'started_ts':   float(nr[0]),
                    'ended_ts':     float(nr[1]),
                    'duration_sec': nr[2],
                })
        except Exception:
            logging.exception('status/day: failed to fetch net_windows')

        self._send_response(200, json.dumps({'date': date_str, 'samples': samples, 'net_windows': net_windows}), 'application/json')

    def _handle_net_outage_note(self, outage_id: str) -> None:
        """POST /api/v1/net_outage/<id>/note  {"note": "..."}  — admin only."""
        if not _rate_limit(self._client_ip(), "api"):
            self._send_response(429, json.dumps({'error': 'Too many requests.'}), 'application/json')
            return
        user = self._check_admin_auth()
        if not user:
            return
        cl = int(self.headers.get('Content-Length', 0))
        if cl > 4096:
            self._send_response(413, json.dumps({'error': 'Request too large.'}), 'application/json')
            return
        try:
            body = json.loads(self.rfile.read(cl))
            note = str(body.get('note', '') or '').strip() or None
            oid  = int(outage_id)
        except Exception:
            self._send_response(400, json.dumps({'error': 'bad request'}), 'application/json')
            return
        try:
            with _db_connect() as conn:
                conn.execute('UPDATE net_outages SET note=? WHERE id=?', (note, oid))
                conn.commit()
        except Exception:
            self._send_response(500, json.dumps({'error': 'db error'}), 'application/json')
            return
        self._send_response(200, json.dumps({'ok': True, 'id': oid, 'note': note}), 'application/json')

    def _handle_board_post(self) -> None:
        """POST /api/v1/board  {level, title, body}  — admin only."""
        if not _rate_limit(self._client_ip(), 'api'):
            return self._send_response(429, json.dumps({'error': 'Rate limit exceeded.'}))
        user = self._check_admin_auth()
        if not user:
            return
        cl = int(self.headers.get('Content-Length', 0))
        if cl <= 0 or cl > MAX_JSON_BODY:
            return self._send_response(400, json.dumps({'error': 'Invalid body.'}))
        try:
            data = json.loads(self.rfile.read(cl))
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))
        level = str(data.get('level', 'info'))
        title = str(data.get('title', '')).strip()
        body  = str(data.get('body', '') or '').strip() or None
        if level not in ('info', 'warning', 'critical', 'ok'):
            level = 'info'
        if not title:
            return self._send_response(400, json.dumps({'error': 'title is required.'}))
        if len(title) > 200:
            return self._send_response(400, json.dumps({'error': 'title too long (max 200).'}))
        if body and len(body) > 2000:
            return self._send_response(400, json.dumps({'error': 'body too long (max 2000).'}))

        # show_modal promotes this post from a /status board entry to a modal
        # shown to every FluxDrop visitor. Expiry is optional; without it the
        # notice stays up until deleted.
        show_modal = 1 if data.get('show_modal') else 0
        expires_at, err = _parse_notice_expiry(data)
        if err:
            return self._send_response(400, json.dumps({'error': err}))
        i18n_json, err = _parse_notice_i18n(data.get('i18n'))
        if err:
            return self._send_response(400, json.dumps({'error': err}))
        try:
            with _db_connect() as conn:
                cur = conn.execute(
                    'INSERT INTO message_board (level, title, body, show_modal, expires_at, i18n) '
                    'VALUES (?, ?, ?, ?, ?, ?)',
                    (level, title, body, show_modal, expires_at, i18n_json)
                )
                conn.commit()
                row_id = cur.lastrowid
            logging.info(f"Board post created by admin {user['id']}: [{level}] {title!r}")
            return self._send_response(200, json.dumps({'ok': True, 'id': row_id}), 'application/json')
        except Exception:
            logging.exception('Failed to create board post')
            return self._send_response(500, json.dumps({'error': 'Internal server error.'}))

    def _handle_board_delete(self, post_id: str) -> None:
        """DELETE /api/v1/board/<id>  — admin only."""
        if not _rate_limit(self._client_ip(), 'api'):
            return self._send_response(429, json.dumps({'error': 'Rate limit exceeded.'}))
        user = self._check_admin_auth()
        if not user:
            return
        try:
            pid = int(post_id)
        except ValueError:
            return self._send_response(400, json.dumps({'error': 'Invalid id.'}))
        try:
            with _db_connect() as conn:
                cur = conn.execute('DELETE FROM message_board WHERE id = ?', (pid,))
                conn.commit()
            if cur.rowcount == 0:
                return self._send_response(404, json.dumps({'error': 'Post not found.'}))
            logging.info(f"Board post {pid} deleted by admin {user['id']}")
            return self._send_response(200, json.dumps({'ok': True}), 'application/json')
        except Exception:
            logging.exception('Failed to delete board post')
            return self._send_response(500, json.dumps({'error': 'Internal server error.'}))

    def _handle_board_update(self, post_id: str) -> None:
        """PATCH /api/v1/board/<id> — admin only.

        Promotes an existing board post to the FluxDrop notice modal, or edits
        a notice that is already showing. Only the keys actually present in the
        body are touched, so the status page can flip show_modal (or extend an
        expiry) without having to resend the whole post and risk clobbering
        fields it didn't render.

        Sending "expires_at": null explicitly clears the expiry; likewise
        "i18n": null drops all translations.
        """
        if not _rate_limit(self._client_ip(), 'api'):
            return self._send_response(429, json.dumps({'error': 'Rate limit exceeded.'}))
        user = self._check_admin_auth()
        if not user:
            return
        try:
            pid = int(post_id)
        except ValueError:
            return self._send_response(400, json.dumps({'error': 'Invalid id.'}))
        try:
            cl = int(self.headers.get('Content-Length', 0))
            if cl <= 0 or cl > MAX_JSON_BODY:
                return self._send_response(400, json.dumps({'error': 'Invalid body.'}))
            data = json.loads(self.rfile.read(cl))
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))
        if not isinstance(data, dict):
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))

        updates = {}
        if 'level' in data:
            lvl = str(data.get('level') or 'info')
            if lvl not in ('info', 'warning', 'critical', 'ok'):
                return self._send_response(400, json.dumps({'error': 'Invalid level.'}))
            updates['level'] = lvl
        if 'title' in data:
            title = str(data.get('title') or '').strip()
            if not title:
                return self._send_response(400, json.dumps({'error': 'title cannot be empty.'}))
            if len(title) > 200:
                return self._send_response(400, json.dumps({'error': 'title too long (max 200).'}))
            updates['title'] = title
        if 'body' in data:
            body = str(data.get('body') or '').strip() or None
            if body and len(body) > 2000:
                return self._send_response(400, json.dumps({'error': 'body too long (max 2000).'}))
            updates['body'] = body
        if 'show_modal' in data:
            updates['show_modal'] = 1 if data.get('show_modal') else 0
        if 'expires_in_hours' in data or 'expires_at' in data:
            exp, err = _parse_notice_expiry(data)
            if err:
                return self._send_response(400, json.dumps({'error': err}))
            updates['expires_at'] = exp
        if 'i18n' in data:
            i18n_json, err = _parse_notice_i18n(data.get('i18n'))
            if err:
                return self._send_response(400, json.dumps({'error': err}))
            updates['i18n'] = i18n_json

        if not updates:
            return self._send_response(400, json.dumps({'error': 'No supported fields to update.'}))

        cols = ', '.join(f'{k} = ?' for k in updates)
        try:
            with _db_connect() as conn:
                cur = conn.execute(f'UPDATE message_board SET {cols} WHERE id = ?',
                                   (*updates.values(), pid))
                conn.commit()
            if cur.rowcount == 0:
                return self._send_response(404, json.dumps({'error': 'Post not found.'}))
        except Exception:
            logging.exception('Failed to update board post')
            return self._send_response(500, json.dumps({'error': 'Internal server error.'}))
        logging.info(f"Board post {pid} updated by admin {user['id']}: {sorted(updates)}")
        return self._send_response(200, json.dumps({'ok': True, 'id': pid,
                                                    'updated': sorted(updates)}),
                                   'application/json')

    def _handle_incident_create(self) -> None:
        """POST /api/v1/incident  {cause, started_at, ended_at?, severity}  — admin only.

        Inserts a manual entry into the incidents table so planned maintenance
        and missed outages appear in the incident log on the status page.
        started_at / ended_at are local-time strings (YYYY-MM-DDTHH:MM) from
        the browser datetime-local input — stored as-is (treated as local by
        the existing incident rendering logic).
        """
        if not _rate_limit(self._client_ip(), 'api'):
            return self._send_response(429, json.dumps({'error': 'Rate limit exceeded.'}))
        user = self._check_admin_auth()
        if not user:
            return
        cl = int(self.headers.get('Content-Length', 0))
        if cl <= 0 or cl > MAX_JSON_BODY:
            return self._send_response(400, json.dumps({'error': 'Invalid body.'}))
        try:
            data = json.loads(self.rfile.read(cl))
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))
        cause    = str(data.get('cause', '')).strip()
        started  = str(data.get('started_at', '')).strip()
        ended    = str(data.get('ended_at', '') or '').strip() or None
        severity = str(data.get('severity', 'degraded'))
        if not cause:
            return self._send_response(400, json.dumps({'error': 'cause is required.'}))
        if not started:
            return self._send_response(400, json.dumps({'error': 'started_at is required.'}))
        if severity not in ('degraded', 'critical'):
            severity = 'degraded'
        # Normalise datetime-local T separator to space for DB consistency
        started = started.replace('T', ' ')
        if ended:
            ended = ended.replace('T', ' ')
        try:
            with _db_connect() as conn:
                # Reuse the incident_log table (same schema used by the automatic monitor)
                cur = conn.execute(
                    '''INSERT INTO incident_log (cause, started_at, resolved_at, severity, detail)
                       VALUES (?, ?, ?, ?, ?)''',
                    (cause, started, ended, severity, '(manual entry)')
                )
                conn.commit()
                inc_id = cur.lastrowid
            logging.info(
                f"Manual incident created by admin {user['id']}: "
                f"[{severity}] {cause!r} {started}–{ended or 'open'}"
            )
            return self._send_response(200, json.dumps({'ok': True, 'id': inc_id}), 'application/json')
        except Exception:
            logging.exception('Failed to create manual incident')
            return self._send_response(500, json.dumps({'error': 'Internal server error.'}))

    # --- Chunked / Resumable Upload API ---


    def _check_upload_session_auth(self, session: dict) -> tuple[bool, str]:
        """Verify the caller is allowed to interact with this upload session.

        Rules:
          • owner_type == 'user' or 'catbox'  → must present a valid session token
            whose user_id matches session['owner_ref'].
          • owner_type == 'share' (anon path)  → session['anon_device_token'] must be
            present and must match the X-Anon-Device-Token request header.

        Returns (ok: bool, reason: str).
        """
        owner_type = session.get('owner_type')
        if owner_type in ('user', 'catbox'):
            user_id = self._check_token_auth()
            if user_id is None:
                return False, 'Unauthorized: valid session token required.'
            if str(user_id) != str(session.get('owner_ref')):
                return False, 'Forbidden: session token does not match upload owner.'
            return True, ''
        elif owner_type == 'share':
            expected = session.get('anon_device_token')
            if not expected:
                # Should not happen, but treat as a server-side bug
                return False, 'Upload session has no device token (internal error).'
            provided = self.headers.get('X-Anon-Device-Token', '').strip()
            if not provided:
                return False, 'Unauthorized: X-Anon-Device-Token header required for anonymous uploads.'
            if not secrets.compare_digest(expected, provided):
                return False, 'Forbidden: device token mismatch.'
            return True, ''
        return False, f'Unknown owner_type: {owner_type}'

    def handle_upload_session_config(self):
        """GET /api/v1/upload_session/config
        Returns server-side upload configuration so clients can compute
        total_chunks correctly before calling /init.  No auth required —
        these are non-sensitive server constants, equivalent to advertising
        API limits in a public spec.
        """
        return self._send_response(200, json.dumps({
            'chunk_size':     UPLOAD_CHUNK_SIZE,
            'session_ttl':    UPLOAD_SESSION_TTL,
            'max_chunk_size': UPLOAD_CHUNK_SIZE * 2,  # mirrors the 413 guard in handle_upload_session_chunk
        }))

    def handle_upload_speed_probe(self):
        """POST /api/v1/upload_session/speed_probe
        Accepts an arbitrary binary payload (up to 2 MB) and immediately
        discards it, returning the number of bytes received.  Used by the
        client to measure real upload bandwidth before the first chunk so
        the ETA seed is accurate rather than a hardcoded guess.
        No auth required — payload is discarded, no storage is touched.
        """
        MAX_PROBE = 2 * 1024 * 1024  # 2 MB hard cap
        content_length = int(self.headers.get('Content-Length', 0))
        if content_length < 0 or content_length > MAX_PROBE:
            return self._send_response(400, json.dumps({'error': 'Probe payload must be 1 B – 2 MB.'}))
        # Read and immediately discard — we only care about the timing
        _ = self.rfile.read(content_length)
        return self._send_response(200, json.dumps({'bytes_received': content_length}))

    def handle_upload_session_init(self):
        """POST /api/v1/upload_session/init
        Body JSON:
          filename      — original filename (required)
          dest_path     — server-side destination relative to owner's root (required)
          total_size    — total file size in bytes (required)
          total_chunks  — number of chunks the client will send (required)
          sha256        — optional whole-file SHA-256 hex for final verification
          owner_type    — 'user' | 'share' | 'catbox'
          share_token   — required when owner_type == 'share'

        Auth rules:
          • owner_type 'user'/'catbox' → valid Bearer session token required (registered users only).
          • owner_type 'share'         → share must have allow_anon_upload OR (allow_auth_upload
            AND a valid session token). The server mints an anon_device_token returned to the
            caller; the client must store it and send it as X-Anon-Device-Token on every subsequent
            chunk/complete/status call.  Cross-device resume is intentionally not supported for
            anonymous uploads because the token cannot be transferred.

        Returns JSON: { upload_token, chunk_size, total_chunks [, anon_device_token] }
        """
        user_id = self._check_token_auth()
        try:
            length = int(self.headers.get('Content-Length', 0))
            if length <= 0 or length > MAX_JSON_BODY:
                return self._send_response(400, json.dumps({'error': 'Invalid or missing request body.'}))
            data   = json.loads(self.rfile.read(length))
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON body.'}))

        filename     = data.get('filename', '').strip()
        dest_rel     = data.get('dest_path', '').strip()
        total_size   = int(data.get('total_size', -1))
        total_chunks = int(data.get('total_chunks', -1))
        sha256_final = data.get('sha256') or None
        owner_type   = data.get('owner_type', 'user')
        share_token  = data.get('share_token', '')

        if not filename or not dest_rel or total_chunks < 0:
            return self._send_response(400, json.dumps({'error': 'filename, dest_path, total_chunks required.'}))
            # total_chunks == 0 is valid for zero-byte files; we special-case assembly below.

        # ── Adaptive chunk size ──────────────────────────────────────────────
        # The client measures its own upload throughput via /speed_probe and
        # sends a preferred_chunk_size derived from it (small for a slow
        # connection, larger for a fast one) instead of always getting the
        # flat UPLOAD_CHUNK_SIZE regardless of measured speed. Clamped to the
        # SAME UPLOAD_CHUNK_SIZE*2 ceiling handle_upload_session_chunk already
        # enforces (see its 413 guard) — so that handler needs zero changes;
        # a per-session chunk_size can never exceed what it already allows.
        _MIN_CHUNK_SIZE = 32 * 1024  # 32 KB floor — matches the client's MIN_CHUNK_SIZE
        preferred_chunk_size = data.get('preferred_chunk_size')
        if preferred_chunk_size:
            try:
                chunk_size = max(_MIN_CHUNK_SIZE, min(int(preferred_chunk_size), UPLOAD_CHUNK_SIZE * 2))
            except (TypeError, ValueError):
                chunk_size = UPLOAD_CHUNK_SIZE
        else:
            chunk_size = UPLOAD_CHUNK_SIZE

        # Authoritative total_chunks, derived from total_size and the chunk_size
        # actually being used — NOT trusted from the client's own total_chunks
        # field, which was previously stored/echoed verbatim with no
        # cross-validation against total_size at all.
        total_chunks = 0 if total_size <= 0 else (math.ceil(total_size / chunk_size) or 1)

        if owner_type in ('user', 'catbox') and user_id and self._policy_denied(user_id):
            return

        anon_device_token: str | None = None

        # Resolve absolute dest_path and owner_ref
        if owner_type == 'user':
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Unauthorized: registered users only.'}))
            base_fs = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))
            dest_path = os.path.normpath(os.path.join(base_fs, dest_rel.lstrip('/')))
            if not _is_within(base_fs, dest_path):
                return self._send_response(400, json.dumps({'error': 'Invalid dest_path.'}))
            owner_ref = str(user_id)

            _user_quota_row = None
            with _db_connect() as conn:
                _user_quota_row = conn.execute(
                    'SELECT quota_bytes FROM users WHERE id = ?', (user_id,)
                ).fetchone()
            _quota = (_user_quota_row[0] if _user_quota_row and _user_quota_row[0] else _compute_dynamic_quota())
            _usage = _get_user_disk_usage(user_id)
            if _usage >= _quota:
                return self._send_response(507, json.dumps({
                    'error': f'Storage quota exceeded ({_usage // (1024**2)} MB used of {_quota // (1024**2)} MB). '
                             f'Existing files are kept. New uploads are paused until quota increases.'
                }))

        elif owner_type == 'share':
            share = _get_share(share_token)
            if not share or not share['is_dir']:
                return self._send_response(404, json.dumps({'error': 'Share not found.'}))
            # Determine whether this caller is allowed to upload to this share
            anon_ok = bool(share['allow_anon_upload'])
            auth_ok = bool(share['allow_auth_upload']) and user_id is not None
            if not anon_ok and not auth_ok:
                return self._send_response(403, json.dumps({'error': 'Uploads not permitted on this share.'}))
            owner_id_s = share['owner_id']
            base_path_str = share['path']
            if base_path_str.startswith('/cdn'):
                owner_root = os.path.normpath(CDN_UPLOAD_DIR)
                base_fs = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, base_path_str[len('/cdn'):].lstrip('/')))
            else:
                owner_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(owner_id_s)))
                base_fs = os.path.normpath(os.path.join(owner_root, base_path_str.lstrip('/')))
            dest_path = os.path.normpath(os.path.join(base_fs, dest_rel.lstrip('/')))
            # base_fs comes from a stored share row; dest_path from the caller.
            # Both must stay inside the share owner's own storage root.
            if not _is_within(owner_root, base_fs) or not _is_within(base_fs, dest_path):
                return self._send_response(400, json.dumps({'error': 'Invalid dest_path.'}))
            owner_ref = share_token
            # Always mint a device token for share uploads; the client stores it locally.
            # For authenticated visitors it still acts as the binding token — keeps the
            # logic uniform and avoids leaking which device a session belongs to.
            anon_device_token = secrets.token_urlsafe(32)
            # Files uploaded into a share land in the owner's storage — count
            # them against the owner's quota (visitors have none of their own).
            _q_err = self._owner_quota_error(owner_id_s, max(total_size, 0))
            if _q_err:
                return self._send_response(507, json.dumps({'error': _q_err}))

        elif owner_type == 'catbox':
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Unauthorized: registered users only.'}))
            file_ext  = os.path.splitext(filename)[1]
            rand_name = secrets.token_urlsafe(6).lower().replace('-','').replace('_','')
            dest_path = os.path.normpath(os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR, rand_name + file_ext))
            owner_ref = str(user_id)
            _q_err = self._owner_quota_error(user_id, max(total_size, 0) + catbox_user_bytes(user_id))
            if _q_err:
                return self._send_response(507, json.dumps({'error': 'Storage quota exceeded.'}))
        else:
            return self._send_response(400, json.dumps({'error': f'Unknown owner_type: {owner_type}'}))

        # ── Filesystem conflict guard ─────────────────────────────────────────
        # Catch the two common name-collision errors before any disk allocation:
        #
        #   [Errno 21] Is a directory  — dest_path already exists as a dir.
        #     A file cannot be written where a directory lives.
        #
        #   [Errno 20] Not a directory — a parent path component is a plain
        #     file, so os.makedirs() cannot create the subtree beneath it.
        #
        # Both conditions are user-facing errors (409 Conflict), not server faults.
        if os.path.isdir(dest_path):
            return self._send_response(409, json.dumps({
                'error': (
                    f'"{os.path.basename(dest_path)}" is a folder — '
                    f'cannot upload a file with the same name. '
                    f'Rename or delete the existing folder first.'
                )
            }))

        # Walk parent directories up to (but not including) the user root
        # to detect any ancestor that is a regular file.
        try:
            _parent = os.path.dirname(dest_path)
            # base_fs is only defined for owner_type 'user'/'share' branches above;
            # fall back gracefully for other types.
            _stop = locals().get('base_fs', SERVE_ROOT)
            while _parent and os.path.normpath(_parent) != os.path.normpath(_stop):
                if os.path.isfile(_parent):
                    return self._send_response(409, json.dumps({
                        'error': (
                            f'"{os.path.basename(_parent)}" is a file — '
                            f'cannot create a folder with the same name. '
                            f'Rename or delete the existing file first.'
                        )
                    }))
                _parent = os.path.dirname(_parent)
        except Exception:
            pass   # non-fatal: let _upload_init surface the OS error below

        # Name already taken. on_conflict (own files only — a share
        # uploader never replaces the owner's files):
        #   'rename'  (default) save as "name (1).ext" (see _free_upload_dest)
        #   'ask'     200 {conflict, existing} so the client can ask the user
        #   'replace' upload under a hidden temp name; when complete the old
        #             file goes to the trash and the new one takes its name.
        # CatBox names are random, so none of this applies there.
        if owner_type in ('user', 'share'):
            on_conflict = data.get('on_conflict', 'rename') if owner_type == 'user' else 'rename'
            if os.path.isfile(dest_path) and on_conflict == 'ask':
                st = os.stat(dest_path)
                try:
                    suggested = os.path.basename(_free_upload_dest(dest_path))
                except ValueError:
                    suggested = None
                # 200, not 409: a name clash is a question for the user, not
                # an error (a 409 shows up red in the browser console).
                # No upload_token — nothing has been created yet.
                return self._send_response(200, json.dumps({
                    'conflict': True,
                    'existing': {'name': os.path.basename(dest_path),
                                 'size': st.st_size, 'mtime': st.st_mtime},
                    'suggested_name': suggested,
                }))
            if os.path.isfile(dest_path) and on_conflict == 'replace':
                filename  = os.path.basename(dest_path)
                dest_path = replace_temp_path(dest_path)
            else:
                try:
                    dest_path = _free_upload_dest(dest_path)
                except ValueError as e:
                    return self._send_response(409, json.dumps({'error': str(e)}))
                filename = os.path.basename(dest_path)

        try:
            session = _upload_init(
                filename=os.path.basename(filename),
                dest_path=dest_path,
                total_size=total_size,
                total_chunks=total_chunks,
                sha256_final=sha256_final,
                owner_type=owner_type,
                owner_ref=owner_ref,
                anon_device_token=anon_device_token,
                chunk_size=chunk_size,
            )
            logging.info(f'Upload session init: token={session["upload_token"][:12]}… file={filename} '
                         f'chunks={total_chunks} chunk_size={chunk_size} owner={owner_type}')
            resp: dict = {
                'upload_token': session['upload_token'],
                'chunk_size':   session['chunk_size'],
                'total_chunks': total_chunks,
                'filename':     os.path.basename(filename),
            }
            if anon_device_token:
                resp['anon_device_token'] = anon_device_token
            return self._send_response(200, json.dumps(resp))
        except ValueError as e:
            # ValueError is raised by _upload_init for quota overrun and by
            # the NotADirectoryError handler in _upload_init for path conflicts.
            # Both are client-side problems → 409 Conflict (not 500).
            logging.warning(f'Upload session init rejected: {e}')
            return self._send_response(409, json.dumps({'error': str(e)}))
        except Exception as e:
            logging.exception('Failed to init upload session')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def handle_upload_session_chunk(self, upload_token: str, chunk_index: int):
        """POST /api/v1/upload_session/<token>/chunk/<index>
        Body: raw binary chunk data.
        Headers: Content-Length (required), X-Chunk-SHA256 (optional per-chunk hash).
        Auth: Bearer session token (registered users) or X-Anon-Device-Token (share anon uploads).
        Returns JSON: { chunks_received, missing_chunks }
        """
        session = _upload_get(upload_token)
        if not session:
            return self._send_response(404, json.dumps({'error': 'Upload session not found.'}))
        if session['completed']:
            return self._send_response(409, json.dumps({'error': 'Session already completed.'}))

        ok, reason = self._check_upload_session_auth(session)
        if not ok:
            return self._send_response(403, json.dumps({'error': reason}))

        # Validate chunk index
        if session['total_chunks'] > 0 and chunk_index >= session['total_chunks']:
            return self._send_response(400, json.dumps({'error': f'chunk_index {chunk_index} out of range.'}))

        content_length = int(self.headers.get('Content-Length', 0))
        if content_length < 0:
            return self._send_response(400, json.dumps({'error': 'Content-Length required.'}))
        if content_length == 0:
            # Zero-byte chunk — valid only when the whole file is 0 bytes.
            # Write an empty chunk file so the session can be assembled normally.
            pass
        elif content_length > UPLOAD_CHUNK_SIZE * 2:
            return self._send_response(413, json.dumps({'error': 'Chunk too large.'}))

        if content_length > UPLOAD_CHUNK_SIZE * 2:
            return self._send_response(413, json.dumps({'error': 'Chunk too large.'}))

        # Read raw chunk directly from socket — no /tmp involved
        try:
            self.connection.settimeout(120)   # 2-minute hard deadline per chunk
            data = self.rfile.read(content_length)
            # Restore the handler's normal idle-connection timeout (see class
            # attribute `timeout = 45` above) rather than clearing it to None.
            # BUGFIX: this used to reset to None (unbounded) after a
            # successful read — for the rest of this connection's life (any
            # further keep-alive requests reusing the same TCP connection),
            # a silently-dead peer (phone sleep, NAT mapping expiry, network
            # change) would then block recv() forever instead of being
            # detected and closed, leaking a pool worker permanently. Same
            # underlying risk as the WebSocket tunnel bug fixed elsewhere,
            # just reached via a different code path — and since it only
            # affects one worker at a time rather than growing unbounded, it
            # was easy to miss: the pool just slowly starves over time as
            # more connections get stuck this way, rather than failing loudly.
            self.connection.settimeout(self.timeout)
        except (TimeoutError, OSError) as e:
            logging.warning(f'Chunk {chunk_index} read timeout/error: {e}')
            return self._send_response(408, json.dumps({'error': 'Chunk read timed out. Please retry.'}))

        # Optional per-chunk SHA-256 verification
        expected_sha = self.headers.get('X-Chunk-SHA256', '').strip().lower()
        if expected_sha:
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != expected_sha:
                return self._send_response(460, json.dumps({
                    'error': 'Chunk SHA-256 mismatch.',
                    'expected': expected_sha, 'actual': actual_sha,
                }))

        try:
            updated = _upload_receive_chunk(upload_token, chunk_index, data,
                                            expected_size=content_length)
            status  = _upload_session_status(updated)
            logging.info(f'Chunk received: token={upload_token[:12]}… idx={chunk_index} '
                         f'({len(data)//1024}KB) {len(status["chunks_received"])}/{updated["total_chunks"]}')
            return self._send_response(200, json.dumps(status))
        except KeyError as e:
            # Session disappeared mid-flight — normal when cancel fires concurrently
            logging.info(f'Chunk {chunk_index} for {upload_token[:12]}… dropped: session gone (cancelled)')
            return self._send_response(404, json.dumps({'error': 'Upload session not found (cancelled?)'}))
        except Exception as e:
            logging.exception(f'Failed to receive chunk {chunk_index} for {upload_token[:12]}…')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def handle_upload_session_complete(self, upload_token: str):
        """POST /api/v1/upload_session/<token>/complete
        Assembles all chunks, verifies whole-file SHA-256 if provided, moves to dest_path.
        Auth: Bearer session token (registered users) or X-Anon-Device-Token (share anon uploads).
        Returns JSON: { url, sha256, size }
        """
        session = _upload_get(upload_token)
        if not session:
            return self._send_response(404, json.dumps({'error': 'Upload session not found.'}))
        if session['completed']:
            return self._send_response(409, json.dumps({'error': 'Already completed.'}))

        ok, reason = self._check_upload_session_auth(session)
        if not ok:
            return self._send_response(403, json.dumps({'error': reason}))

        try:
            # _upload_assemble now returns (dest_path, sha256_hex) — the hash is
            # computed inline during the streaming copy so we never re-read the file.
            dest_path, assembly_sha256 = _upload_assemble(upload_token)
        except ValueError as e:
            return self._send_response(422, json.dumps({'error': str(e)}))
        except Exception as e:
            logging.exception('Upload assembly failed')
            return self._send_response(500, json.dumps({'error': str(e)}))

        # A .tar(.gz) gets its preview listing built in the background now,
        # so opening the preview later doesn't wait for decompression.
        archive_tree_prewarm(dest_path)

        # Build public URL
        owner_type = session['owner_type']
        if owner_type == 'catbox':
            rel = os.path.relpath(dest_path, SERVE_ROOT).replace(os.sep, '/')
            file_url = f'{PUBLIC_BASE_URL}/{rel}'
        elif owner_type == 'share':
            share = _get_share(session['owner_ref'])
            owner_id_s = share['owner_id'] if share else 'unknown'
            rel = os.path.relpath(dest_path, os.path.join(SERVE_ROOT, 'FluxDrop', str(owner_id_s))).replace(os.sep, '/')
            file_url = f'{PUBLIC_BASE_URL}/FluxDrop/{owner_id_s}/{rel}'
        else:
            owner_ref = session['owner_ref']
            rel = os.path.relpath(dest_path, os.path.join(SERVE_ROOT, 'FluxDrop', owner_ref)).replace(os.sep, '/')
            file_url = f'{PUBLIC_BASE_URL}/FluxDrop/{owner_ref}/{rel}'

        size = os.path.getsize(dest_path)
        # Re-use the SHA-256 already computed during assembly — no second file read.
        sha256 = assembly_sha256
        if owner_type == 'catbox':
            try:
                catbox_record_upload(os.path.basename(dest_path), session['owner_ref'],
                                     session['filename'], size)
            except Exception:
                logging.exception('catbox_record_upload failed')

        logging.info(f'Upload complete: {dest_path} ({size} bytes) sha256={sha256[:12]}… token={upload_token[:12]}…')
        _fire_upload_notification(
            int(session['owner_ref']) if session['owner_type'] == 'user' else 0,
            rel,
            f"Upload of '{session['filename']}' ({size} bytes) completed."
        )
        return self._send_response(200, json.dumps({'url': file_url, 'sha256': sha256, 'size': size}))

    def handle_upload_session_cancel(self, upload_token: str):
        """DELETE /api/v1/upload_session/<token>
        Immediately cancels an in-progress upload session and cleans up:
          - 'buffer' strategy: deletes the tmp chunk directory.
          - 'direct' strategy: deletes the partial pre-allocated destination file.
        Auth: same rules as chunk upload.
        Returns JSON: { cancelled: true }
        """
        session = _upload_get(upload_token)
        if not session:
            return self._send_response(200, json.dumps({'cancelled': True}))
        if session['completed']:
            return self._send_response(409, json.dumps({'error': 'Session already completed.'}))
 
        ok, reason = self._check_upload_session_auth(session)
        if not ok:
            return self._send_response(403, json.dumps({'error': reason}))
 
        try:
            _cancel_upload_session(upload_token)
            logging.info(f'Upload session cancelled: token={upload_token[:12]}… '
                         f'strategy={session.get("strategy","buffer")}')
            return self._send_response(200, json.dumps({'cancelled': True}))
        except Exception as e:
            logging.exception('Failed to cancel upload session')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def handle_upload_session_status(self, upload_token: str):
        """GET /api/v1/upload_session/<token>/status
        Returns which chunks have been received and which are still missing.
        Auth: Bearer session token (registered users) or X-Anon-Device-Token (share anon uploads).
        Cross-device resume is only supported for registered users (share/anon callers must
        supply the device token they received at init time).
        """
        session = _upload_get(upload_token)
        if not session:
            return self._send_response(404, json.dumps({'error': 'Upload session not found.'}))

        ok, reason = self._check_upload_session_auth(session)
        if not ok:
            return self._send_response(403, json.dumps({'error': reason}))

        return self._send_response(200, json.dumps(_upload_session_status(session)))

    def handle_upload_session_assembly_progress(self, upload_token: str):
        """GET /api/v1/upload_session/<token>/assembly_progress
        Returns in-process assembly/hashing progress so the client can show
        a real ETA during the 'Verifying…' phase.

        Response JSON:
          { bytes_hashed, total_bytes, pct, eta_seconds, done, error }

        The entry exists only while _upload_assemble() is running in another
        thread (triggered by /complete).  If the entry is absent the assembly
        either hasn't started yet or has already finished and been cleared.
        """
        session = _upload_get(upload_token)
        if not session:
            return self._send_response(404, json.dumps({'error': 'Upload session not found.'}))

        ok, reason = self._check_upload_session_auth(session)
        if not ok:
            return self._send_response(403, json.dumps({'error': reason}))

        prog = _assembly_progress_get(upload_token)
        if prog is None:
            # Not in progress — either not started or already cleaned up
            return self._send_response(200, json.dumps({
                'bytes_hashed': 0, 'total_bytes': session['total_size'],
                'pct': 0, 'eta_seconds': None, 'done': bool(session['completed']),
                'error': None,
            }))

        total   = prog['total_bytes'] or session['total_size'] or 1
        hashed  = prog['bytes_hashed']
        pct     = round(hashed / total * 100, 1) if total > 0 else 0
        return self._send_response(200, json.dumps({
            'bytes_hashed': hashed,
            'total_bytes':  total,
            'pct':          pct,
            'eta_seconds':  None,   # server doesn't track its own speed; client computes ETA
            'done':         prog['done'],
            'error':        prog['error'],
        }))

    # --- Static file protection enforcement ---
    def send_head(self):
        """Override send_head to enforce token checks for protected static files.
        We expect a token in the URL query as ?token=...
        """
        # Parse path and possible query string
        parsed = urlparse(self.path)

        # Block ALL direct access to /FluxDrop/ — files there must be accessed
        # only through the authenticated /api/ endpoints, never via a bare URL.
        # This prevents directory listing, guessable paths, and token leaks.
        norm_path = parsed.path.rstrip("/")
        if norm_path.lower().startswith("/fluxdrop"):
            self.send_response(403)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<h1>403 Forbidden</h1><p>Direct access to this area is not permitted. Use the FluxDrop API.</p>"
            )
            return None

        filepath = self.translate_path(parsed.path)

        # If the path is a file under SERVE_ROOT, check protection
        if os.path.isfile(filepath):
            rel = '/' + os.path.relpath(filepath, SERVE_ROOT).replace(os.sep, '/')
            try:
                if _is_file_protected(rel):
                    params = parse_qs(parsed.query)
                    token = params.get('token', [None])[0]
                    if not _check_token_for_file(rel, token):
                        # Deny access
                        self.send_response(403)
                        self._send_cors_headers()
                        self.send_header('Content-Type', 'text/html')
                        self.end_headers()
                        self.wfile.write(b"<h1>403 Forbidden</h1><p>This file requires a valid access token.</p>")
                        return None
            except Exception:
                logging.exception("Error checking file protection")
                self.send_response(500)
                self._send_cors_headers()
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(b"<h1>500 Internal Server Error</h1>")
                return None

        # ── Gzip for static .md files ─────────────────────────────────────────
        # _send_response()'s gzip support (see _GZIP_COMPRESSIBLE etc. above)
        # only ever applied to dynamically-generated API responses — static
        # files, including policy .md docs, are served straight through to
        # super().send_head() below, which has no gzip support at all. Scoped
        # to just .md here (small, text-only, no legitimate Range-request use
        # case) rather than trying to gzip every static asset type.
        if (os.path.isfile(filepath)
                and filepath.lower().endswith('.md')
                and 'gzip' in self.headers.get('Accept-Encoding', '')
                and not self.headers.get('Range')):
            try:
                st = os.stat(filepath)
                if _GZIP_MIN_SIZE <= st.st_size <= _GZIP_MAX_INLINE:
                    with open(filepath, 'rb') as f:
                        raw = f.read()
                    compressed = _gzip_mod.compress(raw, compresslevel=6)
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/markdown; charset=utf-8')
                    self.send_header('Content-Encoding', 'gzip')
                    self.send_header('Vary', 'Accept-Encoding')
                    self.send_header('Content-Length', str(len(compressed)))
                    self.send_header('Last-Modified', _formatdate(st.st_mtime, usegmt=True))
                    # This response's body is gzip-compressed as a whole, so a
                    # byte-range request against it wouldn't return sensible
                    # results — explicitly say we don't support ranges here,
                    # rather than advertising 'bytes' like the uncompressed
                    # fallback below does.
                    self.send_header('Accept-Ranges', 'none')
                    self._send_cors_headers()
                    self.end_headers()
                    self.wfile.write(compressed)
                    return None
            except Exception:
                logging.exception('gzip static-file serving failed for %r — falling back to plain', filepath)
                # Fall through to the normal (uncompressed) path below.

        # Fall back to default behavior
        return super().send_head()

    # --- Main Router (do_*) ---
    def do_OPTIONS(self):
        with blacklist_lock:
            if self._client_ip() in current_blacklist:
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_HEAD(self):
        # Route recognized API paths through their real handler instead of
        # falling straight to the static-file server below. do_GET() has a
        # whole dispatch table of these, but only upload_session_config is
        # mirrored here: it's the one endpoint the client actually calls via
        # HEAD (the offline/online connectivity probe — see script.js
        # probeConnectivity()), and it's known side-effect-free, so it's safe
        # to invoke directly. Without this, that HEAD request always fell
        # through to super().do_HEAD() (plain static-file serving), and since
        # "/api/v1/upload_session/config" isn't a real file on disk, every
        # single connectivity probe 404'd — unconditionally, not just on
        # actual network changes.
        if self.upload_session_config_pattern.match(urlparse(self.path).path):
            with blacklist_lock:
                if self._client_ip() in current_blacklist:
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))
            return self.handle_upload_session_config()

        # Share links: answer HEAD like GET without the body. Download
        # managers and `curl -I` ask HEAD first for the size / type; static
        # serving below doesn't know /share/ and said 404. Not for ?zip
        # (that would build the archive just to throw it away).
        _hp = urlparse(self.path)
        _share_m = self.public_share_pattern.match(_hp.path)
        if _share_m and 'zip' not in parse_qs(_hp.query):
            with blacklist_lock:
                if self._client_ip() in current_blacklist:
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))
            real_wfile, real_end = self.wfile, self.end_headers

            class _Discard:
                def write(self, _b): return len(_b)
                def flush(self): pass

            def _end_then_mute():
                real_end()
                self.wfile = _Discard()   # headers are out; drop the body
            self.end_headers = _end_then_mute
            try:
                return self.handle_public_share(_share_m.group(1), _share_m.group(2), _hp)
            finally:
                self.end_headers = real_end
                self.wfile = real_wfile

        # Ensure CORS and Accept-Ranges headers are present on HEAD responses.
        # patched_end_headers delegates to self.end_headers (the class override)
        # so X-Frame-Options, HSTS, and CSP are included — previously it called
        # super().end_headers() directly, bypassing all security headers.
        def patched_end_headers():
            self.send_header('Accept-Ranges', 'bytes')
            self._send_cors_headers()
            AuthHandler.end_headers(self)   # go through our override, not the base class

        old_end_headers = self.end_headers
        self.end_headers = patched_end_headers
        try:
            return super().do_HEAD()
        finally:
            self.end_headers = old_end_headers

    # ── IP Beacon handlers ────────────────────────────────────────────────────

    def _handle_beacon_register(self):
        """POST /beacon/register  — register a new device, return both tokens.

        Requires a FluxDrop session (Authorization: Bearer <session token>):
        the device is owned by that account, so it's covered by the account's
        data (Privacy Policy 2.9) and removed when the account is deleted.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Sign in to FluxDrop to register a device.'}))
        if not _rate_limit(self._client_ip(), 'beacon_register', max_hits=10):
            return self._send_response(429, json.dumps({'error': 'Too many registrations, try again in a minute.'}))
        length = int(self.headers.get('Content-Length', 0))
        if length > MAX_JSON_BODY:
            return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
        body   = self.rfile.read(length) if length else b''
        try:
            data = json.loads(body) if body else {}
        except Exception:
            data = {}
        label         = str(data.get('label', '')).strip()[:120]
        primary_token = secrets.token_urlsafe(32)
        read_token    = secrets.token_urlsafe(24)
        now           = time.time()
        with _db_connect() as conn:
            cur = conn.execute(
                "INSERT INTO beacon_devices (primary_token, label, created_at, last_seen, user_id) VALUES (?,?,?,?,?)",
                (primary_token, label, now, now, user_id)
            )
            conn.execute(
                "INSERT INTO beacon_read_tokens (read_token, device_id, created_at) VALUES (?,?,?)",
                (read_token, cur.lastrowid, now)
            )
            conn.commit()
        return self._send_response(200, json.dumps({
            'primary_token': primary_token,
            'read_token':    read_token,
            'label':         label,
        }), 'application/json')

    def _handle_beacon_ping(self):
        """POST /beacon/ping  — update IP for a registered device (auth: Bearer primary_token)."""
        auth  = self.headers.get('Authorization', '')
        token = auth.removeprefix('Bearer ').strip()
        if not token:
            return self._send_response(401, json.dumps({'error': 'Missing token'}), 'application/json')
        length = int(self.headers.get('Content-Length', 0))
        if length > MAX_JSON_BODY:
            return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
        body   = self.rfile.read(length) if length else b''
        try:
            data = json.loads(body) if body else {}
        except Exception:
            data = {}
        ip  = self._client_ip()
        ua  = self.headers.get('User-Agent', '')[:256]
        now = time.time()
        with _db_connect() as conn:
            row = conn.execute(
                "SELECT id FROM beacon_devices WHERE primary_token = ?", (token,)
            ).fetchone()
            if not row:
                return self._send_response(403, json.dumps({'error': 'Unknown token'}), 'application/json')
            updates = {'ip': ip, 'user_agent': ua, 'last_seen': now}
            if data.get('label') and str(data['label']).strip():
                updates['label'] = str(data['label']).strip()[:120]
            set_clause = ', '.join(f"{k} = ?" for k in updates)
            conn.execute(
                f"UPDATE beacon_devices SET {set_clause} WHERE id = ?",
                (*updates.values(), row[0])
            )
            conn.commit()
        return self._send_response(200, json.dumps({'ok': True, 'ip': ip}), 'application/json')

    def _handle_beacon_lookup(self):
        """GET /beacon/lookup?token=<primary_or_read_token>  — look up device info."""
        qs    = parse_qs(urlparse(self.path).query)
        token = (qs.get('token') or [''])[0].strip()
        if not token:
            return self._send_response(400, json.dumps({'error': 'token required'}), 'application/json')
        with _db_connect() as conn:
            row = conn.execute(
                "SELECT id, label, ip, user_agent, last_seen, created_at, primary_token "
                "FROM beacon_devices WHERE primary_token = ?", (token,)
            ).fetchone()
            is_owner = row is not None
            if not row:
                row = conn.execute(
                    """SELECT d.id, d.label, d.ip, d.user_agent, d.last_seen,
                              d.created_at, d.primary_token
                       FROM beacon_devices d
                       JOIN beacon_read_tokens r ON r.device_id = d.id
                       WHERE r.read_token = ?""", (token,)
                ).fetchone()
                if row:
                    # Keep the token alive — update last_used so the purge
                    # job doesn't evict it while it's still being polled.
                    conn.execute(
                        'UPDATE beacon_read_tokens SET last_used = ? WHERE read_token = ?',
                        (time.time(), token)
                    )
                    conn.commit()
            if not row:
                return self._send_response(404, json.dumps({'error': 'Token not found'}), 'application/json')
            payload = {
                'label':      row[1],
                'ip':         row[2],
                'user_agent': row[3],
                'last_seen':  row[4],
                'created_at': row[5],
                'online':     (time.time() - row[4]) < 180,
            }
            if is_owner:
                read_tokens = [r[0] for r in conn.execute(
                    "SELECT read_token FROM beacon_read_tokens WHERE device_id = ?", (row[0],)
                ).fetchall()]
                payload['read_tokens']    = read_tokens
                payload['primary_token']  = row[6]
        return self._send_response(200, json.dumps(payload), 'application/json')

    def _handle_beacon_ui(self):
        """GET /beacon/ui  — serve the IP Beacon lookup page.

        No server-side session gate: the page is self-contained JS that reads
        the FluxDrop token from localStorage and calls the API directly.
        Blocking the page load with a 401 just breaks direct navigation; the
        JS already shows the register/lookup UI to everyone and only calls
        session-gated endpoints (e.g. /beacon/register) when a token is
        present in localStorage.
        """
        return self._send_response(
            200,
            _render_snippet('ip_lookup.html', PUBLIC_DOMAIN=PUBLIC_DOMAIN),
            'text/html'
        )

    def _handle_beacon_new_read_token(self):
        """POST /beacon/read_token  — mint a new read token (auth: Bearer primary_token)."""
        auth  = self.headers.get('Authorization', '')
        token = auth.removeprefix('Bearer ').strip()
        if not token:
            return self._send_response(401, json.dumps({'error': 'Missing token'}), 'application/json')
        now = time.time()
        with _db_connect() as conn:
            row = conn.execute(
                "SELECT id FROM beacon_devices WHERE primary_token = ?", (token,)
            ).fetchone()
            if not row:
                return self._send_response(403, json.dumps({'error': 'Unknown token'}), 'application/json')
            new_rt = secrets.token_urlsafe(24)
            conn.execute(
                "INSERT INTO beacon_read_tokens (read_token, device_id, created_at) VALUES (?,?,?)",
                (new_rt, row[0], now)
            )
            conn.commit()
        return self._send_response(200, json.dumps({'read_token': new_rt}), 'application/json')

    def _serve_file_range(self, fs_path: str, range_header: str):
        """Serve a single byte-range slice of a static file as 206 Partial
        Content. Caller must have already confirmed fs_path is a regular
        file and that self.end_headers is patched for this response (CORS /
        Accept-Ranges / security headers).

        Only a single 'bytes=start-end' range is supported — same as
        _handle_trash_stream()'s Range handling elsewhere in this file: an
        unparsable Range header is treated as "whole file" rather than
        rejected, and out-of-bounds start/end are clamped into range rather
        than erroring, except for a start at/past EOF which is genuinely
        unsatisfiable (416). No multipart ranges, no If-Range validation —
        deliberately kept to the same scope as the existing convention.
        """
        try:
            file_size = os.path.getsize(fs_path)
        except OSError:
            return self.send_error(404, "File not found")

        if file_size == 0:
            # An empty file has no satisfiable byte range; the normal 200
            # path already returns a correct (empty) body for it.
            return super().do_GET()

        m = re.match(r'bytes=(\d+)-(\d*)', range_header)
        if m:
            start = int(m.group(1))
            end   = int(m.group(2)) if m.group(2) else file_size - 1
        else:
            start, end = 0, file_size - 1

        if start >= file_size:
            self.send_response(416)
            self.send_header('Content-Range', f'bytes */{file_size}')
            self.end_headers()
            return

        start  = max(0, min(start, file_size - 1))
        end    = max(start, min(end, file_size - 1))
        length = end - start + 1

        mime_type, _ = self.guess_type(fs_path)
        mime_type = mime_type or 'application/octet-stream'

        self.send_response(206)
        self.send_header('Content-Type',   mime_type)
        self.send_header('Content-Range',  f'bytes {start}-{end}/{file_size}')
        self.send_header('Content-Length', str(length))
        self.end_headers()

        if self.command == 'HEAD':
            return

        bufsize = 4 * 1024 * 1024   # 4 MiB read buffer, matches _handle_trash_stream()
        try:
            with open(fs_path, 'rb') as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(bufsize, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        """Routes GET requests to the appropriate handler or serves static files."""
        # Just in case: add the function
        if self._redirect_to_https_if_needed():   # ← P2
            return

        with blacklist_lock:
            if self._client_ip() in current_blacklist:
                return self._send_response(403, json.dumps({"error": "Forbidden"}))
        parsed_url = urlparse(self.path)

        # Status page
        if parsed_url.path == '/status':
            return self._handle_status_page()

        # JSON status API (for AJAX updates and external monitoring)
        if parsed_url.path == '/api/v1/notice':
            return self._handle_active_notice()

        if parsed_url.path == '/api/v1/status.json':
            return self._handle_status_json()

        # Per-day sample detail for the status modal
        _day_m = re.match(r'^/api/v1/status/day/(\d{4}-\d{2}-\d{2})$', parsed_url.path)
        if _day_m:
            return self._handle_status_day_json(_day_m.group(1))

        # Chunked upload session config (no auth — public server constants)
        if self.upload_session_config_pattern.match(parsed_url.path):
            return self.handle_upload_session_config()

        # Chunked upload session status
        us_status = self.upload_session_status_pattern.match(parsed_url.path)
        if us_status:
            return self.handle_upload_session_status(us_status.group(2))

        # Assembly progress (polled by the client during the 'Verifying…' phase)
        us_ap = self.upload_session_assemble_progress_pattern.match(parsed_url.path)
        if us_ap:
            return self.handle_upload_session_assembly_progress(us_ap.group(2))

        # Folder download as ZIP (streaming, STORE compression)
        _zip_m = self.zip_pattern.match(parsed_url.path)
        if _zip_m:
            return self._handle_zip(_zip_m.group(2) or '/')
        _zip_meta_m = self.zip_meta_pattern.match(parsed_url.path)
        if _zip_meta_m:
            return self._handle_zip_meta(_zip_meta_m.group(2) or '/')
        _zip_status_m = self.zip_status_pattern.match(parsed_url.path)
        if _zip_status_m:
            return self._handle_zip_status(_zip_status_m.group(2))
        _zip_stream_m = self.zip_stream_pattern.match(parsed_url.path)
        if _zip_stream_m:
            return self._handle_zip_stream(_zip_stream_m.group(2))
        _zip_report_m = self.zip_report_pattern.match(parsed_url.path)
        if _zip_report_m:
            return self._handle_zip_report(_zip_report_m.group(2))

        # Archive file-tree listing (no full download — reads ZIP central dir only)
        _at_m = self.archive_tree_pattern.match(parsed_url.path)
        if _at_m:
            return self._handle_archive_tree(_at_m.group(2) or '/')

        # Lazy folder size computation
        _fs_m = self.foldersize_pattern.match(parsed_url.path)
        if _fs_m:
            return self._handle_foldersize(_fs_m.group(2) or '/')

        # Auth API calls (e.g., /auth/verify)
        auth_match = self.auth_api_pattern.match(parsed_url.path)
        if auth_match:
            command = auth_match.group(1)
            if command == 'verify':
                return self.handle_auth_verify(parsed_url.query)
            elif command == 'config':
                return self._send_response(200, json.dumps({'google': google_login.enabled()}))
            elif command in ('reset', 'email', 'delete', 'recover'):
                # The token is in the #fragment, so the page asks for its state itself
                return self._send_response(200, _render_snippet('account_page.html', MODE=command), 'text/html')
            elif command == 'google/callback':
                return self.handle_google_callback(parsed_url.query)
            else:
                return self._send_response(405, json.dumps({"error": "Method Not Allowed"}))

        # Share stats endpoint (must come before shares_item_pattern)
        stats_match = self.shares_stats_pattern.match(parsed_url.path)
        if stats_match:
            return self.handle_share_stats(stats_match.group(2))

        # Share list endpoint
        if self.shares_list_pattern.match(parsed_url.path):
            return self.handle_shares_list()

        # Content report form (TOS §6) — public, works for share links and CDN files
        if parsed_url.path in ('/report', '/report/'):
            return self._send_response(200, self._render_report_page(), 'text/html')

        if parsed_url.path == '/api/v1/admin/reports':
            admin = self._check_admin_auth()
            if not admin: return
            status = parse_qs(parsed_url.query).get('status', [None])[0]
            if status not in (None, 'open', 'action_taken', 'dismissed'):
                status = None
            return self._send_response(200, json.dumps({
                'reports':    list_reports(status),
                'open_count': _reports_count_open(),
            }, default=str))

        # Bare /share or /share/ with no token → friendly error page
        if parsed_url.path in ('/share', '/share/'):
            return self._send_response(404, self._render_share_not_found_page(), 'text/html')

        # Public share page / file access
        pub_match = self.public_share_pattern.match(parsed_url.path)
        if pub_match:
            return self.handle_public_share(pub_match.group(1), pub_match.group(2), parsed_url)

        # Trash bin list
        if self.trash_list_pattern.match(parsed_url.path):
            return self._handle_trash_list()

        # GET /api/v1/trash/<id>/file  — stream trashed file for preview
        trash_item_pattern_preview = re.match(r'^/api/v\d/trash/(\d+)/file$', parsed_url.path)
        if trash_item_pattern_preview:
            _sub = parse_qs(parsed_url.query).get('path', [''])[0]
            return self._handle_trash_file_stream(int(trash_item_pattern_preview.group(1)), _sub)

        # GET /api/v1/trash/<id>/list  — list contents of a trashed folder
        trash_folder_list_m = re.match(r'^/api/v\d/trash/(\d+)/list$', parsed_url.path)
        if trash_folder_list_m:
            return self._handle_trash_folder_list(int(trash_folder_list_m.group(1)))

        # GET /api/v1/space_analyze  — top files/folders by size for the space analyzer UI
        if parsed_url.path in ('/api/v1/space_analyze', '/api/v2/space_analyze'):
            return self._handle_space_analyze(parsed_url)

        # Background copy job status poll
        cp_status_m = self.copy_status_pattern.match(parsed_url.path)
        if cp_status_m:
            return self._handle_copy_status(int(cp_status_m.group(2)))

        # FluxDrop API calls
        flux_match = self.fluxdrop_api_pattern.match(parsed_url.path)
        if flux_match:
            return self.handle_fluxdrop_api_get(flux_match)
        
        # User profile / quota info
        if parsed_url.path == '/api/v1/me':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required.'}))
            with _db_connect() as conn:
                row = conn.execute(
                    'SELECT id, username, nickname, email, is_admin, quota_bytes, quota_override, created_at, can_publish, password_hash, google_sub FROM users WHERE id = ?',
                    (user_id,)
                ).fetchone()
            if not row:
                return self._send_response(404, json.dumps({'error': 'User not found.'}))
            uid, uname, nick, email, adm, quota, qover, created, can_pub, pw_hash, gsub = row
            eff_quota = quota if quota else _compute_dynamic_quota()
            usage = _get_user_disk_usage(uid)
            trash_bytes = _trash_size_used(uid)
            return self._send_response(200, json.dumps({
                'id': uid, 'username': uname, 'nickname': nick, 'email': email,
                'is_admin': bool(adm), 'quota_bytes': eff_quota,
                'quota_override': bool(qover), 'usage_bytes': usage,
                'trash_bytes': trash_bytes,
                'created_at': created,
                'can_publish': bool(adm or can_pub),
                'has_password': bool(pw_hash), 'google_linked': bool(gsub),
                'catbox_files': catbox_user_count(uid),
            }))

        if parsed_url.path == '/api/v1/me/export':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required.'}))
            if not _rate_limit(self._client_ip(), 'export', max_hits=5):
                return self._auth_error(429, 'rate')
            return self._send_response(200, json.dumps(accounts.export_data(user_id), ensure_ascii=False, indent=2))
        
        if parsed_url.path == '/api/v1/policy/status':
            return self._handle_policy_status()
        if parsed_url.path == '/api/v1/policy/history':
            return self._send_response(200, json.dumps(_policy_history()))

        # ── Avatar serve: GET /api/v1/avatar/<user_id> ───────────────────────
        # Public: no auth required so avatars load in the login screen too.
        # Returns the stored AVIF/WebP blob or 404 with a JSON body if absent.
        _avatar_m = re.match(r'^/api/v[1-3]/avatar/(\d+)$', parsed_url.path)
        if _avatar_m:
            _av_uid = int(_avatar_m.group(1))
            with _db_connect() as _av_conn:
                _av_row = _av_conn.execute(
                    'SELECT avatar_data, avatar_mime FROM users WHERE id = ? AND deleted_at IS NULL', (_av_uid,)
                ).fetchone()
            if not _av_row or not _av_row[0]:
                return self._send_response(404, json.dumps({'error': 'No avatar'}))
            _av_data, _av_mime = _av_row
            self.send_response(200)
            self.send_header('Content-Type', _av_mime or 'image/avif')
            self.send_header('Content-Length', str(len(_av_data)))
            self.send_header('Cache-Control', 'max-age=86400')
            self._send_cors_headers()
            AuthHandler.end_headers(self)   # security-header override, not the base class
            self.wfile.write(_av_data)
            return

        # ── File info + checksum: GET /api/v1/fileinfo/<path> ────────────────
        # Returns cached CRC-32 (hex), SHA-256 (hex), size, mtime, MIME, and
        # current checksum job status for the requested file.
        # Auth required (user can only query their own files).
        # Checksums are served from the DB cache — no blocking computation.
        # The client triggers on-demand computation via POST /api/v1/checksums/compute
        # and polls this endpoint until the job finishes.
        if parsed_url.path.startswith('/api/v1/fileinfo/') or parsed_url.path == '/api/v1/fileinfo':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required'}))
            # Strip the /api/v1/fileinfo prefix to get the relative file path,
            # then URL-decode so spaces (%20) and non-ASCII (%D1%86…) resolve correctly.
            rel = _up.unquote(parsed_url.path[len('/api/v1/fileinfo'):])
            if not rel or rel == '/':
                return self._send_response(400, json.dumps({'error': 'path required'}))

            # Resolve to an absolute filesystem path (mirrors the download handler)
            if self._cdn_admin_denied(rel):
                return
            if rel.startswith('/cdn'):
                abs_path = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, rel[len('/cdn'):].lstrip('/')))
                cs_key   = rel        # checksum key is the CDN-relative path
                cs_uid   = 0          # CDN checksums stored under uid 0
                # Bounds check — never escape CDN upload dir
                if not abs_path.startswith(os.path.normpath(CDN_UPLOAD_DIR) + os.sep):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))
            else:
                user_dir = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))
                abs_path = os.path.normpath(os.path.join(user_dir, rel.lstrip('/')))
                cs_key   = rel
                cs_uid   = user_id
                # Bounds check — never escape user's own directory
                if not abs_path.startswith(user_dir + os.sep):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))

            # Safety: never escape the storage root
            if os.path.isdir(abs_path):
                return self._send_response(400, json.dumps({'error': 'path is a directory'}))
            if not os.path.isfile(abs_path):
                return self._send_response(404, json.dumps({'error': 'File not found'}))

            try:
                st = os.stat(abs_path)
            except OSError as _oe:
                return self._send_response(404, json.dumps({'error': str(_oe)}))

            # Return cached checksums — no blocking computation.
            crc32_hex  = None
            sha256_hex = None
            try:
                stored = checksum_get(cs_key, cs_uid)
                if stored and checksum_is_fresh(stored, abs_path):
                    crc32_hex  = format(stored['crc32'], '08x') if stored['crc32'] is not None else None
                    sha256_hex = stored.get('sha256')
            except Exception:
                logging.exception('fileinfo: checksum lookup failed for %r', abs_path)

            # Latest job for this file — lets the client show a "Calculating…"
            # indicator and poll until done.
            job_info = None
            try:
                job = checksum_job_get_latest(cs_key, cs_uid)
                if job:
                    job_info = {
                        'id':     job['id'],
                        'status': job['status'],
                        'algos':  job['algos'],
                        'error':  job['error_msg'],
                    }
            except Exception:
                logging.exception('fileinfo: job lookup failed for %r', abs_path)
            # A finished upload is hashed in the background (minutes for tens
            # of GB): report it like a job so the panel shows "Calculating…"
            if crc32_hex is None and not (job_info and job_info['status'] in ('pending', 'running')):
                _up_state = upload_hash_state(cs_key, cs_uid)
                if _up_state:
                    job_info = {'id': None, 'status': _up_state,
                                'algos': 'crc32,sha256', 'error': None, 'after_upload': True}

            mime_guess, _ = mimetypes.guess_type(abs_path)
            try:
                integrity = integrity_open(cs_key, cs_uid, st.st_size, int(st.st_mtime_ns))
            except Exception:
                integrity = None

            payload = {
                'integrity_issue': ({'detected_at': integrity['detected_at']} if integrity else None),
                'name':   os.path.basename(abs_path),
                'size':   st.st_size,
                'mtime':  datetime.fromtimestamp(st.st_mtime).isoformat(timespec='seconds'),
                'crc32':  crc32_hex,
                'sha256': sha256_hex,
                'mime':   mime_guess,
                'job':    job_info,
            }
            return self._send_response(200, json.dumps(payload))

        if parsed_url.path == '/api/v1/admin/users':
            admin = self._check_admin_auth()
            if not admin: return
            with _db_connect() as conn:
                rows = conn.execute(
                    'SELECT id, username, nickname, email, is_admin, quota_bytes, quota_override, created_at, can_publish, deleted_at, deleted_by '
                    'FROM users ORDER BY id'
                ).fetchall()
            out = []
            for r in rows:
                uid, uname, nick, email, adm, quota, qover, created, can_pub, del_at, del_by = r
                eff_quota = quota if quota else _compute_dynamic_quota()
                # Never walk the disk here: a cold cache used to mean one full
                # tree walk per user inside this request, which ran past the
                # reverse proxy's timeout. Cold users come back as null and
                # the panel re-polls while the background scan catches up.
                out.append({'id': uid, 'username': uname, 'nickname': nick, 'email': email,
                            'is_admin': bool(adm), 'quota_bytes': eff_quota, 'quota_override': bool(qover),
                            # a deleted account's files are parked elsewhere
                            'usage_bytes': 0 if del_at else _get_user_disk_usage_nowait(uid), 'created_at': created,
                            'can_publish': bool(can_pub), 'deleted_by': del_by,
                            'deleted_until': del_at + DELETED_ACCOUNT_PURGE_DAYS * 86400 if del_at else None})
            return self._send_response(200, json.dumps({'users': out}))

        # Beacon IP lookup (JSON API)
        if parsed_url.path == '/beacon/lookup':
            return self._handle_beacon_lookup()

        # Beacon UI (session-gated HTML page)
        if parsed_url.path == '/beacon/ui':
            return self._handle_beacon_ui()

        if parsed_url.path == '/api/v1/notifications':
            return self._handle_notifications_list()

        # For any other GET request, assume it's a static file.
        # Policy files (versions.json and *.md under /policies/) must never be
        # cached — the SW and browser must always fetch the current version so
        # that policy-version checks and document rendering are never stale.
        parsed_static = urlparse(self.path)
        static_path   = parsed_static.path.rstrip('/')
        if static_path.endswith('policies/versions.json') or \
                re.search(r'/policies/[^/]+/[^/]+/[^/]+\.md$', static_path):
            def patched_end_headers_nocache():
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Accept-Ranges', 'bytes')
                self._send_cors_headers()
                AuthHandler.end_headers(self)   # keep X-Frame-Options / nosniff / HSTS / CSP
            old_end_headers = self.end_headers
            self.end_headers = patched_end_headers_nocache
            try:
                return super().do_GET()
            finally:
                self.end_headers = old_end_headers

        # Patch end_headers to include CORS and Accept-Ranges, then call base handler.
        def patched_end_headers():
            self.send_header('Accept-Ranges', 'bytes')
            self._send_cors_headers()
            AuthHandler.end_headers(self)   # keep X-Frame-Options / nosniff / HSTS / CSP

        old_end_headers = self.end_headers
        self.end_headers = patched_end_headers
        try:
            # Accept-Ranges: bytes has been advertised above all along, but
            # nothing actually honored a Range request on this catch-all —
            # it fell straight through to SimpleHTTPRequestHandler.do_GET(),
            # and the stdlib has never implemented Range/206 parsing, so a
            # Range request just got the full file back with a 200 anyway.
            # That breaks video/audio seeking and resumable downloads for
            # every static asset served through here, CatBox uploads
            # included. Mirror the single-range, clamped-not-rejected
            # convention _handle_trash_stream() already uses elsewhere in
            # this file, rather than inventing a second one.
            range_header = self.headers.get('Range')
            if range_header:
                fs_path = self.translate_path(self.path)
                if os.path.isfile(fs_path):
                    return self._serve_file_range(fs_path, range_header)
            return super().do_GET()
        finally:
            self.end_headers = old_end_headers

    def do_POST(self):
        """Routes POST requests to the appropriate handler."""
        if self._redirect_to_https_if_needed():   # ← P2
            return

        with blacklist_lock:
            if self._client_ip() in current_blacklist:
                return self._send_response(403, json.dumps({"error": "Forbidden"}))
        parsed_url = urlparse(self.path)

        # Chunked upload session endpoints (before auth so chunk upload works with upload_token)
        if self.upload_session_init_pattern.match(parsed_url.path):
            return self.handle_upload_session_init()
        if self.upload_speed_probe_pattern.match(parsed_url.path):
            return self.handle_upload_speed_probe()
        us_chunk = self.upload_session_chunk_pattern.match(parsed_url.path)
        if us_chunk:
            return self.handle_upload_session_chunk(us_chunk.group(2), int(us_chunk.group(3)))
        us_complete = self.upload_session_complete_pattern.match(parsed_url.path)
        if us_complete:
            return self.handle_upload_session_complete(us_complete.group(2))

        # Auth API calls
        auth_match = self.auth_api_pattern.match(parsed_url.path)
        if auth_match:
            command = auth_match.group(1)
            try:
                # logout doesn't include a JSON body
                if command == 'logout':
                    return self.handle_auth_logout()

                # For register/login we expect a JSON body
                content_len = int(self.headers.get('Content-Length', 0))
                if content_len <= 0:
                    return self._send_response(400, json.dumps({"error": "Empty request body."}))
                if content_len > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({"error": "Request body too large."}))
                post_body = self.rfile.read(content_len)
                try:
                    data = json.loads(post_body)
                    if not isinstance(data, dict):
                        raise ValueError('not an object')
                except Exception:
                    logging.exception("Failed to parse JSON body for auth endpoint")
                    return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))

                if command == 'register':
                    return self.handle_auth_register(data)
                if command == 'verify':
                    return self.handle_auth_verify_confirm(data)
                if command == 'verify_cancel':
                    return self.handle_auth_verify_cancel(data)
                if command == 'login':
                    return self.handle_auth_login(data)
                handler = {
                    'forgot':        self.handle_auth_forgot,
                    'reset_check':   self.handle_auth_reset_check,
                    'reset':         self.handle_auth_reset,
                    'email_check':   self.handle_auth_email_check,
                    'email':         self.handle_auth_email_confirm,
                    'delete_check':  self.handle_auth_delete_check,
                    'delete':        self.handle_auth_delete,
                    'recover_send':  self.handle_auth_recover_send,
                    'recover_check': self.handle_auth_recover_check,
                    'recover':       self.handle_auth_recover,
                    'google/start':  self.handle_google_start,
                    'google/finish': self.handle_google_finish,
                    'google/link':   self.handle_google_link,
                    'google/signup': self.handle_google_signup,
                }.get(command)
                if handler:
                    return handler(data)
                return self._send_response(404, json.dumps({"error": "Not Found"}))
            except Exception:
                logging.exception("Unexpected error handling auth request")
                return self._send_response(500, json.dumps({"error": "Internal server error"}))

        # Download-token minting endpoint
        dt_match = self.download_token_pattern.match(parsed_url.path)
        if dt_match:
            return self.handle_mint_download_token()

        if parsed_url.path == '/api/v1/me/delete':
            return self._handle_me_delete()
        _adm_restore = re.match(r'^/api/v1/admin/users/(\d+)/restore$', parsed_url.path)
        if _adm_restore:
            if not self._check_admin_auth():
                return
            try:
                accounts.restore_account(int(_adm_restore.group(1)))
            except accounts.AccountError:
                return self._send_response(404, json.dumps({'error': 'No such deleted account'}))
            return self._send_response(200, json.dumps({'message': 'User restored'}))

        # Policy acceptance
        if parsed_url.path == '/api/v1/policy/accept':
            return self._handle_policy_accept()

        # Share list/create
        if self.shares_list_pattern.match(parsed_url.path):
            return self.handle_shares_create()

        # Public share upload: POST /share/<token>/upload[?subpath=...]
        pub_upload = re.match(r'^/share/([A-Za-z0-9_\-]+)/upload$', parsed_url.path)
        if pub_upload:
            return self.handle_public_share_upload(pub_upload.group(1))

        # Public share mkdir: POST /share/<token>/mkdir
        pub_mkdir = re.match(r'^/share/([A-Za-z0-9_\-]+)/mkdir$', parsed_url.path)
        if pub_mkdir:
            return self.handle_public_share_mkdir(pub_mkdir.group(1))

        # CatBox API
        if parsed_url.path == self.catbox_api_path:
            return self.handle_catbox_api()

        # Batch tar streaming upload
        if self.batch_tar_pattern.match(parsed_url.path):
            return self.handle_batch_tar_upload()

        # Background copy job cancellation
        cp_cancel_m = self.copy_cancel_pattern.match(parsed_url.path)
        if cp_cancel_m:
            return self._handle_copy_cancel(int(cp_cancel_m.group(2)))

        # FluxDrop API
        flux_match = self.fluxdrop_api_pattern.match(parsed_url.path)
        if flux_match:
            return self.handle_fluxdrop_api_post(flux_match)

        # Trash bin: move to trash
        if self.trash_list_pattern.match(parsed_url.path):
            return self._handle_trash_move()

        # Trash bin: restore item
        _tr_restore = self.trash_restore_pattern.match(parsed_url.path)
        if _tr_restore:
            return self._handle_trash_restore(int(_tr_restore.group(2)))

        # Net outage note
        _note_m = re.match(r'^/api/v1/net_outage/(\d+)/note$', parsed_url.path)
        if _note_m:
            return self._handle_net_outage_note(_note_m.group(1))

        # Admin: message board post
        if parsed_url.path == '/api/v1/board':
            return self._handle_board_post()

        # Admin: manual incident creation
        if parsed_url.path == '/api/v1/incident':
            return self._handle_incident_create()

        # Content reports
        if parsed_url.path == '/api/v1/report':
            return self._handle_report_create()
        if parsed_url.path in ('/report', '/report/'):
            return self._handle_report_form_post()   # the form without JavaScript
        _rep_act = re.match(r'^/api/v1/admin/reports/(\d+)$', parsed_url.path)
        if _rep_act:
            return self._handle_report_action(int(_rep_act.group(1)))

        # Beacon IP tracking endpoints
        if parsed_url.path == '/beacon/register':
            return self._handle_beacon_register()
        if parsed_url.path == '/beacon/ping':
            return self._handle_beacon_ping()
        if parsed_url.path == '/beacon/read_token':
            return self._handle_beacon_new_read_token()

        if parsed_url.path == '/api/v1/notifications':
            return self._handle_notifications_subscribe()

        # ── Avatar upload: POST /api/v1/me/avatar ────────────────────────────
        # Accepts multipart/form-data with a single field named "avatar".
        # Converts the image to AVIF (falls back to WebP/JPEG if Pillow lacks
        # AVIF support), then caps to AVATAR_MAX_DIM × AVATAR_MAX_DIM px and
        # AVATAR_MAX_BYTES.  Stores the blob directly in the DB (users table).
        #
        # Tunable constants (change here only — values propagated everywhere):
        AVATAR_MAX_DIM   = 1024   # px — longest edge after resize
        AVATAR_MAX_BYTES = 50 * 1024   # 50 kB — hard limit after encode
        if parsed_url.path == '/api/v1/me/avatar':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required'}))
            ct = self.headers.get('Content-Type', '')
            if 'multipart/form-data' not in ct:
                return self._send_response(400, json.dumps({'error': 'multipart/form-data required'}))
            try:
                from io import BytesIO as _BytesIO
                cl = int(self.headers.get('Content-Length', 0))
                if cl > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                raw_body = self.rfile.read(cl)
                environ = {
                    'REQUEST_METHOD': 'POST',
                    'CONTENT_TYPE': ct,
                    'CONTENT_LENGTH': str(cl),
                    'wsgi.input': _BytesIO(raw_body),  # required by werkzeug
                }
                from werkzeug.formparser import parse_form_data as _pfd
                _stream, _form, _files = _pfd(environ)
                av_file = _files.get('avatar')
                if not av_file:
                    return self._send_response(400, json.dumps({'error': "Field 'avatar' missing"}))
                img_bytes = av_file.read()
            except Exception as _ae:
                return self._send_response(400, json.dumps({'error': f'Upload parse error: {_ae}'}))
            try:
                from PIL import Image as _PILImage
                import io as _io2
                img = _PILImage.open(_io2.BytesIO(img_bytes))
                img = img.convert('RGBA')
                # Resize so the longest edge ≤ AVATAR_MAX_DIM
                w, h = img.size
                if max(w, h) > AVATAR_MAX_DIM:
                    ratio = AVATAR_MAX_DIM / max(w, h)
                    img = img.resize((int(w * ratio), int(h * ratio)), _PILImage.LANCZOS)
                # Try AVIF first (Pillow ≥ 9.1 with libavif)
                for fmt, mime, kwargs in [
                    ('AVIF', 'image/avif', {'quality': 70}),
                    ('WEBP', 'image/webp', {'quality': 80, 'method': 4}),
                    ('JPEG', 'image/jpeg', {'quality': 82}),
                ]:
                    try:
                        buf = _io2.BytesIO()
                        out_img = img if fmt != 'JPEG' else img.convert('RGB')
                        out_img.save(buf, format=fmt, **kwargs)
                        encoded = buf.getvalue()
                        if len(encoded) <= AVATAR_MAX_BYTES:
                            out_mime = mime
                            out_bytes = encoded
                            break
                        # Over limit — try harder compression
                        q = kwargs.get('quality', 80) - 20
                        if q < 20:
                            continue
                        buf = _io2.BytesIO()
                        out_img.save(buf, format=fmt, quality=q)
                        encoded = buf.getvalue()
                        if len(encoded) <= AVATAR_MAX_BYTES:
                            out_mime = mime
                            out_bytes = encoded
                            break
                    except Exception:
                        continue
                else:
                    return self._send_response(413, json.dumps({
                        'error': f'Avatar too large after compression (limit {AVATAR_MAX_BYTES // 1024} kB). '
                                 'Please use a smaller source image.'
                    }))
            except ImportError:
                return self._send_response(500, json.dumps({
                    'error': 'Pillow not installed — avatar upload requires Pillow (pip install Pillow).'
                }))
            except Exception as _pe:
                return self._send_response(400, json.dumps({'error': f'Image processing failed: {_pe}'}))
            with _db_connect() as conn:
                conn.execute(
                    'UPDATE users SET avatar_data = ?, avatar_mime = ? WHERE id = ?',
                    (out_bytes, out_mime, user_id)
                )
                conn.commit()
            return self._send_response(200, json.dumps({
                'ok': True, 'mime': out_mime, 'size_bytes': len(out_bytes)
            }))

        # ── On-demand checksum computation ───────────────────────────────────
        # POST /api/v1/checksums/compute
        # Body: {"path": "/foo/bar.txt", "algos": ["crc32", "sha256"]}
        # Creates a persistent job, enqueues it to the background worker.
        # Returns: {"job_id": N, "status": "pending", "algos": "crc32,sha256"}
        if parsed_url.path == '/api/v1/checksums/compute':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required'}))
            try:
                cl = int(self.headers.get('Content-Length', 0))
                if cl <= 0 or cl > MAX_JSON_BODY:
                    raise ValueError('bad Content-Length')
                data = json.loads(self.rfile.read(cl))
            except Exception:
                return self._send_response(400, json.dumps({'error': 'Invalid JSON body'}))

            file_path  = data.get('path', '')
            algos_raw  = data.get('algos', ['crc32', 'sha256'])
            valid_set  = {'crc32', 'sha256'}
            algos_list = [a for a in algos_raw if isinstance(a, str) and a in valid_set]
            if not file_path or not algos_list:
                return self._send_response(400, json.dumps({'error': 'path and algos are required'}))

            # Resolve path (mirrors the fileinfo GET handler)
            if self._cdn_admin_denied(file_path):
                return
            if file_path.startswith('/cdn'):
                abs_path = os.path.normpath(
                    os.path.join(CDN_UPLOAD_DIR, file_path[len('/cdn'):].lstrip('/')))
                cs_key  = file_path
                cs_uid  = 0
                if not abs_path.startswith(os.path.normpath(CDN_UPLOAD_DIR) + os.sep):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))
            else:
                user_dir = os.path.normpath(
                    os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))
                abs_path = os.path.normpath(
                    os.path.join(user_dir, file_path.lstrip('/')))
                cs_key  = file_path
                cs_uid  = user_id
                if not abs_path.startswith(user_dir + os.sep):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))

            if not os.path.isfile(abs_path):
                return self._send_response(404, json.dumps({'error': 'File not found'}))

            algos_str      = ','.join(sorted(algos_list))
            job_id, is_new = checksum_job_create(cs_key, cs_uid, algos_str)
            if is_new:
                dispatch_checksum_job(job_id, abs_path, cs_key, cs_uid, algos_str)

            return self._send_response(200, json.dumps({
                'job_id': job_id,
                'status': 'pending',
                'algos':  algos_str,
            }))

        return self._send_response(404, json.dumps({"error": "Endpoint not found"}))

    def do_PATCH(self):
        """Routes PATCH requests (used to update share settings)."""
        if self._redirect_to_https_if_needed():   # ← P2
            return

        with blacklist_lock:
            if self._client_ip() in current_blacklist:
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        parsed_url = urlparse(self.path)
        item_match = self.shares_item_pattern.match(parsed_url.path)
        if item_match:
            return self.handle_share_update(item_match.group(2))
        # User self-update: PATCH /api/v1/me  {nickname?, email?}
        if parsed_url.path == '/api/v1/me':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required.'}))
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                data = json.loads(self.rfile.read(length))
            except Exception:
                return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))
            allowed = {'nickname', 'email', 'lang'}
            updates = {k: v for k, v in data.items() if k in allowed and isinstance(v, str) and v.strip()}
            # lang: one of the app's locales (the email language)
            if 'lang' in updates and not (re.fullmatch(r'[a-z]{2}', updates['lang'])
                                          and load_locale(updates['lang'])):
                return self._send_response(400, json.dumps({'error': 'Unknown language.'}))
            if not updates:
                return self._send_response(400, json.dumps({'error': 'Nothing to update. Allowed fields: nickname, email, lang.'}))
            updates = {k: v.strip() for k, v in updates.items()}
            if 'nickname' in updates and not _NICKNAME_RE.match(updates['nickname']):
                return self._auth_error(400, 'bad_nickname')
            # The email can reset the password, so changing it takes the
            # current password and a click on a link sent to the new address.
            new_email = updates.pop('email', None)
            with _db_connect() as conn:
                cur_email = conn.execute('SELECT email FROM users WHERE id = ?', (user_id,)).fetchone()[0]
                if new_email == cur_email:
                    new_email = None
                if new_email and conn.execute('SELECT 1 FROM users WHERE LOWER(email) = LOWER(?) AND id != ?',
                                              (new_email, user_id)).fetchone():
                    return self._auth_error(409, 'taken_email')
            if new_email:
                if len(new_email) > 254 or not _EMAIL_RE.fullmatch(new_email):
                    return self._auth_error(400, 'bad_email')
                if not _rate_limit(self._client_ip(), 'auth'):
                    return self._auth_error(429, 'rate')
                password = data.get('current_password')
                # 403, not 401: the app treats 401 as "session expired"
                if not isinstance(password, str) or not password or len(password) > recovery.MAX_PASSWORD:
                    return self._auth_error(403, 'password_needed')
                if not check_password(user_id, password):
                    return self._auth_error(403, 'wrong_password')
            if updates:
                parts = ', '.join(f'{k} = ?' for k in updates)
                try:
                    with _db_connect() as conn:
                        conn.execute(f'UPDATE users SET {parts} WHERE id = ?', [*updates.values(), user_id])
                        conn.commit()
                except sqlite3.IntegrityError:
                    return self._auth_error(409, 'taken_nickname')
            if new_email:
                if not recovery.mail_allowed(new_email):
                    return self._auth_error(429, 'rate')
                if not recovery.request_email_change(user_id, new_email):
                    return self._auth_error(502, 'mail_failed')
            return self._send_response(200, json.dumps({'message': 'Profile updated.', 'email_pending': new_email}))

        # Password change: PATCH /api/v1/me/password  {current_password, new_password}
        if parsed_url.path == '/api/v1/me/password':
            # P4a: rate-limit — same bucket as login to prevent brute-forcing current_password
            client_ip = self._client_ip()
            if not _rate_limit(client_ip, "auth"):
                return self._send_response(429, json.dumps({'error': 'Too many attempts. Please wait.'}))

            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required'}))
            try:
                # P4b: body size cap (mirrors the A4 fix already applied to upload_session_init)
                length = int(self.headers.get('Content-Length', 0))
                if length <= 0 or length > MAX_JSON_BODY:
                    return self._send_response(400, json.dumps({'error': 'Invalid or missing request body.'}))
                data = json.loads(self.rfile.read(length))
            except Exception:
                return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}))
            cur_pw  = data.get('current_password', '')
            new_pw  = data.get('new_password', '')
            if not cur_pw or not new_pw:
                return self._send_response(400, json.dumps({'error': 'current_password and new_password required.'}))
            if not isinstance(cur_pw, str) or not isinstance(new_pw, str) or len(cur_pw) > recovery.MAX_PASSWORD:
                return self._auth_error(403, 'wrong_password')
            if not recovery.MIN_PASSWORD <= len(new_pw) <= recovery.MAX_PASSWORD:
                return self._auth_error(400, 'bad_password')
            if not check_password(user_id, cur_pw):
                # 403, not 401: the app treats 401 as "session expired" and signs out
                return self._auth_error(403, 'wrong_password')
            new_hash, _ = hash_password(new_pw)
            # Sign out every session but the one making this request
            own = _hash_session_token(self._session_token() or '')
            with _db_connect() as conn:
                conn.execute('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?', (new_hash, '', user_id))
                conn.execute('DELETE FROM sessions WHERE user_id = ? AND session_token != ?', (user_id, own))
                conn.execute('DELETE FROM password_resets WHERE user_id = ?', (user_id,))
                conn.commit()
            return self._send_response(200, json.dumps({'message': 'Password changed. Other sessions have been logged out.'}))

        _board_patch = re.match(r'^/api/v1/board/(\d+)$', parsed_url.path)
        if _board_patch:
            return self._handle_board_update(_board_patch.group(1))

        _admin_user = re.match(r'^/api/v1/admin/users/(\d+)$', parsed_url.path)
        if _admin_user:
            admin = self._check_admin_auth()
            if not admin: return
            target_id = int(_admin_user.group(1))
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                data = json.loads(self.rfile.read(length))
            except Exception:
                return self._send_response(400, json.dumps({'error': 'Invalid JSON'}))
            allowed = {'username', 'nickname', 'email', 'is_admin', 'quota_bytes', 'quota_override', 'can_publish'}
            updates = {k: v for k, v in data.items() if k in allowed}
            if not updates:
                return self._send_response(400, json.dumps({'error': 'Nothing to update'}))
            parts = ', '.join(f'{k} = ?' for k in updates)
            vals  = list(updates.values()) + [target_id]
            with _db_connect() as conn:
                conn.execute(f'UPDATE users SET {parts} WHERE id = ?', vals)
                conn.commit()
            return self._send_response(200, json.dumps({'message': 'Updated'}))

        return self._send_response(404, json.dumps({"error": "Endpoint not found"}))

    def do_DELETE(self):
        """Routes DELETE requests (used to revoke shares and cancel upload sessions)."""
        if self._redirect_to_https_if_needed():   # ← P2
            return

        with blacklist_lock:
            if self._client_ip() in current_blacklist:
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        parsed_url = urlparse(self.path)
        us_cancel = self.upload_session_cancel_pattern.match(parsed_url.path)
        if us_cancel:
            return self.handle_upload_session_cancel(us_cancel.group(2))
        _zip_cancel = self.zip_status_pattern.match(parsed_url.path)
        if _zip_cancel:
            return self._handle_zip_cancel(_zip_cancel.group(2))
        item_match = self.shares_item_pattern.match(parsed_url.path)
        if item_match:
            return self.handle_share_delete(item_match.group(2))
        # Admin: delete board post
        _board_del = re.match(r'^/api/v1/board/(\d+)$', parsed_url.path)
        if _board_del:
            return self._handle_board_delete(_board_del.group(1))
        _admin_user_del = re.match(r'^/api/v1/admin/users/(\d+)$', parsed_url.path)
        if _admin_user_del:
            admin = self._check_admin_auth()
            if not admin: return
            target_id = int(_admin_user_del.group(1))
            if target_id == admin['id']:
                return self._send_response(400, json.dumps({'error': 'Cannot delete your own account'}))
            # Locked now, erased after DELETED_ACCOUNT_PURGE_DAYS (see core/accounts.py)
            try:
                res = _delete_account(target_id)
            except accounts.AccountError as e:
                if str(e) == 'not_found':
                    return self._send_response(404, json.dumps({'error': 'User not found'}))
                return self._auth_error(409, str(e))
            except OSError as e:
                logging.exception('Account %s: locked, but moving its files failed', target_id)
                return self._send_response(500, json.dumps({
                    'error': f'Account deleted, but its files could not be moved yet (retried hourly): {e}'}))
            return self._send_response(200, json.dumps({'message': 'User deleted', **res}))
        # Trash bin: permanently delete one item or empty entire trash
        _tr_item = self.trash_item_pattern.match(parsed_url.path)
        if _tr_item:
            return self._handle_trash_delete(int(_tr_item.group(2)))
        if self.trash_list_pattern.match(parsed_url.path):
            return self._handle_trash_empty()

        _notif_del = re.match(r'^/api/v1/notifications/(\d+)$', parsed_url.path)
        if _notif_del:
            return self._handle_notifications_delete(int(_notif_del.group(1)))

        # Avatar remove: DELETE /api/v1/me/avatar
        if parsed_url.path == '/api/v1/me/avatar':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Authentication required'}))
            with _db_connect() as conn:
                conn.execute(
                    'UPDATE users SET avatar_data = NULL, avatar_mime = NULL WHERE id = ?',
                    (user_id,)
                )
                conn.commit()
            return self._send_response(200, json.dumps({'ok': True}))

        return self._send_response(404, json.dumps({"error": "Endpoint not found"}))


    # ── Policy acceptance API ─────────────────────────────────────────────────

    def _handle_policy_status(self):
        versions = _get_policy_versions()
        current_tos = versions['tos']
        current_pp  = versions['pp']
        logging.info(f'[policy/status] current_tos={current_tos!r} current_pp={current_pp!r}')

        user_id = self._check_token_auth()
        logging.info(f'[policy/status] user_id={user_id!r}')
        accepted_tos = accepted_pp = None
        if user_id:
            try:
                with _db_connect() as conn:
                    r = conn.execute(
                        "SELECT policy_type, version FROM policy_acceptances "
                        "WHERE user_id = ? AND policy_type IN ('tos','pp') "
                        "ORDER BY accepted_at DESC",
                        (user_id,)
                    ).fetchall()
                logging.info(f'[policy/status] raw DB rows: {r}')
                by_type = {}
                for row in r:
                    by_type.setdefault(row[0], row[1])
                logging.info(f'[policy/status] by_type: {by_type}')
                accepted_tos = by_type.get('tos')
                accepted_pp  = by_type.get('pp')
            except Exception:
                logging.exception('_handle_policy_status: DB error')
        else:
            logging.warning('[policy/status] no authenticated user — token missing or invalid')

        needs_tos = accepted_tos != current_tos
        needs_pp  = accepted_pp  != current_pp
        logging.info(
            f'[policy/status] accepted_tos={accepted_tos!r} vs current={current_tos!r} → needs_tos={needs_tos} | '
            f'accepted_pp={accepted_pp!r} vs current={current_pp!r} → needs_pp={needs_pp}'
        )

        body = json.dumps({
            'current_tos':  current_tos,
            'current_pp':   current_pp,
            'accepted_tos': accepted_tos,
            'accepted_pp':  accepted_pp,
            'needs_tos':    needs_tos,
            'needs_pp':     needs_pp,
            # False when the bearer token was missing or invalid.  The client
            # uses this to distinguish "genuinely needs to accept policy" from
            # "session expired — redirect to login", without relying on
            # needs_tos/needs_pp which are meaningless for unauthenticated requests.
            'token_valid':  user_id is not None,
        })
        # Must not be cached — stale policy status silently bypasses version checks.
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body.encode('utf-8'))))
            self.send_header('Cache-Control', 'no-store')
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body.encode('utf-8'))
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _handle_policy_accept(self):
        """POST /api/v1/policy/accept
        Body JSON: { "tos": "0.0.0", "pp": "0.0.0" }
        At least one key must be present.  Versions must match the current
        required versions (the client can't pre-accept future versions).
        Requires authentication.
        """
        versions = _get_policy_versions()

        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Authentication required.'}), 'application/json')

        content_len = int(self.headers.get('Content-Length', 0))
        if content_len <= 0 or content_len > 512:
            return self._send_response(400, json.dumps({'error': 'Invalid body.'}), 'application/json')
        try:
            data = json.loads(self.rfile.read(content_len))
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.'}), 'application/json')

        to_record = []
        if 'tos' in data:
            if data['tos'] != versions['tos']:
                return self._send_response(400, json.dumps({
                    'error': f"TOS version mismatch: expected {versions['tos']}, got {data['tos']}"
                }), 'application/json')
            to_record.append(('tos', versions['tos']))
        if 'pp' in data:
            if data['pp'] != versions['pp']:
                return self._send_response(400, json.dumps({
                    'error': f"PP version mismatch: expected {versions['pp']}, got {data['pp']}"
                }), 'application/json')
            to_record.append(('pp', versions['pp']))

        if not to_record:
            return self._send_response(400, json.dumps({'error': 'Nothing to record.'}), 'application/json')

        now = time.time()
        try:
            with _db_connect() as conn:
                for ptype, ver in to_record:
                    conn.execute(
                        'INSERT OR REPLACE INTO policy_acceptances '
                        '(user_id, policy_type, version, accepted_at) VALUES (?,?,?,?)',
                        (user_id, ptype, ver, now)
                    )
                conn.commit()
        except Exception:
            logging.exception('_handle_policy_accept: DB error')
            return self._send_response(500, json.dumps({'error': 'Internal server error.'}), 'application/json')

        logging.info(f"Policy acceptance recorded: user_id={user_id} {to_record}")
        return self._send_response(200, json.dumps({'ok': True}), 'application/json')


    # --- Auth API Handlers ---
    # Codes are stable: the app and account_page.html translate them; the
    # English text is for API users.
    _AUTH_ERRORS = {
        'missing':         'Missing required fields.',
        'rate':            'Too many attempts. Please wait and try again.',
        'bad_username':    'Username must be 3–64 characters: Latin letters, digits, _ - .',
        'bad_nickname':    'Nickname must be 1–64 characters and must not contain < > & " \' or control characters.',
        'bad_email':       'A valid email address is required.',
        'bad_password':    'Password must be 8–1024 characters.',
        'taken_username':  'This username is already taken.',
        'taken_nickname':  'This nickname is already taken.',
        'taken_email':     'An account with this email already exists.',
        'pending':         'A registration is already pending for that username, nickname or email.',
        'mail_failed':     'The email could not be sent. Please try again later.',
        'invalid':         'Invalid or expired link.',
        'unverified':      'Confirm your email first: open the link we sent you.',
        'wrong_password':  'Current password is incorrect.',
        'password_needed': 'Enter your current password to change the email address.',
        'deleted':         'This account is deleted. It can be recovered until it is erased.',
        'closed':          'This account was closed by the administrator.',
        'already_deleted': 'This account is already deleted.',
        'last_admin':      'The only administrator account can not be deleted.',
        'policy':          'Accept the current Terms of Service and confirm the Privacy Policy first.',
        'google_off':      'Google sign-in is not available.',
        'google_failed':   'Google sign-in failed. Please try again.',
        'google_email':    'This Google account has no verified email address.',
    }

    def _auth_error(self, status, code):
        return self._send_response(status, json.dumps({'error': self._AUTH_ERRORS[code], 'code': code}))

    @staticmethod
    def _taken_code(conn, username, nickname, email):
        """Which of the three already belongs to an account ('' = none)."""
        if conn.execute('SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)', (email,)).fetchone():
            return 'taken_email'
        if conn.execute('SELECT 1 FROM users WHERE username = ?', (username,)).fetchone():
            return 'taken_username'
        if conn.execute('SELECT 1 FROM users WHERE nickname = ?', (nickname,)).fetchone():
            return 'taken_nickname'
        return ''

    def handle_auth_register(self, data):
        """POST /auth/register {username, nickname, email, password}

        Sending it again with the same password while the registration is still
        pending replaces it: that is how "send again" and fixing a mistyped
        address work. A different password means somebody else: 409.
        """
        client_ip = self._client_ip()
        if not _rate_limit(client_ip, "auth"):
            logging.warning(f"Rate limit hit on register from {client_ip}")
            return self._auth_error(429, 'rate')
        fields = [data.get(k) for k in ('username', 'nickname', 'email', 'password')]
        if not all(isinstance(v, str) and v for v in fields):
            return self._auth_error(400, 'missing')
        username, nickname, email = (v.strip() for v in fields[:3])
        password = fields[3]
        if not _USERNAME_RE.match(username):
            return self._auth_error(400, 'bad_username')
        if not _NICKNAME_RE.match(nickname):
            return self._auth_error(400, 'bad_nickname')
        # B17: also keeps line breaks out of the mail header
        if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
            return self._auth_error(400, 'bad_email')
        if not recovery.MIN_PASSWORD <= len(password) <= recovery.MAX_PASSWORD:
            return self._auth_error(400, 'bad_password')

        same = '(username = ? OR nickname = ? OR LOWER(email) = LOWER(?))'
        ident = (username, nickname, email)
        with _db_connect() as conn:
            taken = self._taken_code(conn, *ident)
            pending = conn.execute(f'SELECT id, password_hash FROM pending_verifications WHERE {same} '
                                   'AND expires_at > CURRENT_TIMESTAMP', ident).fetchall()
        if taken:
            return self._auth_error(409, taken)
        # At most three rows can match (one per unique column)
        if not all(self._pending_password_ok(password, h) for _id, h in pending):
            return self._auth_error(409, 'pending')
        if not recovery.mail_allowed(email):
            return self._auth_error(429, 'rate')

        password_hash, salt = hash_password(password)
        token = secrets.token_urlsafe(32)
        # B14: UTC in SQLite's own TEXT format, compared with CURRENT_TIMESTAMP
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
        lang = pick_lang(self)   # app language (fd_lang cookie) or the browser's
        try:
            with _db_connect() as conn:
                conn.executemany('DELETE FROM pending_verifications WHERE id = ?', [(i,) for i, _h in pending])
                conn.execute(f'DELETE FROM pending_verifications WHERE {same} '
                             'AND expires_at <= CURRENT_TIMESTAMP', ident)
                conn.execute(
                    'INSERT INTO pending_verifications (username, nickname, email, password_hash, salt, '
                    'verification_token, expires_at, lang) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (*ident, password_hash, salt, token, expires_at, lang))
                conn.commit()
        except sqlite3.IntegrityError:
            return self._auth_error(409, 'pending')      # lost a race for the name

        if not send_verification_email(email, token, username, lang=lang):
            return self._auth_error(502, 'mail_failed')  # the row stays: trying again replaces it
        return self._send_response(201, json.dumps({
            "message": "Registration successful. Please check your email to verify your account."}))

    @staticmethod
    def _pending_password_ok(password, stored_hash):
        return bcrypt.checkpw(_prepare_password(password), stored_hash.encode('utf-8'))

    def _pending_by_token(self, token):
        """Non-expired pending registration for a verification token, or None."""
        if not token or not isinstance(token, str) or len(token) > 200:
            return None
        with _db_connect() as conn:
            return conn.execute(
                "SELECT id, username, nickname, email, password_hash, salt, expires_at "
                "FROM pending_verifications WHERE verification_token = ? AND expires_at > CURRENT_TIMESTAMP",
                (token,)).fetchone()

    def handle_auth_verify(self, query_string):
        """GET /auth/verify?token=… — show the confirmation page.

        Opening the link must NOT activate the account: mail scanners (Outlook
        Safe Links, antivirus gateways, mail-tester's link check) fetch every
        link in an incoming email, which used to verify accounts nobody had
        confirmed. Activation happens only on the page's button (POST).
        """
        token = parse_qs(query_string).get('token', [None])[0]
        row = self._pending_by_token(token)
        if row:
            _id, username, nickname, email, _ph, _salt, expires_at = row
            data = {'state': 'pending', 'token': token, 'email': email, 'username': username,
                    'nickname': nickname, 'expires': expires_at.replace(' ', 'T') + 'Z'}
        else:
            data = {'state': 'invalid'}
        # JSON inside <script>: escape "<" so no value can close the tag.
        blob = json.dumps(data).replace('<', '\\u003c')
        html = _render_snippet('verify_page.html', VERIFY_DATA=blob)
        return self._send_response(200 if row else 400, html, 'text/html')

    def handle_auth_verify_confirm(self, data):
        """POST /auth/verify {token} — the page's "verify" button."""
        if not _rate_limit(self._client_ip(), "auth"):
            return self._send_response(429, json.dumps({"error": "Too many attempts. Please wait a minute."}))
        token = data.get('token')
        row = self._pending_by_token(token)
        if not row:
            return self._send_response(400, json.dumps({"error": "Invalid or expired link.", "code": "invalid"}))
        _id, username, nickname, email, password_hash, salt, _exp = row
        with _db_connect() as conn:
            _lr = conn.execute("SELECT lang FROM pending_verifications WHERE verification_token = ?",
                               (token,)).fetchone()
            try:
                conn.execute(
                    "INSERT INTO users (username, nickname, email, password_hash, salt, lang) VALUES (?, ?, ?, ?, ?, ?)",
                    (username, nickname, email, password_hash, salt, _lr[0] if _lr else None))
            except sqlite3.IntegrityError:
                # Someone else verified the same name/email first.
                conn.execute("DELETE FROM pending_verifications WHERE verification_token = ?", (token,))
                conn.commit()
                return self._send_response(409, json.dumps({"error": "Already taken.", "code": "taken"}))
            conn.execute("DELETE FROM pending_verifications WHERE verification_token = ?", (token,))
            conn.commit()
        logging.info(f"Account verified: {username}")
        return self._send_response(200, json.dumps({"ok": True}))

    def handle_auth_verify_cancel(self, data):
        """POST /auth/verify_cancel {token} — "this wasn't me".

        Cancels the pending registration (nothing is created) and files a
        content report so the operator sees that someone used this address.
        """
        if not _rate_limit(self._client_ip(), "auth"):
            return self._send_response(429, json.dumps({"error": "Too many attempts. Please wait a minute."}))
        token = data.get('token')
        row = self._pending_by_token(token)
        if not row:
            return self._send_response(400, json.dumps({"error": "Invalid or expired link.", "code": "invalid"}))
        _id, username, nickname, email, _ph, _salt, _exp = row
        with _db_connect() as conn:
            conn.execute("DELETE FROM pending_verifications WHERE verification_token = ?", (token,))
            conn.commit()
        try:
            create_report(
                f'registration: {username}', 'abuse',
                f'The owner of {email} says they did not sign up. The registration '
                f'"{username}" ({nickname}) was cancelled automatically; no account was created.',
                reporter_email=email)
        except ValueError:
            logging.exception('verify_cancel: could not file report')
        logging.info(f"Pending registration cancelled by email owner: {username}")
        return self._send_response(200, json.dumps({"ok": True}))

    def handle_auth_login(self, data):
        """POST /auth/login {username, password} — username may be the email."""
        client_ip = self._client_ip()
        if not _rate_limit(client_ip, "auth"):
            logging.warning(f"Rate limit hit on login from {client_ip}")
            return self._send_response(429, json.dumps({
                "error": "Too many login attempts. Please wait a minute.", "code": "rate"}))
        login, password = data.get('username'), data.get('password')
        if not (isinstance(login, str) and login.strip() and isinstance(password, str) and password):
            return self._send_response(400, json.dumps({'error': 'Username and password required.'}))
        login = login.strip()
        bad = json.dumps({'error': 'Invalid credentials.', 'code': 'bad_login'})
        # P5: caps, so a huge password can't be used to burn CPU
        if len(login) > 254 or len(password) > recovery.MAX_PASSWORD:
            return self._send_response(401, bad)

        with _db_connect() as conn:
            user = conn.execute("SELECT id FROM users WHERE username = ?", (login,)).fetchone()
            if not user and '@' in login:
                user = recovery.find_user_by_email(conn, login)
            waiting = None if user else conn.execute(
                'SELECT password_hash FROM pending_verifications WHERE (username = ? OR LOWER(email) = LOWER(?)) '
                'AND expires_at > CURRENT_TIMESTAMP', (login, login)).fetchone()
        if user and check_password(user[0], password):
            return self._sign_in(user[0])
        # Signed up but never pressed the button in the email: say so, but only
        # to someone who knows the password.
        if waiting and self._pending_password_ok(password, waiting[0]):
            return self._auth_error(403, 'unverified')
        logging.info(f"Login failed for {'user_id=%s' % user[0] if user else 'unknown user'}")
        return self._send_response(401, bad)

    def _sign_in(self, user_id):
        """Answer a proven sign-in: a session, or for a deleted account what
        the person can do about it."""
        gone = accounts.deletion_state(user_id)
        if not gone:
            return self._send_response(200, json.dumps(issue_session(user_id)))
        if gone['by'] != 'self':
            return self._auth_error(403, 'closed')
        return self._send_response(403, json.dumps({
            'error': self._AUTH_ERRORS['deleted'], 'code': 'deleted', 'until': gone['until'],
            'ticket': accounts.recovery_ticket(user_id)}))

    # --- Deleting and recovering an account (core/accounts.py) ---

    def _handle_me_delete(self):
        """POST /api/v1/me/delete {password, catbox} — without a password set
        (Google sign-in), a confirmation link is emailed instead."""
        if not _rate_limit(self._client_ip(), 'auth'):
            return self._auth_error(429, 'rate')
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Authentication required.'}))
        try:
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length)) if 0 < length <= MAX_JSON_BODY else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return self._send_response(400, json.dumps({'error': 'Invalid JSON body.'}))
        catbox, password = data.get('catbox') is True, data.get('password')
        with _db_connect() as conn:
            has_password = bool(conn.execute('SELECT password_hash FROM users WHERE id = ?', (user_id,)).fetchone()[0])
        if not has_password:
            if not recovery.mail_allowed(accounts.account_email(user_id)):
                return self._auth_error(429, 'rate')
            if not accounts.send_link(user_id, 'delete', catbox):
                return self._auth_error(502, 'mail_failed')
            return self._send_response(200, json.dumps({'email_sent': True}))
        if (not isinstance(password, str) or not password or len(password) > recovery.MAX_PASSWORD
                or not check_password(user_id, password)):
            return self._auth_error(403, 'wrong_password')
        return self._delete_own_account(user_id, catbox)

    def _delete_own_account(self, user_id, catbox):
        try:
            res = _delete_account(user_id, by='self', catbox=catbox)
        except accounts.AccountError as e:
            return self._auth_error(409, str(e))
        except OSError:
            # Locked already; the hourly worker moves the files
            logging.exception('Account %s: locked, but moving its files failed', user_id)
            res = accounts.deletion_state(user_id)
        return self._send_response(200, json.dumps({'ok': True, 'until': res['until']}))

    def _account_link(self, data, kind):
        """The link's account, or None after sending the error."""
        if not _rate_limit(self._client_ip(), 'auth'):
            self._auth_error(429, 'rate')
            return None
        found = accounts.read_link(data.get('token'), kind)
        if not found:
            self._auth_error(400, 'invalid')
        return found

    def handle_auth_delete_check(self, data):
        found = self._account_link(data, 'delete')
        if found:
            self._send_response(200, json.dumps({'username': found['username']}))

    def handle_auth_delete(self, data):
        """POST /auth/delete {token} — the emailed link's button."""
        found = self._account_link(data, 'delete')
        if found:
            self._delete_own_account(found['user_id'], found['catbox'])

    def handle_auth_recover_send(self, data):
        """POST /auth/recover_send {ticket} — after signing in, email the link."""
        found = self._account_link({'token': data.get('ticket')}, 'ticket')
        if not found:
            return
        if not recovery.mail_allowed(accounts.account_email(found['user_id'])):
            return self._auth_error(429, 'rate')
        if not accounts.send_link(found['user_id'], 'recover'):
            return self._auth_error(502, 'mail_failed')
        return self._send_response(200, json.dumps({'ok': True}))

    def handle_auth_recover_check(self, data):
        found = self._account_link(data, 'recover')
        if found:
            self._send_response(200, json.dumps({'username': found['username'], **_get_policy_versions()}))

    def handle_auth_recover(self, data):
        """POST /auth/recover {token, tos, pp} — tos/pp: the versions agreed to."""
        found = self._account_link(data, 'recover')
        if not found:
            return
        current = _get_policy_versions()
        if any(data.get(k) != v for k, v in current.items()):
            return self._auth_error(409, 'policy')
        try:
            accounts.restore_account(found['user_id'], accepted=current)
        except accounts.AccountError:
            return self._auth_error(400, 'invalid')
        return self._send_response(200, json.dumps({'ok': True}))

    def _policy_denied(self, user_id) -> bool:
        """Uploading and sharing need the current policies accepted. Browsing,
        downloading, exporting and deleting never do, so nobody is locked out
        of their own data. Sends 403 and returns True when refused."""
        current = _get_policy_versions()
        with _db_connect() as conn:
            accepted = set(conn.execute('SELECT policy_type, version FROM policy_acceptances WHERE user_id = ?',
                                        (user_id,)).fetchall())
        # '0.0.0' = versions.json is unreadable; don't stop everyone for that
        if all(v == '0.0.0' or (k, v) in accepted for k, v in current.items()):
            return False
        self.close_connection = True            # the request body may be left unread
        self._auth_error(403, 'policy')
        return True

    # --- Password reset / email change (core/recovery.py) ---

    def handle_auth_forgot(self, data):
        """POST /auth/forgot {email} — always the same answer (see request_reset)."""
        if not _rate_limit(self._client_ip(), 'forgot', max_hits=5):
            return self._auth_error(429, 'rate')
        email = data.get('email')
        if not isinstance(email, str) or len(email) > 254 or not _EMAIL_RE.fullmatch(email.strip()):
            return self._auth_error(400, 'bad_email')
        threading.Thread(target=recovery.request_reset, args=(email.strip(),), daemon=True).start()
        return self._send_response(200, json.dumps({'ok': True}))

    def handle_auth_reset_check(self, data):
        if not _rate_limit(self._client_ip(), 'auth'):
            return self._auth_error(429, 'rate')
        username = recovery.reset_username(data.get('token'))
        if not username:
            return self._auth_error(400, 'invalid')
        return self._send_response(200, json.dumps({'username': username}))

    def handle_auth_reset(self, data):
        """POST /auth/reset {token, password}"""
        if not _rate_limit(self._client_ip(), 'auth'):
            return self._auth_error(429, 'rate')
        password = data.get('password')
        if not isinstance(password, str) or not recovery.MIN_PASSWORD <= len(password) <= recovery.MAX_PASSWORD:
            return self._auth_error(400, 'bad_password')
        if not recovery.reset_password(data.get('token'), password):
            return self._auth_error(400, 'invalid')
        return self._send_response(200, json.dumps({'ok': True}))

    def handle_auth_email_check(self, data):
        if not _rate_limit(self._client_ip(), 'auth'):
            return self._auth_error(429, 'rate')
        email = recovery.pending_email(data.get('token'))
        if not email:
            return self._auth_error(400, 'invalid')
        return self._send_response(200, json.dumps({'email': email}))

    def handle_auth_email_confirm(self, data):
        """POST /auth/email {token}"""
        if not _rate_limit(self._client_ip(), 'auth'):
            return self._auth_error(429, 'rate')
        result = recovery.confirm_email_change(data.get('token'))
        if result != 'ok':
            return self._auth_error(409 if result == 'taken' else 400,
                                    'taken_email' if result == 'taken' else 'invalid')
        return self._send_response(200, json.dumps({'ok': True}))

    # --- Sign in with Google (core/google_login.py) ---

    def _google_blocked(self):
        """Sends the error and returns True when the request can't go on."""
        if not google_login.enabled():
            self._auth_error(404, 'google_off')
        elif not _rate_limit(self._client_ip(), 'auth'):
            self._auth_error(429, 'rate')
        else:
            return False
        return True

    def handle_google_start(self, data):
        if self._google_blocked():
            return
        return self._send_response(200, json.dumps(google_login.start()))

    def handle_google_callback(self, query):
        """GET /auth/google/callback — Google sends the browser here; hand the
        code to the app in the #fragment. The app checks the state."""
        q = parse_qs(query)
        host = urlparse(PUBLIC_BASE_URL).hostname or ''
        home = '/' if host == 'fluxdrop.me' or host.endswith('.fluxdrop.me') else '/fluxdrop_pp/'
        out = {'google': '1', 'state': q.get('state', [''])[0]}
        if 'code' in q:
            out['code'] = q['code'][0]
        else:
            out['error'] = q.get('error', ['failed'])[0]
        # A page, not a 302: the HTTPS front (server_https.py) follows redirects
        # itself, so the browser would never see the Location.
        target = json.dumps(PUBLIC_BASE_URL + home + '#' + _up.urlencode(out)).replace('<', '\\u003c')
        return self._send_response(200, '<!DOCTYPE html><meta charset="utf-8"><meta name="referrer" '
                                   'content="no-referrer"><title>FluxDrop</title>'
                                   f'<script>location.replace({target})</script>', 'text/html')

    def handle_google_finish(self, data):
        """POST /auth/google/finish {code, state} → a session, or what's still
        needed: next='link' (the email has an account) / next='signup'."""
        if self._google_blocked():
            return
        try:
            who = google_login.finish(data.get('code'), data.get('state'))
        except google_login.GoogleLoginError as e:
            return self._auth_error(400, 'google_email' if str(e) == 'email' else 'google_failed')
        with _db_connect() as conn:
            linked = conn.execute('SELECT id FROM users WHERE google_sub = ?', (who['sub'],)).fetchone()
            same_email = conn.execute('SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)',
                                      (who['email'],)).fetchone()
        if linked:
            return self._sign_in(linked[0])
        # An existing account is never linked just because the email matches:
        # addresses on older accounts could be changed without confirming them.
        out = {'next': 'link' if same_email else 'signup',
               'ticket': google_login.make_ticket(who), 'email': who['email']}
        if not same_email:
            out['username'] = re.sub(r'[^A-Za-z0-9_.\-]', '', who['email'].split('@')[0])[:64]
            out['nickname'] = re.sub(r'[\x00-\x1f<>&"\']', '', who['name']).strip()[:64]
        return self._send_response(200, json.dumps(out))

    def handle_google_link(self, data):
        """POST /auth/google/link {ticket, password} — connect an existing account."""
        if self._google_blocked():
            return
        who = google_login.read_ticket(data.get('ticket'))
        if not who:
            return self._auth_error(400, 'google_failed')
        password = data.get('password')
        with _db_connect() as conn:
            user = recovery.find_user_by_email(conn, who['email'])
        if (not user or not isinstance(password, str) or len(password) > recovery.MAX_PASSWORD
                or not check_password(user[0], password)):
            return self._auth_error(403, 'wrong_password')
        google_login.drop_ticket(data.get('ticket'))
        try:
            with _db_connect() as conn:
                conn.execute('UPDATE users SET google_sub = ? WHERE id = ?', (who['sub'], user[0]))
                conn.commit()
        except sqlite3.IntegrityError:
            return self._auth_error(409, 'google_failed')
        logging.info(f"Google login linked to user_id={user[0]}")
        return self._sign_in(user[0])

    def handle_google_signup(self, data):
        """POST /auth/google/signup {ticket, username, nickname} — new account.
        Google has verified the address, so there is no confirmation email."""
        if self._google_blocked():
            return
        who = google_login.read_ticket(data.get('ticket'))
        if not who:
            return self._auth_error(400, 'google_failed')
        username, nickname = data.get('username'), data.get('nickname')
        if not isinstance(username, str) or not _USERNAME_RE.match(username.strip()):
            return self._auth_error(400, 'bad_username')
        if not isinstance(nickname, str) or not _NICKNAME_RE.match(nickname.strip()):
            return self._auth_error(400, 'bad_nickname')
        username, nickname = username.strip(), nickname.strip()
        with _db_connect() as conn:
            taken = self._taken_code(conn, username, nickname, who['email'])
            if taken:
                return self._auth_error(409, taken)
            try:
                user_id = conn.execute(
                    'INSERT INTO users (username, nickname, email, password_hash, salt, lang, google_sub) '
                    "VALUES (?, ?, ?, '', '', ?, ?)",
                    (username, nickname, who['email'], pick_lang(self), who['sub'])).lastrowid
                conn.commit()
            except sqlite3.IntegrityError:
                return self._auth_error(409, 'google_failed')
        google_login.drop_ticket(data.get('ticket'))
        logging.info(f"Account created with Google: {username}")
        return self._send_response(201, json.dumps(issue_session(user_id)))

    def handle_auth_logout(self):
        """Handles user logout by deleting the session token."""
        auth_header = self.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return self._send_response(400, json.dumps({"error": "No token provided."}))

        token = auth_header.split(' ', 1)[1]
        with _db_connect() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM sessions WHERE session_token = ?",
               (_hash_session_token(token),))    # ← P1
            conn.commit()

        return self._send_response(200, json.dumps({"message": "Logout successful."}))

    # --- Share API Handlers ---

    def handle_shares_list(self):
        """GET /api/v1/shares — list all shares owned by the authenticated user."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        shares = _get_shares_for_user(user_id)
        # target_state: why a link currently leads nowhere — 'trashed' (works
        # again if the item is restored) or 'missing' (moved/deleted outside
        # FluxDrop's rename/move, which would have updated the link)
        user_root = os.path.join(SERVE_ROOT, "FluxDrop", str(user_id))
        roots = None
        for sh in shares:
            sh['target_state'] = None
            p = sh.get('path') or ''
            if p.startswith('/cdn') or os.path.exists(os.path.join(user_root, p.lstrip('/'))):
                continue
            if roots is None:
                roots = trashed_roots(user_id)
            sh['target_state'] = 'trashed' if is_in_trash(user_id, p, roots) else 'missing'
        return self._send_response(200, json.dumps({"shares": shares}))

    def handle_shares_create(self):
        """POST /api/v1/shares — create a new share link."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_JSON_BODY:
                return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
            body = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(body)
        except Exception:
            return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))

        path = data.get("path")
        if not path:
            return self._send_response(400, json.dumps({"error": "Missing 'path' field."}))
        if self._policy_denied(user_id) or self._publish_denied(user_id, data):
            return

        # Normalise and resolve path to ensure it belongs to this user
        if not path.startswith("/"):
            path = "/" + path
        is_dir = bool(data.get("is_dir", False))

        # Verify the file/folder actually exists under the user's area
        user_root = os.path.realpath(os.path.join(SERVE_ROOT, "FluxDrop", str(user_id)))
        if self._cdn_admin_denied(path):
            return
        if path.startswith("/cdn"):
            fs_path = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, path[len("/cdn"):].lstrip("/")))
            if not _is_within(CDN_UPLOAD_DIR, fs_path):
                return self._send_response(403, json.dumps({"error": "Forbidden"}))
        else:
            fs_path = os.path.normpath(os.path.join(user_root, path.lstrip("/")))
            if not _is_within(user_root, fs_path):
                return self._send_response(403, json.dumps({"error": "Forbidden"}))
        if not os.path.exists(fs_path):
            return self._send_response(404, json.dumps({"error": "Path not found."}))

        token = _create_share(
            user_id=user_id,
            path=path,
            is_dir=is_dir,
            require_account=bool(data.get("require_account", False)),
            track_stats=bool(data.get("track_stats", True)),
            allow_anon_upload=bool(data.get("allow_anon_upload", False)),
            allow_auth_upload=bool(data.get("allow_auth_upload", False)),
            expires_at=data.get("expires_at") or None,
            allow_preview=bool(data.get("allow_preview", False)),
            allow_cdn_embed=bool(data.get("allow_cdn_embed", False)),
        )
        logging.info(f"User {user_id} created share token {token} for path '{path}'")
        return self._send_response(201, json.dumps({"token": token, "path": path}))

    def handle_share_update(self, token: str):
        """PATCH /api/v1/shares/<token> — update settings on an owned share."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_JSON_BODY:
                return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
            body = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(body)
        except Exception:
            return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))
        if self._policy_denied(user_id) or self._publish_denied(user_id, data):
            return
        if not _update_share(token, user_id, data):
            return self._send_response(404, json.dumps({"error": "Share not found or not owned by you."}))
        return self._send_response(200, json.dumps({"ok": True}))

    def handle_share_delete(self, token: str):
        """DELETE /api/v1/shares/<token> — revoke a share."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        if not _delete_share(token, user_id):
            return self._send_response(404, json.dumps({"error": "Share not found or not owned by you."}))
        logging.info(f"User {user_id} revoked share token {token}")
        return self._send_response(200, json.dumps({"ok": True}))

    def handle_share_stats(self, token: str):
        """GET /api/v1/shares/<token>/stats — access log for an owned share."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        logs = _get_share_stats(token, user_id)
        if logs is None:
            return self._send_response(404, json.dumps({"error": "Share not found or not owned by you."}))
        return self._send_response(200, json.dumps({"logs": logs}))

    def handle_public_share(self, token: str, sub_path, parsed_url):
        """GET /share/<token>[/sub/path] — public share page or file download."""
        share = _get_share(token)
        if not share:
            raw = _get_share_raw(token)
            if raw and raw.get('disabled_at'):
                return self._send_response(410, self._render_share_disabled_page(), "text/html")
            if raw and _is_share_expired(raw):
                return self._send_response(410, self._render_share_expired_page(), "text/html")
            return self._send_response(404, self._render_share_not_found_page(), "text/html")

        # Determine the requesting user (may be None for anonymous)
        visitor_user_id = self._check_token_auth()

        # Enforce account requirement
        if share["require_account"] and not visitor_user_id:
            return self._send_response(
                200,
                self._render_share_login_page(token),
                "text/html"
            )

        # Resolve the shared path to a filesystem path for the owner
        owner_id = share["owner_id"]
        base_path_str = share["path"]

        if base_path_str.startswith("/cdn"):
            owner_root = os.path.realpath(CDN_UPLOAD_DIR)
            rel = base_path_str[len("/cdn"):].lstrip("/")
            base_fs = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, rel))
        else:
            owner_root = os.path.realpath(os.path.join(SERVE_ROOT, "FluxDrop", str(owner_id)))
            base_fs = os.path.normpath(os.path.join(owner_root, base_path_str.lstrip("/")))

        # base_path_str is a stored share row — a row written before path
        # containment was enforced could still point outside the owner's root.
        if not _is_within(owner_root, base_fs):
            return self._send_response(403, json.dumps({"error": "Forbidden: shared path outside owner area."}))

        # Handle sub-path navigation within a shared folder
        # Decode percent-encoding so filenames with spaces/non-ASCII resolve on disk.
        if sub_path:
            sub_path = unquote(sub_path)
        if sub_path and sub_path.strip("/"):
            target_fs = os.path.normpath(os.path.join(base_fs, sub_path.lstrip("/")))
        else:
            target_fs = base_fs

        # Security: stay within the shared base
        if not _is_within(base_fs, target_fs) or _is_trash(target_fs):
            return self._send_response(403, json.dumps({"error": "Forbidden: path outside shared area."}))

        # --- CDN embed / inline serving ---
        # When allow_cdn_embed is set on a single-file share, serve the file
        # with its real MIME type and no Content-Disposition: attachment so
        # browsers (and Discord, Slack, etc.) can embed/preview it directly.
        # The share URL itself acts as a public CDN URL — no auth needed.
        _cdn_embed = bool(share.get("allow_cdn_embed")) and not share.get("is_dir") and os.path.isfile(target_fs)
        # allow_preview: for a ?preview=1 query param on single-file share, or
        # for files inside a folder share that has allow_preview set.
        _preview_mode = (
            _cdn_embed or
            (bool(share.get("allow_preview")) and os.path.isfile(target_fs) and
             parse_qs(parsed_url.query).get("preview", [None])[0] == "1")
        )

        # --- Single-file share opened in a browser: a page, not a download ---
        # Browsers navigating to the link send Sec-Fetch-Dest: document /
        # Accept: text/html; curl, wget, download managers and fetch() don't,
        # so they keep getting the file. ?download=1 forces the file.
        _qs = parse_qs(parsed_url.query)
        if (not share.get("is_dir") and not _cdn_embed and not _preview_mode
                and os.path.isfile(target_fs) and not self.headers.get("Range")
                and _qs.get("download", [None])[0] != "1" and self._wants_html_page()):
            if share["track_stats"] and self.command != "HEAD" and _rate_limit(f"share:{token}:{self._client_ip()}", "share_access", max_hits=20):
                _log_share_access(token, visitor_user_id, action="view")
            return self._send_response(200, self._render_share_file_page(share, token, target_fs),
                                       "text/html", vary="Accept, Sec-Fetch-Dest")

        # --- File serving ---
        if os.path.isfile(target_fs):
            # Choose content type and disposition based on mode
            if _preview_mode or _cdn_embed:
                content_type = mimetypes.guess_type(target_fs)[0] or "application/octet-stream"
                disposition = None  # inline — no Content-Disposition header
                action = "preview" if _preview_mode and not _cdn_embed else "embed"
            else:
                content_type = "application/octet-stream"
                disposition = self._content_disposition(os.path.basename(target_fs))
                action = "download"

            # B18: share_access_log had no insert throttle — anyone with the
            # link could loop it to grow the table without bound. 20 logged
            # hits / (token, ip) / minute is generous for real browsing and
            # blocks a hammering loop; the file still downloads either way,
            # only the logging (and access_count bump) is skipped.
            if share["track_stats"] and self.command != "HEAD" and _rate_limit(f"share:{token}:{self._client_ip()}", "share_access", max_hits=20):
                _log_share_access(token, visitor_user_id, action=action)

            file_size = os.path.getsize(target_fs)
            range_header = self.headers.get("Range")
            if range_header:
                m = re.match(r'bytes=(\d+)-(\d*)', range_header)
                start = int(m.group(1)) if m else 0
                end = int(m.group(2)) if m and m.group(2) else file_size - 1
                start = max(0, min(start, file_size - 1))
                end = max(start, min(end, file_size - 1))
                length = end - start + 1
                self.send_response(206)
                self._send_cors_headers()
                self.send_header("Content-Type", content_type)
                if disposition:
                    self.send_header("Content-Disposition", disposition)
                else:
                    self._send_inline_isolation_headers()
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Vary", "Accept, Sec-Fetch-Dest")
                self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                try:
                    with open(target_fs, "rb") as f:
                        f.seek(start)
                        remaining = length
                        while remaining > 0:
                            chunk = f.read(min(65536, remaining))
                            if not chunk: break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError) as _disc:
                    logging.debug('Share download: client disconnected (%s)', _disc)
            else:
                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", content_type)
                if disposition:
                    self.send_header("Content-Disposition", disposition)
                else:
                    self._send_inline_isolation_headers()
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Vary", "Accept, Sec-Fetch-Dest")
                self.send_header("Content-Length", str(file_size))
                self.end_headers()
                try:
                    with open(target_fs, "rb") as f:
                        while True:
                            chunk = f.read(65536)
                            if not chunk: break
                            self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError) as _disc:
                    logging.debug('Share download: client disconnected (%s)', _disc)
            return

        # --- Directory listing page ---
        if os.path.isdir(target_fs):
            if share["track_stats"] and self.command != "HEAD" and _rate_limit(f"share:{token}:{self._client_ip()}", "share_access", max_hits=20):
                _log_share_access(token, visitor_user_id, action="view")

            qs = parse_qs(parsed_url.query)

            # ?foldersize=1 — return JSON total size of the shared (sub-)folder
            if qs.get('foldersize', ['0'])[0] == '1':
                total = 0
                try:
                    for dirpath, _dirs, files in os.walk(target_fs):
                        for fn in files:
                            try: total += os.path.getsize(os.path.join(dirpath, fn))
                            except OSError: pass
                except Exception: pass
                return self._send_response(200, json.dumps({'size': total}))

            # ?zip=1 — stream the shared folder as a ZIP archive
            # ?zip=1&direct=1 — same, but synchronous/single-request (no JS
            # polling needed) — a plain <a href> triggers a real download.
            if qs.get('zip', ['0'])[0] == '1':
                # Re-use the authenticated ZIP handler but temporarily satisfy its
                # auth check by delegating directly to _handle_zip_fs which takes
                # an already-resolved filesystem path.
                direct = qs.get('direct', ['0'])[0] == '1'
                return self._handle_zip_share(target_fs, os.path.basename(target_fs.rstrip('/')) or 'download', direct=direct)

            return self._send_response(200, self._render_share_page(share, token, target_fs, base_fs, sub_path or ""), "text/html")

        # The shared file/folder (or a path inside a shared folder) is gone.
        # In the owner's trash it may come back (restoring reactivates the link).
        trashed = False
        if not base_path_str.startswith("/cdn"):
            rel = os.path.relpath(target_fs, owner_root)
            rel = '/' if rel == '.' else '/' + rel.replace(os.sep, '/')
            trashed = is_in_trash(owner_id, rel)
        return self._send_response(404, self._render_share_not_found_page(gone=True, trashed=trashed), "text/html")

    def _owner_quota_error(self, owner_id, extra_bytes: int):
        """Error text when adding extra_bytes to owner_id's storage would
        exceed their quota, else None."""
        try:
            with _db_connect() as conn:
                row = conn.execute('SELECT quota_bytes FROM users WHERE id = ?',
                                   (int(owner_id),)).fetchone()
            quota = (row[0] if row and row[0] else _compute_dynamic_quota())
            usage = _get_user_disk_usage(int(owner_id))
        except Exception:
            logging.exception('_owner_quota_error: check failed, allowing upload')
            return None
        if usage + max(int(extra_bytes or 0), 0) > quota:
            return "The owner of this share has no storage space left for this upload."
        return None

    def _publish_denied(self, user_id, data: dict) -> bool:
        """Opening a share to anonymous uploads or CDN embedding needs the
        admin-granted can_publish flag (or admin). Switching them off is
        always allowed. Sends 403 and returns True when refused."""
        if not any(bool(data.get(k)) for k in ('allow_anon_upload', 'allow_cdn_embed')):
            return False
        with _db_connect() as conn:
            row = conn.execute('SELECT is_admin, can_publish FROM users WHERE id = ?',
                               (user_id,)).fetchone()
        if row and (row[0] or row[1]):
            return False
        self._send_response(403, json.dumps({
            'error': 'Anonymous uploads and CDN embedding need permission from the administrator.',
            'code': 'publish_not_allowed'}))
        return True

    def _cdn_admin_denied(self, path) -> bool:
        """The legacy global CDN folder (CDN_UPLOAD_DIR, "/cdn…" paths) is one
        folder shared by every account, and half-broken: admins only until
        the per-user public space replaces it. Matches the handlers' own
        test (startswith('/cdn')). Sends 403 and returns True when refused."""
        if not (isinstance(path, str) and path.startswith('/cdn')):
            return False
        uid = self._check_token_auth()
        if uid:
            with _db_connect() as conn:
                row = conn.execute('SELECT is_admin FROM users WHERE id = ?', (uid,)).fetchone()
            if row and row[0]:
                return False
        self._send_response(403, json.dumps({'error': 'The CDN folder is available to admins only.',
                                             'code': 'cdn_admin_only'}))
        return True

    def _send_inline_isolation_headers(self):
        """For a user's file shown inline on this origin: an .html/.svg
        would otherwise run script next to the FluxDrop login in
        localStorage. 'sandbox' gives it an opaque origin with scripts off;
        images, video, audio and text still display."""
        self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("X-Content-Type-Options", "nosniff")

    def _wants_html_page(self) -> bool:
        """A browser opening the URL as a page (not curl/wget/fetch/<video>)."""
        dest = self.headers.get("Sec-Fetch-Dest")
        if dest:
            return dest == "document"
        return "text/html" in (self.headers.get("Accept") or "")

    _SHARE_TEXT_EXT = {'.txt', '.md', '.log', '.csv', '.json', '.xml', '.yml', '.yaml',
                       '.ini', '.cfg', '.conf', '.py', '.js', '.ts', '.css', '.sh', '.bat',
                       '.c', '.h', '.cpp', '.java', '.go', '.rs', '.sql', '.srt', '.vtt'}

    def _render_share_file_page(self, share, token, target_fs):
        """Page for a single-file share: name, size, Download, and an inline
        preview (image / video / audio / text) when the owner allowed it."""
        lang = pick_lang(self)
        # also escape "{" so a name can't match a later {PLACEHOLDER}
        _h = lambda v: _html_mod.escape(str(v), quote=True).replace('{', '&#123;')
        owner_name = ""
        try:
            with _db_connect() as conn:
                r = conn.execute("SELECT nickname FROM users WHERE id = ?", (share["owner_id"],)).fetchone()
                if r: owner_name = r[0] or ""
        except Exception: pass

        # Keep the visitor's ?token= (account-only shares) on our links
        _vt = parse_qs(urlparse(self.path).query).get('token', [None])[0]
        def _turl(url):
            return url + (('&' if '?' in url else '?') + 'token=' + quote(_vt, safe='')) if _vt else url
        base = f"/share/{token}"
        download_url = _turl(base + "?download=1")
        preview_url  = _turl(base + "?preview=1")
        abs_preview  = f"{PUBLIC_BASE_URL}{base}?preview=1"

        name = os.path.basename(target_fs)
        size = os.path.getsize(target_fs)
        size_str = _fmt_bytes(size)
        mime = mimetypes.guess_type(target_fs)[0] or ''
        ext = os.path.splitext(name)[1].lower()
        allow = bool(share.get("allow_preview"))

        icon, preview_html, og_media, open_link = '📄', '', '', ''
        if mime.startswith('image/'):   icon = '🖼'
        elif mime.startswith('video/'): icon = '🎬'
        elif mime.startswith('audio/'): icon = '🎵'
        if allow:
            if mime.startswith('image/') and mime != 'image/svg+xml':
                preview_html = f'<img src="{_h(preview_url)}" alt="{_h(name)}">'
                og_media = f'<meta property="og:image" content="{_h(abs_preview)}">'
            elif mime.startswith('video/'):
                preview_html = f'<video controls preload="metadata" src="{_h(preview_url)}"></video>'
                og_media = (f'<meta property="og:type" content="video.other">'
                            f'<meta property="og:video" content="{_h(abs_preview)}">'
                            f'<meta property="og:video:type" content="{_h(mime)}">')
            elif mime.startswith('audio/'):
                preview_html = f'<audio controls preload="metadata" src="{_h(preview_url)}"></audio>'
            elif mime.startswith('text/') or ext in self._SHARE_TEXT_EXT:
                limit = 256 * 1024
                try:
                    with open(target_fs, 'rb') as f:
                        raw = f.read(limit)
                    text = raw.decode('utf-8', errors='replace')
                    preview_html = f'<pre>{_h(text)}</pre>'
                    if size > limit:
                        preview_html += f'<div class="note">{_h(_tr(lang, "sp_truncated"))}</div>'
                except OSError:
                    preview_html = ''
            if mime.startswith(('image/', 'video/', 'audio/')) or mime == 'application/pdf':
                open_link = f'<a class="btn alt" href="{_h(preview_url)}" target="_blank" rel="noopener">↗ {_h(_tr(lang, "sp_open_in_browser"))}</a>'
        if allow and not preview_html and not open_link:
            preview_html = f'<div class="note">{_h(_tr(lang, "sp_no_preview"))}</div>'

        badges = ''
        if share.get("require_account"):
            badges += f'<span class="badge">{_h(_tr(lang, "sp_account_required"))}</span> '
        if share.get("expires_at"):
            exp = _parse_expiry(share["expires_at"])
            if exp is not None:
                badges += f'<span class="badge">{_h(_tr(lang, "sp_expires", date=exp.strftime("%Y-%m-%d %H:%M")))}</span>'

        report_url = '/report?url=' + quote(f"{PUBLIC_BASE_URL}{base}", safe='')
        return _render_snippet('share_file_page.html', lang=lang,
            icon=icon, size=size_str, badges=badges, report_url=report_url,
            download_url=_h(download_url), open_link=open_link, og_media=og_media,
            og_description=_h(f"{size_str} · FluxDrop"),
            owner_name=_h(owner_name), name=_h(name), preview_html=preview_html)

    def _render_share_page(self, share, token, target_fs, base_fs, sub_path):
        """Render the public share HTML page with recursive folder listing."""
        owner_name = ""
        try:
            with _db_connect() as conn:
                r = conn.execute("SELECT nickname FROM users WHERE id = ?", (share["owner_id"],)).fetchone()
                if r: owner_name = r[0]
        except Exception: pass

        sub_path_clean = (sub_path or "").strip("/")
        visitor_user_id = self._check_token_auth()
        # Extract the raw visitor token so we can append it to all generated
        # links/URLs.  This propagates auth through plain <a href> navigation.
        # We look in the same places _check_token_auth() does.
        _raw_auth = self.headers.get('Authorization', '')
        _visitor_token_raw = None
        if _raw_auth.startswith('Bearer '):
            _visitor_token_raw = _raw_auth.split(' ', 1)[1].strip()
        else:
            _visitor_token_raw = parse_qs(urlparse(self.path).query).get('token', [None])[0]
        # Build the query-string suffix to append to every share URL
        _tok_qs = ('?token=' + quote(_visitor_token_raw, safe='')) if _visitor_token_raw else ''
        # Helper: append token to a URL that may already have a query string
        def _turl(url):
            if not _visitor_token_raw:
                return url
            sep = '&' if '?' in url else '?'
            return url + sep + 'token=' + quote(_visitor_token_raw, safe='')

        # Names come from the filesystem (anyone allowed to upload to the
        # share picks them) and the nickname from the owner — escape every one
        # before it goes into the page, or a file named "<img onerror=…>"
        # runs script on this origin, where the FluxDrop login is stored.
        _h = lambda v: _html_mod.escape(str(v), quote=True)
        # A JS string literal inside an onclick="…" attribute.
        _js = lambda v: _html_mod.escape(json.dumps(str(v)), quote=True)
        lang = pick_lang(self)
        _t   = lambda key, **kw: _h(_tr(lang, key, **kw))          # HTML text
        _tj  = lambda key, **kw: json.dumps(_tr(lang, key, **kw)).replace('<', '\\u003c')  # JS literal in <script>

        # --- Breadcrumb ---
        crumb_parts = sub_path_clean.split("/") if sub_path_clean else []
        crumbs_html = f'<a href="{_turl(f"/share/{token}")}" style="color:#3b82f6;text-decoration:none">{_t("sp_home")}</a>'
        for i, part in enumerate(crumb_parts):
            crumb_url = _turl("/share/" + token + "/" + "/".join(quote(seg, safe="") for seg in crumb_parts[:i+1]))
            crumbs_html += f' <span style="color:#94a3b8">/</span> <a href="{crumb_url}" style="color:#3b82f6;text-decoration:none">{_h(part)}</a>'

        # --- Build entry rows (recursive helper) ---
        def build_rows(directory, indent=0):
            rows = ""
            try:
                names = sorted(os.listdir(directory), key=lambda n: (not os.path.isdir(os.path.join(directory, n)), n.lower()))
            except PermissionError:
                return rows
            for name in names:
                entry_fs = os.path.join(directory, name)
                if _is_trash(entry_fs):
                    continue
                rel_from_base = os.path.relpath(entry_fs, base_fs).replace(os.sep, "/")
                entry_url_base = "/share/" + token + "/" + "/".join(quote(seg, safe="") for seg in rel_from_base.split("/"))
                entry_url  = _turl(entry_url_base)
                st = os.stat(entry_fs)
                mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                pad = indent * 20
                if os.path.isdir(entry_fs):
                    zip_url        = _turl(entry_url_base + "?zip=1")
                    zip_direct_url = _turl(entry_url_base + "?zip=1&direct=1")
                    size_url = _turl(entry_url_base + "?foldersize=1")
                    rows += f"""<tr class="entry-row">
                        <td style="padding:8px 12px 8px {12+pad}px">
                            <a href="{entry_url}" style="color:#3b82f6;text-decoration:none;font-weight:500">📁 {_h(name)}</a>
                        </td>
                        <td style="padding:8px 12px;color:#94a3b8" id="fsz-{_h(rel_from_base.replace('/','_'))}">
                            <span style="font-size:11px;color:#cbd5e1;cursor:pointer" onclick="loadShareFolderSize(this,{_js(size_url)})">{_t("sp_load_short")}</span>
                        </td>
                        <td style="padding:8px 12px;color:#94a3b8">{mtime}</td>
                        <td style="padding:8px 12px;white-space:nowrap">
                            <button onclick="startShareZip({_js(zip_url)})"
                               style="background:#0ea5e9;color:white;border:none;padding:3px 10px;border-radius:5px;font-size:12px;cursor:pointer">⬇ ZIP</button>
                            <a href="{zip_direct_url}" download class="nojs-zip"
                               title="{_t('sp_zip_nojs_title')}"
                               style="background:#e0f2fe;color:#0369a1;border:1px solid #bae6fd;padding:2px 9px;border-radius:5px;font-size:11px;font-weight:600;text-decoration:none;margin-left:4px">{_t('sp_zip_nojs_short')}</a>
                        </td>
                    </tr>"""
                    # If we're viewing this directory or a parent of it, expand its children
                    if sub_path_clean == rel_from_base or sub_path_clean.startswith(rel_from_base + "/"):
                        rows += build_rows(entry_fs, indent + 1)
                else:
                    size_str = f"{st.st_size / 1024:.1f} KB" if st.st_size < 1_048_576 else f"{st.st_size / 1_048_576:.2f} MB"
                    # Preview URL: same as entry_url but with ?preview=1
                    preview_url = entry_url + "?preview=1"
                    allow_prev = bool(share.get("allow_preview"))
                    name_cell = (
                        f'<a href="{preview_url}" onclick="previewShareFile({_js(entry_url)},{_js(name)},event)" '
                        f'style="color:#1e293b;text-decoration:none;cursor:pointer">📄 {_h(name)}</a>'
                        if allow_prev else
                        f'<a href="{entry_url}" download style="color:#1e293b;text-decoration:none">📄 {_h(name)}</a>'
                    )
                    preview_btn = (
                        f'<a href="{preview_url}" onclick="previewShareFile({_js(entry_url)},{_js(name)},event)" '
                        f'style="background:#8b5cf6;color:white;text-decoration:none;padding:3px 10px;border-radius:5px;font-size:12px;margin-right:4px">👁</a>'
                        if allow_prev else ""
                    )
                    rows += f"""<tr class="entry-row">
                        <td style="padding:8px 12px 8px {12+pad}px">{name_cell}</td>
                        <td style="padding:8px 12px;color:#64748b;font-size:13px">{size_str}</td>
                        <td style="padding:8px 12px;color:#94a3b8;font-size:13px">{mtime}</td>
                        <td style="padding:8px 12px">
                            {preview_btn}<a href="{entry_url}" download
                               style="background:#3b82f6;color:white;text-decoration:none;padding:3px 10px;border-radius:5px;font-size:12px">↓</a>
                        </td>
                    </tr>"""
            return rows

        # If we're looking at a sub-folder page, show only its contents; else show full tree from root
        list_root = target_fs if os.path.isdir(target_fs) else base_fs
        in_subfolder = bool(sub_path_clean and os.path.isdir(target_fs))
        entries_html = build_rows(target_fs if in_subfolder else base_fs, indent=0)

        if not entries_html:
            entries_html = f'<tr><td colspan="4" style="padding:16px;color:#94a3b8;text-align:center">{_t("sp_empty")}</td></tr>'

        if in_subfolder:
            # Back link (added after the empty check, so an empty sub-folder
            # still says it's empty)
            parent_url = _turl(("/share/" + token + "/" + "/".join(quote(seg, safe="") for seg in crumb_parts[:-1])).rstrip("/") if crumb_parts else f"/share/{token}")
            back_row = f'<tr><td colspan="4" style="padding:6px 12px"><a href="{parent_url}" style="color:#64748b;text-decoration:none;font-size:13px">{_t("sp_parent")}</a></td></tr>'
            entries_html = back_row + entries_html

        # --- Upload section ---
        upload_section = ""
        encoded_subpath = quote(sub_path_clean, safe='/')
        tok_param_upload = ('&token=' + quote(_visitor_token_raw, safe='')) if _visitor_token_raw else ''

        if share["allow_anon_upload"]:
            # Anyone can upload — show the upload UI directly
            _upload_section_visible = True
            _upload_auth_required   = False
        elif share["allow_auth_upload"]:
            # Always render the section — but wrap it in a JS auth gate that
            # reads localStorage first, so visitors who are already logged in
            # on this device see the upload UI without a round-trip to the server.
            _upload_section_visible = True   # render always; JS gates it
            _upload_auth_required   = not bool(visitor_user_id)
        else:
            _upload_section_visible = False
            _upload_auth_required   = False

        if _upload_section_visible:
            # Pre-compute all conditional HTML fragments as plain Python strings
            # BEFORE the f-string.  Nesting f-strings with different quote delimiters
            # (f'''...''' inside f"""...""") produces literal rendering artifacts:
            # the closing '' marker and expression braces appear as visible text.
            _ui_hidden    = ' style="display:none"' if _upload_auth_required else ''
            _auth_js_bool = 'true' if _upload_auth_required else 'false'
            _init_token   = json.dumps(_visitor_token_raw or '')
            _subpath_js   = json.dumps(sub_path_clean)

            if _upload_auth_required:
                _auth_gate_html = (
                    '\n                <!-- Auth gate: hidden once JS resolves a valid token -->'
                    '\n                <div id="upload-auth-gate" style="text-align:center;padding:8px 0">'
                    '\n                    <p style="font-size:13px;color:#64748b;margin:0 0 10px">'
                    '\n                        ' + _t('sp_upload_need_account') +
                    '\n                    </p>'
                    '\n                    <div id="upload-auth-form">'
                    '\n                        <input type="text" id="upload-usr" placeholder="' + _t('username') + '"'
                    '\n                               style="width:100%;max-width:280px;padding:8px 12px;'
                    'border:1px solid #e2e8f0;border-radius:8px;font-size:13px;'
                    'margin-bottom:6px;display:block;margin:0 auto 6px">'
                    '\n                        <input type="password" id="upload-pwd" placeholder="' + _t('password') + '"'
                    '\n                               style="width:100%;max-width:280px;padding:8px 12px;'
                    'border:1px solid #e2e8f0;border-radius:8px;font-size:13px;'
                    'margin-bottom:6px;display:block;margin:0 auto 6px">'
                    '\n                        <button onclick="doUploadLogin()"'
                    '\n                                style="background:#3b82f6;color:white;border:none;'
                    'border-radius:8px;padding:8px 20px;font-size:13px;cursor:pointer">'
                    '\n                            ' + _t('sp_login_unlock') +
                    '\n                        </button>'
                    '\n                        <div id="upload-auth-err" style="color:#ef4444;font-size:12px;margin-top:6px"></div>'
                    '\n                    </div>'
                    '\n                </div>'
                )
            else:
                _auth_gate_html = ''

            upload_section = f"""
            <div id="upload-section" style="margin-top:24px;padding:16px;background:#f0fdf4;border:1px solid #86efac;border-radius:10px">
                {_auth_gate_html}
                <div id="upload-ui"{_ui_hidden}>
                    <h3 style="margin:0 0 10px;font-size:15px;color:#166534">{_t('sp_upload_title')}</h3>
                    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
                        <input type="file" id="upload-file" multiple style="font-size:14px">
                        <button onclick="uploadFiles()"
                            style="background:#16a34a;color:white;border:none;border-radius:8px;
                                   padding:8px 18px;cursor:pointer;font-size:14px;flex-shrink:0">
                            {_t('upload')}
                        </button>
                        <button onclick="promptMkdir()"
                            style="background:#0ea5e9;color:white;border:none;border-radius:8px;
                                   padding:8px 18px;cursor:pointer;font-size:14px;flex-shrink:0">
                            📁 {_t('new_folder')}
                        </button>
                        <span id="upload-status" style="font-size:13px;color:#166534"></span>
                    </div>
                    <div id="upload-progress" style="margin-top:8px"></div>
                </div>

                <script>
                const _CDN_ORIGIN    = 'https://{PUBLIC_DOMAIN}';
                const _AUTH_REQUIRED = {_auth_js_bool};
                let   _uploadToken   = {_init_token};

                (function tryLocalStorage() {{
                    if (!_AUTH_REQUIRED) return;
                    const stored = localStorage.getItem('fluxdrop_token');
                    if (stored) _unlockUpload(stored);
                }})();

                function _unlockUpload(token) {{
                    _uploadToken = token;
                    const gate = document.getElementById('upload-auth-gate');
                    const ui   = document.getElementById('upload-ui');
                    if (gate) gate.style.display = 'none';
                    if (ui)   ui.style.display   = '';
                }}

                async function doUploadLogin() {{
                    const usr = document.getElementById('upload-usr').value.trim();
                    const pwd = document.getElementById('upload-pwd').value;
                    const err = document.getElementById('upload-auth-err');
                    if (!usr || !pwd) {{ err.textContent = {_tj('sp_enter_credentials')}; return; }}
                    err.textContent = {_tj('sp_logging_in')};
                    try {{
                        const r = await fetch(_CDN_ORIGIN + '/auth/login', {{
                            method: 'POST',
                            headers: {{'Content-Type': 'application/json'}},
                            body: JSON.stringify({{username: usr, password: pwd}})
                        }});
                        const d = await r.json();
                        if (!r.ok) {{ err.textContent = d.error || {_tj('sp_login_failed')}; return; }}
                        localStorage.setItem('fluxdrop_token', d.token);
                        localStorage.setItem('fluxdrop_username', d.username);
                        err.textContent = '';
                        _unlockUpload(d.token);
                    }} catch(e) {{ err.textContent = {_tj('sp_network_error')} + e.message; }}
                }}

                function _uploadUrl() {{
                    const base = '/share/{token}/upload?subpath={encoded_subpath}';
                    return _uploadToken ? base + '&token=' + encodeURIComponent(_uploadToken) : base;
                }}

                async function uploadFiles() {{
                    const files = document.getElementById('upload-file').files;
                    if (!files.length) {{ document.getElementById('upload-status').textContent = {_tj('sp_no_files')}; return; }}
                    const statusEl   = document.getElementById('upload-status');
                    const progressEl = document.getElementById('upload-progress');
                    statusEl.textContent = {_tj('sp_uploading_n')}.replace('{{n}}', files.length);
                    let done = 0, failed = 0;
                    for (const f of files) {{
                        const fd = new FormData();
                        fd.append('file', f, f.name);
                        progressEl.textContent = `[${{done + failed + 1}}/${{files.length}}] ${{f.name}}…`;
                        try {{
                            const r = await fetch(_uploadUrl(), {{method: 'POST', body: fd}});
                            if (r.ok) done++;
                            else {{
                                failed++;
                                if (r.status === 403 && _AUTH_REQUIRED) {{
                                    _uploadToken = '';
                                    localStorage.removeItem('fluxdrop_token');
                                    const gate = document.getElementById('upload-auth-gate');
                                    const ui   = document.getElementById('upload-ui');
                                    if (gate) gate.style.display = '';
                                    if (ui)   ui.style.display   = 'none';
                                    document.getElementById('upload-auth-err').textContent =
                                        {_tj('sp_session_expired')};
                                    break;
                                }}
                            }}
                        }} catch(e) {{ failed++; }}
                    }}
                    statusEl.textContent = {_tj('sp_done_n')}.replace('{{done}}', done) + (failed ? {_tj('sp_failed_n')}.replace('{{n}}', failed) : '');
                    progressEl.textContent = '';
                    if (done > 0) setTimeout(() => location.reload(), 1200);
                }}

                async function promptMkdir() {{
                    const name = prompt({_tj('sp_new_folder_prompt')});
                    if (!name || !name.trim()) return;
                    const curSubpath = {_subpath_js};
                    const subpath = curSubpath ? curSubpath + '/' + name.trim() : name.trim();
                    try {{
                        const r = await fetch('/share/{token}/mkdir?token=' +
                            encodeURIComponent(_uploadToken || ''), {{
                            method: 'POST',
                            headers: {{'Content-Type': 'application/json'}},
                            body: JSON.stringify({{subpath}})
                        }});
                        if (r.ok) location.reload();
                        else {{ const t = await r.text(); alert({_tj('sp_failed')} + t); }}
                    }} catch(e) {{ alert({_tj('sp_error')} + e); }}
                }}
                </script>
            </div>"""
        # --- Expiry badge ---
        expiry_badge = ""
        if share.get("expires_at"):
            try:
                exp = _parse_expiry(share["expires_at"])
                if exp is not None:
                    expiry_badge = f'&nbsp;<span style="background:#fef9c3;color:#854d0e;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600">{_t("sp_expires", date=exp.strftime("%Y-%m-%d"))}</span>'
            except Exception: pass

        folder_name = os.path.basename(base_fs.rstrip("/")) or _tr(lang, 'sp_shared_folder')
        current_title = os.path.basename(target_fs.rstrip("/")) if sub_path_clean else folder_name
        share_icon = '📁' if share['is_dir'] else '📄'
        require_account_badge = (
            f'&nbsp;<span style="background:#fef3c7;color:#92400e;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600">{_t("sp_account_required")}</span>'
            if share["require_account"] else ''
        )

        # Current-folder ZIP and size URLs (for the page header download button).
        # current_zip_direct_url is a plain <a href> — works with JS disabled,
        # since it streams the ZIP synchronously in one request instead of the
        # async job-poll-stream flow startShareZip() drives via JS.
        current_zip_url        = _turl(f"/share/{token}" + (f"/{sub_path_clean}" if sub_path_clean else "") + "?zip=1")
        current_zip_direct_url = _turl(f"/share/{token}" + (f"/{sub_path_clean}" if sub_path_clean else "") + "?zip=1&direct=1")
        current_size_url       = _turl(f"/share/{token}" + (f"/{sub_path_clean}" if sub_path_clean else "") + "?foldersize=1")

        report_url = '/report?url=' + quote(f"{PUBLIC_BASE_URL}/share/{token}", safe='')
        return _render_snippet('share_folder_page.html', lang=lang,
            PUBLIC_DOMAIN=PUBLIC_DOMAIN,
            report_url=report_url,
            current_title=_h(current_title),
            share_icon=share_icon,
            owner_name=_h(owner_name),
            require_account_badge=require_account_badge,
            expiry_badge=expiry_badge,
            crumbs_html=crumbs_html,
            entries_html=entries_html,
            upload_section=upload_section,
            current_zip_url=current_zip_url,
            current_zip_direct_url=current_zip_direct_url,
            current_size_url=current_size_url,
        )

    def _render_share_login_page(self, token):
        cdn_origin = PUBLIC_BASE_URL
        share_path = f"/share/{token}"
        return _render_snippet('share_login_page.html', lang=pick_lang(self),
            PUBLIC_DOMAIN=PUBLIC_DOMAIN,
            cdn_origin=repr(cdn_origin),
            share_path=repr(share_path),
        )

    def _render_report_page(self, values=None, error_code=None, done_id=None):
        """GET/POST /report. Rendered and translated here, so it works without
        JavaScript (the form posts to /report); the page's script only sends
        it in place and adds the signed-in account."""
        lang = pick_lang(self)
        # also escape "{" so typed text can't match a later {PLACEHOLDER}
        _h = lambda v: _html_mod.escape(str(v), quote=True).replace('{', '&#123;')
        email = CONTACT_EMAIL if re.fullmatch(r"[^@\s'\"<>\\]+@[^@\s'\"<>\\]+", CONTACT_EMAIL or '') else ''
        generic = _tr(lang, 'rp_e_generic_mail', mail=email) if email else _tr(lang, 'rp_e_generic')

        if done_id is not None:
            body = _render_snippet('report_done.html', lang=lang,
                                   DONE_BODY=_h(_tr(lang, 'rp_done_body', id=done_id)))
        else:
            v = values or {}
            if not v and 'url' in parse_qs(urlparse(self.path).query):
                v = {'url': parse_qs(urlparse(self.path).query)['url'][0]}
            err = ''
            if error_code:
                err = _tr(lang, 'rp_e_rate') if error_code == 'rate' else (
                    _tr(lang, f'rp_e_{error_code}') if f'rp_e_{error_code}' in load_locale('en') else generic)
            checked = {f'C_{r}': ('checked' if v.get('reason') == r else '') for r in REPORT_REASONS}
            body = _render_snippet('report_form.html', lang=lang, **checked,
                                   ERR_HIDDEN='' if err else 'hidden', ERROR=_h(err),
                                   V_EMAIL=_h(v.get('email', '')), V_MESSAGE=_h(v.get('message', '')),
                                   V_URL=_h(v.get('url', '')))
        langs = ''.join(
            f'<a href="/report?lang={c}" lang="{c}" hreflang="{c}"{" aria-current=true" if c == lang else ""}>{lbl}</a>'
            for c, lbl in (('en', 'EN'), ('uk', 'УКР')))
        return _render_snippet('report_page.html', lang=lang, LANG_LINKS=langs,
                               GENERIC_JS=json.dumps(generic).replace('<', '\\u003c'), BODY=body)

    def _handle_report_form_post(self):
        """POST /report — the plain HTML form (application/x-www-form-urlencoded)."""
        length = int(self.headers.get('Content-Length', 0) or 0)
        if length <= 0 or length > MAX_JSON_BODY:
            return self._send_response(400, self._render_report_page(error_code='bad_body'), 'text/html')
        form = parse_qs(self.rfile.read(length).decode('utf-8', 'replace'), keep_blank_values=True)
        values = {k: (form.get(k) or [''])[0] for k in ('url', 'reason', 'message', 'email')}
        if not _rate_limit(self._client_ip(), 'report', max_hits=3):
            return self._send_response(429, self._render_report_page(values, 'rate'), 'text/html')
        try:
            report_id = create_report(values['url'], values['reason'], values['message'],
                                      reporter_user_id=None, reporter_email=values['email'],
                                      reporter_lang=pick_lang(self))
        except ValueError as e:
            return self._send_response(400, self._render_report_page(values, str(e)), 'text/html')
        return self._send_response(200, self._render_report_page(done_id=report_id), 'text/html')

    def _handle_report_create(self):
        """POST /api/v1/report — public. {url, reason, message, email?}"""
        # 3 reports / minute / IP: plenty for a real person, stops a flood.
        if not _rate_limit(self._client_ip(), 'report', max_hits=3):
            return self._send_response(429, json.dumps({'error': 'Too many reports.', 'code': 'rate'}))
        length = int(self.headers.get('Content-Length', 0) or 0)
        if length <= 0 or length > MAX_JSON_BODY:
            return self._send_response(400, json.dumps({'error': 'Invalid body.', 'code': 'bad_body'}))
        try:
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON.', 'code': 'bad_body'}))
        reporter = self._check_token_auth()   # optional — anonymous reports are fine
        try:
            report_id = create_report(
                str(data.get('url', '')), str(data.get('reason', '')),
                str(data.get('message', '')), reporter_user_id=reporter or None,
                reporter_email=str(data.get('email', '') or ''),
                reporter_lang=str(data.get('lang', '') or '') or pick_lang(self))
        except ValueError as e:
            return self._send_response(400, json.dumps({'error': 'Invalid report.', 'code': str(e)}))
        return self._send_response(200, json.dumps({'id': report_id}))

    def _handle_report_action(self, report_id: int):
        """POST /api/v1/admin/reports/<id> — admin. {action, note?}"""
        admin = self._check_admin_auth()
        if not admin: return
        length = int(self.headers.get('Content-Length', 0) or 0)
        try:
            data = json.loads(self.rfile.read(length)) if 0 < length <= MAX_JSON_BODY else {}
        except ValueError:
            data = {}
        try:
            res = _report_apply_action(report_id, str(data.get('action', '')), str(data.get('note', '') or ''),
                                       str(data.get('owner_note', '') or ''),
                                       notify_reporter=data.get('notify_reporter') is True)
        except LookupError:
            return self._send_response(404, json.dumps({'error': 'Report not found.'}))
        except ValueError as e:
            return self._send_response(400, json.dumps({'error': str(e)}))
        except OSError as e:
            return self._send_response(500, json.dumps({'error': f'File operation failed: {e}'}))
        return self._send_response(200, json.dumps(res))

    def _render_share_disabled_page(self):
        return _render_snippet('share_disabled_page.html', lang=pick_lang(self))

    def _render_share_expired_page(self):
        return _render_snippet('share_expired_page.html', lang=pick_lang(self), PUBLIC_DOMAIN=PUBLIC_DOMAIN)

    def _render_share_not_found_page(self, gone: bool = False, trashed: bool = False):
        """gone=True: the link exists but its file/folder was moved or deleted.
        trashed=True: it's in the owner's trash — the link may work again."""
        lang = pick_lang(self)
        body = _tr(lang, 'sp_trashed_body' if trashed else 'sp_gone_body' if gone else 'sp_notfound_body')
        return _render_snippet('share_not_found_page.html', lang=lang, PUBLIC_DOMAIN=PUBLIC_DOMAIN,
                               BODY=_html_mod.escape(body))

    # --- FluxDrop API Handlers ---

    def _handle_zip_share(self, base_fs: str, folder_name: str, direct: bool = False):
        """ZIP download for a public share (base_fs already validated by caller).

        direct=False (default): kicks off the async job-based flow (zip_meta ->
        zip_status polling -> zip_stream) the share page's JS uses for a progress
        UI and resumable downloads.
        direct=True: streams the ZIP synchronously in this single request via
        _handle_zip's share_override path, so a plain <a href> works with no JS
        at all — no progress UI, no resume, but nothing to poll either.
        """
        self._zip_share_override = base_fs
        try:
            if direct:
                return self._handle_zip('/__share_override__')
            return self._handle_zip_meta('/__share_override__')
        finally:
            self._zip_share_override = None

    # --- Folder ZIP download (streaming, ZIP_STORED) ---

    # ── Trash bin API handlers ────────────────────────────────────────────────

    def _handle_trash_list(self):
        """GET /api/v1/trash — list the authenticated user's trash items."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        items = _trash_list(user_id)
        retention = _trash_retention_days()
        # Deliberately NOT sending a pre-built English sentence here anymore —
        # that can't be localized on the frontend. retention_days alone is
        # enough for the client to decide whether to show a "reduced
        # retention" notice and build it through its own i18n t() call.
        # See fd-addons.js / script.js _refreshTrashView().
        return self._send_response(200, json.dumps({
            'items': items,
            'retention_days': retention,
        }))

    def _handle_trash_file_stream(self, item_id: int, sub_path: str = ''):
        """GET /api/v1/trash/<id>/file[?path=<sub/path>]  — stream a trashed file for preview.
        Uses session-token auth (same as all other authenticated endpoints).
        Only the owning user can access their own trash items.
        For a trashed folder, ?path= picks a file inside it (the "path" values
        returned by /trash/<id>/list); it must stay inside the folder.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        try:
            with _db_connect() as conn:
                conn.row_factory = sqlite3.Row   # dict-style access for this query only
                row = conn.execute(
                    'SELECT trash_path, is_dir, size_bytes FROM trash_items'
                    ' WHERE id = ? AND user_id = ?',
                    (item_id, user_id)
                ).fetchone()
        except Exception as exc:
            return self._send_response(500, json.dumps({'error': str(exc)}))
        if not row:
            return self._send_response(404, json.dumps({'error': 'Trash item not found'}))
        trash_path = row['trash_path']
        if row['is_dir']:
            sub_path = sub_path.strip().lstrip('/')
            if not sub_path:
                return self._send_response(400, json.dumps({'error': 'Cannot stream a directory (pass ?path= for a file inside it)'}))
            folder     = trash_path
            trash_path = os.path.join(folder, sub_path)
            if not _is_within(folder, trash_path) or os.path.realpath(trash_path) == os.path.realpath(folder):
                return self._send_response(403, json.dumps({'error': 'Path outside the trashed folder'}))
            filename = os.path.basename(trash_path)
        elif sub_path:
            return self._send_response(400, json.dumps({'error': 'path is only valid for trashed folders'}))
        else:
            filename = os.path.basename(trash_path).split('__')[0]  # strip __<uid> suffix
        if not os.path.isfile(trash_path):
            return self._send_response(404, json.dumps({'error': 'Trashed file missing from disk'}))

        mime_type, _ = mimetypes.guess_type(filename)
        mime_type = mime_type or 'application/octet-stream'
        file_size = os.path.getsize(trash_path)

        bufsize      = 4 * 1024 * 1024   # 4 MiB read buffer
        disposition  = self._content_disposition(filename).replace('attachment;', 'inline;', 1)
        range_header = self.headers.get('Range')

        if range_header:
            m = re.match(r'bytes=(\d+)-(\d*)', range_header)
            if m:
                start = int(m.group(1))
                end   = int(m.group(2)) if m.group(2) else file_size - 1
            else:
                start, end = 0, file_size - 1
            start  = max(0, min(start, file_size - 1))
            end    = max(start, min(end,   file_size - 1))
            length = end - start + 1
            self.send_response(206)
            self._send_cors_headers()
            self.send_header('Content-Type',        mime_type)
            self._send_inline_isolation_headers()
            # Use RFC 5987 encoding for non-ASCII names (Cyrillic, CJK, etc.)
            self.send_header('Content-Disposition',
                            self._content_disposition(filename).replace('attachment;', 'inline;', 1))
            self.send_header('Accept-Ranges',       'bytes')
            self.send_header('Content-Range',       f'bytes {start}-{end}/{file_size}')
            self.send_header('Content-Length',      str(length))
            self.send_header('Cache-Control',       'no-store')
            self.end_headers()
            try:
                with open(trash_path, 'rb') as f:
                    f.seek(start)
                    remaining = length
                    while remaining > 0:
                        chunk = f.read(min(bufsize, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
        else:
            self.send_response(200)
            self._send_cors_headers()
            self.send_header('Content-Type',        mime_type)
            self._send_inline_isolation_headers()
            self.send_header('Content-Disposition', disposition)
            self.send_header('Accept-Ranges',       'bytes')
            self.send_header('Content-Length',      str(file_size))
            self.send_header('Cache-Control',       'no-store')
            self.end_headers()
            try:
                with open(trash_path, 'rb') as f:
                    while True:
                        chunk = f.read(bufsize)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _handle_trash_folder_list(self, item_id: int):
        """GET /api/v1/trash/<id>/list — return the file tree of a trashed folder.

        Response JSON:
          { "items": [{"name","path","is_dir","size_bytes","depth"}, …],
            "total_bytes": N, "count": N, "truncated": false }
        """
        MAX_WALK_ITEMS = 2000
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        try:
            with _db_connect() as conn:
                row = conn.execute(
                    'SELECT trash_path, is_dir FROM trash_items WHERE id = ? AND user_id = ?',
                    (item_id, user_id)
                ).fetchone()
        except Exception as exc:
            return self._send_response(500, json.dumps({'error': str(exc)}))
        if not row:
            return self._send_response(404, json.dumps({'error': 'Trash item not found'}))
        trash_path, is_dir = row
        if not is_dir:
            return self._send_response(400, json.dumps({'error': 'Item is a file, not a folder'}))
        if not os.path.isdir(trash_path):
            return self._send_response(404, json.dumps({'error': 'Trashed folder missing from disk'}))

        items = []
        total_bytes = 0
        root = trash_path
        try:
            for dirpath, dirnames, filenames in os.walk(root):
                rel_dir = os.path.relpath(dirpath, root)
                depth   = 0 if rel_dir == '.' else rel_dir.count(os.sep) + 1
                for dname in sorted(dirnames):
                    sub_rel = (os.path.join(rel_dir, dname).replace(os.sep, '/')
                               if rel_dir != '.' else dname)
                    items.append({'name': dname, 'path': sub_rel,
                                  'is_dir': True, 'size_bytes': 0, 'depth': depth + 1})
                    if len(items) >= MAX_WALK_ITEMS: break
                for fname in sorted(filenames):
                    fpath = os.path.join(dirpath, fname)
                    try:   sz = os.path.getsize(fpath)
                    except OSError: sz = 0
                    total_bytes += sz
                    rel_file = (os.path.join(rel_dir, fname).replace(os.sep, '/')
                                if rel_dir != '.' else fname)
                    items.append({'name': fname, 'path': rel_file,
                                  'is_dir': False, 'size_bytes': sz, 'depth': depth + 1})
                    if len(items) >= MAX_WALK_ITEMS: break
                if len(items) >= MAX_WALK_ITEMS: break
        except Exception as exc:
            logging.exception('_handle_trash_folder_list walk failed')
            return self._send_response(500, json.dumps({'error': str(exc)}))

        self._send_response(200, json.dumps({
            'items': items, 'total_bytes': total_bytes,
            'count': len(items), 'truncated': len(items) >= MAX_WALK_ITEMS,
        }))

    def _handle_space_analyze(self, parsed_url):
        """GET /api/v1/space_analyze[?path=/sub&limit=N&min_bytes=B]

        Walk the authenticated user's FluxDrop directory.
        If `path` is given (e.g. path=/Documents), list direct children of that
        sub-directory (one level deep) so the UI can navigate folder-by-folder.
        Omits the .trash sub-directory from results.

        Response JSON:
          { "items": [{name, path, is_dir, size_bytes}, …],
            "total_bytes": N, "scanned": N, "truncated": false }
        """
        MAX_HARD = 500

        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))

        qs = parse_qs(parsed_url.query)
        try:
            limit     = min(int(qs.get('limit',     ['200'])[0]), MAX_HARD)
            min_bytes = int(qs.get('min_bytes', ['0'])[0])
        except (ValueError, TypeError):
            limit, min_bytes = 200, 0

        # Requested sub-path (relative to user root, default = root)
        req_sub = qs.get('path', ['/'])[0].strip('/')

        user_root = os.path.normpath(
            os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id))
        )
        scan_root = os.path.normpath(
            os.path.join(user_root, req_sub) if req_sub else user_root
        )

        # Security: scan_root must be inside user_root
        if not _is_within(user_root, scan_root):
            return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        if not os.path.isdir(scan_root):
            return self._send_response(404, json.dumps({'error': 'Path not found'}))

        def _dir_size(dpath):
            s = 0
            try:
                for dp, _, fns in os.walk(dpath):
                    for fn in fns:
                        try: s += os.path.getsize(os.path.join(dp, fn))
                        except OSError: pass
            except OSError: pass
            return s

        all_items   = []
        total_bytes = 0
        scanned     = 0

        try:
            for entry_name in sorted(os.listdir(scan_root)):
                if entry_name == '.trash':
                    continue
                entry_path = os.path.join(scan_root, entry_name)
                is_dir     = os.path.isdir(entry_path)
                sz         = _dir_size(entry_path) if is_dir else (
                    os.path.getsize(entry_path) if os.path.isfile(entry_path) else 0
                )
                total_bytes += sz
                scanned     += 1
                # Path relative to user root (leading slash)
                rel = '/' + os.path.relpath(entry_path, user_root).replace(os.sep, '/')
                if sz >= min_bytes:
                    all_items.append({
                        'name': entry_name, 'path': rel,
                        'is_dir': is_dir,   'size_bytes': sz,
                    })
        except Exception as exc:
            logging.exception('_handle_space_analyze failed')
            return self._send_response(500, json.dumps({'error': str(exc)}))

        all_items.sort(key=lambda x: x['size_bytes'], reverse=True)
        truncated = len(all_items) > limit
        self._send_response(200, json.dumps({
            'items':       all_items[:limit],
            'total_bytes': total_bytes,
            'scanned':     scanned,
            'truncated':   truncated,
        }))

    def _handle_trash_move(self):
        """POST /api/v1/trash  {path}  — soft-delete a file/folder into the trash."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        try:
            length = int(self.headers.get('Content-Length', 0))
            if length > MAX_JSON_BODY:
                return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
            data   = json.loads(self.rfile.read(length) if length else b'{}')
        except Exception:
            return self._send_response(400, json.dumps({'error': 'Invalid JSON'}))
        path = data.get('path', '')
        if not isinstance(path, str) or not path.strip():
            return self._send_response(400, json.dumps({'error': 'path required'}))
        # Do NOT strip() the whole path — folder names may intentionally end
        # with spaces (e.g. "my folder ").  Only strip surrounding slashes so
        # the join below works correctly; leading slash is re-added if needed.
        path = path.strip('/')
        path = '/' + path   # restore leading slash for the rest of the handler
        # Resolve to filesystem path (user-relative)
        user_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))
        if path.startswith('/FluxDrop/'):
            parts = path.lstrip('/').split('/', 2)
            if len(parts) < 2 or parts[1] != str(user_id):
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))
            sub = parts[2] if len(parts) > 2 else ''
            fs_path  = os.path.join(user_root, sub)   # no normpath: preserve trailing spaces
            orig_rel = '/' + sub if sub else '/'
        else:
            fs_path  = os.path.join(user_root, path.lstrip('/'))  # no normpath: preserve trailing spaces
            orig_rel = '/' + path.lstrip('/')
        # Security: resolve symlinks on the *parent* directory only, not the
        # leaf, so that a trailing-space name is not mangled by realpath.
        fs_parent   = os.path.realpath(os.path.dirname(fs_path))
        root_real   = os.path.realpath(user_root)
        if not fs_parent.startswith(root_real):
            return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        if not os.path.exists(fs_path):
            return self._send_response(404, json.dumps({'error': 'Path not found'}))
        try:
            row = _move_to_trash(user_id, fs_path, orig_rel)
            with _db_connect() as conn:
                conn.execute(
                    'INSERT INTO trash_items (user_id, original_path, trash_path,'
                    ' deleted_at, size_bytes, is_dir, retention_days)'
                    ' VALUES (?,?,?,?,?,?,?)',
                    (row['user_id'], row['original_path'], row['trash_path'],
                     row['deleted_at'], row['size_bytes'], row['is_dir'],
                     row['retention_days'])
                )
                conn.commit()
            return self._send_response(200, json.dumps({
                'message': 'Moved to trash',
                'retention_days': row['retention_days'],
            }))
        except Exception as e:
            logging.exception('_handle_trash_move failed')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def _handle_copy_status(self, job_id: int):
        """GET /api/v1/copy/status/<job_id> — poll a background copy job.

        Copies run in a background thread (see the 'copy' command in
        handle_fluxdrop_api_post) instead of blocking the original POST for
        the whole transfer — a multi-GB copy was blowing past the reverse
        proxy's socket timeout even though the copy itself kept succeeding
        server-side, since the proxy had already given up and reported
        failure to the client with no way to know the real outcome.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        job = copy_job_get(job_id, user_id)
        if not job:
            return self._send_response(404, json.dumps({'error': 'Job not found'}))
        return self._send_response(200, json.dumps(job))

    def _handle_copy_cancel(self, job_id: int):
        """POST /api/v1/copy/cancel/<job_id> — request cancellation of a
        running (or not-yet-started) background copy job.

        Returns immediately; the actual stop + partial-destination cleanup
        happens asynchronously once the background thread notices the flag —
        within a few seconds even for a huge file, since
        _copy_file_cancellable checks it between chunks, not just between
        whole files.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        job = copy_job_get(job_id, user_id)
        if not job:
            return self._send_response(404, json.dumps({'error': 'Job not found'}))
        if job['status'] not in ('pending', 'running'):
            return self._send_response(409, json.dumps({'error': f"Job already {job['status']}"}))
        with _copy_job_cancel_lock:
            _copy_job_cancel_flags.add(job_id)
        return self._send_response(200, json.dumps({'message': 'Cancel requested'}))

    def _handle_trash_restore(self, item_id: int):
        """POST /api/v1/trash/<id>/restore — restore a trash item to its original path."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        # Optional body {new_name}: restore beside the original under that name
        new_name = None
        try:
            length = int(self.headers.get('Content-Length', 0) or 0)
            if 0 < length <= MAX_JSON_BODY:
                body = json.loads(self.rfile.read(length))
                if isinstance(body, dict) and isinstance(body.get('new_name'), str):
                    new_name = body['new_name']
        except ValueError:
            pass
        try:
            orig = _trash_restore(user_id, item_id, new_name)
            return self._send_response(200, json.dumps({'message': 'Restored', 'path': orig}))
        except RestoreConflict as e:
            return self._send_response(409, json.dumps({
                'error': str(e), 'code': 'exists', 'path': e.path, 'suggested': e.suggested}))
        except RuntimeError as e:
            return self._send_response(409, json.dumps({'error': str(e)}))
        except Exception as e:
            logging.exception('_handle_trash_restore failed')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def _handle_trash_delete(self, item_id: int):
        """DELETE /api/v1/trash/<id> — permanently delete one trash item."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        try:
            _trash_delete_permanent(user_id, item_id)
            return self._send_response(200, json.dumps({'message': 'Permanently deleted'}))
        except RuntimeError as e:
            return self._send_response(404, json.dumps({'error': str(e)}))
        except Exception as e:
            logging.exception('_handle_trash_delete failed')
            return self._send_response(500, json.dumps({'error': str(e)}))

    def _handle_trash_empty(self):
        """DELETE /api/v1/trash — permanently delete ALL trash items for the user."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        try:
            items = _trash_list(user_id)
            for item in items:
                try:
                    _trash_delete_permanent(user_id, item['id'])
                except Exception:
                    pass
            return self._send_response(200, json.dumps({'message': f'Emptied {len(items)} item(s)'}))
        except Exception as e:
            logging.exception('_handle_trash_empty failed')
            return self._send_response(500, json.dumps({'error': str(e)}))


    def _handle_zip(self, path_segment: str):

        # Share path override: _handle_zip_share already resolved and validated
        # the filesystem path — skip auth and path resolution entirely.
        share_override = getattr(self, '_zip_share_override', None)
        if share_override is not None:
            base_fs = share_override
            user_id = 'share'   # for the log line only
        else:
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Unauthorized'}))

            relative_path = unquote(path_segment)
            user_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))

            if self._cdn_admin_denied(relative_path):
                return
            if relative_path.startswith('/cdn'):
                cdn_rel = relative_path[len('/cdn'):]
                base_fs = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
                if not _is_within(CDN_UPLOAD_DIR, base_fs):
                    return self._send_response(400, json.dumps({'error': 'Invalid path.'}))
            else:
                base_fs = os.path.normpath(os.path.join(user_root, relative_path.lstrip('/')))
                if not _is_within(user_root, base_fs):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))

        if not os.path.isdir(base_fs):
            return self._send_response(404, json.dumps({'error': 'Not a directory.'}))

        # ── ZIP constants ────────────────────────────────────────────────────────
        LFH_SIG  = b'PK\x03\x04'
        DD_SIG   = b'PK\x07\x08'
        CDH_SIG  = b'PK\x01\x02'
        EOCD_SIG = b'PK\x05\x06'
        # ZIP64 signatures
        ZIP64_EOCD_SIG    = b'PK\x06\x06'
        ZIP64_EOCD_LOCATOR = b'PK\x06\x07'

        FLAG_DD       = 0x0008
        METHOD_STORED = 0
        UINT32_MAX    = 0xFFFF_FFFF
        UINT16_MAX    = 0xFFFF

        # ── Pre-walk ─────────────────────────────────────────────────────────────
        files_info = []   # (abs_path, arcname, arcname_bytes, file_size, dos_time, dos_date)
        missing_files = []  # arcnames that were found in os.walk but unreadable at stat time

        def _on_walk_error(exc: OSError) -> None:
            # Without onerror, os.walk() silently drops any subdirectory it can't
            # list (permission denied, deleted mid-walk) with zero record — see
            # the matching fix in _zip_build_job for the async path.
            try:
                rel = os.path.relpath(exc.filename, base_fs).replace(os.sep, '/')
            except (TypeError, ValueError):
                rel = exc.filename or '?'
            missing_files.append(rel + '/ (folder unreadable — skipped)')

        for dirpath, _dirs, filenames in os.walk(base_fs, onerror=_on_walk_error):
            _skip_trash(dirpath, _dirs)
            for fname in sorted(filenames):
                if fname in ('.placeholder', '.create_marker'):
                    continue
                abs_path = os.path.join(dirpath, fname)
                arcname  = os.path.relpath(abs_path, base_fs).replace(os.sep, '/')
                arcname_bytes = arcname.encode('utf-8')
                try:
                    st       = os.stat(abs_path)
                    fsz      = st.st_size
                    lt       = _time.localtime(st.st_mtime)
                    dos_time = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec >> 1)
                    dos_date = ((lt.tm_year - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
                except OSError:
                    missing_files.append(arcname)
                    continue
                files_info.append((abs_path, arcname, arcname_bytes, fsz, dos_time, dos_date))

        # ── Compute Content-Length ───────────────────────────────────────────────
        # Each local file entry:
        #   30 + len(fn)                local file header (no zip64 extra — sizes in descriptor)
        #   + 20                        ZIP64 extra field in LFH  (tag+size+compressed+uncompressed)
        #   + file_size                 data
        #   + 24                        data descriptor with ZIP64 sizes (sig+crc+comp64+uncomp64)
        # CDH entry:
        #   46 + len(fn) + zip64_extra  (zip64 extra = 28 bytes always for simplicity)
        # EOCD64: 56 + ZIP64 EOCD locator: 20 + EOCD32: 22

        Z64_LFH_EXTRA  = 20   # tag(2)+size(2)+comp(8)+uncomp(8)
        Z64_DD_SIZE    = 24   # sig(4)+crc(4)+comp(8)+uncomp(8)
        Z64_CDH_EXTRA  = 28   # tag(2)+size(2)+uncomp(8)+comp(8)+lhoffset(8)
        EOCD64_SIZE    = 56 + 20 + 22   # zip64 eocd + locator + classic eocd

        total_cl = 0
        for _, _, arcname_bytes, fsz, _, _ in files_info:
            fn = len(arcname_bytes)
            total_cl += 30 + fn + Z64_LFH_EXTRA + fsz + Z64_DD_SIZE
        cd_size = sum(46 + len(fi[2]) + Z64_CDH_EXTRA for fi in files_info)
        total_cl += cd_size + EOCD64_SIZE

        folder_name  = os.path.basename(base_fs.rstrip('/')) or 'download'
        zip_filename = folder_name + '.zip'

        # ── Send headers ─────────────────────────────────────────────────────────
        try:
            self.send_response(200)
            self._send_cors_headers()
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', self._content_disposition(zip_filename))
            self.send_header('Content-Length', str(total_cl))
            if missing_files:
                self.send_header('X-Zip-Missing-Files',
                                 _up.quote(json.dumps(missing_files), safe=''))
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            return

        READ_BUF = 2 * 1024 * 1024
        offset   = 0          # running byte offset (Python int, no overflow)
        cd_entries = []

        def _write(data: bytes):
            nonlocal offset
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
                raise
            offset += len(data)

        try:
            for abs_path, arcname, arcname_bytes, file_size, dos_time, dos_date in files_info:
                fn_len = len(arcname_bytes)
                local_offset = offset   # record start of this entry

                # ── ZIP64 extra field for LFH ────────────────────────────────
                z64_extra = _st.pack('<HH QQ',
                    0x0001,          # tag = ZIP64
                    16,              # size of following data
                    file_size,       # uncompressed  (Q = uint64)
                    file_size,       # compressed    (Q = uint64)
                )

                # ── Local file header ────────────────────────────────────────
                # Sizes in header = 0xFFFFFFFF signals "see ZIP64 extra field"
                lfh = _st.pack('<4sHHHHHIIIHH',
                    LFH_SIG,
                    45,             # version needed: 4.5 (ZIP64)
                    FLAG_DD,
                    METHOD_STORED,
                    dos_time, dos_date,
                    0,              # CRC placeholder (real value in descriptor)
                    UINT32_MAX,     # compressed   size → ZIP64
                    UINT32_MAX,     # uncompressed size → ZIP64
                    fn_len,
                    len(z64_extra),
                ) + arcname_bytes + z64_extra
                _write(lfh)

                # ── File data ────────────────────────────────────────────────
                crc = 0
                bytes_written = 0
                try:
                    with open(abs_path, 'rb') as f:
                        remaining = file_size
                        while remaining > 0:
                            chunk = f.read(min(READ_BUF, remaining))
                            if not chunk:
                                break
                            _write(chunk)
                            crc = _zl.crc32(chunk, crc) & 0xFFFF_FFFF
                            bytes_written += len(chunk)
                            remaining -= len(chunk)
                except OSError:
                    logging.warning(f'ZIP64: file vanished mid-stream: {abs_path!r} (arcname: {arcname!r})')
                if bytes_written < file_size:
                    pad = bytes(file_size - bytes_written)
                    _write(pad)
                    crc = _zl.crc32(pad, crc) & 0xFFFF_FFFF
                    bytes_written = file_size

                # ── ZIP64 data descriptor ────────────────────────────────────
                dd = _st.pack('<4s I QQ',
                    DD_SIG,
                    crc,
                    bytes_written,   # compressed   (Q)
                    bytes_written,   # uncompressed (Q)
                )
                _write(dd)

                # ── Central directory entry ──────────────────────────────────
                # ZIP64 extra for CDH: uncompressed + compressed + local header offset
                z64_cdh_extra = _st.pack('<HH QQQ',
                    0x0001, 24,
                    bytes_written,   # uncompressed
                    bytes_written,   # compressed
                    local_offset,    # local header offset (Q)
                )
                cdh = _st.pack('<4sHHHHHHIIIHHHHHII',
                    CDH_SIG,
                    45, 45,          # version made by / needed
                    FLAG_DD,
                    METHOD_STORED,
                    dos_time, dos_date,
                    crc,
                    UINT32_MAX,      # compressed   → ZIP64
                    UINT32_MAX,      # uncompressed → ZIP64
                    fn_len,
                    len(z64_cdh_extra),
                    0,               # file comment
                    0,               # disk start
                    0,               # internal attr
                    0,               # external attr
                    UINT32_MAX,      # local header offset → ZIP64
                ) + arcname_bytes + z64_cdh_extra
                cd_entries.append(cdh)

            # ── Central directory ────────────────────────────────────────────────
            cd_start = offset
            for cdh in cd_entries:
                _write(cdh)
            cd_end = offset
            cd_total_size = cd_end - cd_start
            n_entries = len(cd_entries)

            # ── ZIP64 End of Central Directory record ────────────────────────────
            # Size of zip64 EOCD record = total_size - 12 (sig + size field itself)
            zip64_eocd = _st.pack('<4s Q HHII QQ QQ',
                ZIP64_EOCD_SIG,
                44,              # size of remaining record (= 56 - 12)
                45,              # version made by
                45,              # version needed
                0,               # disk number
                0,               # disk with CD
                n_entries,       # entries on this disk  (Q)
                n_entries,       # total entries         (Q)
                cd_total_size,   # CD size               (Q)
                cd_start,        # CD offset             (Q)
            )
            _write(zip64_eocd)

            # ── ZIP64 EOCD locator ───────────────────────────────────────────────
            zip64_locator = _st.pack('<4s I Q I',
                ZIP64_EOCD_LOCATOR,
                0,               # disk with start of zip64 EOCD
                cd_end,          # offset of zip64 EOCD record
                1,               # total number of disks
            )
            _write(zip64_locator)

            # ── Classic EOCD (required — points to ZIP64 structures) ────────────
            eocd = _st.pack('<4s HH HH II H',
                EOCD_SIG,
                0, 0,            # disk / disk with CD
                min(n_entries, UINT16_MAX),
                min(n_entries, UINT16_MAX),
                min(cd_total_size, UINT32_MAX),
                min(cd_start,      UINT32_MAX),
                0,               # comment length
            )
            _write(eocd)

            try:
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
                pass

            logging.info(
                f'ZIP64 streamed: {zip_filename} '
                f'({len(files_info)} files, {total_cl} bytes) user={user_id}'
            )

        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
            pass   # client disconnected mid-stream


    def _handle_zip_meta(self, path_segment: str):
        """GET /api/v1/zip_meta/<path>
        Auth + path resolution only — returns a job_id immediately (status='scanning').
        The actual CRC32 scan and offset-table build runs in a background thread.
        Client polls GET /api/v1/zip_status/<job_id> until status='ready'.
        """
        share_override = getattr(self, '_zip_share_override', None)
        if share_override is not None:
            base_fs = share_override
            user_id = 'share'
        else:
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
            relative_path = unquote(path_segment)
            user_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))
            if self._cdn_admin_denied(relative_path):
                return
            if relative_path.startswith('/cdn'):
                cdn_rel = relative_path[len('/cdn'):]
                base_fs = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
                if not _is_within(CDN_UPLOAD_DIR, base_fs):
                    return self._send_response(400, json.dumps({'error': 'Invalid path.'}))
            else:
                base_fs = os.path.normpath(os.path.join(user_root, relative_path.lstrip('/')))
                if not _is_within(user_root, base_fs):
                    return self._send_response(403, json.dumps({'error': 'Forbidden'}))

        if not os.path.isdir(base_fs):
            return self._send_response(404, json.dumps({'error': 'Not a directory.'}))

        folder_name = os.path.basename(base_fs.rstrip('/')) or 'download'
        if os.path.dirname(base_fs) == os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop')):
            folder_name = 'FluxDrop'            # the whole storage, not "<user id>.zip"
        job_key     = (os.path.realpath(base_fs), str(user_id))

        # One job per folder and user: a second request (another tab, a
        # resumed download) joins the running job instead of starting another
        # worker that would read and hash the same folder again. A stopped
        # job (client went away) is continued from where it stopped.
        relaunch = False
        with _zip_jobs_lock:
            job_id = next((k for k, v in _zip_jobs.items()
                           if v.get('key') == job_key and not v.get('cancelled')
                           and v['status'] in ('scanning', 'stopped')), None)
            if job_id:
                job = _zip_jobs[job_id]
                job['last_poll'] = time.time()
                job['expires']   = time.time() + ZIP_JOB_TTL
                if job['status'] == 'stopped':
                    job['status'] = 'scanning'
                    relaunch = True
            else:
                # Create job entry immediately so the client can start polling
                job_id = str(_uuid_mod.uuid4())
                _zip_jobs[job_id] = {
                    'status':   'scanning',
                    'progress': 0,      # files scanned so far
                    'total':    None,   # total files (set after pre-walk)
                    'error':    None,
                    'expires':  time.time() + ZIP_JOB_TTL,
                    'user_id':  user_id,  # 'share' for share-initiated jobs — used by zip_status auth
                    'key':      job_key,
                    'base_fs':  base_fs,
                    'folder_name': folder_name,
                    'last_poll': time.time(),
                    # session payload set when scan completes:
                    'session':  None,
                    'filename': None,
                    'size':     None,
                    'missing':  None,
                    'needs_hashing': False,
                }
                relaunch = True

        if relaunch:
            _zip_job_launch(job_id)
            logging.info('zip_meta: job %s started for %r user=%s', job_id[:8], base_fs, user_id)
        else:
            logging.info('zip_meta: joined running job %s for %r', job_id[:8], base_fs)
        return self._send_response(202, json.dumps({
            'job_id':  job_id,
            'status':  'scanning',
            'poll_url': f'/api/v1/zip_status/{job_id}',
        }))

    def _handle_zip_cancel(self, job_id: str):
        """DELETE /api/v1/zip_status/<job_id> — stop a ZIP job (download
        cancelled). Hashes finished so far stay stored. Same auth as GET."""
        with _zip_jobs_lock:
            job = _zip_jobs.get(job_id)
        if not job:
            return self._send_response(404, json.dumps({'error': 'Job not found or expired'}))
        if job.get('user_id') != 'share':
            user_id = self._check_token_auth()
            if not user_id or str(user_id) != str(job.get('user_id')):
                return self._send_response(401, json.dumps({'error': 'Unauthorized'}))
        with _zip_jobs_lock:
            job = _zip_jobs.pop(job_id, None)
            if job:
                job['cancelled'] = True
        logging.info('zip_cancel: job %s cancelled', job_id[:8])
        return self._send_response(200, json.dumps({'ok': True}))

    def _handle_zip_status(self, job_id: str):
        """GET /api/v1/zip_status/<job_id>
        Returns current job state.  When status='ready' the response also
        includes the stream URL, filename, size, missing list, and needs_hashing.
        """
        with _zip_jobs_lock:
            job = _zip_jobs.get(job_id)

        if not job:
            return self._send_response(404, json.dumps({'error': 'Job not found or expired'}))

        # Auth: share-initiated jobs (user_id=='share') are public — the job_id
        # itself is the access token (UUIDv4, unguessable).  Authenticated jobs
        # require a valid Bearer token, but we don't re-verify ownership because
        # the job was already auth-gated at creation time.
        if job.get('user_id') != 'share':
            user_id = self._check_token_auth()
            if not user_id:
                return self._send_response(401, json.dumps({'error': 'Unauthorized'}))

        with _zip_jobs_lock:
            job = _zip_jobs.get(job_id)

        if not job:
            return self._send_response(404, json.dumps({'error': 'Job not found or expired'}))

        # Refresh TTL on poll so active clients keep the job alive; the poll
        # time also keeps the worker running (see ZIP_JOB_IDLE_STOP). A job
        # that stopped because polls paused (e.g. a throttled background
        # tab) is continued.
        relaunch = False
        with _zip_jobs_lock:
            if job_id in _zip_jobs:
                _zip_jobs[job_id]['expires']   = time.time() + ZIP_JOB_TTL
                _zip_jobs[job_id]['last_poll'] = time.time()
                if _zip_jobs[job_id]['status'] == 'stopped':
                    _zip_jobs[job_id]['status'] = 'scanning'
                    relaunch = True
        if relaunch:
            _zip_job_launch(job_id)

        status = job['status']
        if status == 'stopped':
            status = 'scanning'   # relaunched above
        resp   = {'job_id': job_id, 'status': status}

        if status == 'scanning':
            resp['progress'] = job['progress']
            resp['total']    = job['total']

        elif status == 'ready':
            session_id = job['session']
            resp.update({
                'session_id':    session_id,
                'filename':      job['filename'],
                'size':          job['size'],
                'ttl':           ZIP_SESSION_TTL,
                'missing':       job['missing'],
                'needs_hashing': job['needs_hashing'],
                'url':           f'/api/v1/zip_stream/{session_id}',
            })

        elif status == 'error':
            resp['error'] = job['error']

        return self._send_response(200, json.dumps(resp))


    def _handle_zip_report(self, session_id: str):
        """GET /api/v1/zip_stream/<session_id>/report
        {finished, vanished}: whether the last byte has been sent, and the
        files that were deleted or shrank after the ZIP was planned (they're
        in the ZIP as zeros). The browser owns the download itself, so this
        is how the page learns about them. Doesn't extend the session.
        """
        with _zip_sessions_lock:
            session = _zip_sessions.get(session_id)
            if not session:
                return self._send_response(404, json.dumps({'error': 'ZIP session not found or expired'}))
            owner    = session.get('user_id')
            finished = bool(session.get('finished'))
            vanished = list(session.get('vanished', []))
        # Share ZIPs ('share') are open to whoever has the session id, like the stream.
        if owner not in (None, 'share') and str(self._check_token_auth()) != str(owner):
            return self._send_response(403, json.dumps({'error': 'Forbidden'}))
        return self._send_response(200, json.dumps({'finished': finished, 'vanished': vanished}))

    def _handle_zip_stream(self, session_id: str):
        """GET /api/v1/zip_stream/<session_id>[  Range: bytes=N-M ]
        Streams the ZIP using the pre-built session.  Supports Range requests
        so interrupted downloads can resume without rebuilding the archive.
        No data is written to disk — everything streams directly to the wire.
        """
        with _zip_sessions_lock:
            session = _zip_sessions.get(session_id)

        if not session:
            return self._send_response(404, json.dumps({'error': 'ZIP session not found or expired'}))

        # Refresh expiry on access
        with _zip_sessions_lock:
            if session_id in _zip_sessions:
                _zip_sessions[session_id]['expires'] = time.time() + ZIP_SESSION_TTL

        total_size = session['total_size']
        filename   = session['filename']

        # Parse Range header
        range_hdr = self.headers.get('Range', '')
        req_start, req_end = 0, total_size - 1
        status = 200
        if range_hdr.startswith('bytes='):
            try:
                parts     = range_hdr[6:].split('-')
                req_start = int(parts[0]) if parts[0] else 0
                req_end   = int(parts[1]) if len(parts) > 1 and parts[1] else total_size - 1
                req_end   = min(req_end, total_size - 1)
                status    = 206
            except (ValueError, IndexError):
                pass

        length = req_end - req_start + 1

        try:
            self.send_response(status)
            self._send_cors_headers()
            self.send_header('Content-Type', 'application/zip')
            self.send_header('Content-Disposition', self._content_disposition(filename))
            self.send_header('Content-Length', str(length))
            self.send_header('Accept-Ranges', 'bytes')
            if status == 206:
                self.send_header('Content-Range', f'bytes {req_start}-{req_end}/{total_size}')
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            return

        READ_BUF  = 2 * 1024 * 1024
        remaining = length   # bytes left to send to the client

        def _write(data: bytes) -> bool:
            """Send up to `remaining` bytes of data. Returns False on disconnect."""
            nonlocal remaining
            if remaining <= 0 or not data:
                return True
            send = data[:remaining]
            try:
                self.wfile.write(send)
                remaining -= len(send)
                return True
            except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
                return False

        def _write_clipped(data: bytes, virt_start: int) -> bool:
            """Send the portion of `data` (whose first byte is at virtual offset
            `virt_start`) that falls within [req_start, req_end].
            Returns False on disconnect."""
            virt_end = virt_start + len(data)
            ol_s = max(virt_start, req_start)
            ol_e = min(virt_end,   req_end + 1)
            if ol_s >= ol_e:
                return True
            return _write(data[ol_s - virt_start : ol_e - virt_start])

        try:
            # ── File entries ──────────────────────────────────────────────────
            # Since the ZIP uses STORED (no compression) every virtual offset is
            # deterministic and pre-computed in the session.  We can therefore
            # jump directly to the entry that contains req_start without reading
            # or re-hashing anything before it.
            for entry in session['files']:
                if remaining <= 0:
                    break

                lf_offset   = entry['lf_offset']
                data_offset = entry['data_offset']
                fsz         = entry['size']
                entry_end   = data_offset + fsz   # first byte of the next entry

                # This entry ends entirely before req_start — skip it with zero I/O.
                if entry_end <= req_start:
                    continue

                # This entry starts entirely after req_end — nothing more to send.
                if lf_offset > req_end:
                    break

                # ── LFH (fixed-size header for this entry) ───────────────────
                lfh = entry['lfh']
                if not _write_clipped(lfh, lf_offset):
                    return

                # ── File data ────────────────────────────────────────────────
                if fsz > 0:
                    # How many bytes of this file's data lie before req_start?
                    # Seek past them directly — no disk read, no _write call.
                    file_skip  = max(0, req_start - data_offset)
                    # How many bytes of this file's data lie after req_end?
                    file_trail = max(0, entry_end - (req_end + 1))
                    # Bytes we actually need to read and send from this file.
                    read_len   = fsz - file_skip - file_trail

                    if read_len > 0:
                        got = 0
                        try:
                            with open(entry['abs_path'], 'rb') as fh:
                                if file_skip:
                                    fh.seek(file_skip)
                                # Read ahead so the disk keeps working while
                                # the previous chunk is written (see
                                # PrefetchReader). _pf_left is the reader
                                # thread's own counter — it must not share the
                                # consumer's tally, which lags behind.
                                _pf_left = read_len
                                def _pf_next():
                                    nonlocal _pf_left
                                    if _pf_left <= 0:
                                        return b''
                                    buf = fh.read(min(READ_BUF, _pf_left))
                                    _pf_left -= len(buf)
                                    return buf
                                with PrefetchReader(_pf_next, depth=2,
                                                    name='ZipStreamRead') as _chunks:
                                    for chunk in _chunks:
                                        if not _write(chunk):
                                            return
                                        got += len(chunk)
                        except OSError:
                            pass
                        if got < read_len:
                            # Deleted or shrunk after the ZIP was planned — pad
                            # with zeros so the stream length stays correct
                            # (the stored CRC flags the file in extractors) and
                            # remember it for the client's report
                            # (GET /zip_stream/<id>/report).
                            logging.warning('zip_stream: file vanished/shrank during send: %r',
                                            entry['abs_path'])
                            name = entry['arcname_bytes'].decode('utf-8', 'replace')
                            with _zip_sessions_lock:
                                vanished = session.setdefault('vanished', [])
                                if name not in vanished:
                                    vanished.append(name)
                            pad = read_len - got
                            while pad > 0:
                                chunk = bytes(min(READ_BUF, pad))
                                if not _write(chunk):
                                    return
                                pad -= len(chunk)

            # ── Central directory + EOCD ──────────────────────────────────────
            # cd_start is stored in the session; the other structs follow it.
            cd_start = session['cd_start']
            tail_parts = [
                (session['cd_bytes'],    cd_start),
                (session['zip64_eocd'],  cd_start + len(session['cd_bytes'])),
                (session['zip64_loc'],   cd_start + len(session['cd_bytes']) + len(session['zip64_eocd'])),
                (session['eocd'],        cd_start + len(session['cd_bytes']) + len(session['zip64_eocd']) + len(session['zip64_loc'])),
            ]
            for data, virt_start in tail_parts:
                if remaining <= 0:
                    break
                if not _write_clipped(data, virt_start):
                    return
            if remaining <= 0 and req_end == total_size - 1:
                session['finished'] = True   # the last byte went out

            try:
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError):
                pass

        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError) as _disc:
            logging.debug('zip_stream: client disconnected (%s)', _disc)

    # --- Lazy folder size ---
    # --- Lazy folder size ---

    def _handle_foldersize(self, path_segment: str):
        """GET /api/v1/foldersize/<path>  — return total size of a folder tree.

        This is called lazily per-row by the frontend so that the directory
        listing itself stays fast.  Walks the tree synchronously; for very large
        trees this may take a second or two, but it runs in its own thread via
        ThreadingHTTPServer so it never blocks other requests.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))

        relative_path = unquote(path_segment)
        user_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))

        if self._cdn_admin_denied(relative_path):
            return
        if relative_path.startswith('/cdn'):
            cdn_rel = relative_path[len('/cdn'):]
            base_fs = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
            if not _is_within(CDN_UPLOAD_DIR, base_fs):
                return self._send_response(400, json.dumps({'error': 'Invalid path.'}))
        else:
            base_fs = os.path.normpath(os.path.join(user_root, relative_path.lstrip('/')))
            if not _is_within(user_root, base_fs):
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))

        if not os.path.isdir(base_fs):
            return self._send_response(404, json.dumps({'error': 'Not a directory.'}))

        total = 0
        file_count = 0
        try:
            for dirpath, _dirs, filenames in os.walk(base_fs):
                for fname in filenames:
                    try:
                        total += os.path.getsize(os.path.join(dirpath, fname))
                        file_count += 1
                    except OSError:
                        pass
        except OSError as e:
            return self._send_response(500, json.dumps({'error': str(e)}))

        return self._send_response(200, json.dumps({
            'path': relative_path,
            'size': total,
            'file_count': file_count,
        }))

    def _handle_archive_tree(self, path_segment: str):
        """GET /api/v1/archive_tree/<path>  — return the file tree of an archive without
        downloading the whole file.

        For ZIP files this reads only the central directory (last ~1% of the file),
        which is extremely fast even for multi-GB archives.  .tar/.tar.gz/.tgz
        must be decompressed to be listed, so that runs in the background.

        Returns JSON: { entries: [{name, size, is_dir}], format: 'zip'|'tar',
                        truncated, truncated_reason }  (200), or
                      { status: 'pending', done, total }  (202, poll again)
        Requires a valid session + download token (same auth as /api/v1/download).
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Unauthorized'}))

        relative_path = unquote(path_segment)
        user_root = os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))

        if self._cdn_admin_denied(relative_path):
            return
        if relative_path.startswith('/cdn'):
            cdn_rel  = relative_path[len('/cdn'):]
            base_fs  = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
            if not _is_within(CDN_UPLOAD_DIR, base_fs):
                return self._send_response(400, json.dumps({'error': 'Invalid path.'}))
        else:
            base_fs = os.path.normpath(os.path.join(user_root, relative_path.lstrip('/')))
            if not _is_within(user_root, base_fs):
                return self._send_response(403, json.dumps({'error': 'Forbidden'}))

        if not os.path.isfile(base_fs):
            return self._send_response(404, json.dumps({'error': 'File not found.'}))

        # Validate download token (same gate as the download handler)
        parsed_qs = parse_qs(urlparse(self.path).query)
        dl_token  = parsed_qs.get('dl_token', [None])[0]
        if dl_token is None:
            return self._send_response(403, json.dumps({'error': 'dl_token required.'}))

        if relative_path.startswith('/cdn'):
            rel_path_for_db = relative_path
        else:
            rel_path_for_db = '/' + os.path.relpath(base_fs, user_root).replace(os.sep, '/')

        token_meta = _validate_download_token(rel_path_for_db, dl_token)
        if token_meta is None:
            return self._send_response(403, json.dumps({'error': 'Invalid or expired dl_token.'}))

        # Listing is cached on disk; tar(.gz) listings are built by a background
        # worker (202 + progress until ready, the client polls) — see
        # core/archive_tree.py for the cache and the zip-bomb limits.
        try:
            code, body = archive_tree_get(base_fs)
        except Exception as exc:
            logging.exception('archive_tree failed')
            return self._send_response(500, json.dumps({'error': str(exc)}))
        return self._send_response(code, json.dumps(body))

    def handle_public_share_upload(self, token: str):
        """POST /share/<token>/upload[?subpath=<relative>] — upload into a shared folder or subfolder."""
        share = _get_share(token)
        if not share or not share["is_dir"]:
            return self._send_response(404, json.dumps({"error": "Share not found or not a folder."}))

        visitor_user_id = self._check_token_auth()
        if not share["allow_anon_upload"] and share["allow_auth_upload"]:
            if not visitor_user_id:
                return self._send_response(403, json.dumps({"error": "A FluxDrop account is required to upload here."}))
        elif not share["allow_anon_upload"] and not share["allow_auth_upload"]:
            return self._send_response(403, json.dumps({"error": "Uploads not permitted on this share."}))

        # Resolve base dir
        owner_id = share["owner_id"]
        base_path_str = share["path"]
        if base_path_str.startswith("/cdn"):
            base_dir = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, base_path_str[len("/cdn"):].lstrip("/")))
        else:
            base_dir = os.path.normpath(os.path.join(SERVE_ROOT, "FluxDrop", str(owner_id), base_path_str.lstrip("/")))

        # Resolve subfolder from ?subpath= query param
        parsed_qs = parse_qs(urlparse(self.path).query)
        raw_subpath = unquote(parsed_qs.get("subpath", [""])[0]).strip("/")
        dest_dir = os.path.normpath(os.path.join(base_dir, raw_subpath)) if raw_subpath else base_dir

        if not _is_within(base_dir, dest_dir):
            return self._send_response(403, json.dumps({"error": "Forbidden: path outside shared area."}))
        if not os.path.isdir(dest_dir):
            return self._send_response(404, json.dumps({"error": "Target subfolder not found on disk."}))
        # Lands in the owner's storage: count it against the owner's quota.
        try:
            _declared = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            _declared = 0
        _q_err = self._owner_quota_error(owner_id, _declared)
        if _q_err:
            self.close_connection = True   # body left unread
            return self._send_response(507, json.dumps({"error": _q_err}))

        try:
            content_type = self.headers.get("Content-Type", "")
            environ = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": content_type,
                "CONTENT_LENGTH": self.headers.get("Content-Length", "0"),
                "wsgi.input": self.rfile,
            }
            stream, form, files = parse_form_data(environ)
            file_item = files.get("file")
            if not file_item or not file_item.filename:
                return self._send_response(400, json.dumps({"error": "No file in request."}))

            safe_name = os.path.basename(file_item.filename)
            save_path = os.path.normpath(os.path.join(dest_dir, safe_name))
            if not _is_within(dest_dir, save_path):
                return self._send_response(400, json.dumps({"error": "Invalid filename."}))
            # Never write over the owner's files: a clashing name is saved as
            # "name (1).ext" (as the chunked upload does). 'xb' refuses to open
            # a file that appeared in the meantime instead of truncating it.
            try:
                save_path = _free_upload_dest(save_path)
            except ValueError as e:
                return self._send_response(409, json.dumps({"error": str(e)}))
            safe_name = os.path.basename(save_path)

            with open(save_path, "xb") as f:
                written = 0
                while True:
                    chunk = file_item.stream.read(1 * 1024 * 1024)
                    if not chunk: break
                    written += len(chunk)
                    if written > MAX_SHARE_UPLOAD_BYTES:
                        f.close()
                        try:
                            os.remove(save_path)
                        except OSError:
                            pass
                        return self._send_response(413, json.dumps({"error": "File too large."}))
                    f.write(chunk)

            if share["track_stats"] and self.command != "HEAD" and _rate_limit(f"share:{token}:{self._client_ip()}", "share_access", max_hits=20):
                _log_share_access(token, visitor_user_id, action="upload")
            logging.info(f"Share upload: token={token} file='{safe_name}' subpath='{raw_subpath}' user={visitor_user_id}")
            return self._send_response(200, "OK", "text/plain")
        except Exception as e:
            logging.exception("Public share upload failed")
            return self._send_response(500, json.dumps({"error": str(e)}))

    def handle_public_share_mkdir(self, token: str):
        """POST /share/<token>/mkdir — create a subfolder inside a shared folder.
        Body (JSON): { "subpath": "current/sub/NewFolder" }
        """
        share = _get_share(token)
        if not share or not share["is_dir"]:
            return self._send_response(404, json.dumps({"error": "Share not found or not a folder."}))

        visitor_user_id = self._check_token_auth()
        if not (share["allow_anon_upload"] or (share["allow_auth_upload"] and visitor_user_id)):
            return self._send_response(403, json.dumps({"error": "Not permitted."}))

        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_JSON_BODY:
                return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
            body = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(body)
        except Exception:
            return self._send_response(400, json.dumps({"error": "Invalid JSON."}))

        raw_subpath = data.get("subpath", "").strip().strip("/")
        if not raw_subpath:
            return self._send_response(400, json.dumps({"error": "subpath is required."}))

        owner_id = share["owner_id"]
        base_path_str = share["path"]
        if base_path_str.startswith("/cdn"):
            base_dir = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, base_path_str[len("/cdn"):].lstrip("/")))
        else:
            base_dir = os.path.normpath(os.path.join(SERVE_ROOT, "FluxDrop", str(owner_id), base_path_str.lstrip("/")))

        new_dir = os.path.normpath(os.path.join(base_dir, raw_subpath))
        if not _is_within(base_dir, new_dir):
            return self._send_response(403, json.dumps({"error": "Forbidden: path outside shared area."}))

        try:
            os.makedirs(new_dir, exist_ok=True)
            logging.info(f"Share mkdir: token={token} dir='{raw_subpath}' user={visitor_user_id}")
            return self._send_response(200, json.dumps({"ok": True}))
        except Exception as e:
            logging.exception("Public share mkdir failed")
            return self._send_response(500, json.dumps({"error": str(e)}))

    def handle_mint_download_token(self):
        """POST /api/v1/download_token
        Body (JSON): { "path": "<relative_path_as_returned_by_list>" }

        Requires a valid session token (Bearer or ?token=).  Returns a short-lived
        (DOWNLOAD_TOKEN_TTL_SECONDS), single-use download token bound to the
        requested path.  The caller must use this token via ?dl_token= on the
        /api/v1/download/<path> endpoint within the TTL window.

        Session tokens must NEVER be used directly as ?token= on download URLs —
        this endpoint exists precisely to avoid that.
        """
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))

        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_JSON_BODY:
                return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
            body = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(body)
        except Exception:
            return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))

        relative_path = data.get("path")
        if not relative_path or not isinstance(relative_path, str):
            return self._send_response(400, json.dumps({"error": "Missing or invalid 'path' field."}))

        # Normalise: must start with /
        if not relative_path.startswith("/"):
            relative_path = "/" + relative_path

        # Resolve the filesystem path using the SAME logic as handle_fluxdrop_api_get
        # so that whatever path format the list API returns is accepted here too.
        #
        # Three supported formats (all returned by the list endpoint):
        #   /cdn/<rest>               → CDN_UPLOAD_DIR/<rest>
        #   /FluxDrop/<user_id>/<rest>→ SERVE_ROOT/FluxDrop/<user_id>/<rest>  (full absolute form)
        #   /<rest>                   → SERVE_ROOT/FluxDrop/<user_id>/<rest>   (user-relative form)

        user_fluxdrop_root = os.path.realpath(
            os.path.join(SERVE_ROOT, "FluxDrop", str(user_id))
        )

        if self._cdn_admin_denied(relative_path):
            return
        if relative_path.startswith("/cdn"):
            cdn_rel = relative_path[len("/cdn"):].lstrip("/")
            fs_path = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel))
            allowed_root = os.path.realpath(CDN_UPLOAD_DIR)
            # Canonical path stored in DB must match what the download handler expects
            canonical_path = relative_path

        elif relative_path.lower().startswith("/fluxdrop/"):
            # Absolute form: /FluxDrop/<user_id>/rest/of/path
            parts = relative_path.lstrip("/").split("/", 2)  # ['FluxDrop', '<id>', 'rest...']
            if len(parts) < 2 or parts[1] != str(user_id):
                return self._send_response(403, json.dumps({"error": "Forbidden: path belongs to a different user."}))
            sub = parts[2] if len(parts) > 2 else ""
            fs_path = os.path.normpath(os.path.join(SERVE_ROOT, "FluxDrop", str(user_id), sub))
            allowed_root = user_fluxdrop_root
            # Normalise to user-relative form for storage (matches download handler)
            canonical_path = "/" + sub if sub else "/"

        else:
            # User-relative form: /2026 02 22/file.mp4  → FluxDrop/<user_id>/2026 02 22/file.mp4
            fs_path = os.path.normpath(
                os.path.join(SERVE_ROOT, "FluxDrop", str(user_id), relative_path.lstrip("/"))
            )
            allowed_root = user_fluxdrop_root
            canonical_path = relative_path  # already user-relative

        if not _is_within(allowed_root, fs_path):
            return self._send_response(403, json.dumps({"error": "Forbidden: path outside your accessible area."}))

        # Use the canonical path as the token key so download validation matches
        relative_path = canonical_path

        if not os.path.isfile(fs_path):
            return self._send_response(404, json.dumps({"error": "File not found."}))

        raw_token = _mint_download_token(relative_path, user_id)
        _purge_expired_download_tokens()  # opportunistic housekeeping

        # Stat the file so the client knows total size for progress display
        try:
            total_size = os.path.getsize(fs_path)
        except Exception:
            total_size = None

        return self._send_response(200, json.dumps({
            "download_token": raw_token,
            "path": relative_path,
            "expires_in": DOWNLOAD_TOKEN_TTL_SECONDS,
            "total_size": total_size,
            "bytes_confirmed": 0,
            "note": "Use ?dl_token=<token> on the download endpoint. Token is valid for expires_in seconds and supports HTTP Range resume."
        }))

    def handle_fluxdrop_api_get(self, match):
        """Handles GET requests for the FluxDrop API."""
        _, command, path_segment = match.groups()
        relative_path = unquote(path_segment if path_segment else '')

        # --- Auth gate ---
        # For download requests that carry a ?dl_token= we can skip the
        # session-token check: the dl_token itself proves prior authorisation
        # (it was minted via an authenticated POST /api/v1/download_token).
        # This allows <img>, <video>, <audio> tags to load files without the
        # browser sending an Authorization header (which it never does for
        # media elements).
        user_id = self._check_token_auth()

        if not user_id and command == 'download':
            # Pre-validate the dl_token to extract the owning user_id.
            # Full token validation (and 403 on bad token) happens below as before.
            parsed_qs_early = parse_qs(urlparse(self.path).query)
            dl_token_early = parsed_qs_early.get('dl_token', [None])[0]
            if dl_token_early:
                # We don't know the canonical path yet for CDN files, but we
                # can do a loose lookup by token hash alone to get the user_id.
                th = _hl.sha256(dl_token_early.encode()).hexdigest()
                try:
                    with _db_connect() as _conn:
                        row = _conn.execute(
                            "SELECT user_id FROM download_tokens WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP",
                            (th,)
                        ).fetchone()
                        if row:
                            user_id = row[0]
                except Exception:
                    pass

        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))

        # Helper to calculate a user's personal root directory
        def user_base_path_for(user_id):
            return os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))

        # --- Special path: CDN area ---
        # Use "/cdn" prefix to refer to the global CDN upload directory.  The
        # caller must still provide a valid token (i.e. be logged in) but once
        # authenticated any user can browse/download files from the shared CDN
        # volume.  Returned paths keep the "/cdn" prefix so the client can
        # distinguish them from per-user entries.
        # Right now, it's not working, and... The purpose is unknown to be fair. Will be marked for removal
        if self._cdn_admin_denied(relative_path):
            return
        if relative_path.startswith('/cdn'):
            cdn_rel = relative_path[len('/cdn'):]
            base_path = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
            # Security: forbid escaping the CDN directory
            if not _is_within(CDN_UPLOAD_DIR, base_path):
                return self._send_response(400, json.dumps({"error": "Invalid path."}))
        else:
            # Normal per-user FluxDrop paths
            if relative_path.startswith('/') and relative_path.split('/')[1].lower() == 'fluxdrop':
                parts = relative_path.lstrip('/').split('/')
                if len(parts) < 2:
                    return self._send_response(400, json.dumps({"error": "Invalid FluxDrop path."}))
                target_user = parts[1]
                if str(target_user) != str(user_id):
                    return self._send_response(403, json.dumps({"error": "Forbidden: cannot access other user's area."}))
                sub_path = '/' + '/'.join(parts[2:]) if len(parts) > 2 else '/'
                base_path = os.path.normpath(os.path.join(user_base_path_for(user_id), sub_path.lstrip('/')))
            else:
                base_path = os.path.normpath(os.path.join(user_base_path_for(user_id), relative_path.lstrip('/')))

        # Stay inside the user's OWN folder. (This used to compare with FluxDrop/
        # as a whole, so '../<id>' listed other users' files.)
        if not relative_path.startswith('/cdn') and not _is_within(user_base_path_for(user_id), base_path):
            return self._send_response(400, json.dumps({"error": "Invalid path."}))

        # Ensure the user's FluxDrop directory exists (create on first use) to avoid 404 after login
        try:
            user_dir = user_base_path_for(user_id)
            os.makedirs(user_dir, exist_ok=True)
        except Exception:
            logging.exception("Failed to ensure user FluxDrop directory exists")

        if command == 'list':
            # shared helper to produce an entry list for a given root and prefix
            def list_directory(root_dir, prefix=""):
                if os.path.isfile(root_dir):
                    root_dir = os.path.dirname(root_dir)
                if not os.path.isdir(root_dir):
                    return None, None
                entries = []
                for name in sorted(os.listdir(root_dir)):
                    p = os.path.join(root_dir, name)
                    st = os.stat(p)
                    rel = prefix + '/' + os.path.relpath(p, root_dir).replace(os.sep, '/')
                    is_dir = os.path.isdir(p)
                    if is_dir:
                        # Cached recursive size — avoids the frontend needing a
                        # separate ?foldersize request per visible folder. null
                        # means the cache is cold for this folder (never listed
                        # before); the frontend falls back to its old per-row
                        # fetch just for those, and the cache self-warms in the
                        # background for next time.
                        dir_count, dir_size, dir_warm = _dir_cache_get_ex(p)
                        size_val = dir_size if dir_warm else None
                        file_count_val = dir_count if dir_warm else None
                    else:
                        size_val = st.st_size
                        file_count_val = None
                    entries.append({
                        "name": name,
                        "path": rel,
                        "is_dir": is_dir,
                        "size": size_val,
                        "file_count": file_count_val,
                        "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec='seconds')
                    })
                current_rel = prefix + '/' + os.path.relpath(root_dir, root_dir).replace(os.sep, '/').strip('./')
                return current_rel or '/', entries

            # Determine whether this is a CDN path or a user path
            if relative_path.startswith('/cdn'):
                # don't allow anonymous browsing of the CDN tree; require a valid
                # session token.  (Later we may support shared tokens that permit
                # per-file access without revealing the whole directory.)
                if user_id is None:
                    return self._send_response(403, json.dumps({"error": "Authentication required for CDN listing."}))

                # remove leading /cdn for filesystem operations
                cdn_rel = relative_path[len('/cdn'):]
                target = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
                prefix = '/cdn' + ('' if cdn_rel == '' else cdn_rel)
                current, entries = list_directory(target, prefix)
                if entries is None:
                    return self._send_response(404, json.dumps({"error": "Directory not found."}))

                # populate uploader map for CDN files
                uploads = {}
                try:
                    with _db_connect() as conn2:
                        cur = conn2.cursor()
                        cur.execute(
                            "SELECT filename, users.username FROM cdn_uploads LEFT JOIN users ON cdn_uploads.uploaded_by = users.id"
                        )
                        for fn, uname in cur:
                            uploads[fn] = uname or None
                except Exception:
                    logging.exception("Failed to load CDN uploader info")

                # augment each entry
                for e in entries:
                    if e.get('is_dir'):
                        continue
                    # derive simple filename from path after last slash
                    fname = os.path.basename(e['path'])
                    if fname in uploads:
                        e['uploader'] = uploads[fname]

                payload = {"path": current, "entries": entries}
                return self._send_response(200, json.dumps(payload))
            else:
                # behave as before for per-user area
                target = base_path
                if os.path.isfile(target):
                    target = os.path.dirname(target)
                if not os.path.isdir(target):
                    return self._send_response(404, json.dumps({"error": "Directory not found."}))
                entries = []
                try:
                    user_dir = user_base_path_for(user_id)
                    pending = _pending_dest_paths(user_id)
                    for name in sorted(os.listdir(target)):
                        p  = os.path.join(target, name)
                        if not os.path.isdir(p) and p in pending:
                            continue                                # skip partial upload file
                        st  = os.stat(p)
                        rel = '/' + os.path.relpath(p, user_dir).replace(os.sep, '/')
                        is_dir = os.path.isdir(p)
                        if is_dir:
                            # See the /cdn branch above for why size can be null.
                            dir_count, dir_size, dir_warm = _dir_cache_get_ex(p)
                            size_val = dir_size if dir_warm else None
                            file_count_val = dir_count if dir_warm else None
                        else:
                            size_val = st.st_size
                            file_count_val = None
                        entries.append({
                            "name": name, "path": rel,
                            "is_dir": is_dir,
                            "size": size_val,
                            "file_count": file_count_val,
                            "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec='seconds')
                        })
                    payload = {
                        "path": '/' + os.path.relpath(target, user_dir).replace(os.sep, '/').strip('./'),
                        "entries": entries
                    }
                    return self._send_response(200, json.dumps(payload))
                except Exception as e:
                    logging.exception("List failed")
                    return self._send_response(500, json.dumps({"error": f"List failed: {e}"}))

        if command == 'download':
            # Expect base_path points to a file
            if not os.path.isfile(base_path):
                return self._send_response(404, json.dumps({"error": "File not found."}))

            # Determine a normalized relative path for token/protection DB lookups.
            # Must match the canonical_path stored by handle_mint_download_token:
            #   CDN files  -> /cdn/<rest>  (relative to CDN_UPLOAD_DIR)
            #   User files -> /<rest>      (relative to the user's FluxDrop root)
            if relative_path.startswith('/cdn'):
                rel_path_for_db = relative_path  # already begins with /cdn
            else:
                rel_path_for_db = '/' + os.path.relpath(base_path, user_base_path_for(user_id)).replace(os.sep, '/')

            # --- Download-token gate ---
            # Every download must present a valid dl_token minted by POST
            # /api/v1/download_token.  The token is NOT consumed on use — it
            # remains valid until it expires (default 1 h) so the client can
            # resume an interrupted download using HTTP Range requests with the
            # same dl_token.  bytes_confirmed is updated after each chunk and
            # exposed via X-Bytes-Confirmed so the client knows the safe resume
            # offset even if the connection drops mid-stream.
            parsed_qs = parse_qs(urlparse(self.path).query)
            dl_token = parsed_qs.get('dl_token', [None])[0]
            if dl_token is None:
                return self._send_response(403, json.dumps({
                    "error": "Forbidden: a valid download token is required.",
                    "hint": "POST /api/v1/download_token with your session token to mint one."
                }))
            token_meta = _validate_download_token(rel_path_for_db, dl_token)
            if token_meta is None:
                return self._send_response(403, json.dumps({
                    "error": "Forbidden: a valid download token is required.",
                    "hint": "POST /api/v1/download_token with your session token to mint one."
                }))
            token_id = token_meta["id"]

            if _is_file_protected(rel_path_for_db):
                file_token = parsed_qs.get('token', [None])[0]
                if not _check_token_for_file(rel_path_for_db, file_token):
                    return self._send_response(403, json.dumps({"error": "Forbidden: valid file-access token required for this protected file."}))

            try:
                file_size = os.path.getsize(base_path)
                range_header = self.headers.get('Range')
                bufsize = 4 * 1024 * 1024   # 4 MB read buffer
                progress_interval = 8 * 1024 * 1024  # write DB every 8 MB

                if range_header:
                    # Resumable partial download
                    m = re.match(r'bytes=(\d+)-(\d*)', range_header)
                    if m:
                        start = int(m.group(1))
                        end = int(m.group(2)) if m.group(2) else file_size - 1
                    else:
                        start, end = 0, file_size - 1
                    start = max(0, min(start, file_size - 1))
                    end = max(start, min(end, file_size - 1))
                    length = end - start + 1
                    self.send_response(206)
                    self._send_cors_headers()
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Disposition', self._content_disposition(os.path.basename(base_path)))
                    self.send_header('Accept-Ranges', 'bytes')
                    self.send_header('Content-Range', f'bytes {start}-{end}/{file_size}')
                    self.send_header('Content-Length', str(length))
                    # Expose confirmed offset so client knows safe resume point
                    self.send_header('X-Bytes-Confirmed', str(token_meta['bytes_confirmed']))
                    self.send_header('X-Token-Expires-In', str(DOWNLOAD_TOKEN_TTL_SECONDS))
                    self.end_headers()
                    bytes_sent = start
                    last_confirmed = token_meta['bytes_confirmed']
                    with open(base_path, 'rb') as f:
                        f.seek(start)
                        remaining = length
                        def _pf_next():
                            nonlocal remaining
                            if remaining <= 0:
                                return b''
                            buf = f.read(min(bufsize, remaining))
                            remaining -= len(buf)
                            return buf
                        with PrefetchReader(_pf_next, depth=2,
                                            name='DownloadRead') as _chunks:
                            for chunk in _chunks:
                                self.wfile.write(chunk)
                                bytes_sent += len(chunk)
                                if bytes_sent - last_confirmed >= progress_interval:
                                    _update_token_progress(token_id, bytes_sent)
                                    last_confirmed = bytes_sent
                    _update_token_progress(token_id, bytes_sent)
                    return
                else:
                    # Full download (no Range header)
                    self.send_response(200)
                    self._send_cors_headers()
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Disposition', self._content_disposition(os.path.basename(base_path)))
                    self.send_header('Accept-Ranges', 'bytes')
                    self.send_header('Content-Length', str(file_size))
                    self.send_header('X-Bytes-Confirmed', '0')
                    self.send_header('X-Token-Expires-In', str(DOWNLOAD_TOKEN_TTL_SECONDS))
                    self.end_headers()
                    bytes_sent = 0
                    last_confirmed = 0
                    with open(base_path, 'rb') as f:
                        with PrefetchReader(lambda: f.read(bufsize), depth=2,
                                            name='DownloadRead') as _chunks:
                            for chunk in _chunks:
                                self.wfile.write(chunk)
                                bytes_sent += len(chunk)
                                if bytes_sent - last_confirmed >= progress_interval:
                                    _update_token_progress(token_id, bytes_sent)
                                    last_confirmed = bytes_sent
                    _update_token_progress(token_id, bytes_sent)
                    return
            except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError, ssl.SSLError) as _disc:
                logging.debug('Download: client disconnected (%s)', _disc)
                return
            except Exception as e:
                logging.error('Download failed (non-client error): %s', e)
                return self._send_response(500, json.dumps({"error": f"Download failed: {e}"}))

        # Fallback for unimplemented commands
        return self._send_response(501, json.dumps({"message": f"FluxDrop command '{command}' not implemented."}))

    def handle_fluxdrop_api_post(self, match):
        """Handles POST requests for the FluxDrop API (e.g., upload)."""
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({"error": "Unauthorized"}))
        _, command, path_segment = match.groups()
        relative_path = unquote(path_segment if path_segment else '')

        # Determine user root: /FluxDrop/<user_id>/... or user's root if no FluxDrop prefix
        def user_base_path_for(user_id):
            return os.path.normpath(os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id)))

        # Target base for operations; allow a special "/cdn" prefix that operates
        # on CDN_UPLOAD_DIR instead of the per-user directory.  The prefix is kept
        # in the API path so clients can tell where the file lives.
        if self._cdn_admin_denied(relative_path):
            return
        if relative_path.startswith('/cdn'):
            cdn_rel = relative_path[len('/cdn'):]
            base_fs = os.path.normpath(CDN_UPLOAD_DIR)
            target_fs_path = os.path.normpath(os.path.join(base_fs, cdn_rel.lstrip('/')))
        elif relative_path.startswith('/') and relative_path.split('/')[1].lower() == 'fluxdrop':
            # Path is like /FluxDrop/<id>/rest/of/path
            parts = relative_path.lstrip('/').split('/')
            if len(parts) < 2:
                return self._send_response(400, json.dumps({"error": "Invalid FluxDrop path."}))
            target_user = parts[1]
            # Allow only if target_user matches authenticated user_id
            if str(target_user) != str(user_id):
                return self._send_response(403, json.dumps({"error": "Forbidden: cannot access other user's area."}))
            sub_path = '/' + '/'.join(parts[2:]) if len(parts) > 2 else '/'
            base_fs = user_base_path_for(user_id)
            target_fs_path = os.path.normpath(os.path.join(base_fs, sub_path.lstrip('/')))
        else:
            # Default to authenticated user's root
            base_fs = user_base_path_for(user_id)
            target_fs_path = os.path.normpath(os.path.join(base_fs, relative_path.lstrip('/')))

        # Stay inside the user's own folder (skip check for CDN paths)
        if not relative_path.startswith('/cdn') and not _is_within(user_base_path_for(user_id), target_fs_path):
            return self._send_response(400, json.dumps({"error": "Invalid path."}))

        # Ensure user base exists
        os.makedirs(base_fs, exist_ok=True)

        # Handle commands
        if command == 'upload':
            if self._policy_denied(user_id):
                return
            # Parse multipart form
            # Werkzeug expects WSGI environ values to be strings (not ints).
            # Use the header value verbatim (or empty string) so werkzeug._plain_int
            # can strip() it safely.
            environ = {
                'REQUEST_METHOD': 'POST',
                'CONTENT_TYPE': self.headers.get('Content-Type', ''),
                'CONTENT_LENGTH': self.headers.get('Content-Length', ''),
                'wsgi.input': self.rfile,
            }
            try:
                stream, form, files = parse_form_data(environ)
                file_items = files.getlist('fileToUpload')
                if not file_items:
                    return self._send_response(400, json.dumps({"error": "Missing fileToUpload field."}))
                file_item = file_items[0]
                filename = os.path.basename(file_item.filename or "")

                # If the client uploaded a placeholder file (used by the UI to create folders),
                # treat the target path as a directory to create and save the placeholder inside it.
                placeholder_names = ('.placeholder', '.create_marker')
                if filename in placeholder_names:
                    # Create the target directory and save the placeholder inside it
                    save_dir = target_fs_path
                    os.makedirs(save_dir, exist_ok=True)
                    save_path = os.path.normpath(os.path.join(save_dir, filename))
                else:
                    # Normal file upload: if target_fs_path is an existing dir, save into it;
                    # otherwise, if target_fs_path appears to be a file path, use its dirname.
                    if os.path.isdir(target_fs_path) or (str(target_fs_path).endswith(os.sep)):
                        save_dir = target_fs_path
                    else:
                        save_dir = os.path.dirname(target_fs_path)
                    os.makedirs(save_dir, exist_ok=True)
                    save_path = os.path.normpath(os.path.join(save_dir, filename))
                if not _is_within(base_fs, save_path):
                    return self._send_response(400, json.dumps({"error": "Invalid save path."}))
                # werkzeug FileStorage exposes the uploaded stream as .stream
                with open(save_path, 'wb') as f:
                    written = 0
                    while True:
                        chunk = file_item.stream.read(2 * 1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > MAX_UPLOAD_BYTES:
                            os.unlink(save_path)
                            return self._send_response(413, json.dumps({"error": "File too large."}))
                        f.write(chunk)

                # Construct the public URL.  For CDN uploads use the "/cdn" prefix,
                # otherwise use the normal FluxDrop path.
                if relative_path.startswith('/cdn'):
                    # compute the path beneath CDN_UPLOAD_DIR and prefix
                    cdn_rel = os.path.relpath(save_path, CDN_UPLOAD_DIR).replace(os.sep, '/')
                    file_url = f"{PUBLIC_BASE_URL}/cdn/{cdn_rel}"
                else:
                    file_url = f"{PUBLIC_BASE_URL}/FluxDrop/{user_id}/{os.path.relpath(save_path, base_fs).replace(os.sep, '/')}"
                return self._send_response(200, json.dumps({"message": "Upload successful", "url": file_url}))
            except Exception as e:
                logging.exception("FluxDrop upload failed")
                return self._send_response(500, json.dumps({"error": str(e)}))

        if command == 'delete':
            # Expect JSON body with 'paths': [list of paths relative to user's root]
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                body = self.rfile.read(length)
                try:
                    data = json.loads(body) if body else {}
                except Exception:
                    logging.exception('Failed to parse JSON body for delete')
                    return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))

                paths = data.get('paths', []) if isinstance(data, dict) else []
                errors = []
                # strip potential prefix on each path to keep compatibility with
                # previous behaviour and to avoid leaking internal names
                def strip_prefix(p):
                    # handle per-user paths
                    if p.startswith('/FluxDrop/'):
                        parts = p.lstrip('/').split('/', 2)
                        if len(parts) >= 2 and parts[1] == str(user_id):
                            return '/' + parts[2] if len(parts) >= 3 else '/'
                    # strip /cdn prefix for CDN operations
                    if p.startswith('/cdn/') or p == '/cdn':
                        return p[len('/cdn'):]
                    return p

                # CDN files are hard-deleted immediately (no trash for shared area).
                # Per-user files go into the trash bin (soft delete).
                is_cdn = relative_path.startswith('/cdn')
                for p in paths:
                    p_clean = strip_prefix(p)
                    target = os.path.normpath(os.path.join(base_fs, p_clean.lstrip('/')))
                    if not _is_within(base_fs, target):
                        errors.append(p)
                        continue
                    try:
                        if is_cdn:
                            # CDN: immediate removal as before
                            if os.path.isfile(target):
                                os.remove(target)
                            elif os.path.isdir(target):
                                shutil.rmtree(target)
                            else:
                                errors.append(p)
                        else:
                            # User file: soft-delete into trash
                            if not os.path.exists(target):
                                errors.append(p)
                                continue
                            orig_rel = '/' + os.path.relpath(target, base_fs).replace(os.sep, '/')
                            row = _move_to_trash(user_id, target, orig_rel)
                            with _db_connect() as _tc:
                                _tc.execute(
                                    'INSERT INTO trash_items (user_id, original_path, trash_path,'
                                    ' deleted_at, size_bytes, is_dir, retention_days)'
                                    ' VALUES (?,?,?,?,?,?,?)',
                                    (row['user_id'], row['original_path'], row['trash_path'],
                                     row['deleted_at'], row['size_bytes'], row['is_dir'],
                                     row['retention_days'])
                                )
                                _tc.commit()
                    except Exception as e:
                        logging.exception(f"Delete/trash failed for {target}")
                        errors.append(p)
                if errors:
                    return self._send_response(500, json.dumps({"error": "Some deletes failed", "failed": errors}))
                return self._send_response(200, json.dumps({"message": "Moved to trash"}))
            except Exception as e:
                logging.exception("FluxDrop delete failed")
                return self._send_response(500, json.dumps({"error": str(e)}))

        if command == 'rename':
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                body = self.rfile.read(length)
                data = json.loads(body) if body else {}
                old = data.get('old')
                new = data.get('new')
                if not old or not new:
                    return self._send_response(400, json.dumps({"error": "Missing old or new field"}))
                # strip an optional leading /FluxDrop/<user_id> prefix so clients can
                # send either the full returned path or a user-relative path.
                def strip_prefix(p):
                    if p.startswith('/FluxDrop/'):
                        parts = p.lstrip('/').split('/', 2)  # ['FluxDrop','<id>','rest...']
                        if len(parts) >= 2 and parts[1] == str(user_id):
                            return '/' + parts[2] if len(parts) >= 3 else '/'
                    if p.startswith('/cdn/') or p == '/cdn':
                        return p[len('/cdn'):]
                    return p
                old = strip_prefix(old)
                new = strip_prefix(new)
                old_path = os.path.normpath(os.path.join(base_fs, old.lstrip('/')))
                new_path = os.path.normpath(os.path.join(base_fs, new.lstrip('/')))
                if not _is_within(base_fs, old_path) or not _is_within(base_fs, new_path):
                    return self._send_response(400, json.dumps({"error": "Invalid path."}))
                # Make sure source exists and we don't attempt a no-op rename.
                if not os.path.exists(old_path):
                    logging.warning(f"Rename failed: source not found {old_path}")
                    return self._send_response(404, json.dumps({"error": "Source not found."}))

                if os.path.abspath(old_path) == os.path.abspath(new_path):
                    logging.info(f"Rename requested with identical source and target: {old_path}")
                    return self._send_response(400, json.dumps({"error": "Old and new paths are identical."}))

                os.makedirs(os.path.dirname(new_path), exist_ok=True)
                os.rename(old_path, new_path)

                # Update any share links whose path starts with the old path.
                # This covers both a direct file share and any shares for
                # folders that contain the renamed item.
                old_rel = '/' + old.lstrip('/')
                new_rel = '/' + new.lstrip('/')
                try:
                    with _db_connect() as conn:
                        # Exact match (file or folder share pointing at the moved item)
                        conn.execute(
                            "UPDATE shared_links SET path = ? WHERE owner_id = ? AND path = ?",
                            (new_rel, user_id, old_rel)
                        )
                        # Prefix match (shares for items *inside* a renamed folder)
                        prefix = old_rel.rstrip('/') + '/'
                        new_prefix = new_rel.rstrip('/') + '/'
                        cur = conn.execute(
                            "SELECT token, path FROM shared_links WHERE owner_id = ? AND path LIKE ?",
                            (user_id, prefix + '%')
                        )
                        rows = cur.fetchall()
                        for row in rows:
                            updated = new_prefix + row[1][len(prefix):]
                            conn.execute(
                                "UPDATE shared_links SET path = ? WHERE token = ?",
                                (updated, row[0])
                            )
                        conn.commit()
                except Exception:
                    logging.exception("Failed to update share paths after rename — shares may be stale")
                    # Non-fatal: the rename itself succeeded

                # Re-key the checksum cache to the new path — without this,
                # the old row is orphaned (never matches any real file again)
                # and the new path has no checksum, forcing a full recompute
                # of a file whose actual bytes never changed.
                try:
                    checksum_rename(old_rel, new_rel, user_id)
                except Exception:
                    logging.exception("Failed to re-key checksum(s) after rename — will recompute on next lookup")
                    # Non-fatal: the rename itself succeeded

                return self._send_response(200, json.dumps({"message": "Renamed"}))
            except Exception as e:
                logging.exception("FluxDrop rename failed")
                return self._send_response(500, json.dumps({"error": str(e)}))

        if command == 'copy':
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                body = self.rfile.read(length)
                data = json.loads(body) if body else {}
                src = data.get('src')
                dest = data.get('dest')
                if not src or not dest:
                    return self._send_response(400, json.dumps({"error": "Missing src or dest field"}))

                def strip_prefix(p):
                    if p.startswith('/FluxDrop/'):
                        parts = p.lstrip('/').split('/', 2)
                        if len(parts) >= 2 and parts[1] == str(user_id):
                            return '/' + parts[2] if len(parts) >= 3 else '/'
                    if p.startswith('/cdn/') or p == '/cdn':
                        return p[len('/cdn'):]
                    return p
                src = strip_prefix(src)
                dest = strip_prefix(dest)
                src_path = os.path.normpath(os.path.join(base_fs, src.lstrip('/')))
                dest_path = os.path.normpath(os.path.join(base_fs, dest.lstrip('/')))
                if not _is_within(base_fs, src_path) or not _is_within(base_fs, dest_path):
                    return self._send_response(400, json.dumps({"error": "Invalid path."}))

                if not os.path.exists(src_path):
                    logging.warning(f"Copy failed: source not found {src_path}")
                    return self._send_response(404, json.dumps({"error": "Source not found."}))

                if os.path.abspath(src_path) == os.path.abspath(dest_path):
                    return self._send_response(400, json.dumps({"error": "Source and destination are identical."}))

                # Copying a folder into its own subtree would recurse forever
                # (and corrupt the copy, since copytree would be reading and
                # writing into the same tree it's still walking).
                if os.path.isdir(src_path):
                    _src_real = os.path.realpath(src_path) + os.sep
                    _dest_real = os.path.realpath(dest_path) + os.sep
                    if _dest_real.startswith(_src_real):
                        return self._send_response(400, json.dumps({"error": "Cannot copy a folder into itself."}))

                # Unlike rename (which just relinks a path — os.rename would
                # silently overwrite on POSIX), a copy creating a NEW set of
                # bytes at an existing path is much more likely to be an
                # accidental clobber, so this rejects rather than overwrites.
                if os.path.exists(dest_path):
                    return self._send_response(409, json.dumps({"error": "Destination already exists."}))

                # Quota check — unlike rename, a copy actually duplicates
                # bytes on disk, so (unlike the rename branch above) this
                # needs to account for the size of what's being copied.
                def _copy_size(p):
                    if os.path.isfile(p):
                        try:
                            return os.path.getsize(p)
                        except OSError:
                            return 0
                    total = 0
                    try:
                        for dp, _, fns in os.walk(p):
                            for fn in fns:
                                try:
                                    total += os.path.getsize(os.path.join(dp, fn))
                                except OSError:
                                    pass
                    except OSError:
                        pass
                    return total

                try:
                    with _db_connect() as _qc:
                        _qrow = _qc.execute("SELECT quota_bytes FROM users WHERE id=?", (user_id,)).fetchone()
                    _quota = (_qrow[0] if _qrow and _qrow[0] else _compute_dynamic_quota())
                    _usage = _get_user_disk_usage(user_id)
                    _needed = _copy_size(src_path)
                    if _usage + _needed > _quota:
                        return self._send_response(507, json.dumps({"error": "Storage quota exceeded."}))
                    _check_server_space(_needed)
                except ValueError as _full:
                    return self._send_response(507, json.dumps({"error": str(_full)}))
                except Exception:
                    logging.exception("copy: quota check failed")

                # Everything above this point is fast (stat calls, a DB
                # lookup, a quota walk) and stays synchronous so validation
                # errors (404/409/507/etc.) come back immediately. The actual
                # copy is the part that can take minutes for a large
                # file/folder — that part runs in a background thread instead
                # of blocking this request, since the reverse proxy's socket
                # timeout for a plain POST like this one is only 10s (long
                # enough for validation, nowhere near enough for copying tens
                # of GB). The client polls GET /api/v1/copy/status/<job_id>
                # for the actual result instead.
                src_rel = '/' + src.lstrip('/')
                dest_rel = '/' + dest.lstrip('/')
                job_id = copy_job_create(user_id, src_rel, dest_rel)

                def _run_copy_job(job_id=job_id, src_path=src_path, dest_path=dest_path,
                                   src_rel=src_rel, dest_rel=dest_rel, user_id=user_id):
                    copy_job_update_status(job_id, 'running')
                    try:
                        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                        if os.path.isdir(src_path):
                            shutil.copytree(
                                src_path, dest_path,
                                copy_function=lambda s, d: _copy_file_cancellable(s, d, job_id)
                            )
                        else:
                            _copy_file_cancellable(src_path, dest_path, job_id)

                        # Duplicate any cached checksum(s) to the new path.
                        # The copy has bit-identical content, and copy2/
                        # copytree preserve mtime, so the cached crc32 is
                        # still valid there and doesn't need to be
                        # recomputed from scratch — see checksum_copy()'s
                        # docstring for why that's safe specifically because
                        # of that mtime preservation.
                        try:
                            checksum_copy(src_rel, dest_rel, user_id)
                        except Exception:
                            logging.exception("Failed to copy checksum(s) after copy — will recompute on next lookup")
                            # Non-fatal: the copy itself succeeded

                        copy_job_update_status(job_id, 'done')
                    except _CopyCancelled:
                        logging.info("Copy job %s cancelled — cleaning up partial destination", job_id)
                        _cleanup_partial_copy(dest_path)
                        copy_job_update_status(job_id, 'cancelled', 'Cancelled by user')
                    except Exception as job_err:
                        logging.exception("Background copy job %s failed", job_id)
                        _cleanup_partial_copy(dest_path)
                        copy_job_update_status(job_id, 'error', str(job_err))
                    finally:
                        with _copy_job_cancel_lock:
                            _copy_job_cancel_flags.discard(job_id)

                threading.Thread(target=_run_copy_job, daemon=True).start()

                return self._send_response(202, json.dumps({"job_id": job_id}))
            except Exception as e:
                logging.exception("FluxDrop copy failed")
                return self._send_response(500, json.dumps({"error": str(e)}))

        if command == 'mkdir':
            # Create a directory under the authenticated user's base path.
            try:
                length = int(self.headers.get('Content-Length', 0))
                if length > MAX_JSON_BODY:
                    return self._send_response(413, json.dumps({'error': 'Request body too large.'}))
                body = self.rfile.read(length)
                try:
                    data = json.loads(body) if body else {}
                except Exception:
                    logging.exception('Failed to parse JSON body for mkdir')
                    return self._send_response(400, json.dumps({"error": "Invalid JSON body."}))

                path = data.get('path') if isinstance(data, dict) else None
                if not path:
                    return self._send_response(400, json.dumps({"error": "Missing 'path' field."}))
                # Handle both special CDN prefix and absolute FluxDrop paths.
                if isinstance(path, str) and path.startswith('/cdn'):
                    cdn_rel = path[len('/cdn'):]
                    target_dir = os.path.normpath(os.path.join(CDN_UPLOAD_DIR, cdn_rel.lstrip('/')))
                elif isinstance(path, str) and path.startswith('/') and path.split('/')[1].lower() == 'fluxdrop':
                    parts = path.lstrip('/').split('/')
                    if len(parts) < 2:
                        return self._send_response(400, json.dumps({"error": "Invalid FluxDrop path."}))
                    target_user = parts[1]
                    if str(target_user) != str(user_id):
                        return self._send_response(403, json.dumps({"error": "Forbidden: cannot create directories in another user's area."}))
                    sub_path = '/' + '/'.join(parts[2:]) if len(parts) > 2 else '/'
                    target_dir = os.path.normpath(os.path.join(user_base_path_for(user_id), sub_path.lstrip('/')))
                else:
                    target_dir = os.path.normpath(os.path.join(base_fs, path.lstrip('/')))

                if not _is_within(base_fs, target_dir):
                    return self._send_response(400, json.dumps({"error": "Invalid path."}))

                os.makedirs(target_dir, exist_ok=True)
                logging.info(f"Created directory for user {user_id}: {target_dir}")
                # return path relative to the user's root instead of SERVE_ROOT
                if target_dir.startswith(os.path.realpath(CDN_UPLOAD_DIR)) or relative_path.startswith('/cdn'):
                    # report with /cdn prefix
                    rel = os.path.relpath(target_dir, CDN_UPLOAD_DIR).replace(os.sep, '/')
                    path_out = '/cdn/' + rel if rel and rel != '.' else '/cdn'
                else:
                    user_dir = user_base_path_for(user_id)
                    path_out = '/' + os.path.relpath(target_dir, user_dir).replace(os.sep, '/')
                return self._send_response(201, json.dumps({"message": "Directory created", "path": path_out}))
            except Exception as e:
                logging.exception('FluxDrop mkdir failed')
                return self._send_response(500, json.dumps({"error": str(e)}))

        # Not implemented commands
        return self._send_response(501, json.dumps({"message": f"FluxDrop command '{command}' not implemented."}))

    # --- CatBox API Handler ---
    def handle_catbox_api(self):
        """Handles all requests to the CatBox API endpoint."""
        if not CATBOX_API_ENABLED:
            # The body is left unread, so don't reuse this connection for
            # another request — the leftover bytes would be parsed as one.
            self.close_connection = True
            return self._send_response(503, "Service Unavailable: the CatBox API is disabled on this server.", "text/plain")

        user_id = self._check_token_auth() # Returns user_id or None

        # Parse the form data using werkzeug (cgi module was removed in Python 3.13+)
        # Werkzeug expects WSGI environ values to be strings (not ints).
        # Use the header value verbatim (or empty string) so werkzeug._plain_int
        # can strip() it safely.
        environ = {
            'REQUEST_METHOD': 'POST',
            'CONTENT_TYPE': self.headers.get('Content-Type', ''),
            'CONTENT_LENGTH': self.headers.get('Content-Length', ''),
            'wsgi.input': self.rfile,
        }
        stream, form, files = parse_form_data(environ)
        reqtype = form.get('reqtype')

        # Note: 'userhash' is now ignored in favor of token auth.
        # Anonymous users (no token) can only upload.
        auth_user_display = f"user_id_{user_id}" if user_id else "anonymous"
        logging.info(f"CatBox API request from '{auth_user_display}': reqtype='{reqtype}'")

        if reqtype == 'fileupload':
            if user_id and self._policy_denied(user_id):
                return
            return self.handle_catbox_fileupload(files, form, auth_user_display, user_id)
        elif reqtype == 'urlupload':
            return self.handle_catbox_urlupload(files, form, auth_user_display)
        elif reqtype == 'deletefiles':
            if not user_id: # Must be authenticated to delete
                return self._send_response(401, "Unauthorized: A valid token is required to delete files.", "text/plain")
            return self.handle_catbox_deletefiles(files, form, auth_user_display, user_id)
        else:
            return self._send_response(501, "Album functionality is not implemented.", "text/plain")

    def handle_catbox_fileupload(self, files, form, auth_user_display, user_id=None):
        """Handles CatBox fileupload with streaming + configurable size cap."""
        from config import CATBOX_MAX_UPLOAD_BYTES as _CATBOX_LIMIT

        file_items = files.getlist('fileToUpload')
        if not file_items:
            return self._send_response(400, "Bad Request: Missing 'fileToUpload' field.", "text/plain")

        file_item = file_items[0]
        if not file_item or not file_item.filename:
            return self._send_response(400, "Bad Request: No file selected for upload.", "text/plain")

        # ── Early Content-Length check (avoids wasting time streaming a too-large file) ──
        try:
            declared_size = int(self.headers.get('Content-Length', 0))
        except ValueError:
            declared_size = 0
        if declared_size > _CATBOX_LIMIT:
            return self._send_response(
                413,
                f"File too large: declared {declared_size // (1024**2)} MB, "
                f"limit is {_CATBOX_LIMIT // (1024**2)} MB. "
                f"Set CATBOX_MAX_UPLOAD_BYTES env var to change the limit.",
                "text/plain"
            )

        # Without an account: per-IP rate + daily volume. With one: the
        # user's quota (CatBox files are stored outside their folder).
        from config import CATBOX_ANON_PER_MIN, CATBOX_ANON_DAILY_MB
        ip = self._client_ip()
        if not user_id:
            if not _rate_limit(f"catbox:{ip}", "catbox_anon", max_hits=CATBOX_ANON_PER_MIN):
                return self._send_response(429, "Too many uploads. Try again in a minute.", "text/plain")
            if _catbox_anon_used(ip) + declared_size > CATBOX_ANON_DAILY_MB * 1024 * 1024:
                return self._send_response(429, "Daily upload limit for uploads without an account reached.", "text/plain")
        else:
            q_err = self._owner_quota_error(user_id, declared_size + catbox_user_bytes(user_id))
            if q_err:
                return self._send_response(507, "Storage quota exceeded.", "text/plain")

        try:
            file_ext    = os.path.splitext(file_item.filename)[1]
            random_name = secrets.token_urlsafe(6).lower().replace('-', '').replace('_', '')
            new_filename = f"{random_name}{file_ext}"

            save_path = os.path.normpath(os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR, new_filename))
            if not _is_within(SERVE_ROOT, save_path):
                return self._send_response(400, "Bad Request: Invalid path.", "text/plain")

            os.makedirs(os.path.dirname(save_path), exist_ok=True)

            chunk_size    = 2 * 1024 * 1024  # 2 MB read buffer
            bytes_written = 0

            with open(save_path, 'wb') as f:
                while True:
                    chunk = file_item.stream.read(chunk_size)
                    if not chunk:
                        break
                    bytes_written += len(chunk)
                    # Runtime guard: reject mid-stream if the actual data exceeds limit
                    if bytes_written > _CATBOX_LIMIT:
                        f.close()
                        try:
                            os.remove(save_path)
                        except OSError:
                            pass
                        return self._send_response(
                            413,
                            f"File too large: stream exceeded {_CATBOX_LIMIT // (1024**2)} MB limit. "
                            f"Set CATBOX_MAX_UPLOAD_BYTES env var to change.",
                            "text/plain"
                        )
                    f.write(chunk)

                    if bytes_written % (100 * 1024 * 1024) == 0:
                        logging.info(f"CatBox upload progress: {bytes_written // (1024*1024)} MB")

            file_url = f"{PUBLIC_BASE_URL}/{CATBOX_UPLOAD_DIR}/{new_filename}"
            try:
                catbox_record_upload(new_filename, user_id, file_item.filename, bytes_written)
            except Exception:
                logging.exception('catbox_record_upload failed')
            if not user_id:
                _catbox_anon_add(ip, bytes_written)
            logging.info(
                f"CatBox user '{auth_user_display}' uploaded '{file_item.filename}' "
                f"({bytes_written} bytes) to '{save_path}'"
            )

            protected_flag = form.get('protected') or form.get('require_token')
            if protected_flag and str(protected_flag).lower() in ('1', 'true', 'on'):
                rel = '/' + os.path.relpath(save_path, SERVE_ROOT).replace(os.sep, '/')
                try:
                    _mark_file_protected(rel, created_by=user_id)
                    logging.info(f"Marked uploaded file as protected: {rel} (created_by={user_id})")
                    return self._send_response(
                        200,
                        file_url + "\n[PROTECTED] This file requires a token to view. "
                        "Generate a token using the server CLI.",
                        "text/plain"
                    )
                except Exception:
                    logging.exception("Failed to mark file as protected in DB")
                    return self._send_response(500, "Internal Server Error: failed to mark file protected", "text/plain")

            return self._send_response(200, file_url, "text/plain")

        except Exception as e:
            logging.exception("CatBox fileupload failed.")
            return self._send_response(500, f"Internal Server Error: {e}", "text/plain")

    def handle_catbox_urlupload(self, files, form, auth_user_display):
        """Handles CatBox urlupload — disabled.

        It fetched any URL anonymously (no host/IP checks, no size cap, no
        timeout) and published the response: an SSRF into the LAN and the
        CDN's loopback port. Downloading external URLs is planned as its own
        service (cRes) with the safe opener from core/notifications.py.
        """
        logging.warning(f"CatBox urlupload refused (disabled) for '{auth_user_display}'")
        return self._send_response(403, "Forbidden: urlupload is disabled on this server.", "text/plain")

    def handle_catbox_deletefiles(self, files, form, auth_user_display, user_id):
        """Handles CatBox deletefiles: only the uploader (or an admin) can
        delete a file, and only plain names inside CATBOX_UPLOAD_DIR.

        It used to accept any path under SERVE_ROOT ("../FluxDrop/<id>/x"
        passed) from any logged-in user, with no ownership check.
        """
        files_to_delete_str = form.get('files')
        if not files_to_delete_str:
            return self._send_response(400, "Bad Request: Missing 'files' parameter.", "text/plain")

        with _db_connect() as conn:
            _adm = conn.execute('SELECT is_admin FROM users WHERE id = ?', (user_id,)).fetchone()
        is_admin = bool(_adm and _adm[0])
        catbox_root = os.path.normpath(os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR))

        files = files_to_delete_str.split()
        error_list = []

        for filename in files:
            # Accept a full URL too (catbox.moe clients send the bare name).
            filename = filename.rstrip('/').rsplit('/', 1)[-1]
            file_path = os.path.normpath(os.path.join(catbox_root, filename))
            if (not filename or filename in ('.', '..')
                    or os.path.dirname(file_path) != catbox_root
                    or not os.path.isfile(file_path)):
                logging.warning(f"CatBox delete failed: File '{filename}' not found.")
                error_list.append(filename)
                continue
            found, owner = catbox_owner(filename)
            if not is_admin and (not found or owner is None or str(owner) != str(user_id)):
                logging.warning(f"CatBox delete refused: '{filename}' isn't owned by {auth_user_display}")
                error_list.append(filename)
                continue

            try:
                os.remove(file_path)
                catbox_forget(filename)
                logging.info(f"CatBox user '{auth_user_display}' deleted file '{file_path}'")
            except Exception as e:
                logging.exception(f"CatBox delete failed for file '{file_path}'.")
                error_list.append(filename)

        if not error_list:
            return self._send_response(200, "Files deleted successfully.", "text/plain")
        else:
            return self._send_response(500, f"Errors deleting files: {', '.join(error_list)}", "text/plain")


# ==============================================================================
# --- SERVER EXECUTION ---
# ==============================================================================
def run_server(port, use_ssl=False):
    """Configures and runs a single server instance (HTTP or HTTPS)."""
    server_address = (HOST, port)
    server = _FastThreadingHTTPServer(server_address, AuthHandler)
    proto = 'HTTPS' if use_ssl else 'HTTP'
    if use_ssl:
        if not all(os.path.exists(f) for f in [CERT_FILE, KEY_FILE]):
            logging.critical(f"SSL cert/key not found. Cannot start {proto}.")
            return
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
            # Prefer ChaCha20 for software-only CPU (no AES-NI).
            # See server_https.py for the full rationale.
            # NB: OP_PRIORITIZE_CHACHA is not sufficient on its own — it only
            # promotes ChaCha20 when the *client's* top preference is already
            # ChaCha20, and clients on AES-NI hardware (browsers, and
            # Cloudflare's edge on the origin-pull leg) always prefer AES.
            # The actual ordering comes from OPENSSL_CONF; see the note below.
            if hasattr(ssl, 'OP_PRIORITIZE_CHACHA'):
                context.options |= ssl.OP_PRIORITIZE_CHACHA
            # TLS 1.3 suite order is deliberately NOT set here. CPython exposes no
            # binding for OpenSSL's SSL_CTX_set_ciphersuites(), so there is no supported
            # way to order TLS 1.3 suites from Python at all. What used to sit here was a
            # try/except AttributeError around a set_ciphersuites() call — it raised and
            # was swallowed on every single run, so it read like working code while every
            # TLS 1.3 connection quietly negotiated AES-256-GCM. On this AES-NI-less host
            # that is roughly half the throughput of ChaCha20 and was the ceiling on large
            # downloads. The preference now comes from OPENSSL_CONF, pointed at
            # services/openssl-tls13-chacha.cnf by the systemd unit.
            # set_ciphers() below still applies, but only to TLS 1.2 and earlier.
            try:
                context.set_ciphers(
                    'ECDHE+CHACHA20:ECDHE+AESGCM:DHE+CHACHA20:DHE+AESGCM:'
                    '!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK'
                )
            except ssl.SSLError as _ce:
                logging.warning('Could not set custom TLS 1.2 cipher list: %s', _ce)
            # Disable server-side session cache — same rationale as server_https.py:
            # unbounded growth causes memory pressure and eventual instability
            # after days of uptime.  File transfers benefit minimally from resumption.
            try:
                context.set_session_cache_mode(ssl.SESS_CACHE_OFF)
            except AttributeError:
                pass
            context.options |= getattr(ssl, 'OP_NO_TICKET', 0)
            context.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
            # do_handshake_on_connect=False is REQUIRED here, not an
            # optimisation. Wrapping the *listening* socket makes
            # SSLSocket.accept() run the TLS handshake inline, inside
            # serve_forever()'s single accept loop, with no timeout. One peer
            # that completes the TCP connect and then never sends a
            # ClientHello (port scanners do this constantly) blocks that loop
            # forever: the accept backlog fills, every subsequent connection
            # to this port times out, and the listener is dead until restart
            # while the rest of the process keeps serving normally.
            # Deferring the handshake means accept() returns immediately and
            # the handshake happens on first read in a pool worker, bounded by
            # AuthHandler.timeout. server_https.py already does this — see the
            # matching wrap_socket() call there.
            server.socket = context.wrap_socket(server.socket, server_side=True,
                                                do_handshake_on_connect=False)
        except Exception as e:
            logging.critical(f"Fatal error setting up SSL for port {port}: {e}")
            return
    logging.info(f"Starting {proto} server on {HOST}:{port}, serving files from {SERVE_ROOT}")
    try:
        server.serve_forever()
    except Exception as e:
        logging.critical(f"{proto} server on port {port} failed: {e}")
    finally:
        server.server_close()
        logging.info(f"{proto} server on port {port} has shut down.")

class _InternalAuthHandler(AuthHandler):
    """AuthHandler variant used exclusively by the plain-HTTP loopback listener.

    The only difference: _redirect_to_https_if_needed() is a no-op.
    server_https already holds the TLS session with the real client; the
    loopback leg is trusted internal traffic and must never redirect.
    Redirecting here would hand server_https a 308 response, which it
    forwards to the browser, breaking every API/auth call.
    """

    def _redirect_to_https_if_needed(self) -> bool:
        return False   # loopback leg is always trusted plain HTTP


def run_internal_server():
    """Plain HTTP listener on 127.0.0.1 only — no TLS.
    Used exclusively by server_https._proxy_to_cdn so that the loopback leg
    carries no encryption overhead (software AES on i3 370m bottlenecks at
    ~20 MB/s when both legs are TLS).  Never bind to 0.0.0.0.
    """
    server = _FastThreadingHTTPServer(('127.0.0.1', CDN_INTERNAL_PORT), _InternalAuthHandler)
    logging.info(
        'CDN internal plain-HTTP listener on 127.0.0.1:%d (loopback only)',
        CDN_INTERNAL_PORT,
    )
    try:
        server.serve_forever()
    except Exception as e:
        logging.critical('CDN internal HTTP listener on port %d failed: %s',
                         CDN_INTERNAL_PORT, e)
    finally:
        server.server_close()


def _token_purge_worker():
    """Background thread: purge expired/used download tokens every 5 minutes.

    Uses exponential backoff (up to 1 hour) when the DB is unreachable, so
    the log is not flooded with errors every 5 minutes during a prolonged
    outage (e.g. the media drive being unmounted). Resets to the normal
    5-minute interval as soon as a purge succeeds.
    """
    NORMAL_INTERVAL = 300    # 5 minutes
    MAX_INTERVAL    = 3600   # 1 hour
    interval = NORMAL_INTERVAL
    while True:
        time.sleep(interval)
        success = _purge_expired_download_tokens()
        _purge_abandoned_upload_sessions()  # also clean up stale chunked uploads
        _purge_expired_catbox_anonymous()

        # N5: Purge expired pending_verifications rows (1-hour TTL, never bulk-cleared before)
        try:
            with _db_connect() as conn:
                conn.execute("DELETE FROM pending_verifications WHERE expires_at <= CURRENT_TIMESTAMP")
                conn.commit()
        except Exception:
            logging.exception('TokenPurge: failed to purge pending_verifications')
        try:
            recovery.purge_expired()
        except Exception:
            logging.exception('TokenPurge: failed to purge reset links')

        # Privacy Policy §7: deleted accounts' files after the grace period,
        # closed content reports after 1 year.
        try:
            accounts.purge_deleted_accounts()
        except Exception:
            logging.exception('TokenPurge: failed to purge deleted accounts')
        try:
            prune_closed_reports(365)
        except Exception:
            logging.exception('TokenPurge: failed to prune content_reports')

        # A2: Prune share_access_log (keep 90 days, consistent with status_snapshots retention)
        try:
            with _db_connect() as conn:
                conn.execute(
                    "DELETE FROM share_access_log WHERE accessed_at < datetime('now', '-90 days')"
                )
                conn.commit()
        except Exception:
            logging.exception('TokenPurge: failed to prune share_access_log')

        # N6: Prune net_outages (keep 180 days) and incident_log (keep newest 200 rows)
        try:
            with _db_connect() as conn:
                conn.execute(
                    "DELETE FROM net_outages WHERE started_at < ?",
                    (time.time() - 180 * 86400,)
                )
                conn.execute(
                    '''DELETE FROM incident_log WHERE id NOT IN (
                           SELECT id FROM incident_log ORDER BY id DESC LIMIT 200
                       )'''
                )
                conn.commit()
        except Exception:
            logging.exception('TokenPurge: failed to prune net_outages/incident_log')

        # Purge expired trash items
        try:
            n = _trash_purge_expired()
            if n:
                logging.info(f'TokenPurge: purged {n} expired trash item(s)')
        except Exception:
            logging.exception('TokenPurge: trash purge failed')

        # A10: Keep only the 100 most recent message_board rows
        try:
            with _db_connect() as conn:
                conn.execute(
                    "DELETE FROM message_board WHERE id NOT IN "
                    "(SELECT id FROM message_board ORDER BY id DESC LIMIT 100)"
                )
                conn.commit()
        except Exception:
            logging.exception('TokenPurge: failed to prune message_board')

        # Purge stale IP Beacon entries:
        #   - devices not seen for > 30 days
        #   - read tokens older than 7 days (they're lightweight shareable links;
        #     owners can regenerate via the UI)
        try:
            with _db_connect() as conn:
                now_ts = time.time()
                conn.execute(
                    'DELETE FROM beacon_devices WHERE last_seen < ?',
                    (now_ts - 30 * 86400,)
                )
                # Purge read tokens idle for more than 7 days.
                # COALESCE falls back to created_at for rows that pre-date
                # the last_used column (they'll get last_used = NULL until
                # their first lookup after the migration).
                conn.execute(
                    'DELETE FROM beacon_read_tokens'
                    ' WHERE COALESCE(last_used, created_at) < ?',
                    (now_ts - 7 * 86400,)
                )
                conn.commit()
        except Exception:
            logging.exception('TokenPurge: beacon purge failed')

        # ── Record a status snapshot for uptime history ──────────────────
        try:
            def _p(port):
                try:
                    with _socket.create_connection(('127.0.0.1', port), timeout=1): return True
                except Exception: return False
            _http  = _p(HTTP_PORT)
            _https = _probe_tls(HTTPS_PORT)   # same check as the live page
            _db_ok = True
            try:
                with _db_connect() as _c: _c.execute("SELECT 1")
            except Exception:
                _db_ok = False
            _mpct = 0
            try:
                _m = {}
                with open('/proc/meminfo') as _f:
                    for _l in _f:
                        _k, _v = _l.split(':', 1)
                        _m[_k.strip()] = int(_v.strip().split()[0]) * 1024
                _t = _m.get('MemTotal', 0)
                _mpct = round((_t - _m.get('MemAvailable', 0)) / _t * 100) if _t else 0
            except Exception: pass
            _dpct = 0
            try:
                _st = os.statvfs(SERVE_ROOT)
                _tt = _st.f_frsize * _st.f_blocks
                _dpct = round((_tt - _st.f_frsize * _st.f_bavail) / _tt * 100) if _tt else 0
            except Exception: pass
            with _net_state_lock:
                _net_ok  = _net_monitor_state['ok']
                _net_lat = _net_monitor_state['latency_ms']
            _record_status_snapshot(_http, _https, _db_ok, _mpct, _dpct,
                                    net_ok=_net_ok, latency_ms=_net_lat)
        except Exception:
            logging.exception('Status snapshot failed')

        if success:
            interval = NORMAL_INTERVAL
        else:
            interval = min(interval * 2, MAX_INTERVAL)
            logging.warning(
                f"TokenPurge: DB unavailable, next retry in {interval // 60} min."
            )

def _require_admin(handler_method):
    """Decorator for request handler methods that require admin privileges."""
    def wrapper(self, *args, **kwargs):
        user_id = self._check_token_auth()
        if not user_id:
            return self._send_response(401, json.dumps({'error': 'Authentication required'}))
        with _db_connect() as conn:
            row = conn.execute('SELECT is_admin FROM users WHERE id = ?', (user_id,)).fetchone()
        if not row or not row[0]:
            return self._send_response(403, json.dumps({'error': 'Admin access required'}))
        return handler_method(self, user_id, *args, **kwargs)
    return wrapper

def _get_user_disk_usage_live(user_id: int) -> int:
    """Total bytes used by a user (excluding .trash — trash is free quota),
    computed by a fresh filesystem walk. Slow for large trees — prefer
    _get_user_disk_usage(), which serves this from the incremental dir cache
    and only falls back here on a cold cache."""
    user_dir   = os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id))
    trash_root = os.path.realpath(_user_trash_root(user_id))
    total = 0
    try:
        for dirpath, dirs, filenames in os.walk(user_dir):
            # Skip .trash subtree so trash bytes don't count against quota
            if _is_within(trash_root, dirpath):
                dirs[:] = []  # prune walk
                continue
            for f in filenames:
                try:
                    total += os.path.getsize(os.path.join(dirpath, f))
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _get_user_disk_usage(user_id: int) -> int:
    """Total bytes used by a user, excluding .trash (trash is free quota).

    Served from the incremental directory cache (core.status._dir_cache):
    cached whole-tree size minus the separately-cached .trash subtree size,
    both O(1) reads that self-refresh in the background on any change. Only
    when the cache is cold for this user (e.g. right after a restart, before
    the background scan has reached them) does it fall back to a live walk,
    so a quota check is never wrong at rest — just occasionally slow once.
    /api/v1/admin/users calls this once per user in a loop; the live walk
    there was what pushed that endpoint past the reverse-proxy timeout as
    stored file counts grew.
    """
    user_dir   = os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id))
    trash_dir  = _user_trash_root(user_id)

    _tot_cnt, total, warm = _dir_cache_get_ex(user_dir)
    if not warm:
        return _get_user_disk_usage_live(user_id)

    # Subtract the trash subtree (it has its own cache entry — _dir_cache_refresh
    # visits every subdirectory independently). If trash is itself cold, treat
    # it as 0 for now; it self-corrects on the next call once scanned.
    _tr_cnt, trash_bytes, _tr_warm = _dir_cache_get_ex(os.path.normpath(trash_dir))
    return max(0, total - trash_bytes)

def _get_user_disk_usage_nowait(user_id: int) -> int | None:
    """Like _get_user_disk_usage, but returns None instead of walking the
    tree when the cache is cold (the background scan is queued either way)."""
    user_dir = os.path.join(SERVE_ROOT, 'FluxDrop', str(user_id))
    _cnt, total, warm = _dir_cache_get_ex(user_dir)
    if not warm:
        return None
    _tr_cnt, trash_bytes, _tr_warm = _dir_cache_get_ex(os.path.normpath(_user_trash_root(user_id)))
    return max(0, total - trash_bytes)

if __name__ == '__main__':
    # --- Pre-flight Checks & Setup ---
    init_db()  # Initialize the database

    # Reset any checksum jobs left in 'running' state by a previous process
    # (they were interrupted mid-computation and need to be retriggered by the user).
    _stale_jobs = checksum_jobs_reset_stale()
    if _stale_jobs:
        logging.info('Checksum jobs: reset %d stale running job(s) to error', _stale_jobs)

    # Same idea for background copy jobs — see copy_jobs_reset_stale()'s
    # docstring for why these are marked failed rather than re-queued.
    _stale_copy_jobs = copy_jobs_reset_stale()
    if _stale_copy_jobs:
        logging.info('Copy jobs: reset %d stale job(s) to error', _stale_copy_jobs)
    # Re-enqueue jobs that were pending when the server last shut down.
    for _pj in checksum_jobs_get_pending():
        try:
            if _pj['user_id'] is not None:
                _pj_abs = os.path.normpath(os.path.join(
                    SERVE_ROOT, 'FluxDrop', str(_pj['user_id']),
                    _pj['relative_path'].lstrip('/')))
            else:
                _pj_abs = os.path.normpath(os.path.join(
                    CDN_UPLOAD_DIR, _pj['relative_path'].lstrip('/')))
            if os.path.isfile(_pj_abs):
                dispatch_checksum_job(_pj['id'], _pj_abs,
                                       _pj['relative_path'], _pj['user_id'],
                                       _pj['algos'])
            else:
                checksum_job_update_status(
                    _pj['id'], 'error', 'File not found at startup re-queue')
        except Exception as _pje:
            logging.warning('Checksum jobs: could not re-enqueue job %d: %s',
                            _pj['id'], _pje)

    # N1 fix: load blacklist and start refresh thread (was never started in CDN)
    load_blacklist_safely(BLACKLIST_FILE)
    _bl_thread = threading.Thread(
        target=update_blacklist,
        args=(BLACKLIST_FILE, 60, stop_update_event),
        name='BlacklistRefresh',
        daemon=True,
    )
    _bl_thread.start()

    # Create necessary directories
    for dir_path in [SERVE_ROOT, os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR), UPLOAD_TMP_DIR]:
        if not os.path.isdir(dir_path):
            logging.warning(f"Directory '{dir_path}' does not exist. Creating it.")
            try:
                os.makedirs(dir_path)
            except Exception as e:
                logging.critical(f"Could not create directory '{dir_path}': {e}")
                sys.exit(1)

    # --- Start Background Workers ---
    purge_thread = threading.Thread(target=_token_purge_worker, name="TokenPurge", daemon=True)
    purge_thread.start()

    net_mon_thread = threading.Thread(target=_net_monitor_worker, name="NetMonitor", daemon=True)
    _reconcile_open_outages()   # close orphaned rows from any previous crash/restart
    net_mon_thread.start()

    quota_thread = threading.Thread(target=_quota_updater_thread, name="QuotaUpdater", daemon=True)
    quota_thread.start()

    # --- Start Server Threads ---
    http_thread = threading.Thread(target=run_server, args=(HTTP_PORT, False), name="HTTP-Thread", daemon=True)
    https_thread = threading.Thread(target=run_server, args=(HTTPS_PORT, True), name="HTTPS-Thread", daemon=True)
    internal_thread = threading.Thread(target=run_internal_server, name="CDN-Internal-HTTP", daemon=True)

    http_thread.start()
    https_thread.start()
    internal_thread.start()

    try:
        # Keep the main thread alive to handle shutdown
        while http_thread.is_alive() and https_thread.is_alive() and internal_thread.is_alive():
            http_thread.join(timeout=1)
            https_thread.join(timeout=1)
            internal_thread.join(timeout=1)
    except KeyboardInterrupt:
        logging.info("Main thread received KeyboardInterrupt. Shutting down.")
    finally:
        logging.info("Shutdown complete.")
