"""Deleting an account, getting it back, and exporting its data.

delete_account() locks the account: users.deleted_at is set, every session and
link stops working, and the files leave FluxDrop/<id>/ for
FluxDrop/.deleted_accounts/<id>-<unix time>/ (CatBox files, if the owner wants
them gone, for …/catbox-<id>-<unix time>/). The database rows stay, so for
DELETED_ACCOUNT_PURGE_DAYS the account can come back whole:

  deleted by its owner — sign in, open the emailed link, accept the policies;
  deleted by an admin  — only an admin can restore it.

After that purge_deleted_accounts() (periodic worker) erases rows and files.
Policy text: Privacy Policy §7, Terms §10.
"""
import hashlib
import logging
import os
import secrets
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone

from config import CATBOX_UPLOAD_DIR, DELETED_ACCOUNT_PURGE_DAYS, PUBLIC_BASE_URL, SERVE_ROOT
from core.auth import send_action_email
from core.db import _db_connect
from core.mailer import send_plain
from core.snippets import tr
from core.upload import _cancel_upload_session

FILES_ROOT = os.path.join(SERVE_ROOT, 'FluxDrop')
DELETED_ROOT = os.path.join(FILES_ROOT, '.deleted_accounts')
CATBOX_ROOT = os.path.join(SERVE_ROOT, CATBOX_UPLOAD_DIR)
LINK_TTL_MINUTES = 60

# Delete, restore and purge move the same folders; one at a time.
_lock = threading.RLock()


class AccountError(Exception):
    """str(e) is a code: not_found, already_deleted, last_admin."""


# --- state --------------------------------------------------------------------

def deletion_state(user_id: int) -> dict | None:
    """None for a normal account, else {'by': 'self'|'admin', 'until': unix time}."""
    with _db_connect() as conn:
        row = conn.execute('SELECT deleted_at, deleted_by FROM users WHERE id = ?', (user_id,)).fetchone()
    if not row or row[0] is None:
        return None
    return {'by': row[1] or 'admin', 'until': row[0] + DELETED_ACCOUNT_PURGE_DAYS * 86400}


def _date(ts: float) -> str:
    return time.strftime('%Y-%m-%d', time.gmtime(ts))


def _user_dir(uid: int) -> str:
    return os.path.join(FILES_ROOT, str(uid))


def _parked_dir(uid: int, deleted_at: float) -> str:
    return os.path.join(DELETED_ROOT, f'{uid}-{int(deleted_at)}')


def _parked_catbox(uid: int, deleted_at: float) -> str:
    return os.path.join(DELETED_ROOT, f'catbox-{uid}-{int(deleted_at)}')


def _catbox_names(uid: int) -> list:
    with _db_connect() as conn:
        names = [r[0] for r in conn.execute('SELECT name FROM catbox_uploads WHERE user_id = ?', (uid,))]
    return [n for n in names if n and n == os.path.basename(n) and n not in ('.', '..')]


def _park_files(uid: int, deleted_at: float, catbox: bool) -> bool:
    """Move the files out of reach. Safe to repeat. True if there were any."""
    os.makedirs(DELETED_ROOT, mode=0o700, exist_ok=True)
    src, dst = _user_dir(uid), _parked_dir(uid, deleted_at)
    if os.path.isdir(src):
        # Same filesystem → instant, no copy. If a request that was already
        # running made the folder again, that leftover goes aside separately.
        os.rename(src, dst if not os.path.exists(dst) else
                  os.path.join(DELETED_ROOT, f'stray-{uid}-{int(time.time())}'))
    if catbox:
        box = _parked_catbox(uid, deleted_at)
        for name in _catbox_names(uid):
            path = os.path.join(CATBOX_ROOT, name)
            if os.path.isfile(path):
                os.makedirs(box, mode=0o700, exist_ok=True)
                shutil.move(path, os.path.join(box, name))
    return os.path.isdir(dst)


# --- delete / restore / purge -------------------------------------------------

def delete_account(user_id: int, by: str = 'admin', catbox: bool = False) -> dict:
    """Lock the account now and park its files; purged after the grace period."""
    uid, now = int(user_id), int(time.time())
    with _lock:
        with _db_connect() as conn:
            row = conn.execute('SELECT deleted_at, is_admin, username, email, lang FROM users WHERE id = ?',
                               (uid,)).fetchone()
            if not row:
                raise AccountError('not_found')
            if row[0] is not None:
                raise AccountError('already_deleted')
            if row[1] and not conn.execute('SELECT 1 FROM users WHERE is_admin = 1 AND deleted_at IS NULL '
                                           'AND id != ?', (uid,)).fetchone():
                raise AccountError('last_admin')
            conn.execute('UPDATE users SET deleted_at = ?, deleted_by = ?, deleted_catbox = ? WHERE id = ?',
                         (now, by, int(catbox), uid))
            for table in ('sessions', 'download_tokens', 'password_resets', 'email_changes', 'account_links'):
                conn.execute(f'DELETE FROM {table} WHERE user_id = ?', (uid,))
            # Beacon devices sign in with their own tokens, and would expire
            # within the same 30 days anyway.
            conn.execute('DELETE FROM beacon_read_tokens WHERE device_id IN '
                         '(SELECT id FROM beacon_devices WHERE user_id = ?)', (uid,))
            conn.execute('DELETE FROM beacon_devices WHERE user_id = ?', (uid,))
            uploads = [r[0] for r in conn.execute(
                "SELECT upload_token FROM upload_sessions WHERE completed = 0 AND "
                "((owner_type IN ('user', 'catbox') AND owner_ref = ?) OR (owner_type = 'share' AND owner_ref IN "
                "(SELECT token FROM shared_links WHERE owner_id = ?)))", (str(uid), uid))]
            conn.commit()
        # Unfinished uploads would write into the old folder again
        for token in uploads:
            _cancel_upload_session(token)
        had_files = _park_files(uid, now, catbox)
    until = now + DELETED_ACCOUNT_PURGE_DAYS * 86400
    logging.info('Account %s deleted (by %s); purged after %s', uid, by, _date(until))
    if by == 'self':
        _notify(row[3], row[4], 'email_deleted', username=row[2], date=_date(until))
    return {'files_pending_purge': had_files, 'purge_days': DELETED_ACCOUNT_PURGE_DAYS, 'until': until}


def restore_account(user_id: int, accepted: dict | None = None) -> None:
    """Put a deleted account back. accepted: {'tos': version, 'pp': version}."""
    uid = int(user_id)
    with _lock:
        with _db_connect() as conn:
            row = conn.execute('SELECT deleted_at FROM users WHERE id = ?', (uid,)).fetchone()
        if not row or row[0] is None:
            raise AccountError('not_found')
        # Files first: if a move fails, the account simply stays deleted.
        _park_files(uid, row[0], False)         # clears FluxDrop/<id>/ if anything is there
        parked, box = _parked_dir(uid, row[0]), _parked_catbox(uid, row[0])
        if os.path.isdir(parked):
            os.rename(parked, _user_dir(uid))
        if os.path.isdir(box):
            os.makedirs(CATBOX_ROOT, exist_ok=True)
            for name in os.listdir(box):
                shutil.move(os.path.join(box, name), os.path.join(CATBOX_ROOT, name))
            os.rmdir(box)
        with _db_connect() as conn:
            conn.execute('UPDATE users SET deleted_at = NULL, deleted_by = NULL, deleted_catbox = 0 WHERE id = ?',
                         (uid,))
            conn.execute('DELETE FROM account_links WHERE user_id = ?', (uid,))
            for kind, version in (accepted or {}).items():
                conn.execute('INSERT OR REPLACE INTO policy_acceptances (user_id, policy_type, version, accepted_at) '
                             'VALUES (?,?,?,?)', (uid, kind, version, time.time()))
            conn.commit()
    logging.info('Account %s restored', uid)


def _erase_rows(uid: int) -> None:
    """Tables declared with ON DELETE CASCADE go with the users row. The older
    ones reference users(id) without a cascade and must be cleared first."""
    with _db_connect() as conn:
        conn.execute('DELETE FROM share_access_log WHERE token IN '
                     '(SELECT token FROM shared_links WHERE owner_id = ?)', (uid,))
        conn.execute('DELETE FROM shared_links WHERE owner_id = ?', (uid,))
        # Their visits to other people's links: drop the username link, keep the count.
        conn.execute('UPDATE share_access_log SET user_id = NULL WHERE user_id = ?', (uid,))
        conn.execute('DELETE FROM sessions WHERE user_id = ?', (uid,))
        conn.execute('DELETE FROM download_tokens WHERE user_id = ?', (uid,))
        conn.execute('DELETE FROM protected_files WHERE created_by = ?', (uid,))
        conn.execute('UPDATE cdn_uploads SET uploaded_by = NULL WHERE uploaded_by = ?', (uid,))
        conn.execute("DELETE FROM upload_sessions WHERE owner_type IN ('user', 'catbox') AND owner_ref = ?",
                     (str(uid),))
        # CatBox: parked files are gone. The ones the owner left online keep
        # their row (without it they would count as anonymous and expire).
        conn.execute('DELETE FROM catbox_uploads WHERE user_id = ? AND '
                     '(SELECT deleted_catbox FROM users WHERE id = ?) = 1', (uid, uid))
        # Reports stay (they document takedowns) but lose the personal link.
        conn.execute('UPDATE content_reports SET reporter_user_id = NULL WHERE reporter_user_id = ?', (uid,))
        conn.execute('DELETE FROM users WHERE id = ?', (uid,))
        conn.commit()


def purge_deleted_accounts() -> int:
    """Erase accounts whose grace period is over. Returns how many."""
    cutoff, purged = time.time() - DELETED_ACCOUNT_PURGE_DAYS * 86400, 0
    with _lock:
        with _db_connect() as conn:
            conn.execute('DELETE FROM account_links WHERE expires_at <= CURRENT_TIMESTAMP')
            conn.commit()
            gone = conn.execute('SELECT id, deleted_at, deleted_catbox FROM users '
                                'WHERE deleted_at IS NOT NULL').fetchall()
        for uid, deleted_at, catbox in gone:
            try:
                _park_files(uid, deleted_at, bool(catbox))     # in case the first move failed
                if deleted_at < cutoff:
                    for path in (_parked_dir(uid, deleted_at), _parked_catbox(uid, deleted_at)):
                        if os.path.isdir(path):
                            shutil.rmtree(path)
                    _erase_rows(uid)
                    purged += 1
                    logging.info('Purged deleted account %s', uid)
            except Exception:
                logging.exception('Purging deleted account %s failed; will retry', uid)
        # Folders of accounts deleted before the rows were kept (≤ V0.22.0.62)
        known = {f'{uid}-{int(at)}' for uid, at, _c in gone}
        for entry in os.scandir(DELETED_ROOT) if os.path.isdir(DELETED_ROOT) else ():
            try:
                deleted_at = int(entry.name.rsplit('-', 1)[1])
            except (IndexError, ValueError):
                continue                        # not ours — leave anything unexpected alone
            if (entry.name.removeprefix('catbox-') not in known and deleted_at < cutoff
                    and entry.is_dir(follow_symlinks=False)):
                shutil.rmtree(entry.path, ignore_errors=True)
                logging.info('Purged files of deleted account folder %s', entry.name)
    return purged


# --- emailed links ------------------------------------------------------------
# kind: 'delete'  confirm a deletion (accounts without a password)
#       'recover' confirm a recovery
#       'ticket'  not emailed: proves the sign-in when asking for 'recover'

def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _new_link(user_id: int, kind: str, catbox: bool = False) -> str:
    raw = secrets.token_urlsafe(32)
    # UTC in SQLite's own format, so it compares with CURRENT_TIMESTAMP (B14)
    expires = (datetime.now(timezone.utc) + timedelta(minutes=LINK_TTL_MINUTES)).strftime('%Y-%m-%d %H:%M:%S')
    with _db_connect() as conn:
        conn.execute('DELETE FROM account_links WHERE user_id = ? AND kind = ?', (user_id, kind))  # latest counts
        conn.execute('INSERT INTO account_links (token_hash, user_id, kind, catbox, expires_at) VALUES (?,?,?,?,?)',
                     (_hash(raw), user_id, kind, int(catbox), expires))
        conn.commit()
    return raw


def read_link(token, kind: str) -> dict | None:
    """{'user_id', 'username', 'catbox'} for a valid link, else None."""
    if not isinstance(token, str) or not 0 < len(token) <= 200:
        return None
    with _db_connect() as conn:
        row = conn.execute(
            'SELECT u.id, u.username, l.catbox FROM account_links l JOIN users u ON u.id = l.user_id '
            'WHERE l.token_hash = ? AND l.kind = ? AND l.expires_at > CURRENT_TIMESTAMP',
            (_hash(token), kind)).fetchone()
    return {'user_id': row[0], 'username': row[1], 'catbox': bool(row[2])} if row else None


def recovery_ticket(user_id: int) -> str:
    return _new_link(user_id, 'ticket')


def account_email(user_id: int) -> str:
    with _db_connect() as conn:
        return conn.execute('SELECT email FROM users WHERE id = ?', (user_id,)).fetchone()[0]


def send_link(user_id: int, kind: str, catbox: bool = False) -> bool:
    """Email a 'delete' or 'recover' link to the account's own address."""
    with _db_connect() as conn:
        username, address, lang = conn.execute(
            'SELECT username, email, lang FROM users WHERE id = ?', (user_id,)).fetchone()
    raw = _new_link(user_id, kind, catbox)
    return send_action_email(kind, address, username, f'{PUBLIC_BASE_URL}/auth/{kind}#{raw}', lang or 'en')


def _notify(address: str, lang, key: str, **kw) -> None:
    lang = lang or 'en'
    threading.Thread(target=send_plain, daemon=True, args=(
        address, tr(lang, key + '_subject'), tr(lang, key + '_body', **kw))).start()


# --- export -------------------------------------------------------------------

def export_data(user_id: int) -> dict:
    """Everything stored about the account except the files themselves.
    No secrets, and no names of other people (visitors are only counted)."""
    uid = int(user_id)

    def rows(sql, *args):
        cur = conn.execute(sql, args or (uid,))
        names = [c[0] for c in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    def iso(items, *keys):                      # unix times → readable UTC
        for item in items:
            for k in keys:
                if item.get(k):
                    item[k] = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(item[k]))
        return items

    with _db_connect() as conn:
        profile = rows('SELECT id, username, nickname, email, lang AS language, created_at, is_admin, can_publish, '
                       'quota_bytes, quota_override, google_sub AS google_account_id, '
                       "password_hash != '' AS has_password, avatar_data IS NOT NULL AS has_profile_picture "
                       'FROM users WHERE id = ?')[0]
        shares = rows('SELECT token, path, is_dir, require_account, track_stats, allow_anon_upload, '
                      'allow_auth_upload, allow_preview, allow_cdn_embed, created_at, expires_at, access_count, '
                      'disabled_at, disabled_reason FROM shared_links WHERE owner_id = ? ORDER BY created_at')
        for s in shares:
            s['url'] = f"{PUBLIC_BASE_URL}/share/{s.pop('token')}"
        return {
            'about': 'Your FluxDrop data. All times are UTC. Your files are a separate ZIP download.',
            'exported_at': time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime()),
            'profile': profile,
            'policies_accepted': iso(rows('SELECT policy_type, version, accepted_at FROM policy_acceptances '
                                          'WHERE user_id = ? ORDER BY accepted_at'), 'accepted_at'),
            'share_links': shares,
            'share_link_visits': rows('SELECT s.path, l.action, l.accessed_at FROM share_access_log l '
                                      'JOIN shared_links s ON s.token = l.token WHERE s.owner_id = ? '
                                      'ORDER BY l.accessed_at'),
            'links_you_opened_signed_in': rows('SELECT action, accessed_at FROM share_access_log '
                                               'WHERE user_id = ? ORDER BY accessed_at'),
            'upload_notifications': iso(rows('SELECT type, target, enabled, created_at FROM upload_notifications '
                                             'WHERE user_id = ?'), 'created_at'),
            'beacon_devices': iso(rows('SELECT label, ip, user_agent, last_seen, created_at FROM beacon_devices '
                                       'WHERE user_id = ?'), 'last_seen', 'created_at'),
            'sessions': rows('SELECT expires_at FROM sessions WHERE user_id = ?'),
            'unfinished_uploads': rows("SELECT filename, total_size, created_at, last_activity FROM upload_sessions "
                                       "WHERE completed = 0 AND owner_type IN ('user', 'catbox') AND owner_ref = ?",
                                       str(uid)),
            'trash': iso(rows('SELECT original_path, size_bytes, is_dir, deleted_at, retention_days FROM trash_items '
                              'WHERE user_id = ?'), 'deleted_at'),
            'catbox_uploads': rows('SELECT name, original_name, size_bytes, created_at FROM catbox_uploads '
                                   'WHERE user_id = ?'),
            'content_reports_you_sent': rows('SELECT created_at, target_url, reason, message, reporter_email, status, '
                                             'closed_at FROM content_reports WHERE reporter_user_id = ?'),
        }
