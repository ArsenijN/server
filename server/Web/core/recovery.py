"""Password reset and email change — both prove control of an inbox.

Only the SHA-256 of a token is stored. The raw token travels in the link's
#fragment, which browsers never send, so it can't end up in the access logs.
Opening a link changes nothing (mail scanners open them); the page's button
does, with a POST.
"""
import hashlib
import logging
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

from config import PUBLIC_BASE_URL
from core.auth import hash_password, send_action_email
from core.db import _db_connect
from core.mailer import send_plain
from core.snippets import tr

RESET_TTL_MINUTES = 60
MIN_PASSWORD = 8
MAX_PASSWORD = 1024

# Mails one address can be sent per hour by unauthenticated requests, so the
# forms can't be used to flood somebody's inbox. In memory, like rate_limit.py.
_MAIL_PER_HOUR = 5
_mail_lock = threading.Lock()
_mail_sent: dict[str, list[float]] = {}


def mail_allowed(address: str) -> bool:
    key, now = address.strip().lower(), time.monotonic()
    with _mail_lock:
        for k in [k for k, ts in _mail_sent.items() if now - ts[-1] > 3600]:
            del _mail_sent[k]
        recent = [t for t in _mail_sent.get(key, []) if now - t < 3600]
        if len(recent) >= _MAIL_PER_HOUR:
            return False
        _mail_sent[key] = recent + [now]
        return True


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _expiry() -> str:
    # UTC in SQLite's own format, so it compares with CURRENT_TIMESTAMP (B14)
    return (datetime.now(timezone.utc) + timedelta(minutes=RESET_TTL_MINUTES)).strftime('%Y-%m-%d %H:%M:%S')


def _valid(token) -> bool:
    return isinstance(token, str) and 0 < len(token) <= 200


def find_user_by_email(conn, email: str):
    """(id, username, email, lang) or None. Ignores case; if old accounts
    differ only by case, the exact spelling decides."""
    rows = conn.execute('SELECT id, username, email, lang FROM users WHERE LOWER(email) = LOWER(?)',
                        (email,)).fetchall()
    exact = [r for r in rows if r[2] == email]
    return exact[0] if exact else (rows[0] if len(rows) == 1 else None)


def request_reset(email: str) -> None:
    """Email a reset link if the address has an account. The caller answers
    the same either way and runs this in a thread, so neither the answer nor
    its timing tells whether an account exists."""
    try:
        with _db_connect() as conn:
            user = find_user_by_email(conn, email)
            if not user or not mail_allowed(email):
                return
            # An owner may reset the password to recover a deleted account;
            # an account deleted by an admin stays closed
            if conn.execute("SELECT 1 FROM users WHERE id = ? AND deleted_by = 'admin'", (user[0],)).fetchone():
                return
            uid, username, address, lang = user
            raw = secrets.token_urlsafe(32)
            conn.execute('INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES (?,?,?)',
                         (_hash(raw), uid, _expiry()))
            conn.commit()
        send_action_email('reset', address, username, f'{PUBLIC_BASE_URL}/auth/reset#{raw}', lang or 'en')
    except Exception:
        logging.exception('Password reset request failed')


def reset_username(token) -> str | None:
    """Username a valid reset token belongs to, else None."""
    if not _valid(token):
        return None
    with _db_connect() as conn:
        row = conn.execute(
            'SELECT u.username FROM password_resets r JOIN users u ON u.id = r.user_id '
            'WHERE r.token_hash = ? AND r.expires_at > CURRENT_TIMESTAMP', (_hash(token),)).fetchone()
    return row[0] if row else None


def reset_password(token, new_password: str) -> bool:
    """Set the password and sign out every device. False: bad or used link."""
    if not reset_username(token):
        return False
    new_hash, salt = hash_password(new_password)   # slow; before taking the write lock
    with _db_connect() as conn:
        # Deleting the row is what claims the token: two requests can't both win.
        row = conn.execute('DELETE FROM password_resets WHERE token_hash = ? '
                           'AND expires_at > CURRENT_TIMESTAMP RETURNING user_id', (_hash(token),)).fetchone()
        if not row:
            return False
        uid = row[0]
        conn.execute('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?', (new_hash, salt, uid))
        for table in ('sessions', 'password_resets', 'email_changes', 'download_tokens'):
            conn.execute(f'DELETE FROM {table} WHERE user_id = ?', (uid,))
        username, address, lang = conn.execute(
            'SELECT username, email, lang FROM users WHERE id = ?', (uid,)).fetchone()
        conn.commit()
    logging.info('Password reset by email link for user_id=%s', uid)
    _notify(address, lang, 'email_pwchanged', username=username)
    return True


def request_email_change(user_id: int, new_email: str) -> bool:
    """Send a confirmation link to the NEW address; nothing changes until it's
    used. False when the mail could not be sent."""
    raw = secrets.token_urlsafe(32)
    with _db_connect() as conn:
        username, lang = conn.execute('SELECT username, lang FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.execute('DELETE FROM email_changes WHERE user_id = ?', (user_id,))   # only the latest counts
        conn.execute('INSERT INTO email_changes (token_hash, user_id, new_email, expires_at) VALUES (?,?,?,?)',
                     (_hash(raw), user_id, new_email, _expiry()))
        conn.commit()
    return send_action_email('emailchange', new_email, username,
                             f'{PUBLIC_BASE_URL}/auth/email#{raw}', lang or 'en')


def pending_email(token) -> str | None:
    if not _valid(token):
        return None
    with _db_connect() as conn:
        row = conn.execute('SELECT new_email FROM email_changes WHERE token_hash = ? '
                           'AND expires_at > CURRENT_TIMESTAMP', (_hash(token),)).fetchone()
    return row[0] if row else None


def confirm_email_change(token) -> str:
    """'ok', 'invalid', or 'taken' (someone registered the address meanwhile)."""
    if not _valid(token):
        return 'invalid'
    with _db_connect() as conn:
        row = conn.execute('DELETE FROM email_changes WHERE token_hash = ? '
                           'AND expires_at > CURRENT_TIMESTAMP RETURNING user_id, new_email',
                           (_hash(token),)).fetchone()
        if not row:
            return 'invalid'
        uid, new_email = row
        username, old_email, lang = conn.execute(
            'SELECT username, email, lang FROM users WHERE id = ?', (uid,)).fetchone()
        taken = conn.execute('SELECT 1 FROM users WHERE LOWER(email) = LOWER(?) AND id != ?',
                             (new_email, uid)).fetchone()
        if not taken:
            try:
                conn.execute('UPDATE users SET email = ? WHERE id = ?', (new_email, uid))
                # Reset links already sent to the old address stop working
                conn.execute('DELETE FROM password_resets WHERE user_id = ?', (uid,))
            except sqlite3.IntegrityError:
                taken = True
        conn.commit()
    if taken:
        return 'taken'
    _notify(old_email, lang, 'email_addrchanged', username=username, email=new_email)
    return 'ok'


def purge_expired() -> None:
    with _db_connect() as conn:
        conn.execute('DELETE FROM password_resets WHERE expires_at <= CURRENT_TIMESTAMP')
        conn.execute('DELETE FROM email_changes WHERE expires_at <= CURRENT_TIMESTAMP')
        conn.commit()


def _notify(address: str, lang, key: str, **kw) -> None:
    lang = lang or 'en'
    threading.Thread(target=send_plain, daemon=True, args=(
        address, tr(lang, key + '_subject'), tr(lang, key + '_body', **kw))).start()
