import bcrypt, secrets, hashlib, time, logging, os, re
import base64 as _base64
import html as _html
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from core.db import _db_connect
from core.rate_limit import _rate_limit
from config import SMTP_REPLY_TO, CONTACT_EMAIL
from core.snippets import _render_snippet, tr as _tr
from core.mailer import send_message, smtp_configured
from config import PUBLIC_DOMAIN, HTTPS_PORT, SERVE_DIRECTORY, PUBLIC_BASE_URL
from email.mime.image import MIMEImage
from datetime import datetime, timedelta, timezone

# ── P1: Session token hashing ────────────────────────────────────────────
def _hash_session_token(raw: str) -> str:
    """SHA-256 hash a raw session token for safe DB storage.
    The raw token is returned to the client; only the hash is persisted."""
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()

# ── P6: bcrypt safe wrapper ───────────────────────────────────────────────
def _prepare_password(password: str) -> bytes:
    """SHA-256 + base64-encode so bcrypt always receives exactly 44 bytes.
    bcrypt truncates at 72 bytes; pre-hashing avoids silent collision for
    passwords whose first 72 bytes are identical."""
    digest = hashlib.sha256(password.encode('utf-8')).digest()
    return _base64.b64encode(digest)   # always 44 bytes, well under the 72-byte limit

def _sha256_hash(password: str, salt: str) -> tuple[str, str]:
    """Legacy SHA-256 hash — used only during the bcrypt migration path."""
    salted = (salt + password).encode('utf-8')
    return hashlib.sha256(salted).hexdigest(), salt

def hash_password(password: str, salt=None) -> tuple[str, str]:
    """Hash a password with bcrypt.

    The ``salt`` parameter is accepted for call-site compatibility with the
    old SHA-256 path but is ignored — bcrypt embeds its own random salt.
    Returns ``(hashed, '')`` so callers that unpack two values still work;
    the empty string signals "no external salt".
    """
    hashed = bcrypt.hashpw(_prepare_password(password), bcrypt.gensalt(rounds=12))   # ← P6
    return hashed.decode('utf-8'), ''

def check_password(user_id: int, password: str) -> bool:
    """Is this the account's password? Old hash formats are upgraded on success."""
    with _db_connect() as conn:
        row = conn.execute('SELECT password_hash, salt FROM users WHERE id = ?', (user_id,)).fetchone()
    if not row or not row[0]:
        return False                      # signed up with Google, no password set
    stored, salt = row
    if stored.startswith('$2b$'):
        if bcrypt.checkpw(_prepare_password(password), stored.encode('utf-8')):
            return True
        # Pre-P6 hashes: bcrypt over the raw password (max 72 bytes)
        raw = password.encode('utf-8')
        if len(raw) > 72 or not bcrypt.checkpw(raw, stored.encode('utf-8')):
            return False
    elif not secrets.compare_digest(_sha256_hash(password, salt)[0], stored):
        return False
    new_hash, new_salt = hash_password(password)
    with _db_connect() as conn:
        conn.execute('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?', (new_hash, new_salt, user_id))
        conn.commit()
    logging.info(f"Upgraded password hash for user_id={user_id}")
    return True


def issue_session(user_id: int) -> dict:
    """Create a 7-day session; returns the JSON body the app expects from a login."""
    raw = secrets.token_urlsafe(32)
    # B14: UTC in SQLite's own TEXT format
    expires_at = (datetime.now(timezone.utc) + timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
    with _db_connect() as conn:
        username, is_admin = conn.execute(
            'SELECT username, is_admin FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.execute('INSERT INTO sessions (user_id, session_token, expires_at) VALUES (?, ?, ?)',
                     (user_id, _hash_session_token(raw), expires_at))   # P1: only the hash
        conn.execute('DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP')
        conn.commit()
    return {'message': 'Login successful.', 'token': raw, 'username': username,
            'is_admin': bool(is_admin), 'id': user_id}


def send_verification_email(email, token, username, lang='en'):
    """Send the sign-up confirmation link; False when it could not be sent."""
    return send_action_email('verify', email, username,
                             f"{PUBLIC_BASE_URL}/auth/verify?token={token}", lang)


# kind -> locale keys: subject, intro, after, button, expiry note, "why you got this"
_ACTION_KEYS = {
    'verify':      ('email_verify_subject', 'email_thanks', 'email_after',
                    'email_verify_btn', 'email_expires', 'email_why'),
    'reset':       ('email_reset_subject', 'email_reset_intro', 'email_reset_after',
                    'email_reset_btn', 'email_reset_expires', 'email_reset_why'),
    'delete':      ('email_delete_subject', 'email_delete_intro', 'email_delete_after',
                    'email_delete_btn', 'email_delete_expires', 'email_delete_why'),
    'recover':     ('email_recover_subject', 'email_recover_intro', 'email_recover_after',
                    'email_recover_btn', 'email_recover_expires', 'email_recover_why'),
    'emailchange': ('email_change_subject', 'email_change_intro', 'email_change_after',
                    'email_change_btn', 'email_change_expires', 'email_change_why'),
}


def send_action_email(kind, email, username, link, lang='en') -> bool:
    """Send an email with one button (see _ACTION_KEYS).

    Without SMTP settings (development) the link is logged and this returns
    True. With them, a failed send returns False and the link is NOT logged:
    a reset link in the log would be as good as the password.
    """
    k_subject, k_intro, k_after, k_btn, k_expires, k_why = _ACTION_KEYS[kind]
    if not smtp_configured():
        logging.error("SMTP configuration incomplete; simulating email.")
        logging.info(f"EMAIL SIMULATION ({kind}): link for {email}: {link}")
        return True

    subject = _tr(lang, k_subject)

    # Gmail blocks SVG entirely; only raster formats work. icon.svg is an
    # Inkscape wrapper around a single embedded data:image/png;base64 raster,
    # so extract that PNG directly rather than rendering the SVG (ImageMagick
    # fails to resolve the embedded data URI as a file path).
    icon_path = os.path.join(SERVE_DIRECTORY, 'fluxdrop_pp', 'icon.svg')
    icon_cid = 'fluxdrop_icon'
    icon_data = None  # will hold PNG bytes if extraction succeeds
    try:
        with open(icon_path, 'r', encoding='utf-8', errors='ignore') as _f:
            _svg = _f.read()
        _m = re.search(r'data:image/png;base64,\s*([A-Za-z0-9+/=\s]+)', _svg)
        if _m:
            icon_data = _base64.b64decode(re.sub(r'\s+', '', _m.group(1)))
    except Exception as _e:
        logging.warning(f"Could not load email icon from icon.svg: {_e}")

    # Shrink the full-size raster so the email stays lightweight (optional).
    if icon_data:
        try:
            from PIL import Image as _PILImage
            from io import BytesIO as _BytesIO
            _im = _PILImage.open(_BytesIO(icon_data))
            _im.thumbnail((128, 128))
            _buf = _BytesIO()
            _im.save(_buf, format='PNG')
            icon_data = _buf.getvalue()
        except Exception:
            pass  # attach full-size; the client scales it via width/height

    if icon_data:
        # Inline next to title, same height — mirrors the site header
        icon_img = f'<img src="cid:{icon_cid}" alt="" width="32" height="32" style="vertical-align:middle;margin-right:6px;display:inline-block">'
    else:
        icon_img = ''

    # Where replies and questions should go: the Reply-To address if set,
    # else the public contact address. Also keeps the text-to-image ratio
    # healthy — a near-empty body next to the inline logo trips spam filters
    # (SpamAssassin HTML_IMAGE_ONLY_*).
    support_addr = SMTP_REPLY_TO or CONTACT_EMAIL
    support_html = (
        '<p style="color:#94a3b8;font-size:12px;margin:0 0 8px">'
        + _html.escape(_tr(lang, 'email_support')).replace(
            '{addr}', f'<a href="mailto:{support_addr}" style="color:#64748b">{support_addr}</a>')
        + '</p>'
        if support_addr else '')
    html_body = _render_snippet('email_action.html', lang=lang,
        icon_img=icon_img,
        username=_html.escape(username),
        link=_html.escape(link),
        intro=_html.escape(_tr(lang, k_intro)),
        after=_html.escape(_tr(lang, k_after)),
        button=_html.escape(_tr(lang, k_btn)),
        expires=_html.escape(_tr(lang, k_expires)),
        why=_html.escape(_tr(lang, k_why, email=email)),
        support_html=support_html,
    )

    # Build a multipart/related message so the icon CID attachment is recognised
    msg = MIMEMultipart('related')
    msg['Subject'] = subject
    msg['To'] = email

    # Wrap HTML in multipart/alternative (text fallback + HTML)
    alt = MIMEMultipart('alternative')
    alt.attach(MIMEText(
        f"{_tr(lang, 'email_hello')} {username},\n\n"
        f"{_tr(lang, k_intro)}\n"
        f"{link}\n\n"
        f"{_tr(lang, k_after)}\n\n"
        f"{_tr(lang, k_expires)}\n\n"
        f"{_tr(lang, k_why, email=email)}\n"
        + (_tr(lang, 'email_support', addr=support_addr) + "\n" if support_addr else "")
        + f"\nFluxDrop - {_tr(lang, 'email_tagline')}",
        'plain'
    ))
    alt.attach(MIMEText(html_body, 'html'))
    msg.attach(alt)

    # Attach the icon inline — Content-Disposition must be inline (not attachment)
    # and X-Attachment-Id must match the CID so Gmail does not show it as a file.
    if icon_data:
        img_part = MIMEImage(icon_data, _subtype='png')
        img_part.add_header('Content-ID', f'<{icon_cid}>')
        img_part.add_header('Content-Disposition', 'inline', filename='icon.png')
        img_part.add_header('X-Attachment-Id', icon_cid)
        msg.attach(img_part)

    if send_message(msg, [email]):
        logging.info(f"Email '{kind}' sent to {email}")
        return True
    logging.error(f"Failed to send email '{kind}' to {email}")
    return False


# ==============================================================================
# --- DOWNLOAD TOKEN HELPERS ---
# Download tokens are short-lived (default 60 s), file-scoped, and single-use.
# A valid session token alone is NOT sufficient to download a file via HTTP GET;
# the client must call POST /api/v1/download_token with a valid session and the
# target file path to mint a fresh download token, then pass it as ?dl_token=
# within the TTL window.  This ensures session tokens never appear in server
# logs or browser history.
# ==============================================================================
# Tokens are valid for 1 hour so interrupted downloads can resume within that window.
DOWNLOAD_TOKEN_TTL_SECONDS = int(os.getenv("DOWNLOAD_TOKEN_TTL", "3600"))


def _mint_download_token(relative_path: str, user_id: int) -> str:
    """Create and store a resumable download token for *relative_path*.

    The token is valid for DOWNLOAD_TOKEN_TTL_SECONDS (default 1 h).  The same
    token may be reused with HTTP Range requests to resume an interrupted
    download — there is no single-use restriction.  Tokens expire after the TTL
    and are purged by the background worker.
    Returns the raw (unhashed) token string the client should use.
    """
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    # B14: UTC + SQLite's own TEXT format ('YYYY-MM-DD HH:MM:SS', no 'T', no
    # microseconds) — must match CURRENT_TIMESTAMP exactly for the plain TEXT
    # comparison in _validate_download_token to compare real instants.
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=DOWNLOAD_TOKEN_TTL_SECONDS)).strftime('%Y-%m-%d %H:%M:%S')
    with _db_connect() as conn:
        conn.execute(
            "INSERT INTO download_tokens (token_hash, relative_path, user_id, expires_at, bytes_confirmed) VALUES (?, ?, ?, ?, 0)",
            (token_hash, relative_path, user_id, expires_at)
        )
        conn.commit()
    return raw


def _validate_download_token(relative_path: str, raw_token: str) -> dict | None:
    """Validate a download token without consuming it.

    Returns a dict with token metadata (including bytes_confirmed) if valid,
    or None if the token is invalid, expired, or does not match the path.
    This allows the same token to be reused for Range-based resume requests.
    """
    if not raw_token:
        return None
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    with _db_connect() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """SELECT id, bytes_confirmed, user_id FROM download_tokens
               WHERE token_hash = ? AND relative_path = ? AND expires_at > CURRENT_TIMESTAMP""",
            (token_hash, relative_path)
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {"id": row[0], "bytes_confirmed": row[1], "user_id": row[2]}


def _update_token_progress(token_id: int, bytes_confirmed: int):
    """Update the bytes_confirmed counter for a download token.

    Called after each successful chunk so that if the connection drops the
    client (and server) both know the safe resume offset.
    """
    try:
        with _db_connect() as conn:
            conn.execute(
                "UPDATE download_tokens SET bytes_confirmed = ? WHERE id = ?",
                (bytes_confirmed, token_id)
            )
            conn.commit()
    except Exception:
        logging.exception("Failed to update download token progress")


def _purge_expired_download_tokens():
    """Remove expired download tokens. Call periodically to keep the table small.

    Returns True on success, False on failure (so the caller can back off).
    """
    try:
        with _db_connect() as conn:
            conn.execute(
                "DELETE FROM download_tokens WHERE expires_at <= CURRENT_TIMESTAMP"
            )
            conn.commit()
        return True
    except Exception:
        logging.exception("Failed to purge expired download tokens")
        return False
