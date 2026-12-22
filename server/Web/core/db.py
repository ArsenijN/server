import os, sqlite3, threading, logging, time
from contextlib import contextmanager
from config import DB_FILE


@contextmanager
def _db_connect():
    """Open a SQLite connection with WAL mode and a lock timeout.

    Used as a context manager — the connection is always closed on exit,
    preventing connection leaks in long-running daemon threads.

    - timeout=15: wait up to 15 s for a lock instead of failing immediately.
    - WAL journal mode: allows concurrent readers alongside a single writer,
      eliminating lock pile-ups under multi-threaded load after extended uptime.

    Raises RuntimeError if the DB directory is not accessible (e.g. the
    containing drive is unmounted), so callers get a clear error rather than
    a cryptic sqlite3.OperationalError.
    """
    db_dir = os.path.dirname(os.path.abspath(DB_FILE))
    if not os.path.isdir(db_dir):
        raise RuntimeError(
            f"DB directory is not accessible: '{db_dir}'. "
            "The drive may be unmounted or the path may not exist."
        )
    conn = sqlite3.connect(DB_FILE, timeout=15)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        # B19: SQLite ignores every declared "ON DELETE CASCADE" unless this is
        # set on the connection — it was never set, so deleting a user left
        # trash_items/upload_notifications/policy_acceptances/file_checksums/
        # checksum_jobs/copy_jobs/beacon_read_tokens all orphaned. Off by
        # default per-connection, so it has to be requested every time.
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
    finally:
        conn.close()

def init_db():
    """Initializes the SQLite database and creates tables if they don't exist."""
    logging.info(f"Using DB_FILE={DB_FILE}")
    with _db_connect() as conn:
        cursor = conn.cursor()
        # Main users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                nickname TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        # Pending verifications table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS pending_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                nickname TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                verification_token TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL
            )
        ''')
        # Emailed links (core/recovery.py); only the token's SHA-256 is stored
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TIMESTAMP NOT NULL
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS email_changes (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                new_email TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL
            )
        ''')
        # Links for deleting / recovering an account (core/accounts.py)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS account_links (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                catbox INTEGER NOT NULL DEFAULT 0,
                expires_at TIMESTAMP NOT NULL
            )
        ''')
        # Sessions table for token-based auth
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        # Table to mark files as protected and optionally store a hashed access token
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS protected_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                relative_path TEXT UNIQUE NOT NULL,
                protected INTEGER DEFAULT 0,
                token_hash TEXT,
                created_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (created_by) REFERENCES users (id)
            )
        ''')
        # Record CDN upload metadata so we can later show who uploaded each file.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cdn_uploads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT UNIQUE NOT NULL,
                uploaded_by INTEGER,
                uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (uploaded_by) REFERENCES users (id)
            )
        ''')
        # Short-lived, file-scoped, resumable download tokens.
        # These are separate from session tokens: knowing a session token does NOT
        # grant download access; the client must first call /api/v1/download_token
        # to mint a fresh download token for a specific file.
        # A token stays valid until it expires, enabling Range-based resume after
        # a network interruption.  bytes_confirmed tracks how far a previous
        # transfer reached so the server can hint the safe resume offset.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS download_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT UNIQUE NOT NULL,
                relative_path TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                bytes_confirmed INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        # Persistent public share links (like Google Drive "anyone with the link").
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS shared_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT UNIQUE NOT NULL,
                owner_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                is_dir INTEGER DEFAULT 0,
                require_account INTEGER DEFAULT 0,
                track_stats INTEGER DEFAULT 1,
                allow_anon_upload INTEGER DEFAULT 0,
                allow_auth_upload INTEGER DEFAULT 0,
                allow_preview INTEGER DEFAULT 0,
                allow_cdn_embed INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP DEFAULT NULL,
                access_count INTEGER DEFAULT 0,
                FOREIGN KEY (owner_id) REFERENCES users (id)
            )
        ''')
        # In _init_db(), add these to the users table migration block:
        _admin_cols = {
            'is_admin':    'INTEGER DEFAULT 0',
            'quota_bytes': 'INTEGER DEFAULT NULL',  # NULL = use dynamic default
            'quota_override': 'INTEGER DEFAULT 0',  # 1 = never auto-adjust this user
        }
        for _col, _def in _admin_cols.items():
            try:
                cursor.execute(f"ALTER TABLE users ADD COLUMN {_col} {_def}")
            except Exception:
                pass  # already exists
        # Per-access audit log for shared links.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS share_access_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT NOT NULL,
                user_id INTEGER,
                action TEXT DEFAULT 'view',
                accessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        # Resumable chunked upload sessions.
        # upload_token   — opaque token returned to the client at init; used to
        #                  resume from any device without a session token.
        # dest_path      — absolute path where the finished file will land.
        # tmp_path       — directory holding received chunk files (*.chunk).
        # total_size     — declared total file size in bytes (-1 = unknown).
        # chunk_size     — negotiated chunk size in bytes.
        # chunks_received— bitmask stored as JSON list of received chunk indices.
        # sha256_final   — optional whole-file SHA-256 hex the client declared.
        # owner_type     — 'user' | 'share' | 'catbox'
        # owner_ref      — user_id or share token string
        # last_activity  — updated on every chunk; used for TTL purging.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS upload_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                upload_token TEXT UNIQUE NOT NULL,
                filename TEXT NOT NULL,
                dest_path TEXT NOT NULL,
                tmp_dir TEXT NOT NULL,
                total_size INTEGER DEFAULT -1,
                chunk_size INTEGER NOT NULL,
                total_chunks INTEGER DEFAULT -1,
                chunks_received TEXT DEFAULT '[]',
                sha256_final TEXT,
                owner_type TEXT NOT NULL,
                owner_ref TEXT NOT NULL,
                anon_device_token TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed INTEGER DEFAULT 0
            )
        ''')
        # Persistent status snapshots for the uptime history graph.
        # One row per 5-minute sample; keeps ~90 days = ~25920 rows max (tiny).
        # status: 'ok' | 'degraded' | 'down'
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS status_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sampled_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT NOT NULL,
                http_up INTEGER DEFAULT 1,
                https_up INTEGER DEFAULT 1,
                db_ok INTEGER DEFAULT 1,
                mem_pct INTEGER DEFAULT 0,
                disk_pct INTEGER DEFAULT 0,
                cause TEXT DEFAULT NULL
            )
        ''')
        # Automatic incident log — one row per status-change event.
        # cause: human-readable string describing what triggered the transition.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incident_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                resolved_at TIMESTAMP DEFAULT NULL,
                severity TEXT NOT NULL,
                cause TEXT NOT NULL,
                detail TEXT DEFAULT NULL
            )
        ''')
        # Admin message board — manually posted notices shown on /status.
        # A row with show_modal=1 is ALSO surfaced as a blocking modal to every
        # FluxDrop visitor (planned maintenance, incidents) until it expires or
        # is deleted. expires_at is UTC, compared against CURRENT_TIMESTAMP.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS message_board (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                posted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                level TEXT NOT NULL DEFAULT 'info',
                title TEXT NOT NULL,
                body TEXT DEFAULT NULL,
                show_modal INTEGER NOT NULL DEFAULT 0,
                expires_at TIMESTAMP DEFAULT NULL,
                i18n TEXT DEFAULT NULL
            )
        ''')
        # Network connectivity outage log.
        # Writes on every outage and internet connection recovery.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS net_outages (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at       REAL    NOT NULL,
                ended_at         REAL    DEFAULT NULL,
                duration_sec     REAL    DEFAULT NULL,
                probe_host       TEXT    NOT NULL DEFAULT '8.8.8.8',
                confirmed_external INTEGER DEFAULT 0
            )
        ''')
        # IP Beacon — device registration and IP tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS beacon_devices (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                primary_token TEXT    NOT NULL UNIQUE,
                label         TEXT    NOT NULL DEFAULT '',
                ip            TEXT    NOT NULL DEFAULT '',
                user_agent    TEXT    NOT NULL DEFAULT '',
                last_seen     REAL    NOT NULL DEFAULT 0,
                created_at    REAL    NOT NULL DEFAULT 0
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS beacon_read_tokens (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                read_token    TEXT    NOT NULL UNIQUE,
                device_id     INTEGER NOT NULL REFERENCES beacon_devices(id) ON DELETE CASCADE,
                created_at    REAL    NOT NULL DEFAULT 0
            )
        ''')
        # Trash bin — soft-deleted files/folders.
        # original_path : user-relative path before deletion (e.g. /docs/report.pdf)
        # trash_path    : absolute path to the moved file inside the trash dir
        # deleted_at    : unix timestamp of deletion
        # size_bytes    : pre-computed size (so quota math doesn't need a walk)
        # is_dir        : whether the entry was a directory
        # retention_days: effective retention at deletion time (30 normal / 7 reduced)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS trash_items (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                original_path   TEXT    NOT NULL,
                trash_path      TEXT    NOT NULL UNIQUE,
                deleted_at      REAL    NOT NULL DEFAULT 0,
                size_bytes      INTEGER NOT NULL DEFAULT 0,
                is_dir          INTEGER NOT NULL DEFAULT 0,
                retention_days  INTEGER NOT NULL DEFAULT 30
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS upload_notifications (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                type        TEXT    NOT NULL DEFAULT 'webhook',   -- 'webhook' | 'email'
                target      TEXT    NOT NULL,                     -- URL or email address
                secret      TEXT    DEFAULT NULL,                 -- HMAC secret for webhooks
                enabled     INTEGER NOT NULL DEFAULT 1,
                created_at  REAL    NOT NULL DEFAULT 0
            )
        ''')
        # Policy acceptance tracking
        # Stores which version of TOS and PP each user has agreed to.
        # On login/page-load the client calls GET /api/v1/policy/status to
        # learn the current required versions and which ones the user has
        # already accepted.  POST /api/v1/policy/accept records a new acceptance.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS policy_acceptances (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                policy_type TEXT    NOT NULL,   -- 'tos' | 'pp'
                version     TEXT    NOT NULL,   -- e.g. '0.0.1'
                accepted_at REAL    NOT NULL DEFAULT 0,
                UNIQUE(user_id, policy_type, version)
            )
        ''')
        # CRC32 checksums for user files.
        # Used by the ZIP-meta builder (avoids re-scanning on every archive request)
        # and by the background integrity checker.
        #
        # relative_path : path relative to the user's FluxDrop root (e.g. /docs/f.txt)
        # user_id       : owner (NULL for CDN/shared files without a named owner)
        # crc32         : unsigned 32-bit CRC32 stored as INTEGER
        # file_size     : byte size at scan time (detect truncation)
        # mtime_ns      : st_mtime_ns at scan time — checksum is stale when this changes
        # computed_at   : unix timestamp of last successful scan
        # scan_source   : 'upload' | 'on_demand' | 'background'
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_checksums (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                relative_path TEXT    NOT NULL,
                user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
                crc32         INTEGER NOT NULL,
                file_size     INTEGER NOT NULL,
                mtime_ns      INTEGER NOT NULL,
                computed_at   REAL    NOT NULL DEFAULT 0,
                scan_source   TEXT    NOT NULL DEFAULT 'background',
                sha256        TEXT    DEFAULT NULL,
                UNIQUE(relative_path, user_id)
            )
        ''')
        # On-demand checksum computation jobs.
        # Allows the frontend to trigger hash computation and poll for status.
        # status: 'pending' | 'running' | 'done' | 'error'
        # algos : comma-separated algorithm list, e.g. 'crc32,sha256'
        # Rows survive server restarts — 'running' entries are reset to 'error'
        # at startup; 'pending' entries are re-queued by the job worker.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS checksum_jobs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                relative_path TEXT    NOT NULL,
                user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
                algos         TEXT    NOT NULL DEFAULT 'crc32,sha256',
                status        TEXT    NOT NULL DEFAULT 'pending',
                created_at    REAL    NOT NULL DEFAULT 0,
                started_at    REAL    DEFAULT NULL,
                finished_at   REAL    DEFAULT NULL,
                error_msg     TEXT    DEFAULT NULL
            )
        ''')
        conn.commit()

        # Background file/folder copy jobs. Mirrors checksum_jobs' pattern:
        # the copy handler creates a row, spawns a background thread to do
        # the actual shutil.copy2/copytree, and returns the job id
        # immediately — the client polls GET /api/v1/copy/status/<id> instead
        # of holding the original POST open for the whole transfer (a big
        # copy — many GB — was blowing past the reverse proxy's socket
        # timeout even though the copy itself was still succeeding server-side).
        # status: 'pending' | 'running' | 'done' | 'error'
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS copy_jobs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
                src_path      TEXT    NOT NULL,
                dest_path     TEXT    NOT NULL,
                status        TEXT    NOT NULL DEFAULT 'pending',
                created_at    REAL    NOT NULL DEFAULT 0,
                started_at    REAL    DEFAULT NULL,
                finished_at   REAL    DEFAULT NULL,
                error_msg     TEXT    DEFAULT NULL
            )
        ''')
        # Content reports (Report button on share pages + the /report form).
        # target_url is what the reporter gave us; share_token / cdn_path are
        # resolved from it server-side when possible so the admin panel can
        # act on the report (disable the link, delete the file). owner_id is
        # snapshotted at report time so the report survives the link being
        # deleted. Rows are pruned 1 year after being closed (Privacy Policy
        # 2.12) by _token_purge_worker.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS content_reports (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                target_url       TEXT    NOT NULL,
                share_token      TEXT    DEFAULT NULL,
                cdn_path         TEXT    DEFAULT NULL,
                owner_id         INTEGER DEFAULT NULL,
                reason           TEXT    NOT NULL,
                message          TEXT    NOT NULL DEFAULT '',
                reporter_user_id INTEGER DEFAULT NULL,
                reporter_email   TEXT    DEFAULT NULL,
                status           TEXT    NOT NULL DEFAULT 'open',
                resolution_note  TEXT    DEFAULT NULL,
                closed_at        TIMESTAMP DEFAULT NULL
            )
        ''')
        # Silent corruption found by the integrity scrub: the file's content
        # no longer matches its stored SHA-256 although size and mtime are
        # unchanged. "Open" while the file still has that size + mtime
        # (replacing or editing the file closes it by itself).
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_integrity_issues (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id         INTEGER,
                relative_path   TEXT    NOT NULL,
                file_size       INTEGER NOT NULL,
                mtime_ns        INTEGER NOT NULL,
                expected_sha256 TEXT    NOT NULL,
                actual_sha256   TEXT    NOT NULL,
                detected_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(user_id, relative_path, mtime_ns, file_size)
            )
        ''')
        # Who uploaded each CatBox file (stored name in CATBOX_UPLOAD_DIR).
        # user_id NULL = anonymous upload or uploaded before this table
        # existed — only an admin can delete those.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catbox_uploads (
                name          TEXT PRIMARY KEY,
                user_id       INTEGER,
                original_name TEXT,
                size_bytes    INTEGER,
                created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()

    # ── Schema migrations (safe to run on every startup) ──────────────────
    # ALTER TABLE IF NOT EXISTS ... ADD COLUMN is not supported in older SQLite;
    # instead we check the column list and add only if missing.
    with _db_connect() as conn:
        def _add_column_if_missing(table: str, column: str, definition: str) -> None:
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info({table})').fetchall()]
            if column not in cols:
                conn.execute(f'ALTER TABLE {table} ADD COLUMN {column} {definition}')
                logging.info(f'Migration: added {table}.{column}')

        _add_column_if_missing('status_snapshots', 'cause',      'TEXT DEFAULT NULL')
        _add_column_if_missing('status_snapshots', 'net_ok',     'INTEGER DEFAULT 1')
        _add_column_if_missing('status_snapshots', 'latency_ms', 'REAL DEFAULT NULL')
        _add_column_if_missing('net_outages', 'note', 'TEXT DEFAULT NULL')
        _add_column_if_missing('message_board', 'show_modal',
                               'INTEGER NOT NULL DEFAULT 0')
        _add_column_if_missing('message_board', 'expires_at', 'TIMESTAMP DEFAULT NULL')
        # Per-language overrides for the notice modal: {"uk": {"title","body"}}
        _add_column_if_missing('message_board', 'i18n', 'TEXT DEFAULT NULL')
        _add_column_if_missing('users', 'is_admin', 'INTEGER NOT NULL DEFAULT 0')
        # Admin-granted: may open a share to anonymous uploads or CDN embedding
        # (later also the public space). Admins always may.
        _add_column_if_missing('users', 'can_publish', 'INTEGER NOT NULL DEFAULT 0')
        # Language for emails: from the browser at sign-up, then whatever the
        # user picks in the app (PATCH /api/v1/me {lang}).
        _add_column_if_missing('users', 'lang', 'TEXT DEFAULT NULL')
        _add_column_if_missing('pending_verifications', 'lang', 'TEXT DEFAULT NULL')
        # Google's permanent account id; accounts created with Google have an
        # empty password_hash until they set a password (never matches a login)
        _add_column_if_missing('users', 'google_sub', 'TEXT DEFAULT NULL')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub '
                     'ON users (google_sub) WHERE google_sub IS NOT NULL')
        # Set while a deleted account waits to be purged (core/accounts.py);
        # deleted_by: 'self' | 'admin'
        _add_column_if_missing('users', 'deleted_at', 'INTEGER DEFAULT NULL')
        _add_column_if_missing('users', 'deleted_by', 'TEXT DEFAULT NULL')
        _add_column_if_missing('users', 'deleted_catbox', 'INTEGER NOT NULL DEFAULT 0')
        _add_column_if_missing('beacon_read_tokens', 'last_used', 'REAL DEFAULT NULL')
        _add_column_if_missing('upload_sessions', 'strategy',
                               "TEXT NOT NULL DEFAULT 'buffer'")
        _add_column_if_missing('upload_sessions', 'upload_status',
                               "TEXT NOT NULL DEFAULT 'pending'")
        # Profile picture: stored as a compressed blob directly in the DB.
        # Tunable constants live in server_cdn.py (AVATAR_MAX_DIM, AVATAR_MAX_BYTES).
        _add_column_if_missing('users', 'avatar_data', 'BLOB DEFAULT NULL')
        _add_column_if_missing('users', 'avatar_mime', 'TEXT DEFAULT NULL')
        # Link disabled by the operator after a content report (kept, not
        # deleted, so visitors get an honest page and it can be restored)
        _add_column_if_missing('shared_links', 'disabled_at', 'TIMESTAMP DEFAULT NULL')
        _add_column_if_missing('shared_links', 'disabled_reason', 'TEXT DEFAULT NULL')
        _add_column_if_missing('shared_links', 'disabled_note', 'TEXT DEFAULT NULL')
        _add_column_if_missing('shared_links', 'disabled_report_id', 'INTEGER DEFAULT NULL')
        # Language the reporter used, for the optional "your report was reviewed" email
        _add_column_if_missing('content_reports', 'reporter_lang', 'TEXT DEFAULT NULL')
        _add_column_if_missing('file_checksums', 'sha256', 'TEXT DEFAULT NULL')
        # IP Beacon devices belong to the account that registered them, so
        # registration can require a login and devices go away with the account.
        _add_column_if_missing('beacon_devices', 'user_id', 'INTEGER DEFAULT NULL')
        try:
            conn.execute(
                '''CREATE INDEX IF NOT EXISTS idx_upload_sessions_dest_status
                   ON upload_sessions (dest_path, upload_status, completed)'''
            )
        except Exception:
            pass
        try:
            conn.execute(
                '''CREATE INDEX IF NOT EXISTS idx_file_checksums_path_user
                   ON file_checksums (relative_path, user_id)'''
            )
        except Exception:
            pass
        conn.commit()

    logging.info("Database initialized successfully.")

# ── CRC32 checksum helpers ────────────────────────────────────────────────────

def checksum_get(relative_path: str, user_id) -> dict | None:
    """Return the stored checksum row for (relative_path, user_id), or None.
    user_id may be an int or None (for CDN/share files without an owner)."""
    with _db_connect() as conn:
        row = conn.execute(
            '''SELECT crc32, file_size, mtime_ns, computed_at, scan_source, sha256
               FROM file_checksums
               WHERE relative_path = ?
                 AND (user_id IS ? OR user_id = ?)''',
            (relative_path, user_id, user_id)
        ).fetchone()
    if not row:
        return None
    return {
        'crc32':       row[0],
        'file_size':   row[1],
        'mtime_ns':    row[2],
        'computed_at': row[3],
        'scan_source': row[4],
        'sha256':      row[5],
    }


def checksum_put(relative_path: str, user_id, crc32: int,
                 file_size: int, mtime_ns: int,
                 scan_source: str = 'background',
                 sha256: 'str | None' = None) -> None:
    """Upsert a checksum record.  Overwrites any existing row for the same
    (relative_path, user_id) pair.  sha256 is stored when provided."""
    import time as _t
    with _db_connect() as conn:
        conn.execute(
            '''INSERT INTO file_checksums
                   (relative_path, user_id, crc32, file_size,
                    mtime_ns, computed_at, scan_source, sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(relative_path, user_id)
               DO UPDATE SET
                   crc32       = excluded.crc32,
                   file_size   = excluded.file_size,
                   mtime_ns    = excluded.mtime_ns,
                   computed_at = excluded.computed_at,
                   scan_source = excluded.scan_source,
                   sha256      = excluded.sha256''',
            (relative_path, user_id, crc32, file_size,
             mtime_ns, _t.time(), scan_source, sha256)
        )
        conn.commit()


def checksum_delete(relative_path: str, user_id) -> None:
    """Remove a checksum record (call after file deletion or rename)."""
    with _db_connect() as conn:
        conn.execute(
            '''DELETE FROM file_checksums
               WHERE relative_path = ?
                 AND (user_id IS ? OR user_id = ?)''',
            (relative_path, user_id, user_id)
        )
        conn.commit()


def checksum_copy(old_relative_path: str, new_relative_path: str, user_id) -> None:
    """Copy checksum row(s) to a new path after a file/folder COPY (as
    opposed to checksum_rename, which re-keys them in place for a move).

    Only safe to call when the actual file copy preserves mtime (e.g.
    shutil.copy2 / shutil.copytree's default copy_function) — checksum_
    is_fresh() validates a stored row against the file's current mtime and
    size, not identity, so a bit-identical copy with the same mtime is
    still a valid cache hit and doesn't need to be rehashed from scratch.
    If a different copy mechanism is ever used that doesn't preserve mtime,
    skip calling this — the copy will just go unchecksummed until the
    background scanner gets to it, which is safe, just slower.
    """
    with _db_connect() as conn:
        # Exact match: old_relative_path itself was a file.
        row = conn.execute(
            '''SELECT crc32, file_size, mtime_ns, scan_source, sha256
               FROM file_checksums
               WHERE relative_path = ? AND (user_id IS ? OR user_id = ?)''',
            (old_relative_path, user_id, user_id)
        ).fetchone()
        if row:
            crc32, file_size, mtime_ns, scan_source, sha256 = row
            try:
                conn.execute(
                    '''INSERT INTO file_checksums
                       (relative_path, user_id, crc32, file_size, mtime_ns, computed_at, scan_source, sha256)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (new_relative_path, user_id, crc32, file_size, mtime_ns, time.time(), scan_source, sha256)
                )
            except sqlite3.IntegrityError:
                pass  # destination somehow already has a checksum row — harmless, just skip

        # Prefix match: old_relative_path was a folder — copy every checksum
        # for files that were inside it.
        old_prefix = old_relative_path.rstrip('/') + '/'
        new_prefix = new_relative_path.rstrip('/') + '/'
        rows = conn.execute(
            '''SELECT relative_path, crc32, file_size, mtime_ns, scan_source, sha256
               FROM file_checksums
               WHERE relative_path LIKE ? AND (user_id IS ? OR user_id = ?)''',
            (old_prefix + '%', user_id, user_id)
        ).fetchall()
        for rel, crc32, file_size, mtime_ns, scan_source, sha256 in rows:
            new_rel = new_prefix + rel[len(old_prefix):]
            try:
                conn.execute(
                    '''INSERT INTO file_checksums
                       (relative_path, user_id, crc32, file_size, mtime_ns, computed_at, scan_source, sha256)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                    (new_rel, user_id, crc32, file_size, mtime_ns, time.time(), scan_source, sha256)
                )
            except sqlite3.IntegrityError:
                pass
        conn.commit()


def checksum_rename(old_relative_path: str, new_relative_path: str, user_id) -> None:
    """Re-key checksum row(s) after a file/folder rename or move, instead of
    leaving them orphaned under the old path.

    Without this, a renamed/moved file's checksum was never carried over:
    the old row stayed keyed to a path no file will ever match again, and a
    lookup at the new path found nothing — forcing a full recompute even
    though the file's actual bytes never changed. Mirrors the same
    exact-match + prefix-match pattern already used for share-link path
    updates after a rename.

    old_relative_path may be a single file (exact match) or a folder whose
    contents each have their own checksum row (prefix match) — both are
    handled here since the caller (a rename/move endpoint) doesn't know in
    advance which one it is without an extra stat() call.
    """
    with _db_connect() as conn:
        try:
            # Exact match: old_relative_path itself was a file with a checksum.
            conn.execute(
                '''UPDATE file_checksums SET relative_path = ?
                   WHERE relative_path = ? AND (user_id IS ? OR user_id = ?)''',
                (new_relative_path, old_relative_path, user_id, user_id)
            )
        except sqlite3.IntegrityError:
            # A checksum already existed at the destination path (shouldn't
            # normally happen — renaming onto an existing file is blocked
            # earlier — but don't let a stale/orphaned row crash the rename).
            logging.warning('checksum_rename: exact-match update skipped, '
                             'destination already has a checksum row: %r', new_relative_path)

        # Prefix match: old_relative_path was a folder — re-key every checksum
        # for files that were inside it.
        old_prefix = old_relative_path.rstrip('/') + '/'
        new_prefix = new_relative_path.rstrip('/') + '/'
        rows = conn.execute(
            '''SELECT id, relative_path FROM file_checksums
               WHERE relative_path LIKE ? AND (user_id IS ? OR user_id = ?)''',
            (old_prefix + '%', user_id, user_id)
        ).fetchall()
        for row_id, rel in rows:
            updated = new_prefix + rel[len(old_prefix):]
            try:
                conn.execute('UPDATE file_checksums SET relative_path = ? WHERE id = ?',
                             (updated, row_id))
            except sqlite3.IntegrityError:
                logging.warning('checksum_rename: skipped one row, destination '
                                 'already has a checksum row: %r', updated)
        conn.commit()


def checksum_is_fresh(row: dict, abs_path: str) -> bool:
    """Return True if the stored checksum is still valid for abs_path.
    Checks both st_size and st_mtime_ns — both must match for the checksum
    to be considered trustworthy."""
    try:
        st = os.stat(abs_path)
        return (st.st_size == row['file_size'] and
                int(st.st_mtime_ns) == row['mtime_ns'])
    except OSError:
        return False


def checksum_set_sha256(relative_path: str, user_id, sha256: str) -> None:
    """Set (or update) the sha256 field on an existing checksum row without
    touching other fields.  No-op when no row exists for this file."""
    with _db_connect() as conn:
        conn.execute(
            '''UPDATE file_checksums SET sha256 = ?
               WHERE relative_path = ?
                 AND (user_id IS ? OR user_id = ?)''',
            (sha256, relative_path, user_id, user_id)
        )
        conn.commit()


# ── On-demand checksum job helpers ────────────────────────────────────────────
# Jobs are persisted in the DB so the frontend can poll status across page
# reloads.  The actual computation is done by a worker thread in upload.py.

def checksum_job_create(relative_path: str, user_id,
                        algos: str = 'crc32,sha256') -> 'tuple[int, bool]':
    """Create a new on-demand checksum job if no active job exists.
    Returns (job_id, is_new).  When a pending/running job already exists for
    the same (path, user_id) pair, returns that job's id with is_new=False."""
    import time as _t
    with _db_connect() as conn:
        existing = conn.execute(
            '''SELECT id FROM checksum_jobs
               WHERE relative_path = ? AND (user_id IS ? OR user_id = ?)
                 AND status IN ('pending', 'running')
               LIMIT 1''',
            (relative_path, user_id, user_id)
        ).fetchone()
        if existing:
            return existing[0], False
        result = conn.execute(
            '''INSERT INTO checksum_jobs
                   (relative_path, user_id, algos, status, created_at)
               VALUES (?, ?, ?, 'pending', ?)''',
            (relative_path, user_id, algos, _t.time())
        )
        conn.commit()
        return result.lastrowid, True


def checksum_job_get_latest(relative_path: str, user_id) -> 'dict | None':
    """Return the most recent job row for this file (any status), or None."""
    with _db_connect() as conn:
        row = conn.execute(
            '''SELECT id, algos, status, created_at, started_at, finished_at, error_msg
               FROM checksum_jobs
               WHERE relative_path = ? AND (user_id IS ? OR user_id = ?)
               ORDER BY id DESC LIMIT 1''',
            (relative_path, user_id, user_id)
        ).fetchone()
    if not row:
        return None
    return {
        'id':          row[0],
        'algos':       row[1],
        'status':      row[2],
        'created_at':  row[3],
        'started_at':  row[4],
        'finished_at': row[5],
        'error_msg':   row[6],
    }


def checksum_job_update_status(job_id: int, status: str,
                                error_msg: 'str | None' = None) -> None:
    """Update a job's status, stamping started_at / finished_at as appropriate."""
    import time as _t
    now = _t.time()
    with _db_connect() as conn:
        if status == 'running':
            conn.execute(
                'UPDATE checksum_jobs SET status = ?, started_at = ? WHERE id = ?',
                (status, now, job_id)
            )
        elif status in ('done', 'error'):
            conn.execute(
                '''UPDATE checksum_jobs
                   SET status = ?, finished_at = ?, error_msg = ?
                   WHERE id = ?''',
                (status, now, error_msg, job_id)
            )
        else:
            conn.execute(
                'UPDATE checksum_jobs SET status = ? WHERE id = ?',
                (status, job_id)
            )
        conn.commit()


def checksum_jobs_reset_stale() -> int:
    """Reset any 'running' jobs left from a previous server process to 'error'.
    Call once at startup, before the worker thread begins.
    Returns the number of rows reset."""
    with _db_connect() as conn:
        result = conn.execute(
            '''UPDATE checksum_jobs
               SET status    = 'error',
                   error_msg = 'Interrupted by server restart — click Recalculate',
                   finished_at = strftime('%s', 'now')
               WHERE status = 'running' '''
        )
        conn.commit()
        return result.rowcount


def checksum_jobs_get_pending() -> list:
    """Return all pending jobs for re-queuing on startup."""
    with _db_connect() as conn:
        rows = conn.execute(
            '''SELECT id, relative_path, user_id, algos
               FROM checksum_jobs WHERE status = 'pending'
               ORDER BY id'''
        ).fetchall()
    return [{'id': r[0], 'relative_path': r[1], 'user_id': r[2], 'algos': r[3]}
            for r in rows]


# ── Background copy jobs ──────────────────────────────────────────────────────

def copy_job_create(user_id, src_path: str, dest_path: str) -> int:
    """Create a new background copy job and return its id.

    Unlike checksum_job_create there's no dedup-by-path here: two copy
    requests for the same src/dest are two distinct user actions (e.g. retry
    after a failure), not the same cache-able computation.
    """
    with _db_connect() as conn:
        result = conn.execute(
            '''INSERT INTO copy_jobs (user_id, src_path, dest_path, status, created_at)
               VALUES (?, ?, ?, 'pending', ?)''',
            (user_id, src_path, dest_path, time.time())
        )
        conn.commit()
        return result.lastrowid


def copy_job_get(job_id: int, user_id) -> 'dict | None':
    """Return a job row, scoped to the owning user — job ids must not leak
    status/paths belonging to a different user."""
    with _db_connect() as conn:
        row = conn.execute(
            '''SELECT id, src_path, dest_path, status, created_at, started_at, finished_at, error_msg
               FROM copy_jobs WHERE id = ? AND (user_id IS ? OR user_id = ?)''',
            (job_id, user_id, user_id)
        ).fetchone()
    if not row:
        return None
    return {
        'id':          row[0],
        'src_path':    row[1],
        'dest_path':   row[2],
        'status':      row[3],
        'created_at':  row[4],
        'started_at':  row[5],
        'finished_at': row[6],
        'error_msg':   row[7],
    }


def copy_job_update_status(job_id: int, status: str, error_msg: 'str | None' = None) -> None:
    """Update a job's status, stamping started_at / finished_at as appropriate."""
    now = time.time()
    with _db_connect() as conn:
        if status == 'running':
            conn.execute(
                'UPDATE copy_jobs SET status = ?, started_at = ? WHERE id = ?',
                (status, now, job_id)
            )
        elif status in ('done', 'error', 'cancelled'):
            conn.execute(
                '''UPDATE copy_jobs SET status = ?, finished_at = ?, error_msg = ?
                   WHERE id = ?''',
                (status, now, error_msg, job_id)
            )
        else:
            conn.execute('UPDATE copy_jobs SET status = ? WHERE id = ?', (status, job_id))
        conn.commit()


def copy_jobs_reset_stale() -> int:
    """Reset any 'running'/'pending' copy jobs left from a previous server
    process to 'error'. Call once at startup. Unlike checksum jobs, pending
    copy jobs are NOT re-queued — a copy that never started is safe to just
    report as failed and let the user retry, rather than resuming a
    potentially-partial file copy blindly after a crash/restart."""
    with _db_connect() as conn:
        result = conn.execute(
            '''UPDATE copy_jobs
               SET status = 'error',
                   error_msg = 'Interrupted by server restart — please retry',
                   finished_at = strftime('%s', 'now')
               WHERE status IN ('running', 'pending')'''
        )
        conn.commit()
        return result.rowcount


# Per-upload-session lock to serialise concurrent chunk writes.
# Without this, 4 parallel XHRs all read the same chunks_received list
# and each write back only their own addition — losing the other 3.
_chunk_locks = {}
_chunk_locks_mutex = threading.Lock()

def _get_chunk_lock(token):
    with _chunk_locks_mutex:
        if token not in _chunk_locks:
            _chunk_locks[token] = threading.Lock()
        return _chunk_locks[token]

def _release_chunk_lock(token):
    with _chunk_locks_mutex:
        _chunk_locks.pop(token, None)

# In-process assembly progress tracker.
# Written by _upload_assemble while it hashes/copies; read by the
# /assembly_progress polling endpoint.  Entries are cleaned up on
# completion or error so the dict stays small.
# Format: token -> {'bytes_hashed': int, 'total_bytes': int, 'done': bool, 'error': str|None}
_assembly_progress: dict = {}
_assembly_progress_lock = threading.Lock()

def _assembly_progress_set(token: str, bytes_hashed: int, total_bytes: int,
                            done: bool = False, error: str | None = None) -> None:
    with _assembly_progress_lock:
        _assembly_progress[token] = {
            'bytes_hashed': bytes_hashed,
            'total_bytes':  total_bytes,
            'done':         done,
            'error':        error,
        }

def _assembly_progress_get(token: str) -> dict | None:
    with _assembly_progress_lock:
        return _assembly_progress.get(token)

def _assembly_progress_clear(token: str) -> None:
    with _assembly_progress_lock:
        _assembly_progress.pop(token, None)


def catbox_record_upload(name: str, user_id, original_name: str, size_bytes: int) -> None:
    """Remember who uploaded a CatBox file (see catbox_uploads)."""
    with _db_connect() as conn:
        conn.execute(
            'INSERT OR REPLACE INTO catbox_uploads (name, user_id, original_name, size_bytes)'
            ' VALUES (?,?,?,?)',
            (name, int(user_id) if user_id else None, original_name, size_bytes))
        conn.commit()


def catbox_owner(name: str):
    """(found, user_id) for a stored CatBox file name."""
    with _db_connect() as conn:
        row = conn.execute('SELECT user_id FROM catbox_uploads WHERE name = ?', (name,)).fetchone()
    return (row is not None, row[0] if row else None)


def catbox_forget(name: str) -> None:
    with _db_connect() as conn:
        conn.execute('DELETE FROM catbox_uploads WHERE name = ?', (name,))
        conn.commit()


def integrity_open(relative_path: str, user_id, file_size: int, mtime_ns: int):
    """The open integrity issue for this exact file state, or None."""
    with _db_connect() as conn:
        row = conn.execute(
            'SELECT detected_at, expected_sha256, actual_sha256 FROM file_integrity_issues'
            ' WHERE user_id IS ? AND relative_path = ? AND file_size = ? AND mtime_ns = ?',
            (user_id, relative_path, file_size, mtime_ns)).fetchone()
    return ({'detected_at': row[0], 'expected_sha256': row[1], 'actual_sha256': row[2]}
            if row else None)


def integrity_record(relative_path: str, user_id, file_size: int, mtime_ns: int,
                     expected_sha256: str, actual_sha256: str) -> bool:
    """Store a corruption finding; True when it's new (alert once)."""
    with _db_connect() as conn:
        cur = conn.execute(
            'INSERT OR IGNORE INTO file_integrity_issues'
            ' (user_id, relative_path, file_size, mtime_ns, expected_sha256, actual_sha256)'
            ' VALUES (?,?,?,?,?,?)',
            (user_id, relative_path, file_size, mtime_ns, expected_sha256, actual_sha256))
        conn.commit()
        return cur.rowcount > 0


def catbox_user_bytes(user_id) -> int:
    """Total size of a user's CatBox uploads (they live outside the user's folder)."""
    with _db_connect() as conn:
        row = conn.execute('SELECT COALESCE(SUM(size_bytes), 0) FROM catbox_uploads WHERE user_id = ?',
                           (int(user_id),)).fetchone()
    return int(row[0] or 0)


def catbox_user_count(user_id) -> int:
    with _db_connect() as conn:
        return conn.execute('SELECT COUNT(*) FROM catbox_uploads WHERE user_id = ?', (int(user_id),)).fetchone()[0]


def catbox_expired_anonymous(days: int) -> list:
    """Stored names of anonymous CatBox uploads older than `days`."""
    with _db_connect() as conn:
        rows = conn.execute(
            "SELECT name FROM catbox_uploads WHERE user_id IS NULL"
            " AND created_at < datetime('now', ?)", (f'-{int(days)} days',)).fetchall()
    return [r[0] for r in rows]
