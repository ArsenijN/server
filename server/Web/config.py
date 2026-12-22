#!/usr/bin/env python3
import os
import errno

# Centralized configuration for sensitive paths and defaults.
BASE_DIR = os.path.dirname(__file__)
DEFAULT_SECRETS_DIR = os.path.join(BASE_DIR, 'secrets')
SECRETS_DIR = os.getenv('SECRETS_DIR', DEFAULT_SECRETS_DIR)

# ---------------------------------------------------------------------------
# Load any environment-style files from the secrets directory before we use
# os.getenv() below.  This mirrors the behaviour already present in
# server_cdn.py and makes it easy to keep all credentials outside of version
# control; see secrets/samples for examples.

def _load_env_file(path):
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, val = line.split('=', 1)
                os.environ.setdefault(key.strip(), val.strip())
    except FileNotFoundError:
        pass

# try common names; user can create one locally
_load_env_file(os.path.join(SECRETS_DIR, 'smtp.env'))
_load_env_file(os.path.join(SECRETS_DIR, 'google.env'))
_load_env_file(os.path.join(SECRETS_DIR, 'credentials_local.env'))
_load_env_file(os.path.join(SECRETS_DIR, 'vars.env'))

# Ensure secrets directory exists (will be created by deploy step; harmless locally)
os.makedirs(SECRETS_DIR, exist_ok=True)

# Public serve directory (files to serve). Override with env `SERVE_DIRECTORY` in production.
SERVE_DIRECTORY = os.getenv('SERVE_DIRECTORY', '/home/arsen/servers/self-host/site/TestWeb')

# Log files (these are not secrets but kept here for single-point config)
LOG_FILE_HTTP = os.getenv('LOG_FILE_HTTP', '/home/arsen/servers/self-host/site/Web/logs.txt')
LOG_FILE_HTTPS = os.getenv('LOG_FILE_HTTPS', '/home/arsen/servers/self-host/site/Web/logsV2.txt')
LOG_FILE_CDN = os.getenv('LOG_FILE_CDN', '/home/arsen/servers/self-host/site/Web/LogsCDN.txt')

# Sensitive artifacts (default placed under the secrets directory)
BLACKLIST_FILE = os.getenv('BLACKLIST_FILE', os.path.join(SECRETS_DIR, 'blklst.txt'))
DB_FILE = os.getenv('DB_FILE', os.path.join(SECRETS_DIR, 'fluxdrop_users.db'))
AUDIT_LOG = os.getenv('AUDIT_LOG', os.path.join(SECRETS_DIR, 'audit.log'))

# SSL certificate/key
CERT_FILE = os.getenv('CERT_FILE', os.path.join(SECRETS_DIR, 'myCA.pem'))
KEY_FILE = os.getenv('KEY_FILE', os.path.join(SECRETS_DIR, 'myCA.key'))
WILDCARD_CERT_FILE = os.getenv('WILDCARD_CERT_FILE', '/etc/letsencrypt/live/cf-wildcard/fullchain.pem')
WILDCARD_KEY_FILE  = os.getenv('WILDCARD_KEY_FILE',  '/etc/letsencrypt/live/cf-wildcard/privkey.pem')

# CDN upload area (sensitive if private). By default keep under secrets.
CDN_UPLOAD_DIR = os.getenv('CDN_UPLOAD_DIR', os.path.join(SECRETS_DIR, 'CDN_uploads'))
# Try to create the CDN upload dir, but do not raise on permission errors (import-time safe).
try:
	os.makedirs(CDN_UPLOAD_DIR, exist_ok=True)
except OSError as e:
	if e.errno != errno.EACCES:
		raise

# Ensure public upload directory exists inside the serve directory
PUBLIC_UPLOAD_DIR = os.path.join(SERVE_DIRECTORY, 'uploads')
try:
	os.makedirs(PUBLIC_UPLOAD_DIR, exist_ok=True)
except OSError as e:
	if e.errno != errno.EACCES:
		raise

# Public-facing domain (can be overridden via env)
PUBLIC_DOMAIN = os.getenv('PUBLIC_DOMAIN', 'arseniusgen.uk.to')

# HSTS max-age, in seconds — the single source for every server's header.
# Sent to browsers by server_https.py (the TLS front); until V0.22.0.30 it
# never actually reached them (see audit v8). Staged rollout, as hstspreload.org
# suggests: 1 week now; once a month of certificate renewals has gone fine,
# raise to 31536000 (1 year). Every *.fluxdrop.me name must keep valid HTTPS
# (includeSubDomains) — the wildcard certificate covers that today.
HSTS_MAX_AGE = int(os.getenv('HSTS_MAX_AGE', '604800'))
HSTS_HEADER_VALUE = f'max-age={HSTS_MAX_AGE}; includeSubDomains'

# SMTP credentials should come from env vars in production
SMTP_SERVER = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
SMTP_PORT = int(os.getenv('SMTP_PORT', os.getenv('SMTP_PORT', '587')))
SMTP_SENDER_EMAIL = os.getenv('SMTP_SENDER_EMAIL', '')
SMTP_SENDER_PASSWORD = os.getenv('SMTP_SENDER_PASSWORD', '')
# Login name for the SMTP server. Most transactional providers (Resend, Brevo,
# Amazon SES, …) use a separate username or API-key id instead of the sender
# address; defaults to SMTP_SENDER_EMAIL, which is what Gmail/Proton expect.
SMTP_USERNAME = os.getenv('SMTP_USERNAME', '') or SMTP_SENDER_EMAIL
# Display name shown in the From: header, e.g. "FluxDrop <noreply@fluxdrop.me>"
SMTP_SENDER_NAME = os.getenv('SMTP_SENDER_NAME', 'FluxDrop')
# Where replies to automated mail go (e.g. support@fluxdrop.me). Empty = none.
SMTP_REPLY_TO = os.getenv('SMTP_REPLY_TO', '')

# Public contact address shown in the policies and the report page, and the
# inbox that receives new content-report alerts (falls back to CONTACT_EMAIL).
CONTACT_EMAIL = os.getenv('CONTACT_EMAIL', '')
REPORT_NOTIFY_EMAIL = os.getenv('REPORT_NOTIFY_EMAIL', '') or CONTACT_EMAIL

# "Continue with Google" (core/google_login.py). Off while either is empty.
GOOGLE_CLIENT_ID = os.getenv('GOOGLE_CLIENT_ID', '')
GOOGLE_CLIENT_SECRET = os.getenv('GOOGLE_CLIENT_SECRET', '')

# How many days of server logs to keep (daily rotation at midnight). The
# Privacy Policy promises 90 — change both together.
LOG_RETENTION_DAYS = int(os.getenv('LOG_RETENTION_DAYS', '90'))
# How long a deleted account can still be restored; then rows and files are erased.
# The policies promise 30 days — change both together.
DELETED_ACCOUNT_PURGE_DAYS = int(os.getenv('DELETED_ACCOUNT_PURGE_DAYS', '30'))

# Chunks
# Chunk size and abandoned-session TTL are tunable via env
UPLOAD_CHUNK_SIZE = int(os.getenv('UPLOAD_CHUNK_SIZE', int(1 * 1024 * 1024))) #default 1 MB

UPLOAD_TMP_DIR           = os.getenv('UPLOAD_TMP_DIR', os.path.join(
    '/tmp', 'fluxdrop_upload_sessions'
))

SERVE_ROOT = os.path.abspath(os.getenv('SERVE_ROOT', '/media/arsen/dab4b7b7-8867-4bf3-9304-6fd153c0a028'))

# Host/ports
HOST = os.getenv('HOST', '0.0.0.0')
HTTP_PORT = int(os.getenv('HTTP_PORT', '63512'))
HTTPS_PORT = int(os.getenv('HTTPS_PORT', '64800'))
CDN_INTERNAL_PORT = int(os.getenv('CDN_INTERNAL_PORT', '64799'))  # loopback-only, no TLS

# Canonical external base URL — the origin the public actually reaches the server
# on. Every user-facing absolute URL (verification email, share links, upload
# response URLs) is built from this. Behind a reverse proxy that terminates TLS
# on 443 (fluxdrop.me) this is just "https://<domain>" with no port; when the
# CDN's own HTTPS port is exposed to browsers directly it includes that port.
#   - PUBLIC_BASE_URL   — set this directly for full control (e.g. https://fluxdrop.me)
#   - PUBLIC_HTTPS_PORT — or just override the port; 443 → no suffix
PUBLIC_HTTPS_PORT = int(os.getenv('PUBLIC_HTTPS_PORT', str(HTTPS_PORT)))
_pub_port_suffix  = '' if PUBLIC_HTTPS_PORT in (443, 0) else f':{PUBLIC_HTTPS_PORT}'
PUBLIC_BASE_URL   = os.getenv(
    'PUBLIC_BASE_URL', f'https://{PUBLIC_DOMAIN}{_pub_port_suffix}'
).rstrip('/')

# Default server root for CDN: use the larger media volume rather than the server's SSD (in most cases).
CATBOX_UPLOAD_DIR = os.getenv('CATBOX_UPLOAD_DIR', 'CB_uploads')

_SNIPPETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'snippets')

UPLOAD_SESSION_TTL = int(os.getenv('UPLOAD_SESSION_TTL', str(48 * 3600)))   # 48 h
MAX_JSON_BODY = int(os.getenv('MAX_JSON_BODY', str(1  * 1024 * 1024)))  # 1 MB — cap all JSON request bodies
MAX_SHARE_UPLOAD_BYTES = int(os.getenv('MAX_SHARE_UPLOAD_BYTES', str(500 * 1024 * 1024)))   # 500 MB — cap anonymous share uploads
MAX_UPLOAD_BYTES = int(os.getenv('MAX_UPLOAD_BYTES', str(10 * 1024 * 1024 * 1024)))     # 10 GB legacy upload cap


# Never saw it actually changed (dynamic quota) - need to be tested
# Seems like related to the "small size of CDN drive" in my current server config
DEFAULT_QUOTA_BYTES = 50 * 1024 ** 3  # 50 GB
QUOTA_MIN_BYTES     = 10 * 1024 ** 3  # floor: never drop below 10 GB
QUOTA_MAX_BYTES     = 100 * 1024 ** 3 # ceiling: never exceed 100 GB


CATBOX_MAX_UPLOAD_BYTES = int(os.getenv('CATBOX_MAX_UPLOAD_BYTES', str(2 * 1024 ** 3)))  # 2 GB default
# Kill switch for the CatBox-compatible API (/user/api.php). 0 = every API
# request (upload, delete) is refused without reading its body; files already
# uploaded to CATBOX_UPLOAD_DIR stay downloadable.
CATBOX_API_ENABLED = os.getenv('CATBOX_API_ENABLED', '1').strip().lower() not in ('0', 'false', 'no', 'off')
# Limits for uploads WITHOUT an account (signed-in users count against their
# quota instead): uploads per IP per minute, MB per IP per day (in memory —
# resets on restart, no IPs stored), and how many days anonymous files are
# kept (0 = forever). Files uploaded before owners were recorded are untouched.
CATBOX_ANON_PER_MIN        = int(os.getenv('CATBOX_ANON_PER_MIN', '10'))
CATBOX_ANON_DAILY_MB       = int(os.getenv('CATBOX_ANON_DAILY_MB', '1024'))
CATBOX_ANON_RETENTION_DAYS = int(os.getenv('CATBOX_ANON_RETENTION_DAYS', '30'))

# When False (production default), routine static-file access logs are suppressed
# to reduce per-request log I/O overhead on the CDN path.  API, auth, and share
# requests are always logged regardless of this setting.
# Set DEBUG_LOGGING=1 in your environment to restore full access logging.
DEBUG_LOGGING = os.getenv('DEBUG_LOGGING', '').lower() in ('1', 'true', 'yes')