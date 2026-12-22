"""The real CDN handlers on a throwaway database, for local tests.

Emails are captured instead of sent, and "Google" is a small fake on the same
port that signs everyone in as FAKE['email']. Nothing touches production, the
network or server/Web/secrets.

    python3 tests/local/harness.py 8899     # serve it by hand; mails are printed
"""
import base64, json, logging, os, sys, tempfile, threading, time, urllib.parse
from http.server import ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 8899
BASE = f'http://127.0.0.1:{PORT}'
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB, SITE = os.path.join(REPO, 'server', 'Web'), os.path.join(REPO, 'server', 'TestWeb')
TMP = tempfile.mkdtemp(prefix='fluxdrop-test-')
os.makedirs(f'{TMP}/serve/FluxDrop'); os.makedirs(f'{TMP}/site')
os.symlink(f'{SITE}/fluxdrop_pp', f'{TMP}/site/fluxdrop_pp')
os.environ.update(
    SECRETS_DIR=f'{TMP}/secrets', DB_FILE=f'{TMP}/test.db', SERVE_ROOT=f'{TMP}/serve',
    SERVE_DIRECTORY=f'{TMP}/site', CDN_UPLOAD_DIR=f'{TMP}/cdn', UPLOAD_TMP_DIR=f'{TMP}/chunks',
    LOG_FILE_CDN=f'{TMP}/cdn.log', LOG_FILE_HTTP=f'{TMP}/http.log', LOG_FILE_HTTPS=f'{TMP}/https.log',
    QUOTA_RESERVE_GB='0', QUOTA_RESERVE_PCT='0',      # this PC's free space must not matter
    PUBLIC_BASE_URL=BASE, SMTP_SERVER='invalid.test', SMTP_SENDER_EMAIL='noreply@invalid.test',
    SMTP_SENDER_PASSWORD='x', GOOGLE_CLIENT_ID='test-client', GOOGLE_CLIENT_SECRET='test-secret',
    POLICY_VERSIONS_FILE=f'{SITE}/fluxdrop_pp/policies/versions.json')
sys.path.insert(0, WEB)
_out = sys.stdout                       # server_cdn redirects stdout to its log
import server_cdn                       # noqa: E402
sys.stdout = _out
for _h in logging.getLogger().handlers:   # keep the log file, not the terminal
    if not isinstance(_h, logging.FileHandler):
        _h.setLevel(logging.CRITICAL + 1)
from core import auth, google_login, mailer, recovery   # noqa: E402

MAILS = []            # {'to', 'subject', 'text'}
MAIL_OK = [True]      # set to [False] to simulate an SMTP outage
FAKE = {'sub': 'g-1', 'email': 'gina@example.com', 'name': 'Gina G', 'email_verified': True, 'claims': {}}
_nonces = {}


def _capture(msg, to):
    if not MAIL_OK[0]:
        return False
    text = next(p.get_payload(decode=True).decode() for p in msg.walk() if p.get_content_type() == 'text/plain')
    MAILS.append({'to': to[0], 'subject': msg['Subject'], 'text': text})
    if __name__ == '__main__':
        print(f"--- mail to {to[0]}: {msg['Subject']}\n{text}\n", flush=True)
    return True


auth.send_message = mailer.send_message = _capture
google_login._AUTH_URL, google_login._TOKEN_URL = f'{BASE}/fake-google', f'{BASE}/fake-token'
server_cdn.init_db()


class Handler(server_cdn.AuthHandler):
    def _redirect_to_https_if_needed(self):
        return False

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if url.path == '/fake-google':
            q = dict(urllib.parse.parse_qsl(url.query))
            _nonces['code-' + q['state'][:8]] = q
            self.send_response(302)
            self.send_header('Location', q['redirect_uri'] + '?' + urllib.parse.urlencode(
                {'code': 'code-' + q['state'][:8], 'state': q['state']}))
            self.send_header('Content-Length', '0')
            return self.end_headers()
        if url.path == '/test/mails':
            return self._send_response(200, json.dumps(MAILS))
        if url.path.startswith('/fluxdrop_pp/'):
            path = SITE + os.path.normpath(url.path if not url.path.endswith('/') else url.path + 'index.html')
            if os.path.isfile(path):
                kind = {'html': 'text/html', 'js': 'text/javascript', 'css': 'text/css', 'json': 'application/json',
                        'png': 'image/png', 'svg': 'image/svg+xml'}.get(path.rsplit('.', 1)[-1], 'application/octet-stream')
                with open(path, 'rb') as f:
                    data = f.read()
                if path.endswith('script.js'):      # the app expects its API on the default port
                    data = data.replace(b'`http://${window.location.hostname}`', b'location.origin')
                return self._send_response(200, data, kind)
        return super().do_GET()

    def do_POST(self):
        if self.path == '/test/unaccept':       # as if new policy versions were published
            name = json.loads(self.rfile.read(int(self.headers['Content-Length'])))['username']
            with server_cdn._db_connect() as c:
                c.execute("UPDATE policy_acceptances SET version = 'old-' || version "
                          'WHERE user_id = (SELECT id FROM users WHERE username = ?)', (name,))
                c.commit()
            return self._send_response(200, '{}')
        if self.path == '/fake-token':
            f = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
            q = _nonces.pop(f.get('code'), None)
            import hashlib
            ch = base64.urlsafe_b64encode(hashlib.sha256(f['code_verifier'].encode()).digest()).rstrip(b'=').decode()
            if not q or ch != q['code_challenge'] or f['client_secret'] != 'test-secret':
                return self._send_response(400, '{"error":"invalid_grant"}')
            claims = {'iss': 'https://accounts.google.com', 'aud': 'test-client', 'exp': time.time() + 600,
                      'nonce': q['nonce'], **{k: FAKE[k] for k in ('sub', 'email', 'name', 'email_verified')},
                      **FAKE['claims']}
            part = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=').decode()
            return self._send_response(200, json.dumps({'id_token': f'h.{part}.s'}))
        return super().do_POST()


def serve():
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == '__main__':
    from core import rate_limit
    rate_limit._RL_MAX_AUTH = 10_000     # one browser, many attempts
    serve()
    print(f'{BASE}/fluxdrop_pp/', flush=True)
    while True:
        time.sleep(3600)
