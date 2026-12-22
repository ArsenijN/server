"""Sign in with Google (OpenID Connect, authorization code flow + PKCE).

Off until GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set (secrets/google.env).
Setup steps: secrets_samples/google.env.sample.

    app  → POST /auth/google/start            → Google's URL + state
    user → Google → GET /auth/google/callback → back to the app, code in #fragment
    app  → checks the state it kept in sessionStorage
         → POST /auth/google/finish           → session, or "link" / "signup"

No cookies are needed: the app comparing the state is what ties the answer to
the browser that asked. Flows live in memory; a restart just means trying again.
"""
import base64
import hashlib
import json
import logging
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from config import GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, PUBLIC_BASE_URL

_AUTH_URL  = 'https://accounts.google.com/o/oauth2/v2/auth'
_TOKEN_URL = 'https://oauth2.googleapis.com/token'
_ISSUERS   = ('https://accounts.google.com', 'accounts.google.com')
REDIRECT_URI = f'{PUBLIC_BASE_URL}/auth/google/callback'

_TTL, _MAX = 900, 2000
_lock = threading.Lock()
_flows: dict[str, dict] = {}     # state -> {nonce, verifier, exp}
_pending: dict[str, dict] = {}   # ticket -> {sub, email, name, exp}


class GoogleLoginError(Exception):
    pass


def enabled() -> bool:
    return bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)


def _put(store: dict, value: dict) -> str:
    key, now = secrets.token_urlsafe(32), time.time()
    with _lock:
        for k in [k for k, v in store.items() if v['exp'] < now]:
            del store[k]
        while len(store) >= _MAX:           # flood: drop the oldest
            del store[next(iter(store))]
        store[key] = {**value, 'exp': now + _TTL}
    return key


def _get(store: dict, key, pop: bool) -> dict | None:
    if not isinstance(key, str):
        return None
    with _lock:
        v = store.pop(key, None) if pop else store.get(key)
    return v if v and v['exp'] >= time.time() else None


def start() -> dict:
    nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    state = _put(_flows, {'nonce': nonce, 'verifier': verifier})
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return {'state': state, 'url': _AUTH_URL + '?' + urllib.parse.urlencode({
        'client_id': GOOGLE_CLIENT_ID, 'redirect_uri': REDIRECT_URI, 'response_type': 'code',
        'scope': 'openid email profile', 'state': state, 'nonce': nonce,
        'code_challenge': challenge, 'code_challenge_method': 'S256', 'prompt': 'select_account'})}


def _fetch_id_token(code: str, verifier: str) -> str:
    body = urllib.parse.urlencode({
        'code': code, 'client_id': GOOGLE_CLIENT_ID, 'client_secret': GOOGLE_CLIENT_SECRET,
        'redirect_uri': REDIRECT_URI, 'grant_type': 'authorization_code', 'code_verifier': verifier}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(_TOKEN_URL, data=body), timeout=8) as r:   # below the front's 10 s
            return json.loads(r.read(65536))['id_token']
    except urllib.error.HTTPError as e:
        logging.error('Google token exchange failed: HTTP %s %s', e.code, e.read(300))
    except (OSError, ValueError, KeyError) as e:
        logging.error('Google token exchange failed: %s', e)
    raise GoogleLoginError('exchange')


def finish(code, state) -> dict:
    """Trade the code for {'sub', 'email', 'name'}; raises GoogleLoginError.

    The ID token comes straight from Google over TLS, authenticated with our
    client secret, so OpenID Connect Core 3.1.3.7 lets us rely on that instead
    of checking the signature. The claims still have to match this login.
    """
    flow = _get(_flows, state, pop=True)
    if not flow or not isinstance(code, str) or not code:
        raise GoogleLoginError('state')
    try:
        part = _fetch_id_token(code, flow['verifier']).split('.')[1]
        c = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    except (IndexError, ValueError):
        raise GoogleLoginError('token')
    if (c.get('iss') not in _ISSUERS or c.get('aud') != GOOGLE_CLIENT_ID
            or c.get('nonce') != flow['nonce'] or float(c.get('exp', 0)) < time.time() or not c.get('sub')):
        logging.error('Google ID token rejected: iss=%r aud ok=%s', c.get('iss'), c.get('aud') == GOOGLE_CLIENT_ID)
        raise GoogleLoginError('token')
    if not c.get('email') or c.get('email_verified') is not True:
        raise GoogleLoginError('email')
    return {'sub': str(c['sub']), 'email': c['email'], 'name': str(c.get('name') or '')}


def make_ticket(identity: dict) -> str:
    """Short-lived proof of a finished Google login, for link / signup."""
    return _put(_pending, identity)


def read_ticket(ticket) -> dict | None:
    return _get(_pending, ticket, pop=False)


def drop_ticket(ticket) -> None:
    _get(_pending, ticket, pop=True)
