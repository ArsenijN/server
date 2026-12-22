"""Sign-up, login, password reset, email change and Google login, end to end.

    python3 tests/local/auth_flow.py
"""
import json, random, re, shutil, sys, time, urllib.error, urllib.parse, urllib.request

import harness as h

h.serve()
fails = total = 0


def check(name, ok, detail=''):
    global fails, total
    total += 1
    fails += not ok
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else f'  [{detail}]'), flush=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


opener = urllib.request.build_opener(NoRedirect)


def call(method, path, body=None, token=None, ip=None):
    """→ (status, json or text, headers); a new client IP each time unless given."""
    head = {'Content-Type': 'application/json',
            'X-Forwarded-For': ip or '.'.join(str(random.randint(1, 250)) for _ in range(4))}
    if token:
        head['Authorization'] = 'Bearer ' + token
    url = path if path.startswith('http') else h.BASE + path
    req = urllib.request.Request(url, method=method, headers=head,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        r = opener.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    text = r.read().decode()
    try:
        text = json.loads(text)
    except ValueError:
        pass
    return r.status, text, r.headers


def post(path, **body):
    return call('POST', path, body)[:2]


def expect(name, res, status, code=None):
    got = res[1].get('code') if isinstance(res[1], dict) else None
    check(name, res[0] == status and (code is None or got == code), res)


def mail(to, timeout=5):
    """Newest mail to an address (reset mails are sent from a thread)."""
    end = time.time() + timeout
    while time.time() < end:
        hit = [m for m in h.MAILS if m['to'] == to]
        if hit:
            return hit[-1]
        time.sleep(.05)
    return None


def link(m, sep):
    return re.search(r'/auth/\w+' + re.escape(sep) + r'(\S+)', m['text'])[1]


def sql(q, *a):
    with h.server_cdn._db_connect() as c:
        rows = c.execute(q, a).fetchall()
        c.commit()
    return rows


# --- sign-up
reg = dict(username='ann', nickname='Аня К', email='Ann@Example.com', password='first-pass')
expect('register: short password refused', post('/auth/register', **{**reg, 'password': 'short'}), 400, 'bad_password')
expect('register: Cyrillic username refused', post('/auth/register', **{**reg, 'username': 'аня'}), 400, 'bad_username')
expect('register: trailing newline in email refused', post('/auth/register', **{**reg, 'email': 'a@b.co\nBcc: x@y.zz'}), 400, 'bad_email')
expect('register: non-text field refused', post('/auth/register', **{**reg, 'username': 5}), 400, 'missing')
expect('register: typo in the address', post('/auth/register', **{**reg, 'email': 'typo@example.com'}), 201)
expect('register: same password fixes the address', post('/auth/register', **reg), 201)
expect('old link is dead after the fix', post('/auth/verify', token=link(mail('typo@example.com'), '?token=')), 400, 'invalid')
expect('register: someone else can not take a pending name', post('/auth/register', **{**reg, 'password': 'other-pass', 'email': 'o@example.com'}), 409, 'pending')
expect('login before confirming says so', post('/auth/login', username='ann', password='first-pass'), 403, 'unverified')
expect('…but only with the right password', post('/auth/login', username='ann', password='nope-nope'), 401, 'bad_login')
expect('verify', post('/auth/verify', token=link(mail('Ann@Example.com'), '?token=')), 200)
h.MAIL_OK[0] = False
bob = dict(username='bob', nickname='bob', email='bob@example.com', password='bob-pass-1')
expect('register: failed email is reported', post('/auth/register', **bob), 502, 'mail_failed')
h.MAIL_OK[0] = True
expect('register: retry after a failed email', post('/auth/register', **bob), 201)
expect('verify bob', post('/auth/verify', token=link(mail('bob@example.com'), '?token=')), 200)
for field, value in (('username', 'ann'), ('nickname', 'Аня К'), ('email', 'ANN@example.com')):
    new = {**dict(username='new', nickname='new', email='new@example.com', password='new-pass-1'), field: value}
    expect(f'register: taken {field}', post('/auth/register', **new), 409, f'taken_{field}')
check('sending again is capped per address', [post('/auth/register', username='cap', nickname='cap', email='cap@example.com',
      password='cap-pass-1')[0] for _ in range(6)] == [201] * 5 + [429])

# --- login
expect('login by username', post('/auth/login', username='ann', password='first-pass'), 200)
st, a = post('/auth/login', username='ann@example.COM', password='first-pass')
check('login by email, any case', st == 200 and a['username'] == 'ann', a)
st, b = post('/auth/login', username='ann', password='first-pass')
me = lambda tok: call('GET', '/api/v1/me', token=tok)[0]

# --- password change keeps THIS session (a, the older one)
expect('change password: wrong current', call('PATCH', '/api/v1/me/password', {'current_password': 'x', 'new_password': 'second-pass'}, a['token']), 403, 'wrong_password')
expect('change password', call('PATCH', '/api/v1/me/password', {'current_password': 'first-pass', 'new_password': 'second-pass'}, a['token']), 200)
check('…keeps the session that asked, ends the others', (me(a['token']), me(b['token'])) == (200, 401))

# --- reset
n = len(h.MAILS)
r1, r2 = post('/auth/forgot', email='nobody@example.com'), post('/auth/forgot', email='ann@example.com')
check('forgot: same answer whether or not the account exists', r1 == r2 == (200, {'ok': True}), (r1, r2))
time.sleep(1)
new = h.MAILS[n:]
check('forgot: one mail, to the stored address', [m['to'] for m in new] == ['Ann@Example.com'], new)
tok = link(new[0], '#')
check('only a hash of the token is stored', sql('SELECT token_hash FROM password_resets')[0][0] not in ('', tok))
check('reset page loads', 'MODE = \'reset\'' in str(call('GET', '/auth/reset')[1]))
check('opening the link does not use it up', post('/auth/reset_check', token=tok) == post('/auth/reset_check', token=tok) == (200, {'username': 'ann'}))
expect('reset: short password refused, link still good', post('/auth/reset', token=tok, password='short'), 400, 'bad_password')
expect('reset: made-up token', post('/auth/reset', token='x' * 43, password='third-pass'), 400, 'invalid')
expect('reset', post('/auth/reset', token=tok, password='third-pass'), 200)
expect('reset: link works once', post('/auth/reset', token=tok, password='fourth-pass'), 400, 'invalid')
check('reset signs out every session', me(a['token']) == 401)
expect('old password no longer works', post('/auth/login', username='ann', password='second-pass'), 401)
st, a = post('/auth/login', username='ann', password='third-pass')
check('new password works', st == 200, a)
time.sleep(.3)
check('owner is told by email', 'ann' in mail('Ann@Example.com')['text'] and 'password' in mail('Ann@Example.com')['subject'])
post('/auth/forgot', email='ann@example.com'); time.sleep(.7)
tok = link(mail('Ann@Example.com'), '#')
sql("UPDATE password_resets SET expires_at = datetime('now', '-1 second')")
expect('reset: expired link', post('/auth/reset', token=tok, password='fourth-pass'), 400, 'invalid')
check('forgot is rate-limited per IP', [call('POST', '/auth/forgot', {'email': 'z@example.com'}, ip='9.9.9.9')[0] for _ in range(6)] == [200] * 5 + [429])

# --- email change
patch = lambda **b: call('PATCH', '/api/v1/me', b, a['token'])[:2]
expect('email change needs the password', patch(email='ann2@example.com'), 403, 'password_needed')
expect('email change: wrong password', patch(email='ann2@example.com', current_password='zzz'), 403, 'wrong_password')
expect('email change: taken', patch(email='BOB@example.com', current_password='third-pass'), 409, 'taken_email')
expect('email change: not an address', patch(email='nope', current_password='third-pass'), 400, 'bad_email')
expect('nickname: taken', patch(nickname='bob', email='Ann@Example.com'), 409, 'taken_nickname')
st, d = patch(nickname='Anna', email='ann2@example.com', current_password='third-pass')
check('email change: pending', st == 200 and d['email_pending'] == 'ann2@example.com', d)
check('…old address stays until confirmed', call('GET', '/api/v1/me', token=a['token'])[1]['email'] == 'Ann@Example.com')
tok = link(mail('ann2@example.com'), '#')
expect('email change: check', post('/auth/email_check', token=tok), 200)
expect('email change: confirm', post('/auth/email', token=tok), 200)
expect('email change: link works once', post('/auth/email', token=tok), 400, 'invalid')
m = call('GET', '/api/v1/me', token=a['token'])[1]
check('…new address and nickname in place', (m['email'], m['nickname']) == ('ann2@example.com', 'Anna'), m)
time.sleep(.3)
check('old address is told', 'ann2@example.com' in mail('Ann@Example.com')['text'])

# --- notifications can be removed again
sid = call('POST', '/api/v1/notifications', {'type': 'email', 'target': 'n@example.com'}, a['token'])[1].get('id')
expect('delete a notification subscription', call('DELETE', f'/api/v1/notifications/{sid}', token=a['token']), 200)


# --- Google
def google(**who):
    h.FAKE.update({'claims': {}, 'email_verified': True, **who})
    d = post('/auth/google/start', start=1)[1]
    loc = call('GET', d['url'])[2]['Location']               # fake Google → callback
    page = call('GET', loc)                                  # callback → app
    assert page[0] == 200, page          # a redirect would be swallowed by server_https.py
    loc = json.loads(re.search(r'location\.replace\((.*?)\)<', page[1])[1])
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).fragment))
    assert q['state'] == d['state'], loc
    return q


fin = lambda q: post('/auth/google/finish', code=q['code'], state=q['state'])
check('config: Google on', call('GET', '/auth/config')[1] == {'google': True})
q = google()
st, d = fin(q)
check('new address → pick names', st == 200 and d['next'] == 'signup' and d['username'] == 'gina', d)
expect('a code/state pair works once', fin(q), 400, 'google_failed')
expect('Google sign-up: taken username', post('/auth/google/signup', ticket=d['ticket'], username='bob', nickname='g'), 409, 'taken_username')
st, g = post('/auth/google/signup', ticket=d['ticket'], username='gina', nickname='Gina')
check('Google sign-up signs in', st == 201 and me(g['token']) == 200, g)
expect('ticket works once', post('/auth/google/signup', ticket=d['ticket'], username='gina2', nickname='g2'), 400)
check('next Google login goes straight in', fin(google())[1].get('username') == 'gina')
expect('no password set: password login refused', post('/auth/login', username='gina', password='anything1'), 401)
expect('no password set: change refused, not a crash', call('PATCH', '/api/v1/me/password', {'current_password': 'a', 'new_password': 'gina-pass-1'}, g['token']), 403)
st, d = fin(google(sub='g-bob', email='Bob@example.com'))
check('existing address → never linked silently', d.get('next') == 'link' and 'token' not in d, d)
expect('link: wrong password', post('/auth/google/link', ticket=d['ticket'], password='wrong'), 403, 'wrong_password')
check('link: right password', post('/auth/google/link', ticket=d['ticket'], password='bob-pass-1')[1].get('username') == 'bob')
check('linked account signs in with Google', fin(google())[1].get('username') == 'bob')
expect('unverified Google address refused', fin(google(sub='g-9', email='u@example.com', email_verified=False)), 400, 'google_email')
for name, bad in (('aud', {'aud': 'other'}), ('iss', {'iss': 'evil'}), ('nonce', {'nonce': 'x'}), ('exp', {'exp': 1})):
    expect(f'ID token with wrong {name} refused', fin(google(claims=bad)), 400, 'google_failed')
evil = call('GET', '/auth/google/callback?state=' + urllib.parse.quote('</script><script>alert(1)//"'))[1]
check('callback page can not be injected into', evil.count('<script') == 1 and evil.count('</script') == 1, evil)
expect('unknown state refused', post('/auth/google/finish', code='c', state='s'), 400, 'google_failed')
h.google_login.GOOGLE_CLIENT_SECRET = ''
expect('not configured: refused', post('/auth/google/start', start=1), 404, 'google_off')
check('not configured: button hidden', call('GET', '/auth/config')[1] == {'google': False})

# --- account deletion takes the new rows along
uid = sql("SELECT id FROM users WHERE username = 'ann'")[0][0]
post('/auth/forgot', email='ann2@example.com'); time.sleep(.7)
h.server_cdn._delete_account(uid)
check('deleting the account removes its reset links', not sql('SELECT 1 FROM password_resets WHERE user_id = ?', uid))
log = open(f'{h.TMP}/cdn.log').read()
check('no token, password or stack trace in the log', not re.search(r'auth/(reset|email)#|third-pass|Traceback', log), h.TMP)

print(f'{total - fails}/{total}')
if not fails:
    shutil.rmtree(h.TMP, ignore_errors=True)
sys.exit(bool(fails))
