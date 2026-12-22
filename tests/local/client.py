"""Starts harness.py and gives the test scripts their HTTP/mail/SQL helpers."""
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


def finish():
    log = open(f'{h.TMP}/cdn.log').read()
    check('no token, password or stack trace in the log',
          not re.search(r'auth/\w+#|third-pass|zoe-pass|Traceback', log), h.TMP)
    print(f'{total - fails}/{total}')
    if not fails:
        shutil.rmtree(h.TMP, ignore_errors=True)
    sys.exit(bool(fails))
