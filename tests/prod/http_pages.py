"""HTTP-level checks of share pages, report page, policy links, og tags on fluxdrop.me.
Uses the shared test account only to create one throwaway file share, removed at the end."""
import os, json, re, time, uuid, urllib.request, urllib.error
from urllib.parse import quote

BASE = os.getenv('FLUXDROP_BASE', 'https://fluxdrop.me')
TOKEN = open(os.path.expanduser(os.getenv('FLUXDROP_TEST_TOKEN_FILE', '~/credentials_testing_token'))).read().strip()
ROOT = f'/claude-http-{int(time.time())}'
results = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(NoRedirect)


def req(method, path, body=None, headers=None, raw=None, auth=False):
    h = dict(headers or {})
    if auth:
        h['Authorization'] = 'Bearer ' + TOKEN
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        h['Content-Type'] = 'application/json'
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with _opener.open(r, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('PASS ' if cond else 'FAIL ') + name + (f'  [{detail}]' if detail and not cond else ''))


BROWSER = {'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8', 'Sec-Fetch-Dest': 'document',
           'Accept-Language': 'uk'}
CURL = {'Accept': '*/*', 'User-Agent': 'curl/8.5.0'}
CONTENT = b'%PDF-test? no: plain text body for the share check\n'

tok = None
try:
    req('POST', '/api/v1/mkdir', {'path': ROOT}, auth=True)
    b = uuid.uuid4().hex
    raw = (f'--{b}\r\nContent-Disposition: form-data; name="fileToUpload"; filename="note.txt"\r\n'
           f'Content-Type: text/plain\r\n\r\n').encode() + CONTENT + f'\r\n--{b}--\r\n'.encode()
    req('POST', '/api/v1/upload' + quote(ROOT), raw=raw, auth=True,
        headers={'Content-Type': f'multipart/form-data; boundary={b}'})
    st, _, body = req('POST', '/api/v1/shares', {'path': ROOT + '/note.txt', 'is_dir': False,
                                                 'allow_preview': True}, auth=True)
    d = json.loads(body)
    tok = d.get('token') or (d.get('url', '').rstrip('/').split('/')[-1])
    check('create file share', bool(tok), body[:120])

    # ── V0.22.0.46: content negotiation on a file share ──
    st, h, body = req('GET', f'/share/{tok}', headers=BROWSER)
    html = body.decode('utf-8', 'replace')
    check('browser → HTML page (200)', st == 200 and 'text/html' in h.get('Content-Type', ''), (st, h.get('Content-Type')))
    check('page shows file name + Download', 'note.txt' in html and '?download=1' in html)
    check('page has og:title / og:image', 'og:title' in html and 'og:image' in html)
    check('page footer links TOS / PP', '/?policy=tos' in html and '/?policy=pp' in html)
    check('Vary: Accept, Sec-Fetch-Dest', 'Sec-Fetch-Dest' in h.get('Vary', ''), h.get('Vary'))
    check('page in Ukrainian for Accept-Language: uk', 'lang="uk"' in html)
    st, h, body = req('GET', f'/share/{tok}', headers=CURL)
    check('curl → raw file bytes', st == 200 and body == CONTENT, (st, body[:40]))
    st, h, body = req('GET', f'/share/{tok}?download=1', headers=BROWSER)
    check('?download=1 in a browser → file as attachment',
          st == 200 and body == CONTENT and 'attachment' in h.get('Content-Disposition', ''),
          (st, h.get('Content-Disposition')))
    st, h, body = req('GET', f'/share/{tok}?preview=1', headers=BROWSER)
    check('?preview=1 → file inline', st == 200 and body == CONTENT and 'attachment' not in h.get('Content-Disposition', ''),
          (st, h.get('Content-Disposition')))
    st, h, body = req('HEAD', f'/share/{tok}', headers=CURL)
    check('HEAD on share → 200, no body', st == 200 and body == b'', (st, len(body)))

    # ── not-found / bad token ──
    st, h, body = req('GET', '/share/doesnotexist123', headers=BROWSER)
    html = body.decode('utf-8', 'replace')
    check('unknown token → 404 page with app + policy links',
          st == 404 and 'href="/"' in html and '/?policy=pp' in html, st)

    # ── report page without JS (V0.22.0.47) ──
    st, h, body = req('GET', '/report?lang=uk', headers=BROWSER)
    html = body.decode('utf-8', 'replace')
    check('/report renders the form server-side', st == 200 and re.search(r'<form[^>]+method="post"[^>]+action="/report', html) is not None, st)
    check('/report in Ukrainian with EN/УКР links', 'lang="uk"' in html and 'УКР' in html and 'href="/report?lang=en"' in html)
    check('/report POST without fields → form again with an error (400)',
          req('POST', '/report?lang=en', raw=b'url=&reason=',
              headers={'Content-Type': 'application/x-www-form-urlencoded'})[0] == 400)

    # ── policy links + app pages ──
    st, h, body = req('GET', '/?policy=tos', headers=BROWSER)
    check('/?policy=tos → app shell 200', st == 200 and b'<html' in body.lower()[:500] or st == 200, st)
    st, h, body = req('GET', '/', headers=BROWSER)
    html = body.decode('utf-8', 'replace')
    check('landing page has og:site_name + og:image + canonical',
          'og:site_name' in html and 'og:image' in html and 'rel="canonical"' in html)
    st, h, body = req('GET', '/status', headers=BROWSER)
    check('status page has og tags', st == 200 and b'og:title' in body, st)

    # ── V0.22.0.50: legacy app path, source maps ──
    st, h, _ = req('GET', '/fluxdrop_pp/?policy=pp', headers=BROWSER)
    check('/fluxdrop_pp/?policy=pp → 308 /?policy=pp', st == 308 and h.get('Location', '').endswith('/?policy=pp'),
          (st, h.get('Location')))
    st, h, body = req('GET', '/fluxdrop_pp/script.js.map', headers=CURL)
    check('script.js.map has no local folder path', st == 200 and b'media/arsen' not in body[:2000], st)
    st, h, _ = req('GET', '/fluxdrop_pp/offline.html', headers=BROWSER)
    check('/fluxdrop_pp/offline.html still served (200)', st == 200, st)
finally:
    if tok:
        req('DELETE', f'/api/v1/shares/{tok}', auth=True)
    req('POST', '/api/v1/trash', {'path': ROOT}, auth=True)
    st, _, body = req('GET', '/api/v1/trash', auth=True)
    for i in json.loads(body).get('items', []):
        if i['original_path'].startswith(ROOT):
            req('DELETE', f"/api/v1/trash/{i['id']}", auth=True)
    st, _, body = req('GET', '/api/v1/list/', auth=True)
    print('cleanup: folder gone =', ROOT.lstrip('/') not in [e['name'] for e in json.loads(body).get('entries', [])])
    print(f'\n{sum(r[1] for r in results)}/{len(results)} passed')
