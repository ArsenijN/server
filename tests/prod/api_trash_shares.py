"""Read/write checks against fluxdrop.me with the shared test account.
Everything happens inside one fresh folder /claude-test-<ts>, removed at the end.
"""
import os, json, time, uuid, urllib.request, urllib.error
from urllib.parse import quote

BASE = os.getenv('FLUXDROP_BASE', 'https://fluxdrop.me')
TOKEN = open(os.path.expanduser(os.getenv('FLUXDROP_TEST_TOKEN_FILE', '~/credentials_testing_token'))).read().strip()
ROOT = f'/claude-test-{int(time.time())}'
results = []


def req(method, path, body=None, headers=None, raw=None, auth=True):
    h = dict(headers or {})
    if auth:
        h['Authorization'] = 'Bearer ' + TOKEN
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        h['Content-Type'] = 'application/json'
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


def check(name, cond, detail=''):
    results.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + (f'  [{detail}]' if detail and not cond else ''))


def upload(dir_path, name, content: bytes):
    b = uuid.uuid4().hex
    raw = (f'--{b}\r\nContent-Disposition: form-data; name="fileToUpload"; filename="{name}"\r\n'
           f'Content-Type: application/octet-stream\r\n\r\n').encode() + content + f'\r\n--{b}--\r\n'.encode()
    return req('POST', '/api/v1/upload' + quote(dir_path), raw=raw,
               headers={'Content-Type': f'multipart/form-data; boundary={b}'})


def share(path, is_dir):
    st, body = req('POST', '/api/v1/shares', {'path': path, 'is_dir': is_dir, 'allow_preview': True})
    d = json.loads(body) if body.startswith('{') else {}
    return st, d.get('token') or d.get('share', {}).get('token') or (d.get('url', '').rstrip('/').split('/')[-1] or None), body


def share_page(token, sub=''):
    return req('GET', f'/share/{token}{sub}', auth=False,
               headers={'Accept': 'text/html', 'Sec-Fetch-Dest': 'document', 'Accept-Language': 'en'})


def shares_by_token():
    st, body = req('GET', '/api/v1/shares')
    return {s['token']: s for s in json.loads(body).get('shares', [])}


def trash(path):
    st, body = req('POST', '/api/v1/trash', {'path': path})
    return st, body


def trash_items():
    st, body = req('GET', '/api/v1/trash')
    return json.loads(body).get('items', [])


def trash_id_for(orig):
    ids = [i['id'] for i in trash_items() if i['original_path'] == orig]
    return ids[0] if ids else None


try:
    # ── setup ──
    st, body = req('POST', '/api/v1/mkdir', {'path': ROOT + '/docs'})
    check('mkdir test folder', st in (200, 201), f'{st} {body[:120]}')
    st, body = upload(ROOT + '/docs', 'a.txt', b'hello from the test\n')
    check('upload a.txt', st in (200, 201), f'{st} {body[:160]}')

    st, tok_dir, b1 = share(ROOT + '/docs', True)
    st2, tok_file, b2 = share(ROOT + '/docs/a.txt', False)
    check('create folder share', bool(tok_dir), b1[:160])
    check('create file share', bool(tok_file), b2[:160])

    st, _ = share_page(tok_dir)
    check('folder share works before trash', st == 200, st)
    st, _ = share_page(tok_file)
    check('file share works before trash', st == 200, st)

    # ── V0.22.0.52: trash pauses links, page says it may come back ──
    st, body = trash(ROOT + '/docs')
    check('trash the shared folder', st == 200, f'{st} {body[:120]}')
    st, body = share_page(tok_dir)
    check('folder link → 404 while trashed', st == 404, st)
    check('folder link page says "trash … work again"', 'trash' in body.lower() and 'again' in body.lower(), body[:0])
    st, body = share_page(tok_file)
    check('file link (inside trashed folder) → 404 trashed text', st == 404 and 'trash' in body.lower(), st)
    sh = shares_by_token()
    check('links list: folder link target_state=trashed', sh.get(tok_dir, {}).get('target_state') == 'trashed',
          sh.get(tok_dir, {}).get('target_state'))
    check('links list: file link target_state=trashed', sh.get(tok_file, {}).get('target_state') == 'trashed',
          sh.get(tok_file, {}).get('target_state'))

    tid = trash_id_for(ROOT + '/docs')
    st, body = req('POST', f'/api/v1/trash/{tid}/restore')
    check('restore the folder', st == 200, f'{st} {body[:120]}')
    st, _ = share_page(tok_dir)
    check('folder link works again after restore', st == 200, st)
    st, _ = share_page(tok_file)
    check('file link works again after restore', st == 200, st)
    sh = shares_by_token()
    check('links list: state cleared after restore', sh.get(tok_dir, {}).get('target_state') is None,
          sh.get(tok_dir, {}).get('target_state'))

    trash(ROOT + '/docs')
    tid = trash_id_for(ROOT + '/docs')
    st, body = req('DELETE', f'/api/v1/trash/{tid}')
    check('delete trashed folder forever', st == 200, f'{st} {body[:120]}')
    sh = shares_by_token()
    check('both links removed with it', tok_dir not in sh and tok_file not in sh,
          f'dir={tok_dir in sh} file={tok_file in sh}')

    # ── V0.22.0.54: restore onto a taken name ──
    req('POST', '/api/v1/mkdir', {'path': ROOT + '/c'})
    upload(ROOT + '/c', 'b.txt', b'old\n')
    trash(ROOT + '/c/b.txt')
    upload(ROOT + '/c', 'b.txt', b'new\n')
    tid = trash_id_for(ROOT + '/c/b.txt')
    st, body = req('POST', f'/api/v1/trash/{tid}/restore')
    d = json.loads(body) if body.startswith('{') else {}
    check('restore onto taken name → 409 code=exists', st == 409 and d.get('code') == 'exists', f'{st} {body[:160]}')
    check('suggests "b (2).txt"', d.get('suggested') == 'b (2).txt', d.get('suggested'))
    st, body = req('POST', f'/api/v1/trash/{tid}/restore', {'new_name': d.get('suggested', 'b (2).txt')})
    check('restore under suggested name', st == 200 and '/c/b (2).txt' in body, f'{st} {body[:160]}')
    st, body = req('GET', '/api/v1/list' + quote(ROOT + '/c'))
    names = sorted(e['name'] for e in json.loads(body).get('entries', []))
    check('folder now has b.txt and b (2).txt', names == ['b (2).txt', 'b.txt'], names)
    st, body = req('POST', f'/api/v1/trash/{tid}/restore', {'new_name': '../escape'})
    check('restore rejects a name with a slash', st != 200, st)
finally:
    # ── cleanup: the whole test folder, then its trash entry ──
    st, _ = trash(ROOT)
    tid = trash_id_for(ROOT)
    if tid:
        req('DELETE', f'/api/v1/trash/{tid}')
    left = [i for i in trash_items() if i['original_path'].startswith(ROOT)]
    for i in left:
        req('DELETE', f"/api/v1/trash/{i['id']}")
    st, body = req('GET', '/api/v1/list/')
    gone = ROOT.lstrip('/') not in [e['name'] for e in json.loads(body).get('entries', [])]
    stray = [s for s in shares_by_token().values() if s['path'].startswith(ROOT)]
    print(f'cleanup: folder gone={gone}, trash entries left={len([i for i in trash_items() if i["original_path"].startswith(ROOT)])}, stray links={len(stray)}')
    print(f'\n{sum(r[1] for r in results)}/{len(results)} passed')
