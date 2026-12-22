"""Policy enforcement, data export, deleting, recovering and purging accounts.

    python3 tests/local/account_flow.py
"""
import io, os, time, urllib.error, urllib.parse, urllib.request, zipfile

from client import call, check, expect, finish, h, link, mail, post, sql

accounts = h.server_cdn.accounts
FD = os.path.join(h.TMP, 'serve', 'FluxDrop')
PASS = 'zoe-pass-1'


def signup(name, accept=True):
    post('/auth/register', username=name, nickname=name, email=f'{name}@example.com', password=PASS)
    post('/auth/verify', token=link(mail(f'{name}@example.com'), '?token='))
    d = post('/auth/login', username=name, password=PASS)[1]
    if accept:
        s = call('GET', '/api/v1/policy/status', token=d['token'])[1]
        call('POST', '/api/v1/policy/accept', {'tos': s['current_tos'], 'pp': s['current_pp']}, d['token'])
    return d['id'], d['token']


def put(uid, rel, text='hello'):
    path = os.path.join(FD, str(uid), rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)
    return path


def init(tok, name='u.bin', **kw):
    return call('POST', '/api/v1/upload_session/init', {'filename': name, 'dest_path': '/' + name, 'total_size': 10,
                'total_chunks': 1, 'owner_type': 'user', **kw}, tok)


me = lambda tok: call('GET', '/api/v1/me', token=tok)[0]
login = lambda name: post('/auth/login', username=name, password=PASS)
parked = lambda: sorted(os.listdir(accounts.DELETED_ROOT)) if os.path.isdir(accounts.DELETED_ROOT) else []

# --- without accepting: no uploads or shares, everything else works
uid, tok = signup('zoe', accept=False)
put(uid, 'docs/a.txt'); put(uid, '.trash/old.txt', 'trash')
share = lambda t, **kw: call('POST', '/api/v1/shares', {'path': '/docs', 'is_dir': True, **kw}, t)
expect('not accepted: upload refused', init(tok), 403, 'policy')
expect('not accepted: CatBox upload session refused', init(tok, owner_type='catbox'), 403, 'policy')
expect('not accepted: share refused', share(tok), 403, 'policy')
expect('not accepted: tar upload refused', call('POST', '/api/v1/upload_session/batch_tar?dest_path=/x', {}, tok), 403, 'policy')
expect('not accepted: form upload refused', call('POST', '/api/v1/upload/', {}, tok), 403, 'policy')
check('not accepted: files can be listed', call('GET', '/api/v1/list/', token=tok)[0] == 200)
st, d, _ = call('GET', '/api/v1/me/export', token=tok)
check('not accepted: data can be exported', st == 200 and d['profile']['username'] == 'zoe', d)
job = call('GET', '/api/v1/zip_meta/', token=tok)[1]
for _ in range(50):
    z = call('GET', job['poll_url'], token=tok)[1]
    if z.get('status') != 'scanning':
        break
    time.sleep(.1)
check('not accepted: the whole storage downloads as a ZIP', z.get('status') == 'ready' and 'FluxDrop' in str(z), z)
names = zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(h.BASE + z['url'], timeout=20).read())).namelist()
check('…without the trash', any('a.txt' in x for x in names) and not any('old.txt' in x for x in names), names)
s = call('GET', '/api/v1/policy/status', token=tok)[1]
call('POST', '/api/v1/policy/accept', {'tos': s['current_tos']}, tok)
expect('one of the two is not enough', share(tok), 403, 'policy')
call('POST', '/api/v1/policy/accept', {'pp': s['current_pp']}, tok)
st, sh, _ = share(tok)
check('accepted: sharing works', st == 201, sh)
st, up, _ = init(tok)
check('accepted: upload works', st == 200 and 'upload_token' in up, up)
versions, h.server_cdn._POLICY_VERSIONS_FILE = h.server_cdn._POLICY_VERSIONS_FILE, '/nonexistent'
sql("UPDATE policy_acceptances SET version = 'x' WHERE policy_type = 'pp'")
check('unreadable versions.json does not block everyone', share(tok)[0] == 201)
h.server_cdn._POLICY_VERSIONS_FILE = versions
sql("UPDATE policy_acceptances SET version = ? WHERE policy_type = 'pp'", s['current_pp'])

# --- export
other_id, other = signup('otto')
page = '/share/' + sh['token']
check('share opens', call('GET', page, token=other)[0] == 200)
st, d, _ = call('GET', '/api/v1/me/export', token=tok)
text = str(d)
check('export: links, visits, policies', any(x['url'].endswith(sh['token']) for x in d['share_links'])
      and d['share_link_visits'] and len(d['policies_accepted']) == 2, d)
check('export: no secrets, no visitor names', not any(x in text for x in ('otto', '$2b$', tok, 'token_hash')), text)
expect('export needs a session', call('GET', '/api/v1/me/export'), 401)

# --- deleting with the password
os.makedirs(accounts.CATBOX_ROOT, exist_ok=True)
box = os.path.join(accounts.CATBOX_ROOT, 'abc123.png')
open(box, 'w').write('img')
h.server_cdn.catbox_record_upload('abc123.png', uid, 'cat.png', 3)
check('me: counts CatBox files', call('GET', '/api/v1/me', token=tok)[1]['catbox_files'] == 1)
dl = h.server_cdn._mint_download_token('/docs/a.txt', uid)
delete = lambda t, **b: call('POST', '/api/v1/me/delete', b, t)
expect('delete: password needed', delete(tok), 403, 'wrong_password')
expect('delete: wrong password', delete(tok, password='nope-nope'), 403, 'wrong_password')
check('…nothing happened', me(tok) == 200 and not parked())
st, d, _ = delete(tok, password=PASS, catbox=True)
check('delete: 30 days', st == 200 and abs(d['until'] - time.time() - 30 * 86400) < 60, d)
check('signed out', me(tok) == 401)
check('files left the usual path', not os.path.exists(os.path.join(FD, str(uid))))
check('…and are parked, CatBox ones too', len(parked()) == 2 and not os.path.exists(box), parked())
check('parked folder is private', oct(os.stat(accounts.DELETED_ROOT).st_mode)[-3:] == '700')
check('share link is dead', call('GET', page)[0] == 404)
check('share upload into it is dead', init(other, owner_type='share', share_token=sh['token'])[0] == 404)
check('download token is dead', call('GET', f'/api/v1/download/docs/a.txt?dl_token={dl}')[0] in (401, 403, 404))
check('unfinished upload is gone', not sql('SELECT 1 FROM upload_sessions WHERE upload_token = ?', up['upload_token']))
expect('parked files are not reachable by path', call('GET', f'/api/v1/list/FluxDrop/.deleted_accounts/{parked()[0]}', token=other), 403)
q = lambda p: urllib.parse.quote(p, safe='')
put(other_id, 'mine.txt'); third_id, third = signup('tess')
leaks = [f'{verb} {p}' for verb in ('list', 'download', 'foldersize', 'zip_meta', 'fileinfo', 'archive_tree')
         for base in (f'../.deleted_accounts/{parked()[0]}', f'../{other_id}', f'FluxDrop/{third_id}/../{other_id}', '..')
         for p in (base, q(base), '/' + base, q(base + '/mine.txt'))
         if call('GET', f'/api/v1/{verb}/{p}', token=third)[0] not in (400, 403, 404)]
check("…nor with .. — neither parked files nor another user's", not leaks, leaks)
bound = '----x'
req = urllib.request.Request(f'{h.BASE}/api/v1/upload/{q(f"../{other_id}/evil")}', method='POST', headers={
    'Authorization': 'Bearer ' + third, 'Content-Type': f'multipart/form-data; boundary={bound}'}, data=(
    f'--{bound}\r\nContent-Disposition: form-data; name="fileToUpload"; filename=".placeholder"\r\n\r\n\r\n--{bound}--\r\n').encode())
try:
    st = urllib.request.urlopen(req, timeout=20).status
except urllib.error.HTTPError as e:
    st = e.code
check("no folders in another user's area", st == 400 and not os.path.exists(os.path.join(FD, str(other_id), 'evil')), st)
put(third_id, 'x.txt'); put(third_id, '.trash/thrown-away.txt')
root = call('POST', '/api/v1/shares', {'path': '/', 'is_dir': True}, third)[1]['token']
listing = call('GET', f'/share/{root}')
check('a share of the whole storage hides the trash', 'x.txt' in listing[1] and '.trash' not in listing[1]
      and call('GET', f'/share/{root}/.trash')[0] in (403, 404) and call('GET', f'/share/{root}/.trash/thrown-away.txt')[0] in (403, 404))
sql("INSERT INTO sessions (user_id, session_token, expires_at) VALUES (?, ?, datetime('now', '+1 day'))", uid,
    h.server_cdn._hash_session_token('stray'))
check('even a leftover session does not work', me('stray') == 401)
time.sleep(.3)
check('confirmation by email names the date', time.strftime('%Y-%m-%d', time.gmtime(d['until'])) in mail('zoe@example.com')['text'])
expect('name and email stay reserved', post('/auth/register', username='zoe', nickname='z2', email='z2@example.com', password=PASS), 409, 'taken_username')

# --- trash that expires while the account is parked is left alone
sql("INSERT INTO trash_items (user_id, original_path, trash_path, deleted_at) VALUES (?, '/old.txt', ?, 1)", uid,
    os.path.join(FD, str(uid), '.trash', 'old.txt'))
h.server_cdn._trash_purge_expired()
check('trash rows wait for the recovery', len(sql('SELECT 1 FROM trash_items WHERE user_id = ?', uid)) == 1)

# --- recovering: sign in → emailed link → accept both policies
expect('wrong password says nothing about the deletion', post('/auth/login', username='zoe', password='nope-nope'), 401, 'bad_login')
st, d = login('zoe')
check('signing in only offers recovery', st == 403 and d['code'] == 'deleted' and 'token' not in d, d)
expect('the ticket itself recovers nothing', post('/auth/recover', token=d['ticket'], tos=s['current_tos'], pp=s['current_pp']), 400, 'invalid')
expect('recover: made-up ticket', post('/auth/recover_send', ticket='x' * 43), 400, 'invalid')
expect('recover: send the link', post('/auth/recover_send', ticket=d['ticket']), 200)
rt = link(mail('zoe@example.com'), '#')
check('recover page loads', "MODE = 'recover'" in str(call('GET', '/auth/recover')[1]))
st, d = post('/auth/recover_check', token=rt)
check('recover: check', st == 200 and d == {'username': 'zoe', 'tos': s['current_tos'], 'pp': s['current_pp']}, d)
expect('recover: policies not accepted', post('/auth/recover', token=rt), 409, 'policy')
expect('recover: only the Terms', post('/auth/recover', token=rt, tos=d['tos']), 409, 'policy')
check('…still deleted', login('zoe')[0] == 403)
put(uid, 'stray.txt')                          # a request that was still running made the folder again
expect('recover', post('/auth/recover', token=rt, tos=d['tos'], pp=d['pp']), 200)
expect('recover: link works once', post('/auth/recover', token=rt, tos=d['tos'], pp=d['pp']), 400, 'invalid')
check('files are back, the leftover is not', open(os.path.join(FD, str(uid), 'docs/a.txt')).read() == 'hello'
      and not os.path.exists(os.path.join(FD, str(uid), 'stray.txt')))
check('CatBox file is back', open(box).read() == 'img')
check('share link works again', call('GET', page)[0] == 200)
st, z = login('zoe')
check('signing in works, policies recorded', st == 200 and share(z['token'])[0] == 201, z)

# --- forgotten password: reset, then recover
delete(z['token'], password=PASS)
check('CatBox files stay online when not asked', os.path.exists(box))
post('/auth/forgot', email='zoe@example.com'); time.sleep(.7)
expect('a deleted account can reset its password', post('/auth/reset', token=link(mail('zoe@example.com'), '#'), password=PASS), 200)
check('…but stays deleted', login('zoe')[1].get('code') == 'deleted')

# --- expired links
t2 = login('zoe')[1]['ticket']
sql("UPDATE account_links SET expires_at = datetime('now', '-1 second')")
expect('expired ticket', post('/auth/recover_send', ticket=t2), 400, 'invalid')

# --- purge
h.server_cdn.accounts.purge_deleted_accounts()
check('not purged early', sql('SELECT 1 FROM users WHERE id = ?', uid) and any(p.startswith(f'{uid}-') for p in parked()))
old = int(time.time()) - 31 * 86400
at = sql('SELECT deleted_at FROM users WHERE id = ?', uid)[0][0]
sql('UPDATE users SET deleted_at = ? WHERE id = ?', old, uid)
os.rename(f'{accounts.DELETED_ROOT}/{uid}-{at}', f'{accounts.DELETED_ROOT}/{uid}-{old}')
os.makedirs(f'{accounts.DELETED_ROOT}/999-{old}')              # deleted by an older version: no row
os.makedirs(f'{accounts.DELETED_ROOT}/keep-me')
check('purged after 30 days', accounts.purge_deleted_accounts() == 1)
left = {t: n for t in ('users', 'shared_links', 'sessions', 'policy_acceptances', 'trash_items', 'account_links')
        for n in sql(f"SELECT COUNT(*) FROM {t} WHERE {'id' if t == 'users' else 'owner_id' if t == 'shared_links' else 'user_id'} = ?", uid)[0] if n}
check('no rows left', not left, left)
check('no files left; unknown folders untouched', not any(p.startswith((f'{uid}-', '999-')) for p in parked()) and 'keep-me' in parked(), parked())
expect('the name is free again', post('/auth/register', username='zoe', nickname='zoe', email='zoe@example.com', password=PASS), 201)

# --- admin
aid, adm = signup('root1')
sql('UPDATE users SET is_admin = 1 WHERE id = ?', aid)
expect('the only admin can not delete themselves', delete(adm, password=PASS), 409, 'last_admin')
put(other_id, 'o.txt')
expect('admin deletes a user', call('DELETE', f'/api/v1/admin/users/{other_id}', token=adm), 200)
expect('…twice', call('DELETE', f'/api/v1/admin/users/{other_id}', token=adm), 409, 'already_deleted')
check('the user can not recover it', login('otto')[1].get('code') == 'closed' and 'ticket' not in login('otto')[1])
n = len(h.MAILS); post('/auth/forgot', email='otto@example.com'); time.sleep(.6)
check('…nor get a reset mail', len(h.MAILS) == n)
row = next(u for u in call('GET', '/api/v1/admin/users', token=adm)[1]['users'] if u['id'] == other_id)
check('admin list shows who deleted it and until when', row['deleted_by'] == 'admin' and row['deleted_until'] > time.time(), row)
bob_id, bob = signup('bob')
expect('restore is for admins', call('POST', f'/api/v1/admin/users/{other_id}/restore', {}, bob), 403)
expect('admin restores', call('POST', f'/api/v1/admin/users/{other_id}/restore', {}, adm), 200)
check('restored with files', login('otto')[0] == 200 and os.path.exists(os.path.join(FD, str(other_id), 'o.txt')))
expect('restoring a normal account', call('POST', f'/api/v1/admin/users/{other_id}/restore', {}, adm), 404)

# --- account without a password (Google): confirmed by email
sql("UPDATE users SET password_hash = '' WHERE id = ?", bob_id)
st, d, _ = delete(bob)
check('no password: a link is sent, nothing deleted', st == 200 and d == {'email_sent': True} and me(bob) == 200, d)
bt = link(mail('bob@example.com'), '#')
expect('delete link: check', post('/auth/delete_check', token=bt), 200)
expect('a delete link can not recover', post('/auth/recover_check', token=bt), 400, 'invalid')
expect('delete link: confirm', post('/auth/delete', token=bt), 200)
check('…deleted', me(bob) == 401)
expect('delete link works once', post('/auth/delete', token=bt), 400, 'invalid')

finish()
