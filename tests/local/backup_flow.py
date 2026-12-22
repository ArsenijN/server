#!/usr/bin/env python3
"""Backup round trip: make a key, back up a running (WAL) database, open it again, and the ways
it must refuse. No root, no server and no network needed.

    python3 tests/local/backup_flow.py
"""
import datetime as dt
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]
TOOLS = REPO / 'server/services/backup'
failed = 0


def check(name, ok, detail=''):
    global failed
    failed += not ok
    print(('ok   ' if ok else 'FAIL ') + name + ('' if ok else f'\n     {detail}'))


def run(tool, *args, cwd=None, **env):
    r = subprocess.run(['bash', str(TOOLS / tool), *map(str, args)], cwd=cwd, text=True,
                       capture_output=True, env={**os.environ, **{k: str(v) for k, v in env.items()}})
    return r.returncode, r.stdout + r.stderr


def main():
    # The share has to be another filesystem than the site, as in real life.
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory(dir='/dev/shm') as b:
        base, share = pathlib.Path(a), pathlib.Path(b)
        site, files, tmp = base / 'site', base / 'files', base / 'tmp'
        secrets = site / 'Web/secrets'
        for d in (secrets / 'CDN_uploads', files / '3/sub', tmp, base / 'usb', base / 'usb2', base / 'other'):
            d.mkdir(parents=True)
        (site / 'Web/VERSION').write_text('9.9.9')
        (secrets / 'smtp.env').write_text('SMTP_SENDER_PASSWORD=hunter2')
        (secrets / 'CDN_uploads/big').write_text('x')
        (files / '3/sub/звіт 1.txt').write_text('hello')
        db = secrets / 'fluxdrop_users.db'
        live = sqlite3.connect(db)
        live.execute('PRAGMA journal_mode=WAL')
        live.execute('CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT)')
        live.execute("INSERT INTO users(email) VALUES ('ann@example.test')")
        live.commit()                                   # stays in the -wal file, connection open

        pw = 'correct horse'
        rc, out = run('fluxdrop-backup-key', base / 'usb', base / 'usb2', cwd=base, FLUXDROP_KEY_PASSPHRASE=pw)
        pub, key = base / 'fluxdrop-backup.pub.asc', base / 'usb/fluxdrop-backup-PRIVATE.asc'
        check('key pair is made, private key in both places', rc == 0 and pub.exists() and
              key.read_bytes() == (base / 'usb2/fluxdrop-backup-PRIVATE.asc').read_bytes(), out)
        check('the public file holds no private key', 'PRIVATE' not in pub.read_text())
        rc, _ = run('fluxdrop-backup-key', base / 'usb', cwd=base, FLUXDROP_KEY_PASSPHRASE=pw)
        check('an existing key is never overwritten', rc != 0)

        def backup(**over):
            cfg = dict(BACKUP_DIR=share, SITE_DIR=site, SITE_USER='nobody', FILES_ROOT=files,
                       BACKUP_PUBKEY=pub) | over
            conf = base / 'backup.env'
            conf.write_text(''.join(f"{k}='{v}'\n" for k, v in cfg.items()))
            return run('fluxdrop-backup', FLUXDROP_BACKUP_ENV=conf, TMPDIR=tmp)

        def stored():
            return sorted(p.name for p in share.iterdir())

        today = dt.date.today()
        def old(days):
            return f'fluxdrop-{today - dt.timedelta(days=days):%Y%m%d}-041500.tar.zst.gpg'
        sunday = next(d for d in range(20, 27) if (today - dt.timedelta(days=d)).isoweekday() == 7)
        weekday = sunday + 1
        old_sunday = sunday + 21
        keep, drop = {old(1), old(13), old(sunday)}, {old(weekday), old(old_sunday), old(400)}
        for n in keep | drop | {'someone-elses.txt'}:
            (share / n).write_text('old')
        before = stored()

        for name, over in {
            'share not mounted (same filesystem)': dict(BACKUP_DIR=base / 'other'),
            'share missing': dict(BACKUP_DIR=base / 'nowhere'),
            'data disk missing': dict(FILES_ROOT=base / 'nowhere'),
            'no public key': dict(BACKUP_PUBKEY=base / 'nokey'),
        }.items():
            rc, out = backup(**over)
            check(f'refuses: {name}', rc != 0 and 'ERROR' in out, out)
        bad = base / 'bad.db'
        live.execute('CREATE TABLE pad AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n '
                     'WHERE i<5000) SELECT i, hex(randomblob(40)) x FROM n')
        live.commit()
        live.execute('VACUUM INTO ?', (str(bad),))
        raw = bytearray(bad.read_bytes())
        raw[40960:61440] = os.urandom(20480)
        bad.write_bytes(raw)
        rc, out = backup(DB_FILE=bad)
        check('refuses: damaged database', rc != 0, out)
        check('failed runs keep every old backup and leave no partial file', stored() == before, stored())

        rc, out = backup()
        new = [n for n in stored() if n not in before]
        check('backup works', rc == 0 and len(new) == 1, out)
        if not new:
            return
        left = set(stored())
        check('recent and Sunday backups are kept, other files untouched', keep | {'someone-elses.txt'} <= left, left)
        check('expired backups are removed', not drop & left, drop & left)
        check('no temporary copies stay behind', not list(tmp.iterdir()), list(tmp.iterdir()))
        blob = (share / new[0]).read_bytes()
        check('the file is encrypted', b'ann@example' not in blob and b'hunter2' not in blob and b'SQLite' not in blob)

        rc, out = run('fluxdrop-backup-open', share / new[0], key, base / 'opened', FLUXDROP_KEY_PASSPHRASE=pw)
        o = base / 'opened'
        check('backup opens with the private key', rc == 0, out)
        if rc == 0:
            row = sqlite3.connect(o / 'fluxdrop_users.db').execute('SELECT email FROM users').fetchall()
            check('newest rows are there (from the -wal file)', row == [('ann@example.test',)], row)
            names = subprocess.run(['tar', '-tf', o / 'secrets.tar'], text=True, capture_output=True).stdout
            check('secrets are in, database and caches are not', 'secrets/smtp.env' in names
                  and '.db' not in names and 'CDN_uploads' not in names, names)
            check('file list has name and size', '3/sub/звіт 1.txt\t5\t' in (o / 'files.tsv').read_text())

        rc, _ = run('fluxdrop-backup-open', share / new[0], key, base / 'o2', FLUXDROP_KEY_PASSPHRASE='wrong')
        check('wrong passphrase does not open it', rc != 0 and not (base / 'o2').exists())
        (base / 'k2').mkdir()
        run('fluxdrop-backup-key', base / 'other', cwd=base / 'k2', FLUXDROP_KEY_PASSPHRASE=pw)
        rc, _ = run('fluxdrop-backup-open', share / new[0], base / 'other/fluxdrop-backup-PRIVATE.asc',
                    base / 'o3', FLUXDROP_KEY_PASSPHRASE=pw)
        check('another key does not open it', rc != 0 and not (base / 'o3').exists())
        t = bytearray(blob)
        t[len(t) // 2] ^= 1
        (base / 'tampered.gpg').write_bytes(t)
        rc, _ = run('fluxdrop-backup-open', base / 'tampered.gpg', key, base / 'o4', FLUXDROP_KEY_PASSPHRASE=pw)
        check('a changed file is rejected before unpacking', rc != 0 and not (base / 'o4').exists())

        # Alert: the real script, with a stand-in for the site's mailer.
        (site / 'Web/core').mkdir()
        (site / 'Web/config.py').write_text("CONTACT_EMAIL='op@example.test'\nSMTP_SENDER_EMAIL=''\n")
        (site / 'Web/core/mailer.py').write_text(
            "def send_plain(to, s, b):\n    print('SENT', to, s)\n    return 'FAILED' in s\n")
        conf = base / 'backup.env'
        rc, out = run('fluxdrop-backup-alert', FLUXDROP_BACKUP_ENV=conf)
        check('failure alert goes to the contact address', rc == 0 and 'SENT op@example.test FluxDrop backup FAILED' in out, out)
        rc, out = run('fluxdrop-backup-alert', '--test', FLUXDROP_BACKUP_ENV=conf)
        check('a mail that was not sent is reported as an error', rc == 1 and 'test message' in out, out)


main()
print(f'\n{failed} failed' if failed else '\nall passed')
sys.exit(bool(failed))
