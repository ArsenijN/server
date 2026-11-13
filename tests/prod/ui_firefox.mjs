// UI checks on fluxdrop.me in headless Firefox via WebDriver BiDi (no extra tools:
// Node's built-in WebSocket + Firefox's --remote-debugging-port).
// Uses the shared test account; everything lives in one /claude-ui-<ts> folder,
// removed at the end. Screenshots go to ./shots/.
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';

const BASE = process.env.FLUXDROP_BASE || 'https://fluxdrop.me';
const TOKEN = readFileSync((process.env.FLUXDROP_TEST_TOKEN_FILE || '~/credentials_testing_token').replace(/^~/, homedir()), 'utf8').trim();
const ROOT = `/claude-ui-${Math.floor(Date.now() / 1000)}`;
const PORT = 9333;
const HERE = new URL('.', import.meta.url).pathname;
const SHOTS = process.env.FLUXDROP_SHOTS || join(tmpdir(), 'fluxdrop-ui-shots');
mkdirSync(SHOTS, { recursive: true });
const results = [];
const check = (name, cond, detail = '') => {
    results.push([name, !!cond]);
    console.log((cond ? 'PASS ' : 'FAIL ') + name + (!cond && detail !== '' ? `  [${JSON.stringify(detail)}]` : ''));
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── API helpers (test account) ──
async function api(method, path, body) {
    const r = await fetch(BASE + path, {
        method, headers: { Authorization: 'Bearer ' + TOKEN, ...(body ? { 'Content-Type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    try { return { status: r.status, data: JSON.parse(text) }; } catch { return { status: r.status, data: text }; }
}
async function cleanup() {
    await api('POST', '/api/v1/trash', { path: ROOT });
    const t = await api('GET', '/api/v1/trash');
    for (const i of t.data.items || []) if (i.original_path.startsWith(ROOT)) await api('DELETE', `/api/v1/trash/${i.id}`);
    const s = await api('GET', '/api/v1/shares');
    for (const sh of s.data.shares || []) if (sh.path.startsWith(ROOT)) await api('DELETE', `/api/v1/shares/${sh.token}`);
    const l = await api('GET', '/api/v1/list/');
    return !(l.data.entries || []).some(e => '/' + e.name === ROOT);
}

// ── Firefox + BiDi ──
const profile = mkdtempSync(join(tmpdir(), 'ff-bidi-'));
const ff = spawn('firefox', ['--headless', '--no-remote', '--profile', profile,
    `--remote-debugging-port=${PORT}`, '--window-size=1280,900'], { stdio: ['ignore', 'ignore', 'pipe'] });
let ws, nextId = 1;
const pending = new Map();
async function connect() {
    for (let i = 0; i < 60; i++) {
        try {
            ws = new WebSocket(`ws://127.0.0.1:${PORT}/session`);
            await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
            ws.onmessage = ev => {
                const m = JSON.parse(ev.data);
                if (m.id && pending.has(m.id)) {
                    const { res, rej } = pending.get(m.id); pending.delete(m.id);
                    m.type === 'error' ? rej(new Error(m.error + ': ' + m.message)) : res(m.result);
                }
            };
            return;
        } catch { await sleep(500); }
    }
    throw new Error('could not connect to Firefox BiDi');
}
const send = (method, params = {}) => new Promise((res, rej) => {
    const id = nextId++; pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params }));
});
let ctx;
async function evaluate(expression) {
    const r = await send('script.evaluate', { expression, target: { context: ctx }, awaitPromise: true,
        resultOwnership: 'none' });
    if (r.type === 'exception') throw new Error('page exception: ' + (r.exceptionDetails?.text || ''));
    const v = r.result;
    return v.type === 'string' ? JSON.parse(v.value) : v.value;   // we always return JSON.stringify(...)
}
const js = body => evaluate(`(async () => JSON.stringify(await (async () => { ${body} })()))()`);
async function shot(name) {
    const r = await send('browsingContext.captureScreenshot', { context: ctx });
    writeFileSync(join(SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}
async function waitFor(body, ms = 15000) {
    const t0 = Date.now();
    while (Date.now() - t0 < ms) { if (await js(body)) return true; await sleep(250); }
    return false;
}

try {
    await connect();
    await send('session.new', { capabilities: {} });
    ctx = (await send('browsingContext.create', { type: 'tab' })).context;
    await send('browsingContext.setViewport', { context: ctx, viewport: { width: 1280, height: 900 } });

    // test folders via API
    await api('POST', '/api/v1/mkdir', { path: ROOT + '/up' });
    await api('POST', '/api/v1/mkdir', { path: ROOT + '/shared' });
    const shareRes = await api('POST', '/api/v1/shares', { path: ROOT + '/shared', is_dir: true });
    const shareTok = shareRes.data.token || (shareRes.data.url || '').split('/').pop();
    check('setup: shared test folder', !!shareTok, shareRes);
    // a second link: the links manager hides its filter bar with fewer than 2
    await api('POST', '/api/v1/shares', { path: ROOT + '/up', is_dir: true });

    // log in by token (same as the app after login); fix language so nothing syncs to the account
    await send('browsingContext.navigate', { context: ctx, url: BASE + '/', wait: 'complete' });
    await js(`localStorage.setItem('fluxdrop_token', ${JSON.stringify(TOKEN)});
              localStorage.setItem('fluxdrop_username', 'testprofile');
              localStorage.setItem('fluxdrop_lang', 'uk'); localStorage.setItem('fluxdrop_lang_synced', 'uk');
              localStorage.setItem('fluxdrop_upload_parallel', '3'); return true;`);
    await send('browsingContext.navigate', { context: ctx, url: BASE + '/files' + encodeURI(ROOT + '/up'), wait: 'complete' });
    const listed = await waitFor(`return !!document.getElementById('file-list') && !document.querySelector('#file-list [style*="fd-shimmer"]')
                                  && typeof currentPath === 'string' && currentPath === ${JSON.stringify(ROOT + '/up')};`, 20000);
    check('app opens the test folder logged in', listed);
    await shot('01-empty-folder');

    // ── V0.22.0.55: 30 small files, parallel 3, no skeleton flashing ──
    await js(`
        window.__skel = 0; window.__maxUp = 0;
        new MutationObserver(ms => { for (const m of ms) for (const n of m.addedNodes)
            if (n.nodeType === 1 && (n.matches?.('[style*="fd-shimmer"]') || n.querySelector?.('[style*="fd-shimmer"]'))) window.__skel++; })
            .observe(document.getElementById('file-list'), { childList: true, subtree: true });
        window.__sampler = setInterval(() => {
            const n = [...activeUploads.values()].filter(u => u.status === 'uploading').length;
            if (n > window.__maxUp) window.__maxUp = n;
        }, 50);
        const dt = new DataTransfer();
        for (let i = 0; i < 30; i++) dt.items.add(new File(['file ' + i + ' ' + 'x'.repeat(2000)], 'small-' + String(i).padStart(2, '0') + '.txt'));
        const inp = document.getElementById('upload-file');
        inp.files = dt.files;
        handleUploadForm({ preventDefault() {} });
        return true;`);
    await sleep(1500);
    await shot('02-uploading');
    const allDone = await waitFor(`return [...activeUploads.values()].filter(u => u.filename.startsWith('small-') && u.status === 'done').length >= 30;`, 180000);
    await sleep(2500);   // let the coalesced refresh land
    const up = await js(`clearInterval(window.__sampler);
        return { skel: window.__skel, maxUp: window.__maxUp,
                 rows: document.querySelectorAll('#file-list tbody tr').length,
                 statuses: [...activeUploads.values()].reduce((a, u) => (a[u.status] = (a[u.status] || 0) + 1, a), {}) };`);
    check('30 files uploaded', allDone, up.statuses);
    check('list shows all 30 files', up.rows === 30, up.rows);
    check('no skeleton rows while uploading (quiet refresh)', up.skel === 0, up.skel);
    check('setting 3 → up to 3 files at once', up.maxUp === 3, up.maxUp);
    await shot('03-uploaded');
    // dismiss any message modal from the queue
    await js(`document.querySelectorAll('#message-modal:not(.hidden) button').forEach(b => b.click()); return true;`);

    // setting 1 → one at a time
    await js(`localStorage.setItem('fluxdrop_upload_parallel', '1'); window.__maxUp = 0;
        window.__sampler = setInterval(() => {
            const n = [...activeUploads.values()].filter(u => u.status === 'uploading').length;
            if (n > window.__maxUp) window.__maxUp = n;
        }, 50);
        const dt = new DataTransfer();
        for (let i = 0; i < 6; i++) dt.items.add(new File(['one ' + i + 'y'.repeat(3000)], 'one-' + i + '.txt'));
        document.getElementById('upload-file').files = dt.files;
        handleUploadForm({ preventDefault() {} }); return true;`);
    await waitFor(`return [...activeUploads.values()].filter(u => u.filename.startsWith('one-') && u.status === 'done').length >= 6;`, 120000);
    const one = await js(`clearInterval(window.__sampler); return window.__maxUp;`);
    check('setting 1 → one file at a time', one === 1, one);
    await js(`document.querySelectorAll('#message-modal:not(.hidden) button').forEach(b => b.click()); return true;`);

    // ── V0.22.0.57: two uploads started together → ONE "done" notification with the total ──
    await js(`
        window.__notes = [];
        window.Notification = function (title, opts) { window.__notes.push((opts && opts.body) || ''); };
        window.Notification.permission = 'granted';
        document.hasFocus = () => false;
        localStorage.setItem('fluxdrop_upload_parallel', '2');
        const batch = (prefix, n) => {
            const dt = new DataTransfer();
            for (let i = 0; i < n; i++) dt.items.add(new File(['n ' + i + 'z'.repeat(1500)], prefix + i + '.txt'));
            document.getElementById('upload-file').files = dt.files;
            handleUploadForm({ preventDefault() {} });
        };
        batch('runA-', 5);
        batch('runB-', 7);
        return true;`);
    await waitFor(`return [...activeUploads.values()].filter(u => /^run[AB]-/.test(u.filename) && u.status === 'done').length >= 12;`, 120000);
    await sleep(1500);
    const notes = await js(`return window.__notes;`);
    check('two uploads together → one notification', notes.length === 1, notes);
    check('notification counts all 12 files', notes.length >= 1 && /\b12\b/.test(notes[notes.length - 1]), notes);
    await js(`document.querySelectorAll('#message-modal:not(.hidden) button').forEach(b => b.click()); return true;`);

    // ── V0.22.0.52: trash warning names the share links ──
    await js(`window.deleteItem(${JSON.stringify(ROOT + '/shared')}); return true;`);
    await waitFor(`return !!document.getElementById('fd-confirm-no');`, 8000);
    await sleep(300);
    const confirmText = await js(`return document.getElementById('fd-confirm-no')?.closest('.modal-content')?.innerText || '';`);
    check('trash confirm mentions the share link', /посилан/i.test(confirmText) && /1/.test(confirmText), confirmText);
    await shot('04-trash-confirm');
    await js(`document.getElementById('fd-confirm-no').click(); return true;`);

    // ── links manager: trashed badge + "not working" filter ──
    await api('POST', '/api/v1/trash', { path: ROOT + '/shared' });
    await js(`openShareManager(); return true;`);
    await waitFor(`return !!document.querySelector('.sm-card[data-token=${JSON.stringify(shareTok)}]');`, 15000);
    await sleep(500);
    const sm = await js(`const c = document.querySelector('.sm-card[data-token=${JSON.stringify(shareTok)}]');
        const f = document.querySelector('.sm-filter[data-filter="broken"]');
        return { badge: c?.querySelector('.sm-badge')?.textContent.trim(), title: c?.querySelector('.sm-badge')?.title,
                 filter: f?.textContent.trim() };`);
    check('links manager badge "У кошику"', /У кошику/.test(sm.badge || ''), sm);
    check('"Не працюють" filter present with a count', /Не працюють\s*\d+/.test(sm.filter || ''), sm.filter);
    await js(`document.querySelector('.sm-card[data-token=${JSON.stringify(shareTok)}]')?.scrollIntoView({ block: 'center' }); return true;`);
    await shot('05-links-manager');
    await js(`const o = document.getElementById('share-manager-overlay') || document.querySelector('.modal-overlay:last-of-type');
        if (o) window.fdCloseOverlay ? window.fdCloseOverlay(o) : o.remove(); return true;`);
    await sleep(500);

    // ── V0.22.0.54: restore onto a taken name → prompt on top ──
    await api('POST', '/api/v1/mkdir', { path: ROOT + '/shared' });   // take the name
    await js(`openTrashView(); return true;`);
    await waitFor(`return [...document.querySelectorAll('.trash-row [title]')].some(e => e.title === ${JSON.stringify(ROOT + '/shared')});`, 15000);
    await js(`const row = [...document.querySelectorAll('.trash-row')].find(r => r.querySelector('[title]')?.title === ${JSON.stringify(ROOT + '/shared')});
        row.querySelector('.trash-restore-btn').click(); return true;`);
    const prompted = await waitFor(`return !!document.getElementById('fd-prompt-input');`, 10000);
    await sleep(300);
    const pr = await js(`const i = document.getElementById('fd-prompt-input'); const r = i.getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return { value: i.value, onTop: top === i || i.contains(top),
                 title: i.closest('.modal-content')?.querySelector('h3')?.textContent };`);
    check('restore conflict shows the rename prompt', prompted && /Назва вже зайнята/.test(pr.title || ''), pr);
    check('prompt suggests "shared (2)"', pr.value === 'shared (2)', pr.value);
    check('prompt is on top of the trash dialog', pr.onTop, pr);
    await shot('06-restore-prompt');
    await js(`document.getElementById('fd-prompt-ok').click(); return true;`);
    await sleep(2500);
    const after = await api('GET', '/api/v1/list' + encodeURI(ROOT));
    const names = (after.data.entries || []).map(e => e.name).sort();
    check('restored as "shared (2)" beside "shared"', names.includes('shared') && names.includes('shared (2)'), names);
    await shot('07-after-restore');
} catch (e) {
    console.log('ERROR', e.message);
    check('run completed without errors', false, e.message);
} finally {
    try { await send('session.end', {}); } catch {}
    ff.kill('SIGTERM');
    const gone = await cleanup();
    console.log('cleanup: folder gone =', gone);
    rmSync(profile, { recursive: true, force: true });
    console.log(`\n${results.filter(r => r[1]).length}/${results.length} passed; screenshots in ${SHOTS}`);
    process.exit(0);
}
