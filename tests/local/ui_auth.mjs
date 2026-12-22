// Sign-up, reset, email and Google dialogs in headless Firefox against
// harness.py (started here). Screenshots: $FLUXDROP_SHOTS or /tmp/fluxdrop-auth-shots.
//   node tests/local/ui_auth.mjs
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const HTTP = 8931, BIDI = 9341, BASE = `http://127.0.0.1:${HTTP}`, APP = BASE + '/fluxdrop_pp/';
const HERE = new URL('.', import.meta.url).pathname;
const SHOTS = process.env.FLUXDROP_SHOTS || join(tmpdir(), 'fluxdrop-auth-shots');
mkdirSync(SHOTS, { recursive: true });
let fails = 0, total = 0;
const check = (name, ok, detail = '') => { total++; if (!ok) fails++;
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : `  [${JSON.stringify(detail)}]`)); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

const srv = spawn('python3', [join(decodeURIComponent(HERE), 'harness.py'), String(HTTP)], { stdio: ['ignore', 'ignore', 'inherit'] });
const profile = mkdtempSync(join(tmpdir(), 'ff-auth-'));
const ff = spawn('firefox', ['--headless', '--no-remote', '--profile', profile,
    `--remote-debugging-port=${BIDI}`, '--window-size=1280,900'], { stdio: 'ignore' });
let ws, id = 0, ctx; const waiting = new Map(), errors = [];
const send = (method, params = {}) => new Promise((res, rej) => {
    waiting.set(++id, { res, rej }); ws.send(JSON.stringify({ id, method, params })); });
const js = async body => {
    const r = await send('script.evaluate', { target: { context: ctx }, awaitPromise: true, resultOwnership: 'none',
        expression: `(async () => JSON.stringify((await (async () => { ${body} })()) ?? null))()` });
    if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
    return JSON.parse(r.result.value);
};
const until = async (cond, ms = 8000) => { for (const end = Date.now() + ms; Date.now() < end; await sleep(80))
    { try { const v = await js(`return ${cond}`); if (v) return v; } catch {} } return null; };
const go = async url => { await send('browsingContext.navigate', { context: ctx, url: 'about:blank' });
    await send('browsingContext.navigate', { context: ctx, url, wait: 'complete' }); };
const shot = async name => { await sleep(300);
    writeFileSync(join(SHOTS, name + '.png'), Buffer.from((await send('browsingContext.captureScreenshot', { context: ctx })).data, 'base64')); };
const size = (width, height) => send('browsingContext.setViewport', { context: ctx, viewport: { width, height } });
const fill = v => js(`for (const [k, x] of Object.entries(${JSON.stringify(v)})) { const i = document.getElementById(k);
    i.value = x; i.dispatchEvent(new Event('input', { bubbles: true })); }`);
const click = sel => js(`document.querySelector(${JSON.stringify(sel)}).click()`);
const msg = () => until(`document.querySelector('#fd-auth-msg')?.textContent`);
const mail = async (to, n = 1) => { for (let i = 0; i < 50; i++, await sleep(100)) {
    const m = (await (await fetch(BASE + '/test/mails')).json()).filter(x => x.to === to); if (m.length >= n) return m.at(-1).text; } };
const linkIn = text => text.match(/http\S+\/auth\/\S+/)[0];
const signOut = lang => js(`localStorage.clear(); sessionStorage.clear(); localStorage.setItem('fluxdrop_lang', '${lang}')`);

try {
    for (let i = 0; i < 60 && !ws; i++) {
        try { const w = new WebSocket(`ws://127.0.0.1:${BIDI}/session`);
            await new Promise((a, b) => { w.onopen = a; w.onerror = b; }); ws = w; } catch { await sleep(250); }
    }
    ws.onmessage = e => { const m = JSON.parse(e.data);
        if (m.type === 'event') { if (m.params.type === 'javascript' && !/Notification permission/.test(m.params.text)) errors.push(m.params.text); return; }
        const p = waiting.get(m.id); waiting.delete(m.id);
        m.type === 'error' ? p.rej(new Error(m.message)) : p.res(m.result); };
    await send('session.new', { capabilities: {} });
    await send('session.subscribe', { events: ['log.entryAdded'] });
    ctx = (await send('browsingContext.create', { type: 'tab' })).context;

    // Sign-up in Ukrainian on a phone
    await size(390, 844); await go(APP); await signOut('uk'); await go(APP + '?auth=register');
    check('?auth=register opens the form', await until(`!!document.querySelector('#fd-register-form')`));
    await until(`document.querySelector('#fd-google')?.style.display === ''`);
    await shot('1-register-uk-phone');
    check('the dialog fits a phone', await js(`return document.querySelector('#fd-auth-card').scrollWidth <= document.querySelector('#fd-auth-card').clientWidth`));
    await fill({ 'reg-username': 'оля', 'reg-nickname': 'Оля', 'reg-email': 'olja@example.con', 'reg-password': 'olja-pass' });
    await click('#fd-register-form button[type=submit]');
    check('a Cyrillic username is explained in Ukrainian', /латинські/.test(await msg()), await msg());
    check('…and that field gets the focus', await js(`return document.activeElement.id`) === 'reg-username');
    await shot('2-register-error-uk');
    await click('#fd-tab-login'); await click('#fd-tab-register');
    check('typed values survive switching tabs', await js(`return document.getElementById('reg-email').value`) === 'olja@example.con');
    await fill({ 'reg-username': 'olja' }); await click('#fd-register-form button[type=submit]');
    check('"check your inbox" names the address', await until(`document.querySelector('#fd-auth-card').textContent.includes('olja@example.con')`));
    await shot('3-check-inbox-uk');
    await click('#fd-auth-fix'); await fill({ 'reg-email': 'olja@example.com' }); await click('#fd-register-form button[type=submit]');
    await until(`document.querySelector('#fd-auth-resend') && document.querySelector('#fd-auth-card').textContent.includes('olja@example.com')`);
    await click('#fd-auth-resend');
    check('send again', /найновіше/.test(await msg()));
    await click('#fd-auth-back'); await click('#fd-login-form button[type=submit]');
    check('login before confirming says so', /підтвердьте пошту/.test(await msg()), await msg());

    // Confirm → login form is open and pre-filled
    await size(1280, 900); await go(linkIn(await mail('olja@example.com', 2)));
    await click('#btn-verify');
    check('after confirming, the login form opens with the name filled in',
        await until(`document.getElementById('username')?.value === 'olja'`), await js(`return location.href`));
    await shot('4-verified-login-uk');
    await fill({ password: 'olja-pass' }); await click('#fd-login-form button[type=submit]');
    check('signed in, policies asked', await until(`!!localStorage.getItem('fluxdrop_token') && !!document.querySelector('[id^="pam-"]')`));

    // Forgot password in English
    await signOut('en'); await go(APP); await until(`!!document.getElementById('show-login-btn')`);
    await click('#show-login-btn'); await until(`document.querySelector('#fd-google')?.style.display === ''`);
    await shot('5-login-en');
    await fill({ username: 'olja@example.com', password: 'wrong-one' }); await click('#fd-login-form button[type=submit]');
    check('wrong password message', /Wrong username/.test(await msg()));
    await click('#fd-auth-forgot');
    check('forgot form keeps the email', await js(`return document.getElementById('forgot-email').value`) === 'olja@example.com');
    await click('#fd-forgot-form button[type=submit]');
    check('forgot: neutral answer', /If olja@example.com has an account/.test(await msg()));
    await shot('6-forgot-en');
    await go(linkIn(await mail('olja@example.com', 3)));
    check('reset page greets the account', await until(`document.getElementById('view').textContent.includes('olja')`));
    check('token removed from the address bar', !(await js(`return location.href`)).includes('#'));
    await fill({ p1: 'brand-new-1', p2: 'brand-new-2' }); await click('#go');
    check('mismatch', await until(`document.querySelector('.err').textContent.includes('match')`));
    await shot('7-reset-en');
    await fill({ p2: 'brand-new-1' }); await click('#go');
    check('reset done', await until(`document.querySelector('h1').textContent === 'Password changed'`));
    await click('a.btn-main');
    check('reset leads to a pre-filled login', await until(`document.getElementById('username')?.value === 'olja'`));
    await fill({ password: 'brand-new-1' }); await click('#fd-login-form button[type=submit]');
    check('login with the new password', await until(`!!localStorage.getItem('fluxdrop_token')`));
    await go(BASE + '/auth/reset#used'); await until(`document.querySelector('h1')`); await shot('8-reset-invalid-en');

    // Profile: changing the email asks for the password
    await go(APP);
    await until(`document.querySelector('[id^="pam-"]')`);
    await js(`for (const [k, v] of Object.entries({ tos: '0.0.1', pp: '0.0.2' })) await apiCall('/api/v1/policy/accept', 'POST', { [k]: v });
        localStorage.setItem('fluxdrop_welcomed_olja', '1')`);
    await go(APP); await until(`!!document.getElementById('btn-refresh')`);
    check('profile opens', await js(`openProfilePanel(); return true`) && await until(`document.getElementById('pp-email')?.value === 'olja@example.com'`));
    await fill({ 'pp-email': 'olja2@example.com' }); await click('#pp-save-profile');
    check('email change asks for the password', await until(`/current password/.test(document.getElementById('pp-profile-msg').textContent)`));
    await fill({ 'pp-email-pw': 'brand-new-1' }); await click('#pp-save-profile');
    check('email change: link sent', await until(`/sent a link to olja2/.test(document.getElementById('pp-profile-msg').textContent)`));
    await js(`document.getElementById('pp-profile-msg').scrollIntoView({ block: 'center' })`); await shot('9-profile-email');
    await go(linkIn(await mail('olja2@example.com'))); await until(`!!document.getElementById('go')`); await shot('10-email-confirm');
    await click('#go');
    check('email confirmed', await until(`document.querySelector('h1').textContent === 'Email changed'`));

    // Google: new account
    await signOut('en'); await go(APP + '?auth=login'); await until(`document.querySelector('#fd-google')?.style.display === ''`);
    await click('#fd-google-btn');
    check('Google sign-up form, names suggested', await until(`document.getElementById('reg-username')?.value === 'gina'`), await js(`return location.href`));
    await shot('11-google-signup');
    check('code removed from the address bar', !(await js(`return location.href`)).includes('code'));
    await click('#fd-gsignup-form button[type=submit]');
    check('signed in with Google', await until(`localStorage.getItem('fluxdrop_username') === 'gina'`));
    await signOut('en'); await go(APP + '#google=1&state=evil&code=x');
    check('a Google answer nobody asked for is refused', /finish/.test(await msg()) && !(await js(`return localStorage.getItem('fluxdrop_token')`)));

    // Not accepting the policies: the leave screen (Ukrainian, phone)
    const POLICY = { tos: '0.0.1', pp: '0.0.2' };
    await signOut('uk'); await size(390, 844);
    const post = (path, body) => fetch(BASE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    await post('/auth/register', { username: 'ivan', nickname: 'Іван', email: 'ivan@example.com', password: 'ivan-pass' });
    await post('/auth/verify', { token: linkIn(await mail('ivan@example.com')).split('token=')[1] });
    const signIn = async () => { await go(APP + '?auth=login'); await until(`!!document.querySelector('#fd-login-form')`);
        await fill({ username: 'ivan', password: 'ivan-pass' }); await click('#fd-login-form button[type=submit]'); };
    await signIn();
    check('policy asked before the app', await until(`!!document.getElementById('pam-decline-btn')`));
    await sleep(900);                    // the welcome tour used to appear on top
    check('…with nothing on top, buttons on the screen', await js(`const b = document.getElementById('pam-agree-btn').getBoundingClientRect();
        return !document.getElementById('fd-welcome-overlay') && b.left >= 0 && b.right <= innerWidth && b.bottom <= innerHeight`));
    await shot('13-policy-uk-phone');
    await click('#pam-decline-btn');
    check('declining offers the ways out, still signed in', await until(`document.querySelectorAll('#fd-leave [data-leave]').length === 5`)
        && await js(`return !!localStorage.getItem('fluxdrop_token')`));
    check('…and fits a phone', await js(`return document.querySelector('#fd-leave > div').scrollWidth <= document.querySelector('#fd-leave > div').clientWidth`));
    await shot('14-leave-uk-phone');
    await js(`window._saved = null; const mk = URL.createObjectURL; URL.createObjectURL = b => { window._blob = b; return mk.call(URL, b); }; HTMLAnchorElement.prototype.click = function () { window._saved = [this.download, this.href]; }`);
    await click('[data-leave=data]');
    check('my data is saved as a file', /^fluxdrop-data-ivan-.*json$/.test(await until(`window._saved?.[0]`)));
    check('…with the profile in it', await js(`return JSON.parse(await window._blob.text()).profile.email`) === 'ivan@example.com');
    await click('[data-leave=back]');
    check('back to the document', await until(`!!document.getElementById('pam-agree-btn') && !document.getElementById('fd-leave')`));
    await js(`for (const [k, v] of Object.entries(${JSON.stringify(POLICY)})) await apiCall('/api/v1/policy/accept', 'POST', { [k]: v })`);
    await js(`await apiCall('/api/v1/policy/status', 'GET')`);

    // Deleting from the profile
    await size(1280, 900); await js(`localStorage.setItem('fluxdrop_welcomed_ivan', '1')`); await go(APP);
    await until(`!!document.getElementById('btn-refresh')`);
    check('no "Protected" checkbox', !(await js(`return document.getElementById('upload-protected')`)));
    await js(`openProfilePanel()`); await until(`document.getElementById('pp-email')?.value === 'ivan@example.com'`);
    await js(`document.getElementById('pp-delete-account').scrollIntoView({ block: 'center' })`); await shot('15-profile-data-uk');
    await click('#pp-delete-account');
    check('delete dialog', await until(`!!document.getElementById('delacc-password')`));
    await shot('16-delete-dialog-uk');
    await click('#delacc-go');
    check('asks for the password', await until(`/введіть пароль/.test(document.getElementById('delacc-msg').textContent)`));
    await fill({ 'delacc-password': 'wrong-one' }); await click('#delacc-go');
    check('wrong password keeps the account', await until(`/Неправильний/.test(document.getElementById('delacc-msg').textContent)`));
    await fill({ 'delacc-password': 'ivan-pass' }); await click('#delacc-go');
    check('deleted, signed out, date shown', await until(`!localStorage.getItem('fluxdrop_token') && /20\\d\\d/.test(document.getElementById('message-modal-content').textContent)`));
    await shot('17-deleted-uk');

    // Recovering: sign in, emailed link, both boxes
    await signIn();
    check('signing in offers recovery', await until(`!!document.querySelector('#fd-recover-form')`));
    await shot('18-recover-offer-uk');
    await click('#fd-recover-form button[type=submit]');
    check('recovery link sent', /надіслано/.test(await msg()), await msg());
    await go(linkIn((await mail('ivan@example.com', 3)))); await until(`!!document.getElementById('tos')`);
    await click('#go');
    check('both boxes are needed', await until(`/обидва/.test(document.querySelector('.err').textContent)`));
    await click('#tos'); await click('#pp'); await shot('19-recover-page-uk'); await click('#go');
    check('recovered', await until(`document.querySelector('h1').textContent === 'Акаунт повернуто'`));
    await click('a.btn-main'); await until(`document.getElementById('username')?.value === 'ivan'`);
    await fill({ password: 'ivan-pass' }); await click('#fd-login-form button[type=submit]');
    check('straight into the app: policies are accepted already', await until(`!!document.getElementById('btn-refresh')`));

    // The policies change while the app is open (here: the acceptance is taken back)
    await js(`localStorage.setItem('fluxdrop_lang', 'en')`);
    await post('/test/unaccept', { username: 'ivan' });
    await js(`apiCall('/api/v1/shares', 'POST', { path: '/', is_dir: true }).catch(() => {})`);
    check('a refused share asks for the policies', await until(`!!document.getElementById('pam-agree-btn')`));

    // Dark theme
    await js(`document.documentElement.dataset.theme = 'dark'`); await shot('12-login-dark');
    check('no uncaught page errors', !errors.length, errors.slice(0, 4));
} catch (e) { check('script ran to the end', false, e.message); await shot('crash').catch(() => {}); }
finally {
    ws?.close(); ff.kill(); srv.kill(); await sleep(500);
    try { rmSync(profile, { recursive: true, force: true }); } catch {}
    console.log(`${total - fails}/${total}  screenshots: ${SHOTS}`);
    process.exit(fails ? 1 : 0);
}
