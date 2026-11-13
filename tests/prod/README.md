# Checks against the live site

Run after a deploy to confirm the main flows still work on https://fluxdrop.me.
They use the shared **test account** (non-admin). Everything they create lives
in one fresh `/claude-…-<timestamp>` folder that is deleted again at the end,
including its trash entries and share links.

The token is read from `~/credentials_testing_token`. Set
`FLUXDROP_TEST_TOKEN_FILE` to use another file, `FLUXDROP_BASE` to point at
another server.

| Script | What it checks | Needs |
|---|---|---|
| `python3 -I tests/prod/http_pages.py` | share pages (browser page vs raw file, `?download=1`, `?preview=1`, HEAD, `Vary`), not-found page, report form without JS, `?policy=` links, `og:` tags, `/fluxdrop_pp/` redirects, source maps | Python 3 |
| `python3 -I tests/prod/api_trash_shares.py` | trash pauses share links, the page says the item may come back, the links list marks them, restore brings them back, deleting forever removes them; restore onto a taken name (409 + suggested name, restore under it, bad names refused) | Python 3 |
| `node tests/prod/ui_firefox.mjs` | in headless Firefox: logged-in app, 30-file upload with no skeleton flashing, "files at once" setting 3 and 1, trash confirm mentions share links, links manager "In trash" badge + "Not working" filter, rename prompt on restore conflict (on top of the trash dialog) | Node 22+, Firefox (no extra packages: uses Firefox's built-in WebDriver BiDi). Screenshots: `/tmp/fluxdrop-ui-shots` (or `FLUXDROP_SHOTS`) |

Each prints `PASS` / `FAIL` per check and a total.

Not covered (need a person or an admin account): admin report actions and
the emails they send, phone touch behaviour, chat link previews, dark mode
looks.
