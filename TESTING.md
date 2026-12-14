# To test (V0.22.0.1 – V0.22.0.59)

Changes made since V0.22.0 that still need a check on the live server.
Tick an item when it works; if it doesn't, write what happened under it.
Details for each item are in README "What's new" and in the
"Done, needs testing" notes in `TODO.md`.

Everything that could be checked from a browser or `curl` with the test
account (`testprofile`, non-admin) was checked on 2026-12-13 against
fluxdrop.me v0.22.0.59 (Playwright in Firefox and Chromium, axe-core,
`curl`, the `tests/prod/` scripts: 21/21, 23/23, 16/16) and removed from
this list. What's left needs an admin account, server access, a real phone,
an inbox, the CatBox API switched on, very big files, or your own eyes.

## After the next deploy (fixed locally on 2026-12-13, not deployed)
Needs `./build.sh`, sync and a backend restart.
- [ ] Folder share page: a **folder** named `"><img src=x onerror=alert(1)>`
  inside a shared folder → no alert, the size cell shows "— (показати)".
  (Before the fix the alert ran for every visitor: the folder name went
  unescaped into the size cell's `id`.)
- [ ] Share page, empty **sub**folder: "⬆ Вище" and then the "empty folder"
  line (it showed only the back link)
- [ ] Share manager → Statistics: times are your local time (they were UTC:
  a view at 21:14 Kyiv showed 19:14)
- [ ] Upload tray in Ukrainian: a row that has just started says
  "Вивантаження…", not the raw word `uploading`
- [ ] "Require account" share login page: Enter in the password field logs
  in (before, only the button did)

## Needs server access (SSH / logs)
I can do these myself if you load the key (`ssh-add ~/DebianServerKey`
into the desktop agent); they're read-only.
- [ ] ZIP: cancel while it's "preparing" → server log shows the job
  cancelled, CPU goes quiet. Use a folder with files that were never hashed
  (put there over SFTP/scp) and watch `htop` / the log
- [ ] ZIP: close the tab while preparing → job stops after ~20 s
  (`ZIP_JOB_IDLE_STOP`); requesting the same folder again continues instead
  of hashing from the start
- [ ] Integrity scrub: after the next scan pass, `maintenance.log` shows
  `OK : … verified` lines and a "Scrubbed" line (set `INTEGRITY_SCRUB_DAYS=1`
  for a night to see it sooner)
- [ ] Integrity scrub, simulated corruption (throwaway file only): change
  one byte in place, put the old mtime back (`touch -d @<old mtime>`). Next
  pass logs `BAD`, the operator and owner emails arrive, the Info panel shows
  "Damaged". Upload the file again → the warning disappears
- [ ] V0.22.0.59: start log of webserver-https says "Host proxy: 3 of 3 hosts
  enabled". (gallery. and stezhka. answer 200; **tbot. answers 404 on `/`** —
  fine if the bot has no root page)
- [ ] `journalctl -u webserver-https -f` stays quiet during normal requests;
  a 404 scanner hit or an error still shows up
- [ ] `logsV2.txt` still has every request, but no "Updating blacklist..." or
  "Health check OK" every minute

## Needs the admin account
- [ ] As admin: the CDN view opens; toolbar CDN button is brown-yellow in
  dark mode
- [ ] Upload into the "CDN" view while `CB_uploads` isn't writable: an error
  right away ("The server can't write to this folder")
- [ ] Admin panel → edit user → "Can publish": tick it for `testprofile`; the
  user can now use "Allow CDN" and "anyone can upload" (reopen the share
  dialog). Without it both are greyed with a note and the API answers 403
  `publish_not_allowed` — checked
- [ ] With "Can publish" on: a CDN-embed share opens as the raw file (no
  page); its `.html` CDN-embed link runs no script; the yellow CDN box's
  Copy turns green, then back to brown; the CDN box is dark amber in dark
  mode; the CDN ⓘ tooltip in the share manager shows
- [ ] An `.html` with `<script>alert(1)</script>` under `/CB_uploads/`: no alert
- [ ] Upload into a share whose owner is over quota → "The owner of this
  share has no storage space left" (app upload and share page form)
- [ ] Admin → Reports: "Delete file" on a reported CatBox file → the owner's
  used space drops by its size
- [ ] Admin panel: red / green / blue buttons and badges look right in dark
  mode

## Needs the CatBox API switched on
Live answers `503 the CatBox API is disabled` (`CATBOX_API_ENABLED=0`).
Note: `/user/api.php` answers only on `https://fluxdrop.me:64800`; on the
standard port it's a 404, because `/user/` isn't in `_CDN_PROXY_PREFIXES`
in `server_https.py`. Add it there if CatBox clients should use the bare
domain.
- [ ] `urlupload` returns "disabled"; normal CatBox uploads and old CatBox
  links still work (the server has 0 CatBox files right now)
- [ ] Upload with your token, then `reqtype=deletefiles`: works. With
  another user's token: refused
- [ ] `deletefiles` with `files=../FluxDrop/<id>/<some file>`: refused, file
  untouched
- [ ] An admin can delete an old CatBox file (uploaded before V0.22.0.18)
- [ ] After a CatBox upload the DB has a `catbox_uploads` row with your user id
- [ ] 11 anonymous uploads within a minute from one IP → the 11th gets 429
- [ ] Anonymous uploads over 1 GB in a day from one IP → 429
- [ ] Signed-in CatBox upload larger than your free quota → 507
- [ ] An anonymous upload older than 30 days is removed by the purge
  (shorten with `CATBOX_ANON_RETENTION_DAYS`)

## Needs a real phone
Phone emulation can't fire the long-press `contextmenu` event. It did
confirm that a touch screen shows no selection bar.
- [ ] Selecting files doesn't show the selection bar; long-press → menu with
  "Download N files" / "Move N items to Trash" works; the menu stays open
  after a tiny finger slip and closes on a real scroll
- [ ] The ⬆ upload button sits above the upload tray but under dialogs

## Needs an inbox
- [ ] Register a test account with the app in Ukrainian: the verification
  email is in Ukrainian (subject, text, button)
- [ ] An upload notification email comes in your language

## Needs very big files
- [ ] Archive preview of a big, never-opened `.tar.gz`: the spinner keeps
  turning while the % updates. (Prewarm and the copy cache are checked: a
  `.tar.gz` uploaded through the app and a FluxDrop copy of a previewed one
  both answer 200 on the first open; an un-prewarmed one answers 202 first)
- [ ] Upload a file of several GB, open its Info panel right after it
  finishes: CRC-32 / SHA-256 say "Обчислюється після вивантаження…" (hover:
  explanation), no Calc button, the values appear by themselves
- [ ] One big file alone uploads as fast as before ("files at once" = 1)
- [ ] ZIP: a file deleted while the server is still **preparing** the ZIP →
  "will be skipped" dialog, in Ukrainian; names with `<`/`&` show as text.
  (A file deleted after that is already reported: "⚠ Порожніх файлів у ZIP:
  1 … a05.bin" — checked.) Needs a folder whose hashing takes a while

## Only you can judge
- [ ] PDF preview in dark mode: no white flash while it loads
- [ ] Firefox → View → Page Style → No Style: the red "failed to load" banner
  doesn't show (the yellow "styles are taking a while" one does)
- [ ] Footer TOS / Privacy link in a Firefox **private** window, first load:
  the policy opens. Couldn't reproduce your failure: 22 runs in fresh
  profiles all opened it and dropped `?policy=`
- [ ] Two folders uploading, the first one finished: closing the tab still
  warns "leave page?" (checked only while both were running)

## Problems found on 2026-12-13 (not fixed; your call)
- **`.trash` is a normal folder for the file API.** It's listed in the root
  and in the move dialog, and `POST /api/v1/upload/.trash` and
  `mkdir /.trash/x` work. Trash is left out of the quota (`server_cdn.py`
  `_get_user_disk_usage`), so anything put there directly is unlimited,
  quota-free storage. Hide `.trash` from list / upload / mkdir / move /
  rename / copy targets.
- **axe in light mode** (dark mode is clean except the chips below):
  folder names and the breadcrumb root `#3b82f6` on white = 3.67:1; folder
  size cells `#94a3b8` = 2.56:1. Share manager filter chip counts fail in both
  themes (2.96–4.05:1). `/status`: `region` on `#admin-pill`.
- Esc doesn't close the upload queue window (`#upload-queue-panel` is
  missing from the Escape handler in `script.js`).
- Restore onto a taken name, then typing another taken name: the message
  ends with "Відновити під іншою назвою:" but has only an OK button. After
  OK you press Restore again.
- Folder uploads go in reverse order (f40, f39, … f01).
- Share manager loading placeholders in dark mode: the skeleton cards have
  near-white borders.
- A multipart upload whose `filename="…"` contains a raw `"` answers 500
  (should be 400). Browsers send `%22`, so the app isn't affected.
- `~/credentials_testing_token` has expired: the `tests/prod/` scripts fail
  with 401 until it holds a fresh token.
