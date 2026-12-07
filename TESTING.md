# To test (V0.22.0.1 – V0.22.0.27)

Changes made since V0.22.0 that still need a check on the live server.
Tick an item when it works; if it doesn't, write what happened under it.
Details for each item are in README "What's new" and in the
"Done, needs testing" notes in `TODO.md`.

Needs `./build.sh` + deploy first (TestWeb and the backend).

## Uploads
- [x] **Pause / resume, big file** (several chunks in flight): pause, wait,
  resume. The upload finishes without "Missing chunks". Chunks that were in
  flight at pause may already count as received; that's expected (see note
  below)
- [x] **Pause / resume several times quickly**: no duplicate runs, progress
  doesn't jump backwards or past 100 %
- [x] **Pause while a chunk is retrying** (e.g. drop the network for a few
  seconds, then pause): it pauses instead of cancelling
- [x] **Cancel a paused upload**: tray goes to "Cancelled" (not stuck on
  "Cancelling…"); the server log shows the session deleted; the next queued
  upload starts
- [x] **Small file (< 25 MB) right after a big one**: no speed test, reuses
  the speed. **Small file on a fresh page**: no speed test, 1 MB chunks
- [x] **Unfinished upload session** is purged after `UPLOAD_SESSION_TTL`, not
  2-3 hours early (check `last_activity` vs. purge time in the log) -- needs 
  tests
  > Live case: session `rT1y7hznRnwF…` (the failed 654 MB CatBox upload),
  > last chunk 2026-11-03 15:27:41 local. TTL 48 h (default) + 5 min check
  > interval → its folder in `/tmp/fluxdrop_upload_sessions` should vanish
  > on **2026-11-05 between 15:28 and 15:33**. Gone around 13:30 = still
  > the old timezone bug
  > ✔ Purged 2026-11-05 15:31 (folder mtime) — inside the window

> Pausing aborts the in-flight requests in the browser, but a request whose
> body was already fully sent is still processed by the server: it checks
> the length and the chunk's SHA-256, writes it and records it. Resume then
> asks `/status` which chunks are missing, so those aren't sent twice.

## ZIP downloads
- [x] Download a folder as ZIP: works, hashes appear
- [ ] Cancel while it's "preparing": server log shows the job cancelled, CPU
  goes quiet -- no viible CPU load when downloading the ZIP because the files 
  have ready caches?
  > Yes: files whose CRC/SHA are already stored (and unchanged) aren't
  > hashed again, so the job only builds the list — nothing to cancel. To
  > see it work, use a folder with files that were never hashed (e.g. put
  > there over SFTP/scp, outside FluxDrop) and watch `htop` / the log.
  -- needs tests
- [ ] Close the tab while preparing: job stops after ~20 s
  (`ZIP_JOB_IDLE_STOP`); requesting the same folder again continues where it
  stopped instead of hashing from the start -- needs tests
- [ ] Request the same folder twice (two tabs): one job, both get the ZIP -- 
  needs tests
- [ ] A folder with a file that disappears mid-job: the "skipped files" list
  shows it, names with `<`/`&` display as text -- needs additional tests -- 
  archive have empty files downloaded (no content but size), nothing displayed 
  a problem (I deleted   the files from folder mid-download and nothing 
  appeared)
  > Expected so far: the ZIP's size and checksums are fixed before the
  > download starts, so a file deleted later is sent as zeros (7-Zip etc.
  > report a CRC error for it). The "skipped" list only covers files gone
  > *before* the download. V0.22.0.15 adds a report afterwards — see below

## Trash
- [X] Trashed folder → "Browse": files listed under their folders
- [X] Click a file there: preview opens (image, text, audio, video)
- [x] Hand-edit `?path=../..` in the request: 403
  > Where: open a file preview from a trashed folder with DevTools →
  > Network open, find the `/api/v1/trash/<id>/file?path=…` request,
  > right-click → **Edit and Resend**, change `path=` to e.g.
  > `../../something` and send. Expect 403. (Pasting the URL into the
  > address bar won't work — it needs the login header.)

## Archive preview
- [x] Big `.tar.gz` (the 1.6 GB one): shows progress, then the tree; no 502
- [x] Open it again: instant (cached)
- [ ] Upload a new `.tar.gz`, open it a bit later: already cached (prewarm) -- 
  needs tests (my internet right now is slow and I want to make tests with 1-2 
  GB archive) -- 14:42~14:43 is upload time, not I wait some time to check
- [x] `.zip` preview still works

## Domains and redirects
- [ ] `http://fluxdrop.me/...` → `https://fluxdrop.me/...` (no `:64800`) -- 
  untested due to active HSTS policy
  > curl ignores HSTS: `curl -sI http://fluxdrop.me/files` → expect
  > `301`/`308` with `Location: https://fluxdrop.me/files`
- [x] `https://arseniusgen.dev/fluxdrop_pp/...` and `arseniusgen.uk.to`
  equivalents → 308 to `https://fluxdrop.me/...` (prefix stripped)
- [x] Old share links (`/share/...`, `/api/...` on old domains) redirect and
  still work; login over the redirect works (308 keeps POST)
- [x] Main site pages on arseniusgen.dev that aren't FluxDrop are **not**
  redirected
- [x] IP beacon still reports (it isn't redirected)

## Misc
- [x] Boot spinner disappears once the app shows (check the Inspector: no
  `#fd-boot-loading` left)
- [ ] CatBox `urlupload` returns "disabled"; normal CatBox uploads and old
  CatBox links still work -- needs tests
- [ ] `pip install -r requirements.txt` on a clean venv works (wand and
  requests removed) -- needs tests
- [x] `/status` shows version 0.22.0.12 (it's read once at start — restart
  the services after syncing)

## Added in V0.22.0.12
- [x] **Upload a file whose name already exists** in the folder: the old
  file stays untouched (also while uploading); the new one is saved as
  `name (1).ext` and the tray shows that name. Cancel it halfway: the old
  file is still there, nothing else is left behind
- [x] Same for a `.tar.gz` → `name (1).tar.gz`, and for a folder upload over
  an existing folder (each clashing file gets " (1)")
- [x] **Interrupted, twice**: pause → reload → Interrupted → continue →
  pause → Interrupted → continue. One tray row only; when finished it shows
  "Done" with Dismiss, no Cancel. While the upload is running, continuing
  it from Interrupted says it's already uploading -- needs test
- [ ] Cancel on an upload that has just finished shows "Done", not
  "Cancelled" (server 409 = already complete) -- needs test -- can't test, now 
  the same upload item isn't dupped in the Uploads modal so I can't do the 
  same as before to test that
  > Right — with the duplicate row gone this path is hard to reach; it's a
  > safety net now. Fine to tick it as "can't reproduce".
- [x] **Esc** closes the Trash (and a preview opened from it first)
- [ ] Archive preview: the spinner keeps turning while the % updates -- 
  needs tests
- [x] ZIP download while the server prepares it: tray says "Building
  archive…" / "Hashing files…", then "Downloading via browser…"
- [ ] **Ukrainian UI**: Uploads/Downloads trays (title, ETA, Paused,
  Cancelled, Done, verifying), Info panel, Move/Rename/Copy dialog, copy
  toast (Cancel/Hide), archive preview progress -- partially tested -- time 
  definities (s vs с), "Copied" isn't translated, and drag-n-drop text is also

## Added in V0.22.0.13
- [ ] **Name clash, "Ask" (default)**: upload a file that exists → dialog
  with both sizes/dates. **Keep both** → `name (1).ext`; **Skip** → nothing
  uploaded; **Replace** → while uploading the old file is still there and
  opens; when done the new one has the name and the old one is in the Trash
  (restorable). Cancel a Replace halfway → old file untouched
- [ ] **Compare contents**: different size → says so at once; same file →
  "Identical"; same size, different content → "differ". Works when the
  server had no SHA-256 yet (it computes it)
- [x] Folder upload with several clashes: tick "Do the same for the other N
  files" → no more dialogs in that upload; the next upload asks again
- [x] Settings → Transfer tray → "When a file with the same name exists":
  Keep both / Replace skip the dialog
- [x] Esc in the dialog = Skip, Enter = Keep both; Delete key does nothing
  while it's open
- [ ] Upload into someone's share with a clashing name: always "(1)", never
  replaces the owner's file
- [x] Resume a paused upload: tray shows "Checking with the server…" first,
  then the bytes drop to what the server confirmed and it continues
- [ ] Archive preview in Ukrainian: "Файлів: 3 · Тек: 0" and "Завантажити"
- [ ] Copy (or move/rename) a previewed `.tar.gz`, open the copy: instant
  (the cache now follows the content, not the path). Note: the old cache
  entries don't match the new key, so each archive is read once more

## Added in V0.22.0.15
- [ ] ZIP a folder, delete one of its files while the browser downloads it:
  when the download finishes, a message lists the file(s) that are empty in
  the ZIP, and the tray row says so. A file deleted before the ZIP is ready
  still shows the "will be skipped" dialog (now in Ukrainian too)
- [ ] Ukrainian: "Скопійовано «…»" toast, drop hint, times as "1 хв 20 с"

## Added in V0.22.0.16 (security)
- [x] Upload a file named `"><img src=x onerror=alert(1)>.txt` into a share
  (share page upload or your own folder that is shared): the share page
  shows the name as plain text, no alert
- [ ] Share an `.html` containing `<script>alert(1)</script>` with preview
  on, open its preview / CDN-embed link: no alert (page shows without
  scripts). Same for a trashed `.html` preview and a file under
  `/CB_uploads/`
- [ ] Images, 
- [ ] video, 
- [ ] audio and 
- [x] text previews on share pages still work -- broken apart to test as I go
- [ ] Share page upload of a name that already exists → `name (1).ext`,
  the owner's file is untouched

## Added in V0.22.0.17
- [ ] Upload into the "CDN" view while `CB_uploads` isn't writable: an error
  right away ("The server can't write to this folder"), not after the
  whole file was sent

## Added in V0.22.0.18 (CatBox, needs `CATBOX_API_ENABLED=1` to test)
- [ ] Upload via the CatBox API with your token, then delete it with
  `reqtype=deletefiles`: works. With another user's token: refused
- [ ] `deletefiles` with `files=../FluxDrop/<id>/<some file>`: refused, file
  untouched
- [ ] An admin can delete an old CatBox file (uploaded before this version)
- [ ] After a CatBox upload (API or the app's "CDN" button) the server DB has
  a `catbox_uploads` row with your user id

## Added in V0.22.0.19
- [ ] As a non-admin: no CDN button; `/api/v1/list/cdn` (or any `/cdn` path)
  → 403. As admin: the CDN view still opens
- [x] Uploading in the CDN view (admin) says it's unavailable instead of
  sending the file to CatBox
- [ ] Without "Can publish": share dialog greys out "Allow CDN" and
  "anyone can upload" (with a note); the API refuses them (403
  `publish_not_allowed`); turning them *off* on an old share still works
- [ ] Admin panel → edit user → "Can publish": tick it, the user can now use
  both options (they may need to reopen the share dialog)
- [ ] Upload into a share whose owner is over quota → refused with
  "The owner of this share has no storage space left" (both the app's
  upload and the share page's form)

## Added in V0.22.0.20
- [ ] Open a folder share with the app set to Ukrainian (or browser in
  Ukrainian): headers, buttons, badges, upload box, empty-folder text,
  preview modal, ZIP dialog and errors are in Ukrainian; `?lang=en` switches
  to English
- [ ] Switch the app's language, then reload a share page: it follows
- [ ] Login-required, expired and not-found share pages in both languages
- [ ] With JavaScript off: the share page is still translated and works
- [ ] Signed in on this browser: "You're signed in to FluxDrop — open your
  files" shows at the top; signed out: only the footer link "For more
  features, open the FluxDrop app"

## Added in V0.22.0.21
- [ ] Share manager → "Stats": the button shows a small spinner until the
  log opens, then its label comes back
- [ ] Profile panel: spinners in the quota card and the account line until
  the data arrives (throttle the network to see them)

## Added in V0.22.0.23
- [ ] Register a test account with the app (or browser) in Ukrainian: the
  verification email is in Ukrainian (subject, text, button)
- [ ] Switch the app language while signed in: `users.lang` changes in the
  DB (one `PATCH /api/v1/me` in the Network tab)
- [ ] An upload notification email (if you have one set up) comes in your
  language

## Added in V0.22.0.24 (integrity scrub)
- [ ] After the next scan pass, `maintenance.log` shows `OK : … verified`
  lines and a "Scrubbed" line in the summary (files hashed > 30 days ago;
  to see it sooner, set `INTEGRITY_SCRUB_DAYS=1` for a night)
- [ ] Simulated corruption (on a throwaway test file only): change one byte
  in place without changing the size, then put the old mtime back (`touch
  -d @<old mtime>`). Next pass logs `BAD`, you get the operator email and the
  owner email, and the Info panel shows the red "Damaged" line. Upload the
  file again → the warning disappears

## Added in V0.22.0.25
- [ ] Phone (no mouse): selecting files doesn't show the selection bar;
  long-press → menu with "Download N files" / "Move N items to Trash" works.
  Laptop/desktop: bar as before
- [ ] PDF preview in dark mode: no white flash while it loads

## Added in V0.22.0.26 (CatBox limits, needs `CATBOX_API_ENABLED=1`)
- [ ] 11 anonymous uploads within a minute from one IP → the 11th gets 429
- [ ] Anonymous uploads over 1 GB in a day from one IP → 429
- [ ] Signed-in CatBox upload larger than your free quota → 507
- [ ] An anonymous upload older than 30 days is removed by the purge
  (shorten with `CATBOX_ANON_RETENTION_DAYS` to check)

## Added in V0.22.0.27
- [ ] `curl -sI http://gallery.arseniusgen.dev/api/server/ping` →
  `Location: https://gallery.arseniusgen.dev/api/server/ping` (not fluxdrop.me);
  `curl -sI http://arseniusgen.dev/api/v1/status.json` → fluxdrop.me

## Added in V0.22.0.30
- [ ] `curl -sI https://fluxdrop.me/` and `curl -sI https://fluxdrop.me/api/v1/me`
  → exactly one `Strict-Transport-Security: max-age=604800; includeSubDomains`
  each (it was missing everywhere before). Same on
  `https://gallery.arseniusgen.dev/`
- [ ] Desktop: select one file → the selection bar is one row again
  (count, keep-selection, buttons side by side); in dark mode Trash is red and
  Clear is grey
- [ ] Info panel title is "ℹ️ Інфо" for files and folders
- [ ] Info panel open → click the avatar: the panel closes, the profile menu
  is fully visible
- [ ] Dark mode: blue buttons (Refresh, Trash, Folders first, Upload…) are a
  deeper blue and the white text reads easily
- [ ] Admin → Reports: "Delete file" on a reported CatBox file → the owner's
  used space drops by its size

## Added in V0.22.0.31
- [ ] `curl -sI https://fluxdrop.me/fluxdrop_pp/script.js` → has
  `Strict-Transport-Security` and `Access-Control-Allow-Origin: *`
- [ ] Dark mode: footer text (repo link, ©, TOS / Privacy Policy, versions)
  reads easily; WAVE extension shows no contrast errors there

## Added in V0.22.0.32
- [ ] Firefox F12 → Accessibility → Check for issues → Contrast, dark mode,
  file list: no hits on sizes, dates, the breadcrumb, the sorted column
  ("Назва ▲") or the ⇅ arrows; the hidden selection bar isn't listed
- [ ] View → Page Style → No Style: the red "failed to load" banner doesn't
  show (the yellow "styles are taking a while" one does — on purpose)

## Added in V0.22.0.33
- [ ] Debug bar: Tab reaches the ✕, Enter clears it; the ✕ is readable

## Added in V0.22.0.34
- [ ] Run the axe snippet again (same pages: file list, Admin, Profile, Trash,
  Share manager, login, /status, /beacon/ui) — no `color-contrast` or `label`
  violations left; `region` only for things outside dialogs, if any
- [ ] Trash / share manager / admin: red, green, blue buttons look darker but
  still clearly red / green / blue; in dark mode red text (e.g. "expired") is
  a lighter red
- [ ] /status and /beacon/ui: grey labels readable, buttons deeper blue

## Added in V0.22.0.35
- [ ] Dark mode: share dialog / move dialog / conflict dialog — Cancel is grey,
  not blue; hovering a coloured button brightens it slightly
- [ ] Move dialog in dark mode: inactive Rename/Copy tabs readable, the
  selected folder row is dark blue (was near-white with white text)
- [ ] Policy (TOS / Privacy) in dark mode: headings and links readable
- [ ] axe again on: file list with a row selected, Info panel open, share
  dialog, move dialog, policy, share stats — no violations expected

## Added in V0.22.0.36
- [ ] Dark mode toolbar: Up / New folder grey, CDN brown-yellow again;
  Folders first / Folder toggle a darker sky blue
- [ ] Open https://fluxdrop.me/files?modals → gallery bottom-left; every
  entry opens its dialog; EN/UK switches the language; "Close all" works.
  Entries with ⚠ act on the first row if you press their main button

## Added in V0.22.0.37
- [x] Footer in Ukrainian: "Умови надання послуг | Політика конфіденційності";
  switching language updates it
- [ ] Gallery: "Agreement prompt (preview)" — Agree / Decline only close it
  (Decline shows the new sign-out text, but you stay signed in)
- [ ] Gallery: "Trash batch notice" opens every time; "Close all" closes every
  dialog; switching EN/UK with a dialog open rebuilds it in that language
- [ ] Move dialog (dark): hovering a folder row is dark grey, not white; the
  active tab text is white
- [ ] Share manager (dark): loading placeholders are dark

## Added in V0.22.0.38
- [ ] Gallery: Close all, then open a file preview — works (was a
  "textContent of null" error until reload)
- [ ] Policy agreement (UK): title "Будь ласка, ознайомтеся з оновленими
  Умовами надання послуг", version shown, button "Я погоджуюся з Умовами
  надання послуг"; same for the Privacy Policy
- [x] Policy tables in dark mode: header row dark with readable text

## Added in V0.22.0.39
Needs `./build.sh` and a backend restart (login response).
- [ ] Share dialog on `"><img src=x onerror=alert(1)>.txt` (file and a folder
  of that name): no alert, the title and path show the name as text
- [ ] Profile → Analyze space with that file in the list: no alert
- [ ] Dark mode: create a share → the "Link created" box is dark green;
  share manager → CDN-embed box dark amber, its Copy button readable;
  Trash notice / admin badges dark too
- [ ] Dark mode: "Вихід" in the profile menu is red
- [x] Sign out, sign in as another account (no reload): the header and menu
  show that account's avatar (or the letter fallback), not the previous one
- [ ] Welcome tour (gallery → Welcome screen) in UK: all text Ukrainian,
  including "Порада" and the TOS / Privacy links, which open the policy;
  trash card shows the server's retention days; no CDN card as non-admin
- [x] Non-admin opening `/files/cdn`: "Не вдалося завантажити теку: Тека CDN
  доступна лише адміністраторам."
- [ ] Profile panel: "Вигляд та фішки" comes right after the transfer
  settings, same heading style, the "ID … · ім'я користувача" line is last

## Added in V0.22.0.40
Needs `./build.sh` and a backend restart.
- [ ] Upload a big file (several GB), open its Info panel right after it
  finishes: CRC-32 / SHA-256 say "Обчислюється після вивантаження…" (hover:
  explanation), no Calc button; the values appear by themselves when done
- [ ] A file without a checksum (not just uploaded): "—" and "Обчислити";
  clicking it shows "Обчислюється…" then the values

## Added in V0.22.0.41
Needs `./build.sh` and a backend restart.
- [x] https://fluxdrop.me/share/IsIDwsTqbEl3ZL_PfZ5oWU6Q2zFSb9pd and
  …/bQwRg5DCNTIyYNpIKO8lwrLs19G_HOdm: styled "Link not found" page with "the
  shared file or folder isn't there any more" (UK too), not a bare 404
- [ ] Share manager: set an expiry date + time → shows date and time, list
  stays where it was scrolled; ✕ and the checkboxes don't jump either;
  revoking a link removes just that card
- [ ] Share dialog → Expires → Custom: date and time picker; the link
  expires at that minute
- [ ] Open a subfolder (or CDN as admin), sign out, sign in as another
  account → root folder, no "not found" / "admins only"
- [ ] Phone (the one from the screenshot): selecting files doesn't show the
  selection bar; long-press menu stays open after a tiny finger slip, closes
  on a real scroll. Laptop with a mouse: bar as before

## Added in V0.22.0.42
- [x] Share manager with several links: chips with counts under the title;
  each chip shows only its links; empty categories don't appear
- [x] In "CDN embed", untick a link's CDN box → the count drops (the card
  stays until you switch chips); revoke a link → counts update
- [x] Changing an expiry while filtered keeps the filter and the scroll
- [x] Reopening the manager starts on "All"; chips readable in dark mode

## Added in V0.22.0.43
- [x] Share manager with many links (dark mode too): switching categories is
  instant, no pause; "No links in this category" shows when one becomes
  empty (e.g. after revoking its last link)

## Added in V0.22.0.44
- [x] Share manager: a very long file name and a deep path stay on one line
  each with "…" (hover shows the full text); the path shows the folder end
  ("…/Time zone in screen recording/"); nothing overflows the card
- [x] Expired link: red badge "Закінчився …" next to the name; one with an
  expiry: amber "⏰ …"; no expiry: "Ніколи" next to the date field
- [ ] Phone width: checkboxes stack, buttons wrap at the bottom; dark mode
  readable (badges dark red / dark amber)
- [ ] Copy on the yellow CDN box: turns green, then back to brown, not blue

## Added in V0.22.0.45
- [x] Share manager on a laptop: about the admin panel's size, two columns
  of cards; opening with ~114 links on eco mode — the first cards show
  right away, the rest fill in without freezing (compare with 2–4 s before)
- [x] Dark mode: cards, badges, the CDN box and the date field look right
  (no light boxes)
- [ ] Phone width (DevTools 360 px): one column; categories in one row that
  scrolls sideways; buttons 📊 / 🔗 Копіювати / 🗑 fit in one row
- [ ] Everything still works: checkboxes save, expiry date/time + ✕,
  Copy (both), Statistics (spinner, then the log), Revoke, CDN ⓘ tooltip
- [ ] Change an expiry far down the list: the list stays where it was

## Added in V0.22.0.46
Needs a backend restart (and `./build.sh` for the locale).
- [x] Open https://fluxdrop.me/share/BnxqD9hJ2ee7tb7u5yDgpn87XQQnWvzx in a
  browser: page with name, size, Download, the video playing inline, "Open
  in browser"; light and dark system theme
- [x] …/PozN0W9iDfQK1pJHTLMQwLF1zoCYnBDm (preview off): page with Download
  only, no player
- [x] Download button saves the file (resumes in a download manager)
- [x] `curl -sI https://fluxdrop.me/share/BnxqD9hJ2ee7tb7u5yDgpn87XQQnWvzx`
  → `application/octet-stream` + `attachment` (file, not page);
  `wget` downloads the file too
- [ ] An image share and a `.txt` share with preview: shown on the page
- [ ] Share with "Require account": login first, then the page; Download
  and the player work (token kept on the links)
- [ ] CDN-embed share: still the raw file in the browser (no page)
- [x] Paste the preview-enabled link in Telegram/Discord: shows the title
  (and the video/image if the app supports og: tags)
- [ ] Stats for a file share: page opens log "view", Download logs "download"

## Added in V0.22.0.47
Needs a backend restart and `./build.sh`.
- [x] `curl -sI https://fluxdrop.me/share/BnxqD9hJ2ee7tb7u5yDgpn87XQQnWvzx`
  → 200, `application/octet-stream`, `Content-Length` (not 404); the link's
  access count doesn't grow from it
- [x] /report with JavaScript **off**: page in your language (EN/УКР links
  switch it), no "needs JavaScript" note; sending without a reason → the
  browser asks for it; a full report → "Thank you… #N"; "Other" with empty
  details → error shown, typed values kept
- [x] /report with JavaScript on: sends without reloading, same result; a
  signed-in user's report shows them as reporter in Admin → Reports
- [x] Footer "FluxDrop" link on report / share / not-found pages goes to
  https://fluxdrop.me/ (also with JS off)
- [ ] Footer "Terms of Service" / "Privacy Policy" → the app opens with that
  policy shown (logged in and logged out), the address bar loses `?policy=` - 
  on first time of loading the page it didn't loaded the policy (Firefox private
  page test)
- [x] Paste a folder share link and https://fluxdrop.me in Telegram/Discord:
  title + FluxDrop icon in the preview

## Added in V0.22.0.48
- [x] Report sent screen: ✅, title and text centred under the EN/УКР switch

## Added in V0.22.0.49
Needs a backend restart (adds 4 columns to `shared_links` on start) and
`./build.sh`. Use a test account and a throwaway share.
- [x] Report the test share, Admin → Reports → Disable link: dialog with an
  optional message for the owner; after it, the report shows "link disabled"
  and a "Restore link" button
- [x] Open the link (also `curl -I`): 410 page "Посилання вимкнено" (not
  "revoked by its owner"); a folder link's sub-paths / ZIP / upload don't work 
  -- assuming curl also works, didn't tested it and uploads on links, but it 
  shows that's the link is disabled
- [x] The test account gets an email in its language: link path, reason,
  your message, how to object, no reporter info
- [x] Test account → Shared links: red "Вимкнено після скарги" badge and box
  with reason + message; checkboxes / expiry locked; no Copy / Stats; Revoke
  still deletes it; "Вимкнені" category
- [x] Restore link → the link works again, report "dismissed", second email

## Added in V0.22.0.50
Needs `./build.sh`, sync and a restart of the HTTPS server and the backend.
- [x] *(auto, 2026-11-13)* https://fluxdrop.me/fluxdrop_pp/ → 308 to https://fluxdrop.me/;
  `/fluxdrop_pp/files/<folder>` → `/files/<folder>`; `?policy=tos` is kept;
  `/fluxdrop_pp/script.js` still loads (200)
- [x] Open https://fluxdrop.me/, then devtools → Application/Service Workers:
  only the `fluxdrop.me` (scope `/`) worker remains, `/fluxdrop_pp` is gone
- [x] *(auto, 2026-11-13)* Devtools → Sources: the maps show `script.js`, `sw.js`… without
  `media/arsen/...` folders (`curl -s https://fluxdrop.me/fluxdrop_pp/sw.js.map | head -c 80`)
- [x] Admin → Reports → Disable link: yellow line "The owner gets the email
  in Українська/English" matching the owner account's language

## Added in V0.22.0.51
Needs `./build.sh`, sync and a backend restart (adds `content_reports.reporter_lang`).
Use a test account and a throwaway share; report it from /report?lang=uk
with an email you can read, and once more while signed in as another test account.
- [x] Disable link: the dialog has the owner message, the language line and a
  checked "Email the reporter the outcome" box; both reporters get "Вашу
  скаргу #N розглянуто" / "Your report #N was reviewed" with "action taken"
  (each in their own language), nothing about the owner
- [x] Restore link: dialog is on top (not dimmed) with a "why" message box;
  owner email shows "Коментар оператора: …"; reporter gets "no action"
- [x] Report card: "Рішення: посилання вимкнено → посилання відновлено"
- [x] Untick the box → no reporter email; 
- [x] an anonymous report with no email
  shows no box, and Resolve / Dismiss on it are one click as before
- [x] Admin → Users → delete a test user: the confirm is on top of the panel

## Added in V0.22.0.52
Needs `./build.sh`, sync and a backend restart. Use a test account.
- [x] Share a folder and a file inside it, then Delete the folder: the
  confirm adds "Спільних посилань на це: 2…"; deleting an unshared item
  has no such line
- [x] Open both links: 404 page "Власник перемістив цей файл чи теку в
  кошик. Якщо їх відновлять, посилання знову запрацює."
- [x] Shared links manager: both show "🗑 У кошику" (hover: explanation);
  "Не працюють" category counts them; they're not under "Активні"
- [x] Restore the folder from the trash → both links work again, badges gone
- [x] Trash it again, then delete it from the trash forever (or Empty
  trash) → both links are gone from the links manager

## Added in V0.22.0.53
- [x] Trash with several items, scroll down a bit, Restore one: its row
  dims, then the list updates without flashing a spinner or jumping height;
  the scroll position stays. Same for Delete forever
- [ ] Restore onto a name that already exists: an error message (not a
  browser alert), the row's buttons work again

## Added in V0.22.0.54
Needs `./build.sh`, sync and a backend restart.
- [x] *(auto, 2026-11-13)* Trash a folder, create a folder with the same name, Restore: dialog
  "Назва вже зайнята" with "<name> (2)" filled in → Відновити restores it
  under that name; the trash list updates, the row is gone
- [x] *(auto, 2026-11-13)* Same for a file `a.txt` → suggests `a (2).txt`
- [ ] In that dialog type a name that also exists → message, row usable again;
  Cancel → nothing restored, row usable again

## Added in V0.22.0.55
Needs `./build.sh` and a hard reload (Ctrl+Shift+R).
- [x] *(auto, 2026-11-13)* Upload a folder with ~50 small files: the list updates in place (no
  skeleton rows flashing), new files appear in batches, scroll stays
- [x] *(auto, 2026-11-13)* Profile → "Файлів одночасно": 1 by default; set 3 → a folder upload
  shows 3 files uploading at once in the tray; back to 1 → one at a time
- [ ] With 3, pause one file: the other two keep going and the queue
  continues with 2; Resume → it finishes and its worker picks up the queue
  again. Cancel a paused one → same
- [ ] Two folders at once with setting 3 → up to 6 files at once, all
  finish; the "done" notification comes once per folder
- [ ] One big file alone still uploads as fast as before

## Added in V0.22.0.56
Needs `./build.sh`. Automated checks against the live site are in
`tests/prod/` (see its README) — run them after a deploy.
- [ ] Upload a few files so the upload tray is open, then open Shared links
  / Trash / Profile: the dialog covers the tray (dimmed), nothing hidden
  behind it; close the dialog → the tray is back and usable
- [ ] Phone: the ⬆ upload button sits above the tray but under dialogs

## Added in V0.22.0.57
Needs `./build.sh`. After deploy, `node tests/prod/ui_firefox.mjs` checks the
notification part automatically (two uploads → one notification with 12).
- [ ] Drop two folders one after the other, switch to another window: one
  notification at the end with the total of both
- [ ] While they upload, try closing the tab: "leave page?" warning until the
  very last file is done (also after the first folder has finished)
- [ ] Queue window (button next to the tray) with a big folder: Ukrainian
  title "Черга завантаження (очікує: N)", "Очистити чергу" at the top stays
  visible while scrolling, "Прибрати" per row, "…і ще N" at the end

## Added in V0.22.0.59
Before deploying, `secrets/host_proxy.json` must exist on the server
(`sync_to_server.sh` skips `secrets/`). The unit files need
`sudo cp server/services/webserver-*.service /etc/systemd/system/` and
`sudo systemctl daemon-reload` before the restart.
- [ ] Start log of webserver-https says "Host proxy: 3 of 3 hosts enabled";
  gallery., tbot. and stezhka.arseniusgen.dev still open
- [ ] `journalctl -u webserver-https -f` stays quiet during normal requests;
  a 404 scanner hit or an error still shows up
- [ ] `logsV2.txt` still has every request, but no "Updating blacklist..."
  or "Health check OK" every minute
