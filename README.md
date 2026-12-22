# FluxDrop & server `v0.22.0.64`
Self-hosted file hosting (FluxDrop) plus the rest of my home server, in one
repo. Anyone can use it.

## What's new
> **In short:** fixes for pausing, resuming and cancelling uploads; previews
> for big `.tar.gz` archives and for files inside trashed folders; ZIP
> downloads stop hashing when cancelled; FluxDrop now lives only on
> fluxdrop.me (old domains redirect there); uploading a file with a name
> that already exists no longer destroys the old file — you choose: keep
> both, replace or skip, and can compare the two first.

### FluxDrop (UI)
**Added**
- Profile → "Your data": download all files (ZIP), download your data (JSON)
  or delete the account. A deleted account is locked at once and erased after
  30 days; until then: sign in → emailed link → accept the policies → it's back
- Not accepting the policies no longer signs you out: you can still download
  your files and data or delete the account. Uploading and sharing wait until
  you accept, and the server checks that too
- The Privacy Policy asks "I have read", not "I agree"
- Admin panel: deleted accounts stay listed for 30 days with a Restore button
- Forgot password: "Forgot password?" emails a link (1 hour, works once);
  using it signs out all devices and tells the owner by email
- Sign in with the username **or** the email
- Sign-up explains its rules next to each field, in the app's language, and
  checks them before sending; afterwards "Check your inbox" can send the
  email again or fix a mistyped address (before: wait an hour). Signing in
  before confirming says so instead of "Invalid credentials". After
  confirming, the sign-in form opens with the name filled in
- "Continue with Google", hidden until configured (`google.env.sample`)
- Changing the account's email needs the current password and a click on a
  link sent to the new address; the old address is told
- A shared **file** opened in a browser now shows a page: name, size, a
  Download button and, with "Allow preview", the video / image / audio /
  text right on the page (plus link previews in chats via `og:` tags).
  curl, wget and download managers still get the file directly (they don't
  ask for HTML); `?download=1` always downloads, `?preview=1` works as before
- The report form works without JavaScript (it used to say so only at the
  bottom, after you had filled it in); it's translated on the server
- Share, report and error pages link the Terms of Service and Privacy
  Policy (`/?policy=tos`, `/?policy=pp` open them in the app); their
  "FluxDrop" link no longer goes to the old `/fluxdrop_pp/` path
- Report form: the ✅ on the "report sent" screen was pushed off-centre by
  the language switch
- Chat link previews (`og:` tags) for shared folders and the status page;
  the main page's preview has the logo now
- Share manager: category chips with counts — All, Active, Expired, Files,
  Folders, CDN embed, Uploads allowed, Account required, With statistics
  (empty ones are hidden); switching is instant, the cards are only
  hidden/shown instead of being rebuilt
- Share manager cards redesigned: long names and paths are cut with "…"
  (full text on hover) instead of breaking the layout; expiry shown as a
  badge next to the name; settings in a tidy grid; buttons in a row at the
  bottom. The CDN Copy button no longer turns blue after copying
- Share manager is as large as the admin panel, with two columns of cards
  on wide screens; on phones the categories scroll sideways in one row and
  the buttons are short (📊 / 🔗 Копіювати / 🗑). It opens much faster with
  many links: styles are a stylesheet instead of thousands of inline styles
  the dark theme had to rewrite, and cards are added in batches
- Files inside a trashed folder can be previewed: click a file in the
  folder's "Browse" list
- Previewing a large `.tar`/`.tar.gz` shows progress while the server reads
  it, and a note when the list was cut short

**Changed**
- Uploading many files no longer reloads the file list once per finished
  file (fast flashing with small files): the list refreshes in place, at
  most every half second while files keep landing
- New setting in the profile panel: "Files uploaded at once" (1–6, default
  1) per selection or dropped folder. All files uploading at the same time
  share a budget of 8 parallel requests, so a high setting can't swamp the
  server
- Share links and the trash: moving a shared item to the trash pauses its
  links (as before) — but now the confirm says how many links will stop,
  the links manager marks them "In trash" (or "Item missing") with a "Not
  working" category, visitors read that the owner may restore it, and
  restoring brings the links back. Deleting the item from the trash for
  good (or the trash expiring) removes its links instead of leaving dead ones
- Admin → Reports: every closing action (disable / restore link, delete
  file, resolve, dismiss) can email the reporter the outcome — only "action
  taken" or "no action", in the language they reported in, never anything
  about the owner. Reports closed together with it notify their reporters too
- Restoring a disabled link can carry a message to the owner (why it works
  again); it's in the "link restored" email
- The report "Note" line is now "Decisions", translated, and keeps the
  history (e.g. "link disabled → link restored")
- Confirm / message dialogs opened from the admin panel no longer appear
  dimmed behind it
- `fluxdrop.me/fluxdrop_pp/` (and its `/files/…` pages) now redirects to the
  same page at `fluxdrop.me/`, and the app removes the old service worker
  registered for `/fluxdrop_pp/`
- Admin → Reports → Disable link: the dialog says which language the owner's
  email goes out in, so the message can be written in that language
- Published source maps no longer contain the build machine's folder path
- Files under 25 MB skip the upload speed test: they reuse the speed of a
  recent upload, or use small 1 MB chunks that are safe on slow connections
- Cancelling a ZIP download that is still being prepared tells the server to
  stop
- The trash "Browse" list shows files under their folders
- Loading spinners on the share "Stats" button and in the profile panel
- The selection bar is hidden on touch-only devices (phones, tablets
  without a mouse); the long-press menu has the same actions
- Emails (sign-up verification, upload notifications) come in the language
  you use in the app; it's saved to your account when you switch it
- More of the UI is translated: the Uploads/Downloads trays, the Info
  panel, the Move/Rename/Copy dialog, the copy toast and archive preview
- A ZIP that the server is still preparing shows "Building archive…"
  instead of "Downloading via browser…"
- When an uploaded file's name already exists, a dialog asks: **Keep
  both**, **Replace** (the old file goes to the Trash once the new one is
  uploaded) or **Skip**, with both sizes and dates and a **Compare
  contents** button (SHA-256 of both). The default is in Settings →
  Transfer tray
- Resuming an upload shows "Checking with the server…" while it asks which
  chunks arrived
- The archive preview's header and Download button are translated
- Also translated: the "Copied" toast, the drop hint, time units in the
  trays and the ZIP "files will be skipped" dialog
- After a ZIP download, files deleted while it was downloading are listed
  (they're in the ZIP but empty)
- Share pages (folder, login, expired, not found) are translated on the
  server, so they still work without JavaScript. Language: `?lang=`, else
  the language chosen in the app (`fd_lang` cookie), else the browser's.
  They also link to the app, and say so when you're already signed in
- See [TESTING.md](./TESTING.md) for what still needs checking

**Fixed**
- **Security:** any signed-in user could list another user's folder (names,
  sizes, dates) with `../<id>` in the path, and create empty folders there. File
  contents were not reachable this way
- Sharing or zipping your whole storage included the trash
- The welcome tour no longer covers the policy dialog at the first sign-in
- The "Protected" checkbox is gone: it never did anything
- Changing the password could sign out the device you used and keep another
  one signed in; now it always keeps yours
- A verification email that couldn't be sent was reported as sent
- Upload notification subscriptions couldn't be deleted (always 404)
- Several uploads running at once (folders dropped one after another) now
  end with ONE "upload finished" notification counting all their files —
  before, each folder's notification replaced the last one with only its own
  count — and the "leave page?" warning stays until the last one ends
- Upload queue window: translated, "Clear queue" at the top (stays visible
  while scrolling), and with thousands of files it shows the next 200 plus
  "…and N more" instead of drawing every row
- The upload / download trays and the phone upload button no longer sit on
  top of open dialogs (they covered part of the links manager and others);
  dialogs now cover and dim them like the rest of the page
- Restoring from the Trash onto a name that's already taken no longer just
  fails with an English error: it offers a free name beside it (e.g.
  "photos (2)", "backup (2).tar.gz"), which you can edit
- Restoring or deleting an item in the Trash no longer makes the dialog
  collapse and re-grow; the list updates in place and keeps its scroll
- Pausing and resuming an upload could skip chunks, so it failed with
  "Missing chunks". Resume now asks the server which chunks it is missing and
  sends only those, and checks again before finishing
- Cancelling a paused upload stayed on "Cancelling…" forever
- Pausing while a chunk was being retried cancelled the whole upload
- The loading spinner could keep running hidden behind the app
- Resuming the same upload twice from "Interrupted" left a second tray row;
  its Cancel then failed with 409 and showed "Cancelled" for a finished
  upload
- Esc didn't close the Trash
- The archive preview spinner restarted on every progress update
- PDF previews flashed a white box before the viewer loaded
- The selection bar put the count, the checkbox and the buttons on separate
  lines
- The Info panel title had a folder/file icon, so it read like an item name;
  it's ℹ️ now. Opening the profile menu closes the panel (it covered the menu)
- Dark mode: blue buttons were too light for their white text; they're a
  deeper blue now, and the selection bar's Trash/Clear keep their red/grey
- Dark mode: the footer text was too faint (~3.7:1); it's lighter now
- Dark mode: more text below the readable contrast minimum (WCAG AA) is
  lighter now — file sizes and dates, breadcrumb links, the sorted column
  name and the sort arrows
- The script-error banner showed when the page was viewed without CSS
- The debug bar's ✕ (clear) couldn't be reached by keyboard and was too faint
- Accessibility check (axe) fixes: coloured buttons with white text (blue,
  red, green, indigo, sky — share manager, trash, admin panel) are darker
  shades now, so the text reaches the readable contrast minimum (WCAG AA) in
  both themes; red/indigo text is lighter in dark mode; dialogs are marked as
  dialogs for screen readers; share-manager date and link fields have labels
- Policy agreement prompt: the document name is translated, as whole
  sentences so Ukrainian uses the right case ("з оновленими Умовами надання
  послуг"); policy tables have a dark header row in dark mode
- Modal gallery: "Close all" removed the built-in message / preview dialogs,
  so opening a file afterwards failed until reload; they're only hidden now
- Footer: all its texts come from the translations now (the Terms link
  stayed "TOS" in Ukrainian while Privacy Policy was translated)
- Clearer sign-out message when updated policies are declined
- Move dialog in dark mode: hovering a folder no longer turns the row white;
  the active tab's text is white again
- Share manager: loading placeholders follow the dark theme
- Screen readers: names for the remaining panels (login, profile, admin,
  upload queue, interrupted uploads, policies), the prompt's input, status
  announcements for spinners / toasts / the update banner
- Modal gallery: "Close all" closes everything; the policy agreement opens in
  a preview mode (no saving, no sign-out); the trash notice opens every time;
  switching language re-opens the current dialog
- **Modal gallery** for testing: open the app with `?modals` (or run
  `fdModalGallery()` in the console) to get a panel that opens every dialog
  and panel with sample data, with EN/UK switches
- The toolbar's grey Up / New folder and yellow CDN buttons turned blue in
  dark mode (V0.22.0.35); sky-blue buttons (Folders first, Folder upload,
  Copy here) are darker; the red Trash menu item is lighter in dark mode
- Dark mode: buttons with their own colour (grey Cancel, red, green…) were
  painted blue like the main button, so Cancel looked like Done; they keep
  their colour now
- More accessibility fixes from a second axe run: names for the language,
  policy-version and share-expiry selects and for the profile menu, Move
  dialog and Info panel; readable Move/Rename/Copy tabs and selected folder
  in dark mode; policy headings and links readable in dark mode; grey text
  on selected rows; the amber Replace and green Copy buttons are darker
- Status and beacon pages: grey labels were too faint, buttons too light; the
  page title is a proper heading and footer links are underlined
- File names in the trash "Browse" list, the ZIP "skipped files" list and
  the audio preview weren't escaped; neither were usernames in share stats
- **Security:** the share dialog's title ran HTML in file names (a file
  named `<img src=x onerror=…>` ran its script when you opened Share on
  it); the storage analyzer had the same problem. Both escape names now
- Signing out and into another account without reloading showed the
  previous account's avatar
- The welcome tour was English-only with outdated hints (👤 button, 🗑 in
  the top right, a fixed 30 days); it's translated now, shows the real
  trash retention, and the CDN card only for admins
- Dark mode: the green "Link created" box, the yellow CDN-embed box, amber
  notices and red/green badges stayed light; "Log out" is red again
- "Failed to load directory" and the CDN admin-only error are translated
- Profile: "Appearance" sits above the account line and looks like the
  other section headings
- Right after a big upload the Info panel said there was no checksum while
  the server was still hashing the file; it now shows "Calculating after
  upload…" and fills in the values when done. The Calc / Calculating
  labels are translated
- A share link whose file or folder was deleted or moved showed a bare
  "404 — Not Found"; it now shows the normal share page saying the item
  isn't there any more
- Share manager: expiry takes a date **and time** (also "Custom" in the
  share dialog); changing a setting or revoking a link no longer reloads the
  whole list and jumps back to the top
- Signing in as another account opened the previous account's folder
  ("not found", or "admins only" for CDN); it starts at the root now
- Phones: the selection bar still showed on some Android phones that claim
  a mouse/hover; it now goes by the main pointer (a real mouse brings it
  back). A small accidental scroll no longer closes the long-press menu
- Docs: the README implied FluxDrop encrypts stored files — it doesn't
  (HTTPS only); said plainly now, also in the Privacy Policy draft
- **Security:** a folder name ran as HTML on that folder's public share page
  (it went unescaped into an element id); escaped now
- Share page of a folder: an empty subfolder showed only the "back" row,
  without the "This folder is empty" text
- Link statistics showed the visit time in UTC as if it were local time
- Upload tray: a file that had just started showed the raw word "uploading"
  until the first speed sample; it says "Uploading…" / "Вивантаження…" now
- Share login page (link needs an account): Enter in the username or
  password field signs in, like the button
- Status page: the uptime number ignored internet outages and the time the
  server was off, so it said 100% during multi-hour outages (and the page
  then replaced it with a third formula — the share of "all-OK" days). Now
  it's time-based: failed checks, silences longer than ~11 minutes (server
  off) and internet outages all count as downtime, from the first recorded
  sample. "Server" and "Internet" are shown separately under it, the number
  turns yellow below 99.9% and red below 99%, and days with server-off time
  show yellow. A day's internet bar is "outage" only from 1 hour of outages
  (was 5 minutes). Incidents read "Not answering: HTTPS · memory 41% · disk
  88%" instead of `http_up=True, https_up=False, …`; the public page no
  longer shows an SQL command for posting to the message board; the legend
  no longer overlaps

### Server (backend)
**Added**
- `CATBOX_API_ENABLED` — set to 0 to switch the CatBox API off; uploaded
  files stay downloadable
- `/api/v1/trash/<id>/file?path=<sub/path>` streams a file inside a trashed
  folder (checked to stay inside it)
- `DELETE /api/v1/zip_status/<job>` cancels a ZIP job
- `GET /api/v1/zip_stream/<session>/report` → `{finished, vanished}`: files
  deleted or shrunk after the ZIP was planned (sent as zeros so the stream
  stays valid; the stored CRC flags them)
- Archive listings (`/api/v1/archive_tree`) are cached on disk. `.tar(.gz)`
  is read by a low-priority background worker (202 + progress until ready),
  also right after it's uploaded. Zip-bomb limits: max entries, time and
  compression ratio (`ARCHIVE_TREE_*` settings)
- `FRONT_HTTP_PORT` / `FRONT_HTTPS_PORT` for the front servers
- `tbot.arseniusgen.dev` proxied to the transcription bot (port 8790)
- `users.lang` / `PATCH /api/v1/me {lang}`: the language for emails
- CatBox limits (for when the API is switched back on): uploads without an
  account are limited per IP (`CATBOX_ANON_PER_MIN`, `CATBOX_ANON_DAILY_MB`)
  and deleted after `CATBOX_ANON_RETENTION_DAYS`; signed-in users' CatBox
  files count against their quota
- Integrity scrub in the background checksum scan: files confirmed more than
  `INTEGRITY_SCRUB_DAYS` (30) ago are read again (up to
  `INTEGRITY_SCRUB_MAX_GB`, 20, per pass) and their SHA-256 compared. A
  mismatch while size and mtime are unchanged is silent corruption: it's
  logged, emailed to the operator and the owner (in their language) and shown
  in the file's Info panel
- `users.can_publish` (admin panel → user → "Can publish"): needed to open a
  share to uploads without an account or to CDN embedding; off by default,
  admins always can. Existing shares keep their settings
- `on_conflict` for `upload_session/init`: `rename` (default), `ask` (200
  with `conflict: true` and the existing file's size and mtime; no
  session is created) or `replace` (uploads under a
  hidden temporary name; on completion the old file goes to the Trash).
  Share uploads always rename
- `FLUXDROP_LEGACY_HOSTS`: FluxDrop pages, shares and API on the old
  domains (arseniusgen.uk.to, arseniusgen.dev) redirect to `PUBLIC_BASE_URL`

**Changed**
- CatBox `urlupload` fetched any URL for anyone, without a login, and
  published the response — a way to reach internal addresses (the LAN, the
  CDN's loopback port) through the server. It's disabled; downloading
  external URLs will come back as a separate service
- The build no longer makes a new cache version when nothing changed: the
  locale bundle's "Generated" timestamp alone changed the hash, so every
  build made visitors re-download the app
- ZIP downloads: one job per folder (a second request or Resume joins it); a
  job stops when its page stops polling for `ZIP_JOB_IDLE_STOP` seconds (20),
  even in the middle of a file, keeps the hashes done so far and continues
  when polled again
- HTTP→HTTPS redirects go to the host and port of `PUBLIC_BASE_URL`; they
  used the CDN's port (64800) and sent `/api/` to the main domain
- `wand` and `requests` removed from `requirements.txt` (nothing uses them)
- `server/services/` matches the live units; the `webserver-https` memory
  drop-in is included and `ip_beacon.service` uses https://fluxdrop.me
- The legacy global CDN folder (`/cdn`, `CDN_UPLOAD_DIR`) is admins only and
  its button is hidden for others: it was one folder shared by every account.
  Uploading from it went to CatBox (another folder) and never showed up, so
  it's off until the per-user public space (V2)
- Uploads into a share count against the share owner's quota (507 when full)
- The archive listing cache is keyed by the file's content (size, mtime,
  first/last 64 KB) instead of its path, so copies, moves and renames reuse
  it. Existing cache entries no longer match and are read again once
- Less logging: the services send only warnings, errors and tracebacks to
  the journal (`LOG_JOURNAL=errors`; the daily log files still get
  everything), with a 500 lines / 30 s rate limit. The blacklist reload and
  the health check log only changes, and the health check's own `/healthz`
  requests are no longer in the access log

**Changed (breaking)**
- The subdomain proxy table (`_HOST_PROXY`) moved out of `server_https.py`
  into `secrets/host_proxy.json` (`HOST_PROXY_FILE` to override), so my
  hosts and ports aren't shipped as defaults. Copy
  `secrets_samples/host_proxy.json.sample`; without the file no subdomain
  is proxied

**Changed**
- Reports: "Disable link" no longer deletes the link silently. Visitors see
  "Link disabled — after a report, it broke the Terms of Service" (it used
  to say the *owner* revoked it); the owner gets an email in their language
  (reason, an optional note from the admin, how to object — never who
  reported) and sees the link marked in their links manager (read-only,
  can delete it; "Disabled" category). Admins can **restore** the link,
  which emails the owner again

**Fixed**
- `curl -I` / HEAD on a share link said 404 (only GET was routed); download
  managers that ask HEAD first now get the size and type. HEAD doesn't count
  as a download in the link statistics
- **Security:** HSTS never reached browsers — the API server only added it
  on its own TLS port, and the public HTTPS front didn't send it at all. The
  front sends it on every response now, with `max-age` one week (raise to a
  year later, see `fluxdrop_audit.md` v8)
- Deleting a reported CatBox file kept counting it against its owner's
  quota; reports on CatBox files now find the owner. Report alert emails are
  capped at 10 a minute overall
- Removed the routes of a friend's site that has moved off this server
- Static files (scripts, styles, fonts) from the HTTPS server skipped its
  header code, so they had no HSTS and no CORS header — fonts failed to load
  when the page was shown from another origin (e.g. an accessibility checker)
- **Security:** share pages put file/folder names, breadcrumbs and the
  owner's nickname into the page unescaped, so a file named like an HTML tag
  could run script on fluxdrop.me (where the login is stored). Everything is
  escaped now
- **Security:** user files shown inline — share previews/CDN embeds,
  trashed-file previews, CatBox (`/CB_uploads/`) and `/cdn/` files — are sent
  with `Content-Security-Policy: sandbox`, so an uploaded `.html`/`.svg`
  can't run script on fluxdrop.me
- An upload into a folder the server can't write to was received in full
  and failed only at the end; it's refused at the start now
- **Security:** CatBox `deletefiles` let any logged-in user delete any
  CatBox file, and accepted paths like `../FluxDrop/<id>/<file>` (anything
  under SERVE_ROOT). Now only plain names inside the CatBox folder, and only
  the uploader or an admin. Uploads record their owner in the new
  `catbox_uploads` table; older files have no owner, so only an admin can
  delete them
- Uploading on a share page wrote over the owner's file with the same name;
  it's saved as `name (1).ext` now
- Uploading a file with the same name as an existing one wrote over it
  from the first byte, and cancelling deleted it, so both were lost. The
  new file is now saved as `name (1).ext` (also when another unfinished
  upload uses that name)
- Unfinished upload sessions were purged 2-3 hours early (local time
  compared with UTC)
- An email whose subject contains a file name with a line break (e.g. a
  corruption alert) was dropped; line breaks in subjects are flattened now
- Plain-HTTP `/api/` and `/auth/` requests to other subdomains (Immich at
  `gallery.…`) were redirected to FluxDrop's host instead of HTTPS on their
  own name
- Previewing a 1.6 GB `.tar.gz` failed with HTTP 502 (the proxy gave up
  while the whole archive was decompressed)
- Immich (and sometimes FluxDrop) froze for 20–120 s at a time, a few times a
  day, with no error. The HTTPS front read every upload whole into memory
  before passing it on (up to 16 GB for Immich, 512 MB for FluxDrop), which
  pushed it into swap on this 2.7 GB machine, and then the whole process
  stalled. Uploads are now passed on in 256 KB pieces. If the client drops
  mid-upload, the backend request fails at once instead of waiting up to
  15 minutes, and the connection is closed
- Uptime history recorded HTTPS as up when only the TCP port answered; it
  now does a TLS handshake, the same check the status page uses.
  `/api/v1/status.json` has a new `uptime` object (`pct`, `server_pct`,
  `net_pct`, `window_sec`, `down_sec`, …), and each `history` day has
  time-based `uptime_pct` plus `server_pct` / `net_pct`

### Known issues
- Most fixes above are tested on the live server; what's left is listed in
  [TESTING.md](./TESTING.md)
- The Privacy Policy and Terms of Service v0.1.0 are drafted but not published
  yet

### Housekeeping
- Moved the finished "Background hashsums" entry to the Done part of `TODO.md`
- Reorganised `TODO.md` into phases (priority fixes → backend → API V2 →
  frontend V2), with the project rules in their own section
- Added [CODEMAP.md](./CODEMAP.md); the module index in `server_cdn.py` is
  up to date again
- Updated the `README.md` layout; installation instructions moved to the
  [Wiki](https://github.com/ArsenijN/server/wiki), which was updated to match
  the current code
- Drafted Privacy Policy and Terms of Service v0.1.0 (English and Ukrainian)
  in `policies/`; not active until `versions.json` is bumped
- `TESTING.md` now lists only what still needs a person (admin account,
  SSH, real phone, inbox, very big files); everything else was checked on
  the live server on 2026-12-13. Found-but-unfixed problems moved to
  `TODO.md`

<details>
<summary>Older releases</summary>

Each commit is one version (`V0.21.1.1`, `V0.21.1.2`, …), and the README at
that commit holds its notes, so `git log -p README.md` shows the history.
[CHANGELOG.md](./CHANGELOG.md) has older, more detailed notes, but isn't kept
up to date.

</details>

---

## About

### What's in this repo

Mostly **FluxDrop**; a few other things share the same server for now:

| Part | What it is | Code |
|---|---|---|
| FluxDrop | File hosting: resumable chunked uploads, sharing, trash, previews, storage quotas | `server_cdn.py`, `core/`, `build/src/fluxdrop_pp/` |
| CatBox API | CatBox-compatible upload API (`/user/api.php`) on the same CDN | `server_cdn.py` |
| Status page | Uptime, incidents, message board and FluxDrop notices | `core/status.py`, `snippets/status_page.html` |
| Main site | Static sites and reverse proxy for my domains | `server_http.py`, `server_https.py` |
| IP beacon | Small client daemon that reports a device's public IP to FluxDrop | `ip_beacon.py` |

FluxDrop and the rest of the server may become separate repos later. For
now they share one codebase and one version number.

### Status

As of September 11, 2026, FluxDrop is ready for public use (see the
[audit](./fluxdrop_audit.md) and [TODO](./TODO.md)).

Updates go in this order: logic and safety issues first, then TODO entries,
then feedback and [GitHub Issues](https://github.com/ArsenijN/server/issues).
Please report problems there.

### Links

- FluxDrop: https://fluxdrop.me
- Main site: https://arseniusgen.dev, https://arseniusgen.uk.to
- Wiki: https://github.com/ArsenijN/server/wiki

For how FluxDrop handles **your** data, see the Privacy Policy and Terms of
Service linked at the bottom right of [fluxdrop.me](https://fluxdrop.me/).

### About Immich

I don't provide the Immich server (`gallery.arseniusgen.dev`) to anyone except
a few selected users. Resources are limited and it makes no profit. Please
use FluxDrop instead.

Neither of them encrypts files on the server: connections use HTTPS, but
files sit on the disk as they are, so the operator could technically open
them. Encrypt anything sensitive yourself before uploading (keeping such
files for yourself is fine; sharing them publicly isn't, see the TOS).

### History

The repo started in 2023 as the backend for my personal site on free FreeDNS
subdomains. FluxDrop began as my own file host inside it and grew into the main
project; most changes since then are for FluxDrop. I want its design to feel
"very human" and be open to anyone. The repo also served
[driveguard](https://github.com/ArsenijN/driveguard) (OTA updates; currently
stalled) and briefly hosted a friend's site, which now runs on its own server.

Everything now runs on proper HTTPS with **Let's Encrypt** certificates:
arseniusgen.dev, fluxdrop.me, arseniusgen.uk.to and arsenius-gen.uk.to.
(arsenius_gen.uk.to also works, but can't get a certificate because of the
underscore.)

Many thanks to Afraid FreeDNS for providing free subdomains for over two years.
They are what got me into running my own internet projects in 2023.

> **Q: Why didn't you use Let's Encrypt before?**
>
> A: I only owned a subdomain from [FreeDNS](https://freedns.afraid.org/subdomain/),
> not a domain, and many other people used uk.to subdomains too. In 2023
> `certbot` refused with "too many certificates already issued for this
> domain", so self-signed certificates were the only option. By 2026 the
> domain's usage had dropped (uk.to may now be a stealth domain that only
> existing users can use), and the certificates were issued without problems.

---

## Installation

Full instructions are in the **[Wiki](https://github.com/ArsenijN/server/wiki)**:
[Prerequisites](https://github.com/ArsenijN/server/wiki/Prerequisites) ·
[Installation](https://github.com/ArsenijN/server/wiki/Installation) ·
[Configuration](https://github.com/ArsenijN/server/wiki/Configuration) (every
setting) ·
[Deployment](https://github.com/ArsenijN/server/wiki/Deployment) ·
[Admin & Helpers](https://github.com/ArsenijN/server/wiki/Admin-and-Helpers) ·
[Troubleshooting](https://github.com/ArsenijN/server/wiki/Troubleshooting)

Short version:

- **Needs:** Python 3.14+ (developed on 3.14.3) on the server; Node.js + npm,
  `rsync` and `ssh` on your build machine.
- **Build** on your machine: `npm install` once, then `./build.sh`. Edit the
  frontend in `server/build/src`; `server/TestWeb` is regenerated on every
  build.
- **Deploy** with `./sync_to_server.sh` (set up `deploy.env` from
  `deploy.env.sample` first). It mirrors `server/` to the host, never touches
  `Web/secrets/`, and restarts the three services.
- **Configure** on the server: copy the samples from `Web/secrets_samples/`
  into `Web/secrets/` (git-ignored) and fill in `vars.env` and `smtp.env`.
  For the front servers' ports use `FRONT_HTTP_PORT` / `FRONT_HTTPS_PORT`;
  `HTTP_PORT` / `HTTPS_PORT` there would reach the CDN too (see the
  Configuration page).
- **Services:** edit `User=`, `WorkingDirectory=` and `ExecStart=` in
  `server/services/webserver-*.service`, copy them to `/etc/systemd/system/`
  and enable them.
- **Backups:** `server/services/backup/` makes a nightly encrypted copy of the
  database, secrets and file list on a network share (not of the users' files).
  Setup and restore steps are in its [README](./server/services/backup/README.md).
- Check `https://<your-domain>/status` — it also shows the deployed version.

---

## Dev notes

[CODEMAP.md](./CODEMAP.md) shows where things live (servers, `core/`
modules, frontend sections, database tables, request flow).

### Upload temp directory

`UPLOAD_TMP_DIR` decides how uploads are written (see `core/upload.py`):

- **Different drive than the destination** (recommended): chunks are written
  straight into the pre-allocated destination file — no temp copies, no
  assembly step.
- **Same drive**: chunks are buffered in `UPLOAD_TMP_DIR` and copied into the
  destination when the upload finishes. On an HDD this means heavy head seeking
  and much slower processing.

The default is `/tmp/fluxdrop_upload_sessions`.

### Posting a notice

Notices live in the `message_board` table, so any post on the status page's
message board can become one. The intended flow is the status page admin panel
(bottom-right *Admin* pill → **Message Board**): post the announcement as usual,
then press 📢 on it, choose level/duration, optionally fill in the Ukrainian
text, and save. Press 📢 again on a live notice to edit it, or **Stop showing**
to pull it while keeping the board post.

Levels are `info`, `ok`, `warning`, `critical`. Only `critical` re-shows after a
user dismisses it; the rest are remembered per notice id in the visitor's
`localStorage`.

The same thing over the API, if you prefer scripting it:

```bash
TOKEN=<admin session token>

# Post, and show it as a notice for the next 6 hours
curl -X POST https://fluxdrop.me/api/v1/board \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"level":"warning","title":"Planned maintenance 02:00-04:00",
       "body":"Uploads are paused while the CDN restarts.",
       "show_modal":true,"expires_in_hours":6,
       "i18n":{"uk":{"title":"Планові роботи 02:00-04:00",
                     "body":"Завантаження призупинено на час перезапуску CDN."}}}'

# Promote an existing board post (id 42) without changing its text
curl -X PATCH https://fluxdrop.me/api/v1/board/42 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"show_modal":true,"expires_in_hours":24}'

# What visitors currently get (no auth)
curl -s https://fluxdrop.me/api/v1/notice

# Stop showing it (the board post stays)
curl -X PATCH https://fluxdrop.me/api/v1/board/42 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"show_modal":false}'
```

Omit both `expires_in_hours` and `expires_at` and the notice stays up until you
stop it. `expires_at` is UTC `YYYY-MM-DD HH:MM[:SS]`, matching how SQLite stores
`CURRENT_TIMESTAMP`. Sending `"expires_at": null` or `"i18n": null` on a PATCH
clears that field.

### Helper scripts

Run from `Web/` with the venv active:

| Script | Purpose |
|---|---|
| `.helper-list_users.py [--db path]` | List accounts (incl. admin flag and quota) |
| `.helper-check_user_password.py <user> <pass>` | Check a password; reports which hash scheme matched |
| `.helper-set_user_password.py <user> <pass>` | Reset a password; logs out all sessions |
| `.helper-generate_token.py <user> <pass> <path>` | Mint a download token and print its URL |
