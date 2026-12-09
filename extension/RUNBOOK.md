# Keystone Extension — Runbook

## Right now (before Store submission)

1. Build it:
   ```
   cd extension
   npm run build:dev
   ```
   There are two builds (see "Builds" below). `npm run build:dev` also runs on
   `http://localhost` and `http://127.0.0.1`, so you can test against a local page.
   `npm run build` is the one that ships: https pages only.

2. Load it in Chrome:
   - Go to `chrome://extensions`
   - Turn on **Developer mode** (top-right toggle)
   - Click **Load unpacked** → select the `dist/` folder

3. The Keystone icon appears in your toolbar. Click it, set up your key.

4. Test the sign-in flow on a page that calls `window.keystone.signIn()` (an https
   page, or a localhost page with the dev build).
   The challenge must be 16 to 64 bytes of lowercase hex. To test manually in the
   browser console:
   ```js
   const pubkey = await window.keystone.connect() // asks you first; then getPublicKey() answers at once
   const result = await window.keystone.signIn("00112233445566778899aabbccddeeff")
   console.log(result) // a SignedMessage naming this page's origin
   ```

---

## After making code changes

```
npm run build:dev
```

or leave `npm run dev` running, which rebuilds the dev build on every save.

Then in `chrome://extensions` → click the **refresh icon** on the Keystone card.

The extension reloads immediately. No need to re-add it.

---

## Builds

`manifest.config.ts` is the one manifest; `manifestFor(mode)` gives each build its own.

| Script | Mode | Content scripts run on | Use |
|---|---|---|---|
| `npm run build` | production | `https://*/*` only | what ships, and what CI builds |
| `npm run build:dev` | development | also `http://localhost/*`, `http://127.0.0.1/*` | local testing, `e2e/signing.js` |
| `npm run dev` | development | as `build:dev` | rebuilds on every save |

All three write to `dist/`, so check which one you built before loading or zipping it.

`npm run build` ends with `scripts/check-manifest.mjs`, which fails the build if
`dist/manifest.json` mentions `localhost` or `127.0.0.1`, or has a
`web_accessible_resources` entry without `use_dynamic_url: true`. The build drops the
`web_accessible_resources` that crxjs adds (`vite.config.ts`): the content scripts are
injected by Chrome from the manifest and never fetched by URL, and a fixed URL would let
any page probe for the extension.

---

## Before publishing to the Chrome Web Store

Things you need:

- [ ] Google Developer account — one-time $5 fee at
      `chrome.google.com/webstore/devconsole`
- [ ] Privacy policy hosted at a public URL (one page, see below)
- [ ] Screenshots — at least one 1280×800 or 640×400 PNG showing the popup
- [ ] A short description (132 chars) and a long description for the listing

**Privacy policy** — the draft below is **NOT accurate. Do not publish it.**

> ~~Keystone stores your encrypted private key locally on your device using
> your browser's built-in storage. No key material, personal data, or
> usage information is ever transmitted to any server. The extension
> operates entirely on-device.~~

It is wrong because the extension does send data off the device: a site that asks
gets the public key and the signed sign-in and approval results, and pairing a
device (`docs/PAIRING.md`) contacts the site and its relay, each only after the person
allows that origin. Plan item 2.1 replaces this draft with an
accurate policy; until then there is no policy to publish.

---

## Publishing for the first time

1. Set the version in both files (they must agree):
   - `manifest.config.ts` → `version` (this is what ships; `vite.config.ts` builds it)
   - `package.json` → `"version"`

2. Build (the production build; never zip a `build:dev` or `dev` output):
   ```
   npm run build
   ```

3. Zip the dist folder:
   ```
   cd dist && zip -r ../keystone-extension-X.X.X.zip . && cd ..
   ```

4. Go to the Web Store Developer Dashboard → **New item** → upload the zip.

5. Fill in the listing: description, screenshots, privacy policy URL, category
   (Productivity).

6. Submit. Initial review takes a few days to two weeks.

---

## Publishing an update

1. Bump version in `manifest.config.ts` and `package.json` — **required**, the
   Store rejects uploads with the same version number.

2. Build and zip:
   ```
   npm run build
   cd dist && zip -r ../keystone-extension-X.X.X.zip . && cd ..
   ```

3. Developer Dashboard → your listing → **Upload new package** → submit.

Update reviews are usually same-day.

---

## If something breaks in the extension

- Open `chrome://extensions` → find Keystone → click **Service Worker**
  to open the background script's DevTools console. Errors from
  `background.ts` appear here.

- For popup errors: right-click the extension icon → **Inspect popup**.

- For content script / inject errors: open DevTools on the page itself
  (F12) → Console. Errors from `inject.ts` and `content.ts` appear here.

---

## File map (what lives where)

```
src/background.ts   Service worker. Holds the key in memory, handles all
                    signing logic, opens the approval window.

src/inject.ts       Runs in the page's JS context. Exposes window.keystone
                    (read-only, frozen). Never touches key material.

src/content.ts      Bridge between the page and the service worker.
                    Passes messages, nothing else. Listed before inject.ts
                    in the manifest: it must be listening first.

src/pending-store.ts  The requests waiting for the person, kept in
                    chrome.storage.session so they outlive a stopped worker.

src/rate-limit.ts   How often a site may ask (see Security notes).

src/crypto.ts       All cryptographic operations: key encryption/decryption
                    (Argon2id + AES-GCM), Ed25519 signing, Blake3 hashing.

src/popup.ts        The toolbar popup: setup, unlock, lock, show pubkey.

src/approval.ts     The window that appears when a site requests signing.
                    Shows the origin and challenge, takes the password.

src/requests.ts     Builds the only two texts the extension signs (sign-in
                    and approval) and checks service requests.

src/signing-policy.ts  Checks a sign-in challenge (lowercase hex, 16 to 64
                    bytes) before any window opens.

manifest.config.ts  The manifest: manifestFor(mode), production or development.

scripts/check-manifest.mjs  Fails `npm run build` if the production manifest has
                    a dev-only origin or a static-URL web-accessible resource.
```

---

## Key facts about the security model

- The private key never leaves `background.ts`. `inject.ts` and `content.ts`
  only see messages, never key material.
- Signed results reach the calling page code only, not other scripts on the page.
  The window message bus carries one message, `inject.ts`'s hello with a private
  `MessagePort`, which `content.ts` takes and stops from reaching any other
  listener. Every request then gets its own `MessageChannel` sent over that port,
  and its answer comes back on it. Before the handshake, `window.keystone` calls
  reject with "Keystone not ready". Any script on the page can still call
  `window.keystone` itself and see that it exists.
- At rest: key is Argon2id (64 MiB, 3 passes) + AES-256-GCM encrypted in
  `chrome.storage.local`, as a v3 blob: `0x03 || salt(16) || nonce(12) || ct(48)`,
  with the 29-byte header as the cipher's additional data.
- Blobs from older builds (v1: PBKDF2, 76 bytes, no version byte; v2: `0x02`,
  Argon2id, no additional data) are read once and rewritten as v3 on the next
  unlock. The new blob is opened again before it replaces the old one. After
  that `keyFormat: 3` is in storage and an older blob is refused.
- In session: decrypted seed lives in `chrome.storage.session` for 30
  minutes after unlock, then requires password again.
- `chrome.storage.session` is cleared automatically when the browser closes.
- Every sign request opens the approval window, locked or not, and it shows
  which site is asking (the origin Chrome reports, not one the page supplies).
  Unlocked, approving is one click; locked, it takes the password. The user can
  deny any request.
- A request outlives the worker. Chrome stops an idle worker after about 30 s,
  so the worker answers the page at once with a request id, keeps the request in
  `chrome.storage.session` (`req_<id>`, for 120 s), and pushes the result to the
  document that asked when the person decides. Closing the window is Deny. A
  request that is missing or older than 120 s is never signed; a worker that
  starts removes those and closes their windows. If `chrome.storage.session`
  cannot be used, requests are refused. A signed result is never stored.
- A site cannot flood the person with windows (`src/rate-limit.ts`). Requests
  are refused, not queued: one open approval window per site (a second request
  is refused and the open window is not raised again), three windows in all,
  and per site three requests, one more every 20 s, and none for 20 s after a
  Deny.
- The extension never signs text a page chose. A page gets two things signed,
  both built by the extension (`src/requests.ts`), checked by keystone-core
  itself compiled to WebAssembly (`../wasm/`):
  - `keystone.signIn(challenge)`: the signed text names the page's real origin
    and the challenge (lowercase hex, 16 to 64 bytes), so the signature is no
    good on any other site.
  - `keystone.approve(request)`: the answer to a service's signed request,
    only if the request is valid, is for this page's own origin, and is
    signed by the same key the site used before. The first key a site uses is
    pinned; a different key later shows a "Blocked" window with nothing to
    approve.
  Anything else is refused before a window opens.
- A site gets the public key only once the person has connected it
  (`src/connections.ts`, `connections` in `chrome.storage.local`, by origin). The key
  is the same on every site, so it identifies the person. A site that is not
  connected and calls `keystone.connect()` or `keystone.getPublicKey()` opens a
  "Connect" window: the same request store, limits and one-second gate as a sign
  request, and no password, since nothing is signed. Approving a sign-in or a request
  connects the site too, because the signature carries the key. The popup lists the
  connected sites, each with Disconnect; a disconnected site is asked about again.
  Disconnecting leaves the site's remembered service key (its pin) alone.
- `window.keystone` exists on every page the content scripts run on, but
  `isInstalled` and `version` are undefined until the site is connected
  (`GET_STATUS`, answered over the private port). A page can still tell that the
  extension is there by seeing that `window.keystone` exists; injecting it only on
  connected sites is a separate, later change.
- Pages reach the worker with four messages only, `GET_PUBKEY`, `GET_STATUS`,
  `SIGN_IN_REQUEST` and `APPROVE_REQUEST`. Setup, unlock, approving, and listing and
  disconnecting sites (`LIST_CONNECTIONS`, `REVOKE_CONNECTION`) come from the
  extension's own pages; the worker ignores them from anywhere else.
- Adding a device (`docs/PAIRING.md`) starts in the popup and runs in the worker
  (`src/pair-flow.ts`): the pairing's secrets stay in the worker and
  `chrome.storage.session`. The worker reaches a site and its relay through
  `optional_host_permissions`, asked per origin; the development build may reach
  this machine without asking.
- `manifest.config.ts` is the one manifest (`vite.config.ts` builds it). Its CSP
  allows `wasm-unsafe-eval`, which WebAssembly needs, and nothing else.
- Tests: `npm test` (unit, against `test-vectors/`, through the WebAssembly
  build), `npm run test:e2e` (Playwright, `e2e/*.pw.ts`: the approval window's
  gate, requests across a stopped worker and the limits, connecting and disconnecting a
  site, and adding a device against
  a stand-in front desk and the real relay, which `npm run test:e2e` builds first), and
  `e2e/signing.js`, which loads the built extension in Chrome and
  checks every result with keystone-core (run both on `npm run build:dev`; their test
  pages are on localhost). Building needs Rust: `npm run build`, `npm run build:dev` and
  `npm run dev` first build `../wasm` (`npm run wasm`).
