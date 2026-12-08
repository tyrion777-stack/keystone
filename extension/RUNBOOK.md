# Keystone Extension — Runbook

## Right now (before Store submission)

1. Build it:
   ```
   cd extension
   npm run build
   ```

2. Load it in Chrome:
   - Go to `chrome://extensions`
   - Turn on **Developer mode** (top-right toggle)
   - Click **Load unpacked** → select the `dist/` folder

3. The Keystone icon appears in your toolbar. Click it, set up your key.

4. Test the sign-in flow on a page that calls `window.keystone.signIn()`.
   The challenge must be 16 to 64 bytes of lowercase hex. To test manually in the
   browser console:
   ```js
   const pubkey = await window.keystone.getPublicKey()
   const result = await window.keystone.signIn("00112233445566778899aabbccddeeff")
   console.log(result) // a SignedMessage naming this page's origin
   ```

---

## After making code changes

```
npm run build
```

Then in `chrome://extensions` → click the **refresh icon** on the Keystone card.

The extension reloads immediately. No need to re-add it.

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
device (on the `feat/add-device-qr` branch, not yet on master) contacts the site and
the relay. Plan item 2.1 replaces this draft with an
accurate policy; until then there is no policy to publish.

---

## Publishing for the first time

1. Set the version in both files (they must agree):
   - `manifest.json` → `"version"` (this is what ships; `vite.config.ts` imports it)
   - `package.json` → `"version"`

2. Build:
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

1. Bump version in `manifest.json` and `package.json` — **required**, the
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

src/inject.ts       Runs in the page's JS context. Exposes window.keystone.
                    Never touches key material.

src/content.ts      Bridge between the page and the service worker.
                    Passes messages, nothing else.

src/crypto.ts       All cryptographic operations: key encryption/decryption
                    (Argon2id + AES-GCM), Ed25519 signing, Blake3 hashing.

src/popup.ts        The toolbar popup: setup, unlock, lock, show pubkey.

src/approval.ts     The window that appears when a site requests signing.
                    Shows the origin and challenge, takes the password.

src/requests.ts     Builds the only two texts the extension signs (sign-in
                    and approval) and checks service requests.

src/signing-policy.ts  Checks a sign-in challenge (lowercase hex, 16 to 64
                    bytes) before any window opens.
```

---

## Key facts about the security model

- The private key never leaves `background.ts`. `inject.ts` and `content.ts`
  only see messages, never key material.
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
- Pages reach the worker with three messages only, `GET_PUBKEY`,
  `SIGN_IN_REQUEST` and `APPROVE_REQUEST`. Setup, unlock and approving come
  from the extension's own pages; the worker ignores them from anywhere else.
- `manifest.json` is the one manifest (`vite.config.ts` imports it). Its CSP
  allows `wasm-unsafe-eval`, which WebAssembly needs, and nothing else.
- Tests: `npm test` (unit, against `test-vectors/`, through the WebAssembly
  build), and `e2e/signing.js`, which loads the built extension in Chrome and
  checks every result with keystone-core. Building needs Rust:
  `npm run build` first builds `../wasm` (`npm run wasm`).
