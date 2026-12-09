# Keystone phone app

The phone side of Keystone: it holds one Ed25519 key, and signs what a service asks for after
the person has read it and approved. SvelteKit (static build) inside Capacitor, Android only
for now.

Rules for changing anything here are in [`../AGENTS.md`](../AGENTS.md). Key storage, signing
and request handling are Class A.

## Build and test

Node 22, a Rust toolchain (the app runs keystone-core's checks as WebAssembly, built from
`../wasm` before each step), and for Android JDK 21 and the Android SDK.

```sh
npm ci
npm run check          # svelte-check
npm test               # vitest
npm run build          # the web build, into build/

npx cap sync android   # copy the build into the Android project
cd android
./gradlew assembleDebug testDebugUnitTest      # the APK, and the JVM unit tests
./gradlew :app:connectedDebugAndroidTest       # SeedVaultTest; needs a device or an emulator
```

`npm run dev` runs the app in a browser. There the native plugin is replaced by a stand-in
(`src/lib/seed-vault.web.ts`) that keeps the vault in the page's memory: a browser has no
Keystore and no biometric, and a reload forgets the key. That is on purpose; a browser is for
development and the e2e tests, never for a real key.

The e2e scripts in `e2e/` drive the built app in Chrome (their headers say how to run them):
`scan.cjs` checks what a scanned link can get signed, `backup.cjs` checks backup, restore, the
move of an older key out of `localStorage`, and that nothing of the key is in web storage.

## Where the key is

`src/lib/vault.ts` is the only module that stores or loads the key, and the only one that
talks to the native plugin. `src/lib/seed-storage.test.ts` reads the source and fails if any
other file does, or if anything but the pinned service keys is written to `localStorage`.

**The vault** (`android/…/SeedVault.java`, `VaultFile.java`, `SeedVaultPlugin.java`; Java, one
dependency: `androidx.biometric`):

| | |
|---|---|
| File | `noBackupFilesDir/vault.json`, written through `AtomicFile`: `{"format":1,"pubkey":…,"pw":{"iv","ct"},"bio":{"iv","ct"}}`, `bio` only when biometric unlock is on. Backups and device transfer are off for the whole app as well. |
| Password slot | The v3 key blob (`src/lib/key-blob.ts`: Argon2id 64 MiB, AES-256-GCM, the format the extension and backup files use), sealed with the app password, then encrypted again by the Keystore key `keystone.vault.pw.v1` (AES-256-GCM, no authentication). The Keystore layer ties the blob to this phone: the file copied off the phone cannot be guessed at. The password is still what opens it. |
| Biometric slot | The 32-byte key, encrypted by the Keystore key `keystone.vault.bio.v1`: AES-256-GCM, a strong (Class 3) biometric for every single use through the system prompt, and destroyed by the system when a fingerprint or face is added. No PIN or pattern fallback: the app password is the fallback. |
| Hardware | Both keys are made in StrongBox where the phone has one, otherwise in the TEE. The home screen says which. |
| Additional data | Every encryption binds `"keystone-vault-v1" 0x00 slot 0x00 pubkey`, so a slot cannot be moved to the other slot or into another identity's file. |

**Checks on every key that leaves storage:** 32 bytes, and its public key is the one the vault
names. Anything else is refused.

**A new password** is at least 12 characters (Unicode code points).

**An older build's key** (in `localStorage`, as the app's own v2 hex or as base64 v3) is moved
into the vault at the first unlock: the vault is written, read back and opened with the
password; only then are the old entries deleted, the WebView's stored data cleared, and the
pinned service keys put back. If any step fails, the old entry stays and no vault is left
behind. If the old password is under 12 characters, the app asks for a new one first. Once a
vault exists, anything under the old `localStorage` names is deleted without being read.

**Unlocked**, the key is in memory in `src/lib/session.svelte.ts`. Locking overwrites it with
zeros. The session locks by itself 60 seconds after the app goes to the background and after
5 minutes with no touch or key press.

**Errors** from the vault are typed: `CANCELLED`, `LOCKOUT`, `LOCKOUT_PERMANENT`,
`INVALIDATED`, `NOT_ENROLLED`, `NO_HARDWARE`, `NO_VAULT`, `CORRUPT`. `CANCELLED` changes
nothing. On `INVALIDATED` (the phone's biometrics changed) the biometric slot is removed, the
password unlocks, and the app offers to turn biometric unlock on again.

What this does not protect against is listed in
[`../docs/SECURITY_AND_PRIVACY_PLAN.md`](../docs/SECURITY_AND_PRIVACY_PLAN.md), section 6.

## Checks on a device or an emulator

No automated test covers the system biometric prompt or what is really on disk. Run these on
an emulator whose system image allows `adb root` (a plain developer image, not a store
image) before a release,
and say in the pull request which were run.

**Instrumented tests**

```sh
cd android && ./gradlew :app:connectedDebugAndroidTest
```

`SeedVaultTest`: the password key wraps and unwraps, a file changed on disk is rejected, the
StrongBox fallback, wipe deletes both keys and the file, and making the biometric key fails
cleanly when no biometric is enrolled. It deletes the app's vault on the device it runs on.

**What is on disk (rooted emulator)**

1. Install the build from before the vault (`git checkout c8970ff`, build, `./gradlew
   installDebug`). Import the raw key `1f1f…1f` (32 bytes of `1f`) with a known password, and
   approve one request so a service is pinned.
2. Install this build over it (`./gradlew installDebug`, no uninstall). Unlock with the
   password. Turn biometric unlock on.
3. Stop the app and copy its data out:
   ```sh
   adb root
   adb shell am force-stop com.keystone.app
   adb exec-out tar -C /data/data -cf - com.keystone.app > dump.tar
   mkdir dump && tar -C dump -xf dump.tar
   ```
4. Expect:
   - `dump/com.keystone.app/no_backup/vault.json` exists and has exactly `format`, `pubkey`,
     `pw` and `bio`.
   - `grep -r -a -l -e ks_encrypted_seed -e ks_pubkey_hex dump/` prints nothing. (If it
     prints a file under `app_webview/…/Local Storage/leveldb`, the WebView has not compacted
     its log yet: record it. The entry is the password-sealed blob, not the key.)
   - No file holds the key: search every file for the 32 raw bytes `1f…1f`, for their hex and
     for their base64 (`Hx8fHx8f…`). Nothing.
   - No file outside `no_backup/` holds the old sealed blob (its hex or base64, noted in
     step 1 from `localStorage` with the WebView inspector).
5. `adb logcat -d | grep -i -E "seedvault|1f1f1f1f"` prints nothing from the app.

**Biometric (emulator: enrol a fingerprint in Settings, then `adb -e emu finger touch 1`)**

1. Setup offers biometric unlock after the backup screen; "Turn on" shows the system prompt;
   touching finger 1 turns it on.
2. Lock. Unlock shows the prompt at once; finger 1 unlocks.
3. Lock. Cancel the prompt: the unlock screen shows both buttons, nothing changed; the
   password unlocks.
4. Lock. `finger touch 2` (not enrolled) five times: the lockout message, and the password
   unlocks.
5. Add a second fingerprint in Settings. Open the app: the message that biometrics changed;
   the password unlocks; the app offers to turn biometric unlock on again, and it works.
6. Remove every fingerprint in Settings. The home screen says to add one; the password
   unlocks.
7. Home screen: "Turn off biometric unlock", lock: only the password is offered.
8. Delete identity: `no_backup/vault.json` is gone (as in the dump above).

**Auto-lock**

1. Unlocked, press Home, come back within 30 seconds: still unlocked.
2. Unlocked, press Home, come back after 61 seconds: the unlock screen.
3. Unlocked, leave the screen on and untouched for 5 minutes: the unlock screen.

**Argon2id on the phone**: the backup screen shows how long sealing took. Record it for the
slowest phone at hand.
