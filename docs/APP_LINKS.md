# App Links: how a signed request reaches the phone app

The phone app (`app/`) signs only after keystone-core has verified a service-signed
`keystone.request` (`core/src/request.rs`). A request reaches the app in one of two ways:

1. **The in-app camera.** It reads the QR code's JSON, or an App Link URL in a QR code.
2. **A verified Android App Link**: `https://<link host>/sign#…`, with `autoVerify`. Android
   opens the app for this URL only when the link host publishes the app's signing certificate
   (below), so no other app can claim it.

During release N the older `keystone://sign` scheme is still accepted, because live sign-in
uses its challenge form. Any app can claim that scheme. It goes away in release N+1 (ticket
1.3c), together with the older codes.

## The link

```
https://<link host>/sign#request=<base64url of the signed request JSON>&relaySecret=<64 hex>[&return=<https URL>]
```

- The parameters are in the **fragment** (after `#`), which a browser does not send to any
  server. A query string (`?…`) on the https form is refused.
- The scheme, host and path must match exactly: `https`, the configured host with no port and
  no user info, path `/sign`.
- `request` is the signed request. It must carry `relay` and `channel` **inside** what the
  service signed; that is the only place the app takes them from. A `relay` or `channel`
  parameter beside it is ignored, and a request without them is refused.
- `relaySecret` is the phone's room secret from the relay (`relay/src/lib.rs`): 64 lowercase
  hex. It is outside the signature, which is fine: it only opens the room the signed relay and
  channel already name. On open the app sends
  `{"type":"ks_join","role":"phone","secret":<relaySecret>}`, then the answer, and counts only a
  1000 close as delivered.
- `return`, when given, is opened after approval only if it is `https`, has no user info, and
  its origin equals the verified request's origin. Otherwise Done goes home.

A QR code carries the same as JSON:

```json
{ "type": "ks_request", "request": { "author": "…", "content": "…", "content_hash": "…", "signature": "…" }, "relaySecret": "…" }
```

## Configuring the link host

The host comes from one place: the build-time variable `VITE_KEYSTONE_LINK_HOST`.

- The web build (`npm run build`) reads it into `LINK_HOST` (`app/src/lib/links.ts`).
- The Android build (`app/android/app/build.gradle`) reads the same variable into the manifest
  placeholders `keystoneLinkHost` and `keystoneLinksEnabled`.

It must be a plain lowercase DNS name, such as `links.example.com`. When it is unset or not a
plain name, https links are **off**: the parser ignores them and the manifest's App Link entry
(an `activity-alias`) is disabled. Nothing falls back to a built-in host; there is none.

Build both with the same value:

```sh
export VITE_KEYSTONE_LINK_HOST=links.example.com
cd app && npm run build && npx cap sync android
cd android && ./gradlew assembleRelease
```

## Publishing assetlinks.json

Android verifies the link host by fetching

```
https://<link host>/.well-known/assetlinks.json
```

over https, with no redirect. Start from `docs/app-links/assetlinks.example.json`: set
`package_name` to the app's package and `sha256_cert_fingerprints` to the SHA-256 of the
**release** signing certificate (from `keytool -list -v -keystore <release keystore>`, or the
Play Console's app signing page). Never publish the debug certificate's fingerprint: anyone
with a debug build could then claim the links.

## Checking on a device

```sh
adb shell pm get-app-links com.keystone.app
adb shell pm verify-app-links --re-verify com.keystone.app
adb shell am start -a android.intent.action.VIEW -d 'https://links.example.com/sign#request=…&relaySecret=…'
```

`pm get-app-links` should show the link host as `verified`. Also check that the fragment
reaches the app through Capacitor's `appUrlOpen` and `getLaunchUrl` (plan ruling 8).
