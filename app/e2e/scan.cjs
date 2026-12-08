// Runs the built app (app/build) in Chrome and checks what a scanned link can get signed.
// Usage: a development build with the test link host (the relay below is on localhost, which
// only development builds accept), then
//   NODE_ENV=development VITE_KEYSTONE_LINK_HOST=links.example.com npx vite build --mode development
//   node e2e/scan.cjs <puppeteer-core dir> "$PWD/build" "$PWD/node_modules"
// Needs Chrome and puppeteer-core (npm install puppeteer-core@23.11.1, outside this repo); the
// relay below uses the `ws` package puppeteer-core brings. Every answer the phone sends is
// checked by keystone-core itself: the WebAssembly build in target/.
const puppeteer = require(process.argv[2]);
const { WebSocketServer } = require(require.resolve('ws', { paths: [process.argv[2]] }));
const build = process.argv[3];
const nm = process.argv[4];
const fs = require('fs');
const http = require('http');
const path = require('path');

const results = [];
const check = (ok, what) => { results.push(`${ok ? 'PASS' : 'FAIL'} ${what}`); if (!ok) process.exitCode = 1; };

async function loadCore() {
  const file = path.join(__dirname, '../../target/wasm32-unknown-unknown/wasm/keystone_wasm.wasm');
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(file), {});
  const ex = instance.exports;
  return call => {
    const input = new TextEncoder().encode(JSON.stringify(call));
    const ptr = ex.ks_alloc(input.length);
    new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
    const packed = ex.ks_call(ptr, input.length);
    const out = [Number(packed >> 32n), Number(packed & 0xffffffffn)];
    const text = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, out[0], out[1]));
    ex.ks_free(out[0], out[1]);
    return JSON.parse(text);
  };
}

(async () => {
  const core = await loadCore();
  const { ed25519 } = await import(`${nm}/@noble/curves/ed25519.js`);
  const { blake3 } = await import(`${nm}/@noble/hashes/blake3.js`);
  const { bytesToHex, hexToBytes } = await import(`${nm}/@noble/hashes/utils.js`);
  const hex = n => bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
  const b3 = s => bytesToHex(blake3(new TextEncoder().encode(s)));
  // Signed as one kind of message: "keystone/v1/" + kind + 0x00 + the Blake3 hex.
  const preimage = (kind, h) => new Uint8Array([...new TextEncoder().encode(`keystone/v1/${kind}`), 0, ...new TextEncoder().encode(h)]);
  const signAs = (seed, kind, content) => ({ author: bytesToHex(ed25519.getPublicKey(seed)), content, content_hash: b3(content),
    signature: bytesToHex(ed25519.sign(preimage(kind, b3(content)), seed)) });
  const now = () => Math.floor(Date.now() / 1000);
  const ORIGIN = 'https://desk.example.com';
  const serviceKey = crypto.getRandomValues(new Uint8Array(32));
  const otherKey = crypto.getRandomValues(new Uint8Array(32));
  const RELAY = 'ws://localhost:8768';
  const SECRET = hex(32);
  // The relay and channel are inside what the service signs.
  const request = (channel, over = {}, seed = serviceKey) => signAs(seed, 'request', JSON.stringify({
    kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
    nonce: hex(16), issued_at: now() - 5, expires_at: now() + 120, relay: RELAY, channel, ...over }));
  const b64u = s => Buffer.from(s).toString('base64url');
  const keystoneLink = (signed, extra = {}) => 'keystone://sign?' + new URLSearchParams({ request: b64u(JSON.stringify(signed)), relaySecret: SECRET, ...extra });
  const appLink = (signed, extra = {}) => 'https://links.example.com/sign#' + new URLSearchParams({ request: b64u(JSON.stringify(signed)), relaySecret: SECRET, ...extra });

  // The app, served as the static build with its SPA fallback.
  const server = http.createServer((q, r) => {
    const file = path.join(build, decodeURIComponent(new URL(q.url, 'http://x').pathname));
    const real = file.startsWith(build) && fs.existsSync(file) && fs.statSync(file).isFile() ? file : path.join(build, 'index.html');
    const type = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html' }[path.extname(real)] ?? 'application/octet-stream';
    r.setHeader('content-type', type);
    r.end(fs.readFileSync(real));
  });
  await new Promise(r => server.listen(8767, '127.0.0.1', r));

  // A relay that speaks the room protocol (relay/src/lib.rs): an optional ks_join first, then
  // one answer, kept per channel with the secret it joined with, then a 1000 close.
  const relayed = new Map();
  const joined = new Map();
  const relay = new WebSocketServer({ port: 8768, host: '127.0.0.1' });
  relay.on('connection', (ws, req) => ws.on('message', m => {
    const channel = req.url.slice(1);
    const msg = JSON.parse(m);
    if (msg.type === 'ks_join' && !joined.has(channel)) { joined.set(channel, msg); return; }
    relayed.set(channel, msg);
    ws.close(1000, 'delivered');
  }));
  const waitFor = async channel => {
    for (let i = 0; i < 100 && !relayed.has(channel); i++) await new Promise(r => setTimeout(r, 50));
    return relayed.get(channel);
  };

  const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  await page.goto('http://localhost:8767/');

  // Make a key through the setup screen; that leaves the session unlocked.
  await page.waitForFunction(() => location.pathname === '/setup');
  await page.evaluate(() => [...document.querySelectorAll('button')].find(b => b.textContent.includes('Generate')).click());
  await page.waitForSelector('input[type=password]');
  const pw = await page.$$('input[type=password]');
  await pw[0].type('correct horse battery');
  await pw[1].type('correct horse battery');
  await page.evaluate(() => [...document.querySelectorAll('button')].find(b => /generate|create/i.test(b.textContent) && !b.classList.contains('outline')).click());
  await page.waitForFunction(() => location.pathname === '/home', { timeout: 30000 });
  const pubkey = await page.evaluate(() => localStorage.getItem('ks_pubkey_hex'));
  check(/^[0-9a-f]{64}$/.test(pubkey), 'identity created');

  // Open a link in the running app, as the layout does for a tapped App Link or keystone:// link.
  const open = async url => {
    await page.evaluate(u => {
      const a = document.createElement('a');
      a.href = '/scan?link=' + encodeURIComponent(u);
      document.body.appendChild(a);
      a.click();
    }, url);
    await page.waitForFunction(() => location.pathname === '/scan');
    await page.waitForFunction(() => document.querySelector('.card, .error'));
  };
  const text = () => page.evaluate(() => document.querySelector('.page').innerText);
  const click = label => page.evaluate(l => [...document.querySelectorAll('button')].find(b => b.textContent.trim() === l)?.click(), label);
  const hasButton = label => page.evaluate(l => [...document.querySelectorAll('button')].some(b => b.textContent.trim() === l), label);
  const home = async () => { await page.evaluate(() => history.back()); await page.waitForFunction(() => location.pathname !== '/scan'); };

  // 1. First request, as an https App Link: verified, first time; the approval reaches the
  //    signed relay and channel, after a ks_join with the secret, and the service accepts it.
  const link = request('channel-0001');
  await open(appLink(link));
  let t = await text();
  check(t.includes('LINK YOUR KEYSTONE TO') || t.includes('Link your Keystone to'), 'screen says what is asked');
  check(t.includes('calls itself “Front desk”') && t.includes('example.com'), 'screen shows the origin and what the service calls itself');
  check(t.includes('First time Keystone sees it'), 'screen says first time');
  check(/Service key [0-9a-f]{4}( [0-9a-f]{4}){4}/.test(t), 'screen shows the service key fingerprint');
  check(/Expires in \d+:\d\d/.test(t), 'screen shows the expiry countdown');
  await click('Approve');
  const sent = await waitFor('channel-0001');
  check(sent?.type === 'ks_approval', 'approval sent over the relay');
  check(joined.get('channel-0001')?.secret === SECRET && joined.get('channel-0001')?.role === 'phone', 'phone joined the room with its secret first');
  const ok = core({ op: 'verify_approval', approval: sent.approval, issued: link, now: now(), legacy: 'reject' });
  check(ok.ok && ok.person === pubkey && ok.purpose === 'link' && ok.form === 'domain', 'service accepts the approval, signed as an approval');
  check(!core({ op: 'verify_as', signed: sent.approval, kind: 'signin' }).ok, 'the approval does not pass as a sign-in');
  await home();

  // 2. Same key again, as keystone://sign, with a relay and channel added outside the
  //    signature (H2): remembered, and the answer goes only where the service signed.
  const checkIn = request('channel-0002', { purpose: 'check-in' });
  await open(keystoneLink(checkIn, { relay: RELAY, channel: 'attacker-0002' }));
  check((await text()).includes('same key'), 'second request: same key as before');
  await click('Approve');
  check(core({ op: 'verify_approval', approval: (await waitFor('channel-0002')).approval, issued: checkIn, now: now(), legacy: 'reject' }).ok, 'check-in approval accepted');
  check(!relayed.has('attacker-0002') && !joined.has('attacker-0002'), 'H2: nothing reached the channel named outside the signature');
  await home();

  // 3. Another key for the same origin: blocked, nothing to approve, nothing sent.
  await open(keystoneLink(request('channel-0003', { purpose: 'check-in' }, otherKey)));
  t = await text();
  check(t.toLowerCase().includes('blocked: key changed'), 'changed key: blocked');
  check(!(await hasButton('Approve')), 'changed key: no approve button');
  await click('Close');
  await new Promise(r => setTimeout(r, 300));
  check(!relayed.has('channel-0003'), 'changed key: nothing sent');
  await home();

  // 4. Expired and tampered requests are refused; so is one that does not sign where its
  //    answer goes, and an App Link carrying an old challenge.
  await open(keystoneLink(request('channel-0004', { issued_at: now() - 900, expires_at: now() - 400 })));
  check((await text()).includes('Request not valid'), 'expired request refused');
  await home();
  const tampered = { ...request('channel-0005'), content: request('channel-0005', { purpose: 'sign', payload: 'I owe you' }).content };
  await open(keystoneLink(tampered));
  check((await text()).includes('Request not valid'), 'tampered request refused');
  await home();
  const noReply = signAs(serviceKey, 'request', JSON.stringify({ kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN,
    purpose: 'link', nonce: hex(16), issued_at: now() - 5, expires_at: now() + 120 }));
  await open(keystoneLink(noReply, { relay: RELAY, channel: 'channel-0008' }));
  check((await text()).includes('does not say where to send the answer'), 'request without signed reply fields refused');
  check(!relayed.has('channel-0008'), 'request without signed reply fields: nothing sent');
  await home();
  await open('https://links.example.com/sign#' + new URLSearchParams({ challenge: hex(32), origin: ORIGIN }));
  check((await text()).includes('no signed request'), 'App Link with an old challenge refused');
  await home();

  // 5. An old-style link carrying an approval instead of a challenge: refused.
  const forged = JSON.stringify({ kind: 'keystone.approval', v: 1, request: 'ab'.repeat(32), service_key: 'cd'.repeat(32), purpose: 'link' });
  await open('keystone://sign?' + new URLSearchParams({ challenge: forged, origin: 'https://bank.example.com', relay: RELAY, requestId: 'channel-0006' }));
  check((await text()).includes('Keystone signs sign-in challenges only'), 'old link with an approval inside refused');
  await home();

  // 6. An old-style sign-in code still works, labelled unverified, signing only the challenge,
  //    with no join when it has no relay secret.
  const challenge = hex(32);
  await open('keystone://sign?' + new URLSearchParams({ challenge, origin: ORIGIN, relay: RELAY, requestId: 'channel-0007' }));
  t = await text();
  check(t.toLowerCase().includes('older, unverified kind of code') && t.includes("doesn't prove who made it"), 'old code: labelled older and unverified');
  await click('Approve');
  const legacy = await waitFor('channel-0007');
  check(legacy?.pubkey === pubkey && ed25519.verify(hexToBytes(legacy.signature), new TextEncoder().encode(b3(challenge)), hexToBytes(pubkey)),
    'old code: signature over the challenge verifies, in the old form');
  check(!joined.has('channel-0007'), 'old code without a secret: no join, as before');
  await home();

  // 7. An old-style code with a relay secret joins the room first.
  const challenge2 = hex(32);
  await open('keystone://sign?' + new URLSearchParams({ challenge: challenge2, origin: ORIGIN, relay: RELAY, requestId: 'channel-0009', relaySecret: SECRET }));
  await click('Approve');
  const legacy2 = await waitFor('channel-0009');
  check(joined.get('channel-0009')?.secret === SECRET && legacy2?.pubkey === pubkey, 'old code with a secret: joined, then answered');

  console.log(results.join('\n'));
  await browser.close(); server.close(); relay.close();
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });
