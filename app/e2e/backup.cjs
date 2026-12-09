// Runs the built app (app/build) in Chrome and checks the key's way out of the app and back in:
// a new key is backed up to a file after the app password is asked for again, and restored from
// that file; a key an earlier build left in localStorage is moved into the vault at the first
// unlock and deleted from localStorage; nothing of the key is ever in web storage; and no screen
// shows a private key or a password in the clear unless asked to.
// Usage: a build of the app, then
//   node e2e/backup.cjs <puppeteer-core dir> "$PWD/build" "$PWD/node_modules" <an empty directory>
// Needs Chrome and puppeteer-core (npm install puppeteer-core@23.11.1, outside this repo).
// In a browser the SeedVault plugin is a stand-in (src/lib/seed-vault.web.ts): a download and a
// file input, and a vault kept in the page's memory, with no Keystore and no biometric. Android's
// file picker, the Keystore and the biometric prompt are not covered here.
const puppeteer = require(process.argv[2]);
const build = process.argv[3];
const nm = process.argv[4];
const downloads = require('path').resolve(process.argv[5]);
const fs = require('fs');
const http = require('http');
const path = require('path');

const results = [];
const check = (ok, what) => { results.push(`${ok ? 'PASS' : 'FAIL'} ${what}`); if (!ok) process.exitCode = 1; };

// Dummies made for this test. They protect nothing.
const APP_PASSWORD = 'dummy app password';
const BACKUP_PASSWORD = 'dummy backup password';
const RAW_KEY = '1f'.repeat(32);
// What the app stored before v3 (src/lib/key-blob.fixtures.ts): seed 00..1f.
const APP_V2_HEX = /APP_V2_HEX =\s*'([0-9a-f]+)'/.exec(fs.readFileSync(path.join(__dirname, '../src/lib/key-blob.fixtures.ts'), 'utf8'))[1];
const APP_V2_PASSWORD = 'dummy-fixture-password';

(async () => {
  const { ed25519 } = await import(`${nm}/@noble/curves/ed25519.js`);
  const { argon2id } = await import(`${nm}/@noble/hashes/argon2.js`);
  const { gcm } = await import(`${nm}/@noble/ciphers/aes.js`);
  const { bytesToHex, hexToBytes } = await import(`${nm}/@noble/hashes/utils.js`);
  // Opens a v3 blob here, apart from the app's own code.
  const openV3 = (blob, password) => gcm(argon2id(new TextEncoder().encode(password), blob.slice(1, 17), { m: 65536, t: 3, p: 1, dkLen: 32 }),
    blob.slice(17, 29), blob.slice(0, 29)).decrypt(blob.slice(29));

  const server = http.createServer((q, r) => {
    const file = path.join(build, decodeURIComponent(new URL(q.url, 'http://x').pathname));
    const real = file.startsWith(build) && fs.existsSync(file) && fs.statSync(file).isFile() ? file : path.join(build, 'index.html');
    const type = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html' }[path.extname(real)] ?? 'application/octet-stream';
    r.setHeader('content-type', type);
    r.end(fs.readFileSync(real));
  });
  await new Promise(r => server.listen(8769, '127.0.0.1', r));

  const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox'] });
  const page = await browser.newPage();
  const cdp = await page.createCDPSession();
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });
  const workers = [];
  page.on('workercreated', w => workers.push(w.url()));
  await page.goto('http://localhost:8769/');

  const click = async label => {
    await page.waitForFunction(l => [...document.querySelectorAll('button, a')].some(b => b.textContent.trim() === l), { timeout: 60000 }, label);
    await page.evaluate(l => [...document.querySelectorAll('button, a')].find(b => b.textContent.trim() === l).click(), label);
  };
  const text = () => page.evaluate(() => document.querySelector('.page').innerText);
  const at = p => page.waitForFunction(q => location.pathname === q, { timeout: 60000 }, p);
  const inputs = () => page.$$eval('input', els => els.map(e => ({ type: e.type, autocomplete: e.autocomplete, spellcheck: e.getAttribute('spellcheck'), id: e.dataset.testid ?? '' })));
  const type = async (index, value) => { const all = await page.$$('input'); await all[index].type(value); };
  // Everything the page has put in web storage, to look for a key in.
  const webStorage = () => page.evaluate(async () => ({
    local: Object.fromEntries(Object.keys(localStorage).map(k => [k, localStorage.getItem(k)])),
    session: Object.fromEntries(Object.keys(sessionStorage).map(k => [k, sessionStorage.getItem(k)])),
    databases: (await indexedDB.databases()).map(d => d.name),
    cookies: document.cookie
  }));
  // No sealed key (hex of a 77-byte blob, or its base64), no 32 bytes of hex other than a pinned
  // service key, and nothing under any name but the pins. SvelteKit itself keeps scroll positions
  // in sessionStorage when a page is left; those two names are allowed and their values searched.
  const noKeyInWebStorage = async () => {
    const w = await webStorage();
    const all = JSON.stringify([w.local, w.session]);
    return Object.keys(w.local).every(n => n === 'ks_service_pins')
      && Object.keys(w.session).every(n => n === 'sveltekit:snapshot' || n === 'sveltekit:scroll')
      && w.databases.length === 0 && w.cookies === ''
      && !/0[23][0-9a-f]{152}|[A-Za-z0-9+/]{103}=/.test(all)
      && !/[0-9a-f]{64}/.test(JSON.stringify(w.session));
  };
  const homePubkey = () => page.$eval('.pubkey', e => e.textContent.trim());
  const clear = sel => page.$eval(sel, e => { e.value = ''; e.dispatchEvent(new Event('input')); });

  // 1. A new key. The password rule is 12 characters; nothing of the key goes to web storage.
  await at('/setup');
  await click('Generate new identity');
  await page.waitForSelector('input[type=password]');
  await type(0, 'elevenchars'); await type(1, 'elevenchars');
  await click('Create identity');
  await page.waitForSelector('.error');
  check((await text()).includes('at least 12 characters') && await page.evaluate(() => location.pathname) === '/setup', 'a new password under 12 characters is refused');
  await click('← Back'); await click('Generate new identity');
  await type(0, APP_PASSWORD); await type(1, APP_PASSWORD);
  check((await inputs()).every(i => i.type === 'password' && i.autocomplete === 'new-password'), 'setup passwords are masked, autocomplete new-password');
  check(await page.$('.meter') !== null, 'setup shows a strength meter');
  await click('Create identity');
  await click('Skip'); // the nudge to back up, with "Back up now" beside it
  await at('/home');
  const pubkey = await homePubkey();
  check(/^[0-9a-f]{64}$/.test(pubkey), 'a new identity is made');
  check(await noKeyInWebStorage(), 'nothing of the new key is in localStorage, sessionStorage, IndexedDB or a cookie');
  check(workers.some(u => u.includes('key-blob.worker')), 'Argon2id ran in a Web Worker');
  check((await text()).includes('Key protection') && !(await text()).includes('biometric unlock'), 'home says where the key is kept; no biometric offer where there is none');
  await click('Back up key');

  // 2. Backup: the app password again, then a backup password twice, then the file.
  await at('/backup');
  check(JSON.stringify(await inputs()) === JSON.stringify([{ type: 'password', autocomplete: 'current-password', spellcheck: null, id: 'app-password' }]), 'backup asks for the app password first, masked');
  await type(0, 'not the app password');
  await click('Continue');
  await page.waitForSelector('.error');
  check((await text()).includes('Wrong password') && (await inputs()).length === 1, 'a wrong app password goes no further');
  await page.$eval('input', e => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await type(0, APP_PASSWORD);
  await click('Continue');
  await page.waitForSelector('[data-testid=backup-confirm]', { timeout: 60000 });
  check((await inputs()).every(i => i.type === 'password' && i.autocomplete === 'new-password') && (await inputs()).length === 2, 'the backup password is typed twice, masked, autocomplete new-password');
  await type(0, 'short'); await type(1, 'short');
  await click('Save backup file');
  await page.waitForSelector('.error');
  check((await text()).includes('at least 12 characters'), 'a backup password under 12 characters is refused');
  for (const i of [0, 1]) await page.$$eval('input', (els, n) => { els[n].value = ''; els[n].dispatchEvent(new Event('input')); }, i);
  await type(0, BACKUP_PASSWORD); await type(1, BACKUP_PASSWORD + 'x');
  await click('Save backup file');
  await page.waitForFunction(() => document.querySelector('.error')?.textContent.includes('do not match'));
  check(fs.readdirSync(downloads).length === 0, 'passwords that differ: nothing saved');
  await page.$$eval('input', els => { els[1].value = ''; els[1].dispatchEvent(new Event('input')); });
  await type(1, BACKUP_PASSWORD);
  await click('Save backup file');
  await page.waitForSelector('[data-testid=kdf-timing]', { timeout: 120000 });
  const timing = await page.$eval('[data-testid=kdf-timing]', e => e.textContent);
  results.push(`INFO ${timing} (Argon2id 64 MiB in a Web Worker, this computer's Chrome)`);
  const name = `keystone-backup-${pubkey.slice(0, 8)}.json`;
  for (let i = 0; i < 100 && !fs.existsSync(path.join(downloads, name)); i++) await new Promise(r => setTimeout(r, 100));
  const file = fs.readFileSync(path.join(downloads, name), 'utf8');
  const parsed = JSON.parse(file);
  check(Object.keys(parsed).join() === 'keystone,v,pubkey,blob' && parsed.keystone === 'key-backup' && parsed.v === 3 && parsed.pubkey === pubkey, 'the file is the key-backup envelope, v 3, with the public key');
  const backupBlob = Uint8Array.from(Buffer.from(parsed.blob, 'base64'));
  // Opened here, apart from the app's code: 64 MiB, and the 29-byte header as additional data.
  const seed = backupBlob.length === 77 && backupBlob[0] === 0x03 ? openV3(backupBlob, BACKUP_PASSWORD) : new Uint8Array(32);
  check(bytesToHex(ed25519.getPublicKey(seed)) === pubkey, 'its blob is v3 and opens with the backup password to the key of this identity');
  let opensWithAppPassword = true;
  try { openV3(backupBlob, APP_PASSWORD); } catch { opensWithAppPassword = false; }
  check(!file.includes(bytesToHex(seed)) && !opensWithAppPassword, 'the file is sealed with the backup password, not the app password');
  check(await noKeyInWebStorage(), 'still nothing of the key in web storage');
  await click('Done');
  await at('/home');

  // 3. Delete the key, then restore it from the file. A file that is not a backup is refused.
  await click('Delete identity from device'); await click('Delete');
  await at('/setup');
  await click('Import from a backup file');
  const pick = async (fileName, content) => {
    const p = path.join(downloads, fileName);
    if (content !== undefined) fs.writeFileSync(p, content);
    const [chooser] = await Promise.all([page.waitForFileChooser(), click('Choose backup file')]);
    await chooser.accept([p]);
  };
  await pick('other.json', JSON.stringify({ ...parsed, note: 'extra' }));
  await page.waitForSelector('.error');
  check((await text()).includes('not a Keystone key backup') && (await inputs()).length === 0, 'a file with an extra field is refused before any password is asked for');
  await pick('large.json', file + ' '.repeat(5000));
  await page.waitForFunction(() => document.querySelector('.error')?.textContent.includes('too large'));
  check(true, 'a file over 4 KiB is refused');
  await pick(name);
  await page.waitForSelector('[data-testid=backup-pubkey]');
  check(await page.$eval('[data-testid=backup-pubkey]', e => e.textContent) === pubkey, 'the public key is shown before the file is opened');
  const fileInputs = await inputs();
  check(fileInputs.length === 3 && fileInputs.every(i => i.type === 'password') && fileInputs[0].autocomplete === 'off' && fileInputs[0].spellcheck === 'false', 'the backup password field is masked, autocomplete off, no spellcheck');
  await type(0, 'not the backup password'); await type(1, APP_PASSWORD + ' 2'); await type(2, APP_PASSWORD + ' 2');
  await click('Import');
  await page.waitForSelector('.error', { timeout: 60000 });
  check((await text()).includes('Wrong password') && await page.evaluate(() => location.pathname) === '/setup', 'a wrong backup password stores nothing');
  await page.$eval('[data-testid=backup-password]', e => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await type(0, BACKUP_PASSWORD);
  await click('Import');
  await at('/home');
  check(await homePubkey() === pubkey, 'the restored identity is the same public key');
  // Lock, and unlock from the vault: the new app password opens it, the old one does not.
  await click('Lock');
  await at('/unlock');
  await page.waitForSelector('input[type=password]');
  check(!(await text()).includes('biometric'), 'unlock offers the password alone where there is no biometric');
  await type(0, APP_PASSWORD); await click('Unlock');
  await page.waitForSelector('.error', { timeout: 60000 });
  check((await text()).includes('Wrong password'), 'the app password of the deleted vault does not open the restored one');
  await clear('input');
  await type(0, APP_PASSWORD + ' 2'); await click('Unlock');
  await at('/home');
  check(await homePubkey() === pubkey && await noKeyInWebStorage(), 'the restored key unlocks from the vault with the new app password');
  // Anti-rollback: with a vault, a blob put under the old localStorage names is deleted, unread.
  await page.evaluate((hex, pk) => { localStorage.setItem('ks_encrypted_seed', hex); localStorage.setItem('ks_pubkey_hex', pk); }, APP_V2_HEX, 'ab'.repeat(32));
  await click('Lock');
  await at('/unlock');
  await page.waitForSelector('input[type=password]');
  check(await noKeyInWebStorage(), 'with a vault, a blob planted in localStorage is deleted');
  await type(0, APP_V2_PASSWORD); await click('Unlock');
  await page.waitForSelector('.error', { timeout: 60000 });
  check((await text()).includes('Wrong password'), 'and its password opens nothing');
  await clear('input');
  await type(0, APP_PASSWORD + ' 2'); await click('Unlock');
  await at('/home');

  // 4. A raw private key: masked until Reveal, never spellchecked or completed.
  await click('Delete identity from device'); await click('Delete');
  await at('/setup');
  await click('Import a raw private key');
  await page.waitForSelector('[data-testid=import-hex]');
  let hexInput = (await inputs())[0];
  check(hexInput.type === 'password' && hexInput.autocomplete === 'off' && hexInput.spellcheck === 'false' && await page.$('textarea') === null, 'the raw key field is masked, autocomplete off, no spellcheck');
  await type(0, RAW_KEY);
  await click('Reveal');
  hexInput = (await inputs())[0];
  check(hexInput.type === 'text' && await page.$eval('[data-testid=import-hex]', e => e.value) === RAW_KEY, 'Reveal shows it');
  await click('Hide');
  check((await inputs())[0].type === 'password', 'Hide masks it again');
  await type(1, APP_PASSWORD); await type(2, APP_PASSWORD);
  await click('Import');
  await click('Skip');
  await at('/home');
  check(await homePubkey() === bytesToHex(ed25519.getPublicKey(hexToBytes(RAW_KEY))), 'the raw key is imported');
  check(await noKeyInWebStorage(), 'and nothing of it is in web storage');

  // 5. A key an earlier build left in localStorage (its own v2, as hex). The browser stand-in
  //    for the vault lives in the page's memory, so loading the page again is a device with no
  //    vault yet. The first unlock moves the key into the vault and deletes it from localStorage,
  //    keeping the pinned services.
  const PINS = JSON.stringify({ 'https://desk.example.com': { key: 'cd'.repeat(32) } });
  const oldPubkey = bytesToHex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => i)));
  const plant = async (hex) => {
    await page.evaluate((h, pk, pins) => { localStorage.setItem('ks_encrypted_seed', h); localStorage.setItem('ks_pubkey_hex', pk); localStorage.setItem('ks_service_pins', pins); }, hex, oldPubkey, PINS);
    await page.goto('http://localhost:8769/');
    await at('/unlock');
    await page.waitForSelector('input[type=password]');
  };
  await plant(APP_V2_HEX);
  await type(0, 'wrong'); await click('Unlock');
  await page.waitForSelector('.error', { timeout: 60000 });
  check((await text()).includes('Wrong password') && await page.evaluate(() => localStorage.getItem('ks_encrypted_seed')) === APP_V2_HEX, 'an older stored key: a wrong password is refused and changes nothing');
  await clear('input');
  await type(0, APP_V2_PASSWORD); await click('Unlock');
  await at('/home');
  check(await homePubkey() === oldPubkey, 'an older stored key unlocks');
  check(await noKeyInWebStorage(), 'and is gone from localStorage once it is in the vault');
  check(await page.evaluate(() => localStorage.getItem('ks_service_pins')) === PINS, 'the pinned services are kept');
  await click('Lock');
  await at('/unlock');
  await page.waitForSelector('input[type=password]');
  await type(0, APP_V2_PASSWORD); await click('Unlock');
  await at('/home');
  check(await homePubkey() === oldPubkey, 'it unlocks again, now from the vault');

  // 6. The same, under an old password that is too short for a new key: the old password opens
  //    it, and a new one is asked for before anything is moved.
  const SHORT = 'eight ch';
  const salt = new Uint8Array(16).fill(7), nonce = new Uint8Array(12).fill(9);
  const shortHex = '02' + bytesToHex(salt) + bytesToHex(nonce) + bytesToHex(
    gcm(argon2id(new TextEncoder().encode(SHORT), salt, { m: 32768, t: 3, p: 1, dkLen: 32 }), nonce).encrypt(Uint8Array.from({ length: 32 }, (_, i) => i)));
  await plant(shortHex);
  await type(0, SHORT); await click('Unlock');
  await page.waitForSelector('[data-testid=new-confirm]', { timeout: 60000 });
  check((await text()).includes('at least 12 characters') && await page.evaluate(() => localStorage.getItem('ks_encrypted_seed')) === shortHex, 'an old password under 12 characters: a new one is asked for, nothing moved yet');
  check((await inputs()).every(i => i.type === 'password'), 'the new password fields are masked');
  await type(1, 'elevenchars'); await type(2, 'elevenchars');
  await click('Set password and unlock');
  await page.waitForSelector('.error');
  check((await text()).includes('at least 12 characters') && await page.evaluate(() => localStorage.getItem('ks_encrypted_seed')) === shortHex, 'a new password under 12 characters is refused');
  await clear('[data-testid=new-password]'); await clear('[data-testid=new-confirm]');
  await type(1, APP_V2_PASSWORD); await type(2, APP_V2_PASSWORD);
  await click('Set password and unlock');
  await at('/home');
  check(await homePubkey() === oldPubkey && await noKeyInWebStorage(), 'with a new password the key moves into the vault and leaves localStorage');

  // 7. The moved key is backed up as v3 with the new app password asked for first.
  await click('Back up key');
  await at('/backup');
  await page.waitForSelector('[data-testid=app-password]');
  await type(0, APP_V2_PASSWORD); await click('Continue');
  await page.waitForSelector('[data-testid=backup-confirm]', { timeout: 60000 });
  await type(0, BACKUP_PASSWORD); await type(1, BACKUP_PASSWORD);
  await click('Save backup file');
  await page.waitForSelector('[data-testid=kdf-timing]', { timeout: 120000 });
  const oldName = 'keystone-backup-03a107bf.json';
  for (let i = 0; i < 100 && !fs.existsSync(path.join(downloads, oldName)); i++) await new Promise(r => setTimeout(r, 100));
  const oldBlob = Uint8Array.from(Buffer.from(JSON.parse(fs.readFileSync(path.join(downloads, oldName), 'utf8')).blob, 'base64'));
  check(oldBlob[0] === 0x03 && bytesToHex(openV3(oldBlob, BACKUP_PASSWORD)) === '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'its backup is a v3 blob, never the v2 one');

  console.log(results.join('\n'));
  await browser.close(); server.close();
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });
