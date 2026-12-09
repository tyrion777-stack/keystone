// Runs the built app (app/build) in Chrome and checks the key's way out of the app and back in:
// a new key is stored as a v3 blob, backed up to a file after the app password is asked for
// again, and restored from that file; a key an earlier build stored still unlocks; and no
// screen shows a private key or a password in the clear unless asked to.
// Usage: a build of the app, then
//   node e2e/backup.cjs <puppeteer-core dir> "$PWD/build" "$PWD/node_modules" <an empty directory>
// Needs Chrome and puppeteer-core (npm install puppeteer-core@23.11.1, outside this repo).
// In a browser the SeedVault plugin is a download and a file input (src/lib/seed-vault.web.ts):
// Android's file picker is not covered here.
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
  const stored = () => page.evaluate(() => localStorage.getItem('ks_encrypted_seed'));

  // 1. A new key. The password rule is 12 characters; what is stored is a v3 blob.
  await at('/setup');
  await click('Generate new identity');
  await page.waitForSelector('input[type=password]');
  await type(0, 'elevenchars'); await type(1, 'elevenchars');
  await click('Create identity');
  await page.waitForSelector('.error');
  check((await text()).includes('at least 12 characters') && await stored() === null, 'a new password under 12 characters is refused');
  await click('← Back'); await click('Generate new identity');
  await type(0, APP_PASSWORD); await type(1, APP_PASSWORD);
  check((await inputs()).every(i => i.type === 'password' && i.autocomplete === 'new-password'), 'setup passwords are masked, autocomplete new-password');
  check(await page.$('.meter') !== null, 'setup shows a strength meter');
  await click('Create identity');
  await click('Back up now'); // the nudge, with Skip beside it
  const blob = Uint8Array.from(Buffer.from(await stored(), 'base64'));
  const pubkey = await page.evaluate(() => localStorage.getItem('ks_pubkey_hex'));
  check(blob.length === 77 && blob[0] === 0x03, 'the stored key is a v3 blob');
  const seed = openV3(blob, APP_PASSWORD);
  check(bytesToHex(ed25519.getPublicKey(seed)) === pubkey, 'the stored blob opens outside the app with the 64 MiB parameters and the header as additional data');
  check(workers.some(u => u.includes('key-blob.worker')), 'Argon2id ran in a Web Worker');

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
  check(backupBlob.length === 77 && backupBlob[0] === 0x03 && bytesToHex(openV3(backupBlob, BACKUP_PASSWORD)) === bytesToHex(seed), 'its blob is v3 and opens with the backup password to the same key');
  check(!file.includes(bytesToHex(seed)) && parsed.blob !== await stored(), 'the file is sealed again, not a copy of what is stored');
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
  check((await text()).includes('Wrong password') && await stored() === null, 'a wrong backup password stores nothing');
  await page.$eval('[data-testid=backup-password]', e => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await type(0, BACKUP_PASSWORD);
  await click('Import');
  await at('/home');
  check(await page.evaluate(() => localStorage.getItem('ks_pubkey_hex')) === pubkey, 'the restored identity is the same public key');
  const restored = Uint8Array.from(Buffer.from(await stored(), 'base64'));
  check(restored[0] === 0x03 && bytesToHex(openV3(restored, APP_PASSWORD + ' 2')) === bytesToHex(seed), 'the restored key is stored as v3 under the new app password');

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
  check(await page.evaluate(() => localStorage.getItem('ks_pubkey_hex')) === bytesToHex(ed25519.getPublicKey(hexToBytes(RAW_KEY))), 'the raw key is imported');
  check(Buffer.from(await stored(), 'base64')[0] === 0x03, 'and stored as v3');

  // 5. A key an earlier build stored (its own v2, as hex) still unlocks, and can be backed up
  //    with its old, shorter password as the app password. It stays as it is in storage.
  await page.evaluate((hex, pk) => { localStorage.setItem('ks_encrypted_seed', hex); localStorage.setItem('ks_pubkey_hex', pk); },
    APP_V2_HEX, bytesToHex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => i))));
  await page.goto('http://localhost:8769/');
  await at('/unlock');
  await page.waitForSelector('input[type=password]');
  await type(0, 'wrong'); await click('Unlock');
  await page.waitForSelector('.error', { timeout: 60000 });
  check((await text()).includes('Wrong password'), 'an older stored key: wrong password refused');
  await page.$eval('input', e => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await type(0, APP_V2_PASSWORD); await click('Unlock');
  await at('/home');
  check(await stored() === APP_V2_HEX, 'an older stored key unlocks and is left as it was');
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
