// A module, as Vite bundles it: without this, tsc reads every page script as one global scope.
import { newPasswordProblem, passwordStrength } from './password-strength';
import { showPairing } from './popup-pairing';

type View = 'setup' | 'backup' | 'locked' | 'main';

function show(view: View) {
  for (const v of ['setup', 'backup', 'locked', 'main'] as const) {
    (document.getElementById(`v-${v}`) as HTMLElement).hidden = v !== view;
  }
  // Adding a device is offered while unlocked; if the key locks meanwhile, ask to unlock.
  if (view === 'main') {
    showPairing(() => show('locked'));
    void showSites();
  }
}

function setErr(id: string, msg: string) {
  (document.getElementById(id) as HTMLElement).textContent = msg;
}
function clearErr(id: string) {
  (document.getElementById(id) as HTMLElement).textContent = '';
}
function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

async function send(msg: object): Promise<Record<string, unknown>> {
  return chrome.runtime.sendMessage(msg) as Promise<Record<string, unknown>>;
}

async function init() {
  const { hasKey } = await send({ type: 'CHECK_SETUP' });
  if (!hasKey) { show('setup'); return; }

  const { locked } = await send({ type: 'GET_SESSION_STATUS' });
  if (locked) {
    show('locked');
  } else {
    const { pubkey } = await send({ type: 'GET_PUBKEY' });
    el('m-pubkey').textContent = pubkey as string;
    show('main');
  }
}

// --- Setup ---
el<HTMLInputElement>('s-pw').addEventListener('input', () => {
  const pw = el<HTMLInputElement>('s-pw').value;
  const s = passwordStrength(pw);
  el('s-strength').dataset['score'] = String(s.score);
  el('s-strength-label').textContent = pw ? s.label : '';
});

el('s-submit').addEventListener('click', async () => {
  clearErr('s-error');
  const privkeyHex = el<HTMLInputElement>('s-privkey').value.trim();
  const pw  = el<HTMLInputElement>('s-pw').value;
  const pw2 = el<HTMLInputElement>('s-pw2').value;

  // The password is sent exactly as typed: no trimming, no normalisation.
  const problem = newPasswordProblem(pw);
  if (problem)    { setErr('s-error', problem); return; }
  if (pw !== pw2) { setErr('s-error', 'Passwords do not match'); return; }

  if (privkeyHex && privkeyHex.length !== 64) {
    setErr('s-error', 'Private key must be 64 hex characters (32 bytes)');
    return;
  }

  const result = privkeyHex
    ? await send({ type: 'SETUP_IMPORT', privkeyHex, password: pw })
    : await send({ type: 'SETUP_GENERATE', password: pw });

  if (!result['ok']) { setErr('s-error', result['error'] as string); return; }

  if (result['privkeyHex']) {
    // Newly generated — show backup prompt, key masked
    holdBackupKey(result['privkeyHex'] as string);
    show('backup');
  } else {
    el('m-pubkey').textContent = result['pubkeyHex'] as string;
    show('main');
  }
});

el('backup-done').addEventListener('click', async () => {
  clearBackupKey();
  const { pubkey } = await send({ type: 'GET_PUBKEY' });
  el('m-pubkey').textContent = pubkey as string;
  show('main');
});

// --- Backup key ---
// The new private key is shown masked. It lives only in this variable and, while revealed, in the
// backup-key element; both are cleared on Continue and when the popup goes away.
const MASK = '\u2022'.repeat(24) + '  hidden';
let backupKey: string | null = null;

function maskBackupKey() {
  el('backup-key').textContent = backupKey ? MASK : '';
  el('backup-reveal').textContent = 'Reveal';
}
function holdBackupKey(hex: string) {
  backupKey = hex;
  el('backup-copy').textContent = 'Copy';
  maskBackupKey();
}
function clearBackupKey() {
  backupKey = null;
  maskBackupKey();
}

el('backup-reveal').addEventListener('click', () => {
  if (!backupKey) return;
  const revealed = el('backup-key').textContent === backupKey;
  if (revealed) { maskBackupKey(); return; }
  el('backup-key').textContent = backupKey;
  el('backup-reveal').textContent = 'Hide';
});

el('backup-copy').addEventListener('click', () => {
  if (!backupKey) return;
  navigator.clipboard.writeText(backupKey).then(
    () => { el('backup-copy').textContent = 'Copied'; },
    () => { el('backup-copy').textContent = 'Copy failed'; },
  );
});

window.addEventListener('pagehide', clearBackupKey);

// --- Unlock ---
el('l-submit').addEventListener('click', async () => {
  clearErr('l-error');
  const pw = el<HTMLInputElement>('l-pw').value;
  if (!pw) { setErr('l-error', 'Password required'); return; }
  // Argon2id takes a second or more: say so, and take no second click meanwhile.
  const submit = el<HTMLButtonElement>('l-submit');
  const label = submit.textContent;
  submit.disabled = true;
  submit.textContent = 'Unlocking…';
  const result = await send({ type: 'UNLOCK', password: pw });
  submit.disabled = false;
  submit.textContent = label;
  if (!result['ok']) { setErr('l-error', (result['error'] as string) || 'Wrong password'); return; }
  el('m-pubkey').textContent = result['pubkeyHex'] as string;
  show('main');
});

el<HTMLInputElement>('l-pw').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') el('l-submit').click();
});

// --- Main ---
el('m-lock').addEventListener('click', async () => {
  await send({ type: 'LOCK' });
  el<HTMLInputElement>('l-pw').value = '';
  show('locked');
});

el('m-pubkey').addEventListener('click', () => {
  const text = el('m-pubkey').textContent ?? '';
  navigator.clipboard.writeText(text).catch(() => {/* non-fatal */});
});

// --- Connected sites ---
// The sites that may read the public key (src/connections.ts). Disconnect takes a site off
// the list; it is asked about again the next time it wants the key.
async function showSites() {
  const answer = await send({ type: 'LIST_CONNECTIONS' }).catch(() => undefined);
  const listed = answer?.['connections'];
  const sites = Array.isArray(listed) ? listed : [];
  const list = el('c-list');
  list.replaceChildren();
  for (const site of sites) {
    const origin = (site as { origin?: unknown } | null)?.origin;
    if (typeof origin !== 'string') continue;
    const row = document.createElement('li');
    const name = document.createElement('span');
    name.className = 'site-origin';
    // A site's name goes in as text, never as markup.
    name.textContent = origin;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-ghost site-disconnect';
    button.textContent = 'Disconnect';
    button.addEventListener('click', async () => {
      button.disabled = true;
      await send({ type: 'REVOKE_CONNECTION', origin }).catch(() => undefined);
      await showSites();
    });
    row.append(name, button);
    list.append(row);
  }
  el('c-none').hidden = list.childElementCount > 0;
  el('sites').hidden = false;
}

init();
