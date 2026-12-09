import type { Pending } from './requests';
import { createGate } from './approval-gate';

const params = new URLSearchParams(window.location.search);
const requestId = params.get('id');

const approveBtn = document.getElementById('approve-btn') as HTMLButtonElement;
const denyBtn    = document.getElementById('deny-btn')    as HTMLButtonElement;
const forgetBtn  = document.getElementById('forget-btn')  as HTMLButtonElement;
const pwInput    = document.getElementById('ap-pw')       as HTMLInputElement;
const errEl      = document.getElementById('ap-error')    as HTMLElement;
const pwBlock    = document.getElementById('ap-pw-block') as HTMLElement;

// Unlocked: approving is one click. Locked, or the session ran out meanwhile: ask for the password.
// Connecting a site signs nothing, so it never asks for one.
let needPassword = true;

// A site opens this window while the person may be typing into the site, so nothing here takes
// focus, and Approve and Forget work only once the window has been shown, focused and visible
// for a full second (approval-gate.ts). Focus or visible again restarts the second; blur or
// hidden disarms at once. Only the person's own clicks and keys count (isTrusted).
const gate = createGate({
  now: () => performance.now(),
  setTimer: (fn, ms) => {
    const t = setTimeout(fn, ms);
    return () => clearTimeout(t);
  },
});
let shown = false;
let busy = false;
let connecting = false;

function refreshButtons() {
  approveBtn.disabled = busy || !gate.armed;
  forgetBtn.disabled = busy || !gate.armed;
}
gate.onChange(refreshButtons);

function regate() {
  if (shown && document.visibilityState === 'visible') gate.start();
}

window.addEventListener('focus', regate);
window.addEventListener('blur', () => gate.disarm());
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') regate();
  else gate.disarm();
});

function askForPassword() {
  needPassword = true;
  pwBlock.hidden = false;
}

function text(id: string, value: string) {
  (document.getElementById(id) as HTMLElement).textContent = value;
}

function date(seconds: number): string {
  return new Date(seconds * 1000).toLocaleDateString();
}

// Everything a site supplies (its name, the text to sign) goes in as textContent.
function render(req: Pending) {
  text('req-origin', req.origin);

  if (req.kind === 'sign-in') {
    text('title', 'Sign in');
    text('req-ask', 'Sign in to this site with your Keystone?');
    text('req-note', 'The signature names this site, so it cannot be used anywhere else.');
    approveBtn.textContent = 'Sign in';
    return;
  }

  if (req.kind === 'connect') {
    text('title', 'Connect');
    text('req-ask', 'Connect this site to your Keystone?');
    text('req-note', 'This site will be able to recognise you.');
    approveBtn.textContent = 'Connect';
    return;
  }

  if (req.kind === 'blocked') {
    text('title', 'Blocked: this site’s key changed');
    text('req-ask', `A request names itself “${req.service}”, but it is signed by a different key than this site used before.`);
    const warning = document.getElementById('req-warning') as HTMLElement;
    warning.textContent =
      `Nothing will be signed. Someone may be pretending to be this site. If the site told you it ` +
      `changed its key, you can forget the old one (remembered ${date(req.pinned.since)}) and let ` +
      `it ask again.`;
    warning.hidden = false;
    text('req-note', `Old key: ${req.pinned.serviceKey}\nNew key: ${req.serviceKey}`);
    (document.getElementById('req-note') as HTMLElement).classList.add('key');
    approveBtn.hidden = true;
    forgetBtn.hidden = false;
    denyBtn.textContent = 'Close';
    return;
  }

  text('title', 'Approve request');
  const name = `“${req.service}”`;
  if (req.purpose === 'link') text('req-ask', `Link your Keystone to ${name}?`);
  else if (req.purpose === 'check-in') text('req-ask', `Check in at ${name}?`);
  else text('req-ask', `${name} asks you to sign this:`);

  if (req.payload !== null) {
    const payload = document.getElementById('req-payload') as HTMLElement;
    payload.textContent = req.payload;
    payload.hidden = false;
  }

  const note = document.getElementById('req-note') as HTMLElement;
  note.textContent =
    req.pinnedSince === null
      ? '✓ Signed by this site. First time it has asked: its key will be remembered.'
      : `✓ Signed by this site, with the same key as on ${date(req.pinnedSince)}.`;
  note.classList.add('verified');
  approveBtn.textContent = 'Approve';
}

async function init() {
  if (!requestId) {
    text('loading', 'Invalid request.');
    return;
  }

  const req = await chrome.runtime.sendMessage({ type: 'GET_PENDING', requestId }) as
    (Pending & { unlocked: boolean }) | null;

  if (!req) {
    text('loading', 'Request expired or already handled.');
    return;
  }

  render(req);
  (document.getElementById('loading') as HTMLElement).hidden = true;
  (document.getElementById('content') as HTMLElement).hidden = false;
  if (req.kind === 'connect') {
    connecting = true;
    needPassword = false;
    pwBlock.hidden = true;
  } else if (req.kind !== 'blocked') {
    if (req.unlocked) {
      needPassword = false;
      pwBlock.hidden = true;
    } else {
      askForPassword();
    }
  }
  shown = true;
  gate.start();
}

async function approve() {
  if (!gate.armed || busy) return;
  const pw = needPassword ? pwInput.value : undefined;
  if (needPassword && !pw) { errEl.textContent = 'Password required'; return; }

  const label = approveBtn.textContent;
  busy = true;
  refreshButtons();
  approveBtn.textContent = needPassword ? 'Unlocking…' : connecting ? 'Connecting…' : 'Signing…';
  errEl.textContent = '';

  const result = await chrome.runtime.sendMessage({
    type: 'SIGN_APPROVED',
    requestId,
    password: pw,
  }) as { error?: string } | null;

  if (result?.error === 'LOCKED' || result?.error === 'WRONG_PASSWORD') {
    // Asked again: the gate closes for another full second, so a key already on its way
    // (a second Enter) cannot submit the next attempt.
    busy = false;
    approveBtn.textContent = label;
    if (result.error === 'LOCKED') {
      errEl.textContent = 'Keystone locked meanwhile. Enter your password.';
      askForPassword();
    } else {
      errEl.textContent = 'Wrong password — try again.';
      pwInput.value = '';
    }
    gate.start();
    refreshButtons();
  } else {
    window.close();
  }
}

let denied = false;
async function deny() {
  if (denied) return;
  denied = true;
  await chrome.runtime.sendMessage({ type: 'SIGN_DENIED', requestId });
  window.close();
}

approveBtn.addEventListener('click', (e) => {
  if (e.isTrusted) approve();
});

denyBtn.addEventListener('click', deny);

forgetBtn.addEventListener('click', async (e) => {
  if (!e.isTrusted || !gate.armed || busy) return;
  busy = true;
  refreshButtons();
  await chrome.runtime.sendMessage({ type: 'FORGET_PIN', requestId });
  window.close();
});

// Enter in the password field submits only while the gate is armed. Escape always denies.
pwInput.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return;
  e.preventDefault();
  if (e.isTrusted && gate.armed) approve();
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    e.preventDefault();
    deny();
  }
});

init();
