// Adding a device, in the popup (docs/PAIRING.md). The popup starts a pairing for the site in
// the current tab, draws the QR code, shows the new key's fingerprint and takes the code the
// person reads off the phone. It holds no secret: the worker (pair-flow.ts) keeps the one-time
// key, the token and the pairing, and answers only with what is drawn here. Closing the popup
// ends nothing; opening it again picks up where the worker is.
//
// The code is only ever typed here, never shown: the phone shows it. Confirm, and accepting a
// relay, follow the approval window's rule (approval-gate.ts): no autofocus, the button works
// only once this view has been shown and focused for a full second, and only for the person's
// own clicks and keys.

import { createGate } from './approval-gate';
import type { PairAnswer, PairView, QrGrid } from './pair-flow';

const POLL_MS = 700;
/** The QR code is drawn at least this many pixels a side (docs/PAIRING.md). */
export const MIN_QR_PX = 300;
const QUIET_MODULES = 4;

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

async function send(msg: object): Promise<PairAnswer | null> {
  try {
    const a = (await chrome.runtime.sendMessage(msg)) as PairAnswer | null | undefined;
    return a && typeof a === 'object' && typeof a.stage === 'string' ? a : null;
  } catch {
    return null;
  }
}

const gate = createGate({
  now: () => performance.now(),
  setTimer: (fn, ms) => {
    const t = setTimeout(fn, ms);
    return () => clearTimeout(t);
  },
});

let started = false;
let onLocked: () => void = () => undefined;
let view: PairView | null = null;
let shownKey = '';
let busy = false;
let poll: ReturnType<typeof setInterval> | null = null;
// The pairing whose relay was already passed on without asking, so it is done once.
let continued = '';

const gated = () => view?.stage === 'claimed' || view?.stage === 'relay';

function refreshButtons() {
  el<HTMLButtonElement>('p-confirm').disabled = busy || !gate.armed;
  el<HTMLButtonElement>('p-continue').disabled = busy || !gate.armed;
  el<HTMLButtonElement>('p-start').disabled = busy || view?.stage !== 'idle' || !view.site;
}
gate.onChange(refreshButtons);

function regate() {
  if (gated() && document.visibilityState === 'visible') gate.start();
}

function setError(text: string) {
  el('p-error').textContent = text;
}

/** Draws the grid on the canvas, black on white with a quiet zone, at least MIN_QR_PX a side. */
export function drawQr(canvas: HTMLCanvasElement, qr: QrGrid): void {
  const side = qr.size + 2 * QUIET_MODULES;
  const scale = Math.max(3, Math.ceil(MIN_QR_PX / side));
  canvas.width = side * scale;
  canvas.height = side * scale;
  canvas.style.width = `${side * scale}px`;
  canvas.style.height = `${side * scale}px`;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.modules[y * qr.size + x] === '1') {
        ctx.fillRect((x + QUIET_MODULES) * scale, (y + QUIET_MODULES) * scale, scale, scale);
      }
    }
  }
}

function timeLeft(v: PairView) {
  if (v.stage === 'idle') return;
  const left = Math.max(0, v.expiresAt - Math.floor(Date.now() / 1000));
  el('p-left').textContent = `${left} s left`;
}

// Everything a site supplies (its name, its relay) goes in as textContent.
function render(v: PairView) {
  view = v;
  // What decides the layout. The time left and a wrong-code count do not: redrawing for them
  // would clear what the person is typing.
  const key = JSON.stringify(
    v.stage === 'idle' ? v : { stage: v.stage, origin: v.origin, relay: v.stage === 'relay' ? v.relay : '' },
  );
  timeLeft(v);
  if (key === shownKey) {
    refreshButtons();
    return;
  }
  shownKey = key;

  for (const s of ['idle', 'relay', 'waiting', 'claimed']) el(`p-${s}`).hidden = s !== v.stage;
  el('p-active').hidden = v.stage === 'idle';
  document.body.classList.toggle('pairing-qr', v.stage === 'waiting');
  gate.disarm();

  if (v.stage === 'idle') {
    el('p-site').textContent = v.site
      ? `Add a phone to your account on ${v.site.origin}.`
      : 'Open the site you want to add a device on, then open Keystone again.';
    el('p-start').hidden = !v.site;
    el('p-permission-note').hidden = !v.site;
    const r = v.result;
    el('p-result').hidden = !r;
    if (r) {
      el('p-result').dataset['outcome'] = r.outcome;
      el('p-result-text').textContent =
        r.outcome === 'added'
          ? `A new device was added to your account on ${r.origin}. Its key fingerprint: ${r.fingerprint ?? ''}`
          : `${r.origin}: ${r.message}`;
    }
  } else if (v.stage === 'relay') {
    el('p-relay-text').textContent =
      `${v.service} (${v.origin}) receives the phone’s answer through ${v.relayOrigin}. ` +
      `Keystone needs your permission to reach it.`;
    const warning = el('p-relay-warning');
    warning.hidden = !v.relayChanged;
    warning.textContent = v.relayChanged
      ? `This site used another relay before: ${v.pinnedRelay ?? ''}. It now names ${v.relay}. ` +
        `Continue only if you expected this change.`
      : '';
    void passRelayOn(v);
  } else if (v.stage === 'waiting') {
    drawQr(el<HTMLCanvasElement>('p-qr'), v.qr);
    el('p-waiting-text').textContent =
      `Scan this code with Keystone on your new phone to add it to your account on ${v.origin}.`;
  } else {
    el('p-fingerprint').textContent = v.fingerprint;
    el('p-claimed-text').textContent =
      `A phone asks to join your account on ${v.origin}. Check that it shows this same key ` +
      `fingerprint, then type the code it shows.`;
    el<HTMLInputElement>('p-code').value = '';
  }
  refreshButtons();
  regate();
}

function apply(a: PairAnswer | null) {
  if (!a) return;
  render(a);
  if (a.error === undefined) return;
  if (a.error === 'LOCKED') {
    onLocked();
  } else if (a.error === 'WRONG_CODE') {
    const n = a.stage === 'claimed' ? a.wrongCodes : 0;
    setError(`That is not the code on the phone (${n} of 3 tries used). Check the phone and type it again.`);
    el<HTMLInputElement>('p-code').value = '';
    // Asked again: another full second before Confirm works.
    regate();
  } else if (a.error === 'PERMISSION') {
    setError('Keystone needs your permission to reach this site.');
  } else if (a.error === 'RELAY_NOT_ACCEPTED') {
    setError('The relay was not accepted.');
  } else {
    setError(a.error);
  }
}

async function refresh() {
  if (busy || el('v-main').hidden) return;
  const a = await send({ type: 'PAIR_STATUS' });
  if (!busy) apply(a);
}

// A relay this site used before, which the extension may already reach, needs no question.
async function passRelayOn(v: Extract<PairView, { stage: 'relay' }>) {
  const id = `${v.origin} ${v.relay} ${v.expiresAt}`;
  if (v.relayChanged || continued === id) return;
  let allowed = false;
  try {
    allowed = await chrome.permissions.contains({ origins: [`${v.relayOrigin}/*`] });
  } catch {
    allowed = false;
  }
  if (!allowed || continued === id) return;
  continued = id;
  apply(await send({ type: 'PAIR_CONTINUE', relay: v.relay }));
}

async function during(act: () => Promise<void>) {
  if (busy) return;
  busy = true;
  setError('');
  refreshButtons();
  try {
    await act();
  } finally {
    busy = false;
    refreshButtons();
  }
}

// chrome.permissions.request must be the first thing a click does: it needs the gesture.
function ask(origins: string[]): Promise<boolean> {
  try {
    return chrome.permissions.request({ origins: origins.map(o => `${o}/*`) }).catch(() => false);
  } catch {
    return Promise.resolve(false);
  }
}

function wire() {
  el('p-start').addEventListener('click', e => {
    if (!e.isTrusted || view?.stage !== 'idle' || !view.site) return;
    const site = view.site;
    const granted = ask(site.relayOrigin ? [site.origin, site.relayOrigin] : [site.origin]);
    void during(async () => {
      if (!(await granted)) {
        setError('Keystone needs your permission to reach this site.');
        return;
      }
      apply(await send({ type: 'PAIR_START', origin: site.origin }));
    });
  });

  el('p-continue').addEventListener('click', e => {
    if (!e.isTrusted || !gate.armed || view?.stage !== 'relay') return;
    const v = view;
    const granted = ask([v.relayOrigin]);
    void during(async () => {
      if (!(await granted)) {
        setError('Keystone needs your permission to reach this relay.');
        return;
      }
      apply(await send({ type: 'PAIR_CONTINUE', relay: v.relay }));
    });
  });

  const confirm = () => {
    if (!gate.armed || view?.stage !== 'claimed') return;
    const code = el<HTMLInputElement>('p-code').value.trim();
    if (!/^[0-9]{6}$/.test(code)) {
      setError('Type the six digits your phone shows.');
      return;
    }
    void during(async () => {
      gate.disarm();
      apply(await send({ type: 'PAIR_CONFIRM', code }));
    });
  };
  el('p-confirm').addEventListener('click', e => {
    if (e.isTrusted) confirm();
  });
  el<HTMLInputElement>('p-code').addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    if (e.isTrusted) confirm();
  });

  el('p-cancel').addEventListener('click', () => {
    void during(async () => apply(await send({ type: 'PAIR_CANCEL' })));
  });
  el('p-dismiss').addEventListener('click', () => {
    void during(async () => apply(await send({ type: 'PAIR_DISMISS' })));
  });

  window.addEventListener('focus', regate);
  window.addEventListener('blur', () => gate.disarm());
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') regate();
    else gate.disarm();
  });
}

/** Shows the pairing section and keeps it in step with the worker. `locked` runs when the
 *  worker says the key is locked. Safe to call each time the main view is shown. */
export function showPairing(locked: () => void): void {
  onLocked = locked;
  el('pair').hidden = false;
  if (!started) {
    started = true;
    wire();
    poll = setInterval(() => void refresh(), POLL_MS);
    window.addEventListener('pagehide', () => {
      if (poll !== null) clearInterval(poll);
    });
  }
  void refresh();
}
