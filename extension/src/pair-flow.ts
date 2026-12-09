// Adding a new device, in the background worker (docs/PAIRING.md; the checks are pairing.ts).
//
// The popup only starts, shows and types. Everything that matters lives here, so closing the
// popup changes nothing:
//   1. PAIR_START: sign in to the tab's site (a challenge, signed as kind 'signin' over the
//      site's real origin, never a bare challenge), POST pair/init, and check the signed pair
//      request it answers with. A 404 means the site has no secure pairing; there is no
//      fallback to any older flow.
//   2. PAIR_CONTINUE: once the person has let the extension reach the relay (and accepted it,
//      if the site changed relays), open the pairing's room on the relay and wait there for
//      the phone's answer. The popup gets the QR code as a grid of modules, nothing else.
//   3. The phone's frame arrives: open it with the one-time key, check the claim, and hand it
//      to the site (pair/claim). The popup now shows the new key's fingerprint and an input.
//   4. PAIR_CONFIRM: the person typed the code off the phone. Sign the confirmation as kind
//      'pair' with the key that signed in, and POST pair/confirm.
//
// The one-time secret key, the claim token, the room's desktop secret and the pairing id are
// held in chrome.storage.session under `pairing` and are never part of any answer to the
// popup. They are removed when the pairing is confirmed, cancelled, refused or out of time.
//
// The wait on the relay is a WebSocket in this worker. The relay gives the desktop's place in
// a room once, so a worker that is stopped while waiting cannot take it up again: that pairing
// ends, and the person starts another. While waiting, the worker keeps itself awake; the wait
// is at most the pairing's 120 seconds. After the claim there is no socket, and a restarted
// worker carries on from the stored state.

import { create as createQr } from 'qrcode';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  nowSeconds,
  pairConfirmContent,
  signInContent,
  type SignedMessage,
} from '../../wasm/js/keystone-core';
import { getPublicKeyHex, signMessage } from './crypto';
import { Refused, type Pins } from './requests';
import { isSignInChallenge } from './signing-policy';
import {
  BUILD_POLICY,
  checkPairRequest,
  isPairCode,
  ephemeralPublic,
  newEphemeral,
  openEnvelope,
  pairQrText,
  pairingOrigin,
  parseInit,
  pinAfterPair,
  relayOrigin,
  PairBlocked,
  type PairInit,
  type PairPolicy,
} from './pairing';
import { openRoom, waitForAnswer, type Waiting } from './pair-relay';

export const UNSUPPORTED = 'This site does not support secure device pairing yet';
/** Wrong codes the person may type before the extension ends the pairing (the site counts too). */
export const MAX_WRONG_CODES = 3;

const STATE_KEY = 'pairing';
const RESULT_KEY = 'pairing_result';
const RESULT_TTL_MS = 10 * 60_000;
const MAX_ANSWER_CHARS = 16_384;
const API = '/api/auth/keystone';

type Stage = 'relay' | 'waiting' | 'claimed';

/** What the worker holds for the one pairing under way. Never sent to the popup. */
interface PairState {
  stage: Stage;
  origin: string;
  service: string;
  /** The key that signed in: the only key that may confirm. */
  initKey: string;
  pairingId: string;
  claimToken: string;
  /** The one-time X25519 secret key, hex. Emptied once the claim is in. */
  esk: string;
  request: SignedMessage;
  relay: string;
  relayOrigin: string;
  relayChanged: boolean;
  pinnedRelay: string | null;
  /** Unix seconds, from the signed request. */
  expiresAt: number;
  desktopSecret: string;
  phoneSecret: string;
  claimHash: string;
  fingerprint: string;
  wrongCodes: number;
}

/** How the last pairing ended, for the popup to show. No secrets. */
export interface PairResult {
  origin: string;
  outcome: 'added' | 'failed';
  message: string;
  fingerprint: string | null;
  at: number;
}

/** The QR code as a square grid: `size` modules a side, row by row, '1' is dark. */
export interface QrGrid {
  size: number;
  modules: string;
}

/** All the popup ever learns about a pairing. */
export type PairView =
  | {
      stage: 'idle';
      /** The site in the active tab, if a device can be added there. */
      site: { origin: string; relayOrigin: string | null } | null;
      result: PairResult | null;
    }
  | {
      stage: 'relay';
      origin: string;
      service: string;
      relay: string;
      relayOrigin: string;
      relayChanged: boolean;
      pinnedRelay: string | null;
      expiresAt: number;
    }
  | { stage: 'waiting'; origin: string; service: string; qr: QrGrid; expiresAt: number }
  | {
      stage: 'claimed';
      origin: string;
      service: string;
      fingerprint: string;
      wrongCodes: number;
      expiresAt: number;
    };

export type PairAnswer = PairView & { error?: string };

export interface PairDeps {
  /** The unlocked key's seed, or null when locked. */
  seed(): Promise<Uint8Array | null>;
  policy?: PairPolicy;
}

const STRINGS: (keyof PairState)[] = [
  'origin', 'service', 'initKey', 'pairingId', 'claimToken', 'esk', 'relay', 'relayOrigin',
  'desktopSecret', 'phoneSecret', 'claimHash', 'fingerprint',
];

function isState(value: unknown): value is PairState {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  const r = v['request'] as Record<string, unknown> | null;
  return (
    ['relay', 'waiting', 'claimed'].includes(v['stage'] as string) &&
    STRINGS.every(k => typeof v[k] === 'string') &&
    Number.isFinite(v['expiresAt']) &&
    Number.isInteger(v['wrongCodes']) &&
    typeof v['relayChanged'] === 'boolean' &&
    (v['pinnedRelay'] === null || typeof v['pinnedRelay'] === 'string') &&
    !!r &&
    typeof r === 'object' &&
    ['author', 'content', 'content_hash', 'signature'].every(k => typeof r[k] === 'string')
  );
}

function failed(origin: string, message: string): PairResult {
  return { origin, outcome: 'failed', message, fingerprint: null, at: Date.now() };
}

const messageOf = (e: unknown, otherwise: string) => (e instanceof Refused ? e.message : otherwise);

export function createPairing(deps: PairDeps) {
  const policy = deps.policy ?? BUILD_POLICY;

  // In this worker's memory only: the open socket and its timers. Lost with the worker.
  let socket: Waiting | null = null;
  let keepAwake: ReturnType<typeof setInterval> | null = null;
  let expiry: ReturnType<typeof setTimeout> | null = null;
  let qr: { text: string; grid: QrGrid } | null = null;

  // One step at a time: a start, an arriving frame and a confirm never interleave.
  let queue: Promise<unknown> = Promise.resolve();
  function serial<T>(step: () => Promise<T>): Promise<T> {
    const result = queue.then(step);
    queue = result.catch(() => undefined);
    return result;
  }

  async function load(): Promise<PairState | null> {
    try {
      const d = await chrome.storage.session.get(STATE_KEY);
      return isState(d[STATE_KEY]) ? d[STATE_KEY] : null;
    } catch {
      return null;
    }
  }

  async function save(state: PairState): Promise<void> {
    await chrome.storage.session.set({ [STATE_KEY]: state });
  }

  function stopWaiting() {
    if (keepAwake !== null) clearInterval(keepAwake);
    keepAwake = null;
    const s = socket;
    socket = null;
    s?.close();
  }

  // One request to the site. No cookies, no redirects, a bounded answer. `status` 0: no answer.
  async function site(
    origin: string,
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
  ): Promise<{ status: number; json: Record<string, unknown> | null }> {
    try {
      const res = await fetch(`${origin}${API}${path}`, {
        method,
        headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(15_000),
      });
      let json: Record<string, unknown> | null = null;
      try {
        const text = await res.text();
        const parsed: unknown = text.length <= MAX_ANSWER_CHARS ? JSON.parse(text) : null;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          json = parsed as Record<string, unknown>;
        }
      } catch {
        json = null;
      }
      return { status: res.status, json };
    } catch {
      return { status: 0, json: null };
    }
  }

  // Tells the site the pairing is off. Best effort: it runs out by itself in two minutes.
  async function cancelAt(origin: string, pairingId: string, claimToken: string): Promise<void> {
    await site(origin, 'POST', '/pair/cancel', { pairing_id: pairingId, claim_token: claimToken });
  }

  // Every way a pairing ends comes through here: the secrets go first, then the site is told.
  async function end(state: PairState, result: PairResult | null, tellSite: boolean): Promise<void> {
    stopWaiting();
    if (expiry !== null) clearTimeout(expiry);
    expiry = null;
    qr = null;
    try {
      await chrome.storage.session.remove(STATE_KEY);
      if (result) await chrome.storage.session.set({ [RESULT_KEY]: result });
      else await chrome.storage.session.remove(RESULT_KEY);
    } catch {
      console.error('Keystone: could not clear the pairing');
    }
    if (tellSite) await cancelAt(state.origin, state.pairingId, state.claimToken);
  }

  // The pairing under way, if it is still in time. One past its time is ended here.
  async function current(): Promise<PairState | null> {
    const state = await load();
    if (!state) return null;
    if (nowSeconds() > state.expiresAt) {
      await end(state, failed(state.origin, 'The pairing ran out of time. No device was added.'), false);
      return null;
    }
    return state;
  }

  function armExpiry(state: PairState) {
    if (expiry !== null) clearTimeout(expiry);
    const ms = Math.max(0, (state.expiresAt - nowSeconds() + 1) * 1000);
    expiry = setTimeout(() => void serial(current), ms);
  }

  async function loadPins(): Promise<Pins> {
    const d = await chrome.storage.local.get('pins');
    return (d['pins'] as Pins | undefined) ?? {};
  }

  async function mayReach(origin: string): Promise<boolean> {
    try {
      return await chrome.permissions.contains({ origins: [`${origin}/*`] });
    } catch {
      return false;
    }
  }

  // The site the person is looking at: the active tab of the last focused browser window, as
  // Chrome reports it. Never a value from the popup.
  async function activeSite(): Promise<string | null> {
    try {
      const w = await chrome.windows.getLastFocused({ populate: true, windowTypes: ['normal'] });
      return pairingOrigin(w.tabs?.find(t => t.active)?.url, policy);
    } catch {
      return null;
    }
  }

  function grid(state: PairState): QrGrid {
    const text = pairQrText(state.request, getEpk(state), state.phoneSecret);
    if (qr?.text !== text) {
      const code = createQr(text, { errorCorrectionLevel: 'M' });
      let modules = '';
      for (const bit of code.modules.data) modules += bit ? '1' : '0';
      qr = { text, grid: { size: code.modules.size, modules } };
    }
    return qr.grid;
  }

  function getEpk(state: PairState): string {
    return ephemeralPublic(hexToBytes(state.esk));
  }

  function viewOf(state: PairState): PairView {
    const { origin, service, expiresAt } = state;
    switch (state.stage) {
      case 'relay':
        return {
          stage: 'relay', origin, service, relay: state.relay, relayOrigin: state.relayOrigin,
          relayChanged: state.relayChanged, pinnedRelay: state.pinnedRelay, expiresAt,
        };
      case 'waiting':
        return { stage: 'waiting', origin, service, qr: grid(state), expiresAt };
      case 'claimed':
        return {
          stage: 'claimed', origin, service, fingerprint: state.fingerprint,
          wrongCodes: state.wrongCodes, expiresAt,
        };
    }
  }

  async function idle(): Promise<PairView> {
    let result: PairResult | null = null;
    try {
      const d = await chrome.storage.session.get(RESULT_KEY);
      const r = d[RESULT_KEY] as PairResult | undefined;
      if (r && typeof r === 'object' && Date.now() - r.at < RESULT_TTL_MS) result = r;
    } catch {
      result = null;
    }
    const origin = await activeSite();
    if (!origin) return { stage: 'idle', site: null, result };
    let pinnedRelay: string | null = null;
    try {
      const relay = (await loadPins())[origin]?.relay;
      if (typeof relay === 'string') pinnedRelay = relayOrigin(relay, policy);
    } catch {
      pinnedRelay = null;
    }
    return { stage: 'idle', site: { origin, relayOrigin: pinnedRelay }, result };
  }

  async function status(): Promise<PairView> {
    const state = await current();
    return state ? viewOf(state) : idle();
  }

  const withError = async (error: string): Promise<PairAnswer> => ({ ...(await status()), error });

  // Steps 0 and 1: sign in, open the pairing, check the request.
  async function start(claimedOrigin: unknown): Promise<PairAnswer> {
    if (await current()) return withError('A pairing is already under way');
    const seed = await deps.seed();
    if (!seed) return withError('LOCKED');
    const origin = await activeSite();
    if (!origin || origin !== claimedOrigin) {
      return withError('Open the site you want to add a device on, then try again');
    }
    if (!(await mayReach(origin))) return withError('PERMISSION');
    await chrome.storage.session.remove(RESULT_KEY);

    // The sign-in: the site's challenge, bound to the site's real origin and to the time of
    // signing (version 2, with iat), signed as 'signin'.
    // A bare challenge is never signed.
    const initKey = getPublicKeyHex(seed);
    const asked = await site(origin, 'GET', `?pubkey=${encodeURIComponent(initKey)}`);
    if (asked.status === 404) return withError(UNSUPPORTED);
    const challenge = asked.json?.['challenge'];
    if (asked.status !== 200 || !isSignInChallenge(challenge)) {
      return withError('Could not sign in to this site with Keystone');
    }
    let signed: SignedMessage;
    try {
      signed = signMessage(seed, 'signin', await signInContent(origin, challenge, nowSeconds()));
    } catch {
      return withError('Could not sign in to this site with Keystone');
    }

    const answer = await site(origin, 'POST', '/pair/init', { challenge, signed });
    // No fallback: a site without pair/init gets no pairing at all.
    if (answer.status === 404) return withError(UNSUPPORTED);
    if (answer.status !== 200) return withError('This site did not start a pairing');

    let init: PairInit;
    try {
      init = parseInit(answer.json);
    } catch (e) {
      return withError(messageOf(e, 'The site’s answer was not a pairing'));
    }
    let state: PairState;
    try {
      const check = await checkPairRequest(init, origin, await loadPins(), policy);
      const { esk } = newEphemeral();
      state = {
        stage: 'relay',
        origin,
        service: check.service,
        initKey,
        pairingId: init.pairingId,
        claimToken: init.claimToken,
        esk: bytesToHex(esk),
        request: init.request,
        relay: check.relay,
        relayOrigin: check.relayOrigin,
        relayChanged: check.relayChanged,
        pinnedRelay: check.pinnedRelay,
        expiresAt: check.expiresAt,
        desktopSecret: '',
        phoneSecret: '',
        claimHash: '',
        fingerprint: '',
        wrongCodes: 0,
      };
      await save(state);
    } catch (e) {
      await cancelAt(origin, init.pairingId, init.claimToken);
      if (e instanceof PairBlocked) {
        await chrome.storage.session.set({ [RESULT_KEY]: failed(origin, e.message) }).catch(() => undefined);
      }
      return withError(messageOf(e, 'Keystone could not check this site’s pairing request'));
    }
    armExpiry(state);
    return viewOf(state);
  }

  // Step 2: the room on the relay, then wait there. `acceptedRelay` is the relay the person
  // was shown and accepted; it is required when the site changed relays.
  async function proceed(acceptedRelay: unknown): Promise<PairAnswer> {
    let state = await current();
    if (!state || state.stage !== 'relay') return status();
    if (state.relayChanged && acceptedRelay !== state.relay) return withError('RELAY_NOT_ACCEPTED');
    if (!(await mayReach(state.relayOrigin))) return withError('PERMISSION');

    try {
      // Checked again: the pin may have changed since the request arrived.
      const init = { pairingId: state.pairingId, claimToken: state.claimToken, request: state.request };
      const pins = await loadPins();
      const check = await checkPairRequest(init, state.origin, pins, policy);
      if (check.relay !== state.relay) throw new Refused('The pairing request changed');
      const room = await openRoom(state.relay, state.pairingId, policy);
      state = { ...state, stage: 'waiting', desktopSecret: room.desktopSecret, phoneSecret: room.phoneSecret };
      await save(state);
      const pinned = pinAfterPair(check, pins, nowSeconds());
      if (pinned) await chrome.storage.local.set({ pins: pinned });
    } catch (e) {
      await end(state, failed(state.origin, messageOf(e, 'Could not start the pairing. No device was added.')), true);
      return status();
    }
    listen(state);
    return viewOf(state);
  }

  function listen(state: PairState) {
    stopWaiting();
    const { pairingId } = state;
    const waiting = waitForAnswer(state.relay, pairingId, state.desktopSecret);
    socket = waiting;
    // An extension API call resets Chrome's 30-second idle timer for this worker.
    keepAwake = setInterval(() => void chrome.storage.session.get(STATE_KEY).catch(() => undefined), 20_000);
    waiting.answer.then(
      frame => serial(() => answered(pairingId, frame)),
      e => serial(() => relayClosed(pairingId, messageOf(e, 'The relay closed before the phone answered'))),
    ).catch(() => undefined);
  }

  // Steps 3 and 4 of the protocol: open, check, hand in.
  async function answered(pairingId: string, frame: string): Promise<void> {
    stopWaiting();
    const state = await current();
    if (!state || state.pairingId !== pairingId || state.stage !== 'waiting') return;
    const unreadable = 'The answer from the phone could not be read. No device was added.';
    let opened;
    try {
      opened = await openEnvelope(frame, hexToBytes(state.esk), state.pairingId, state.request);
    } catch (e) {
      await end(state, failed(state.origin, messageOf(e, unreadable)), true);
      return;
    }
    const res = await site(state.origin, 'POST', '/pair/claim', {
      pairing_id: state.pairingId,
      claim_token: state.claimToken,
      claim: opened.claim,
    });
    if (res.status !== 200) {
      const why =
        res.status === 409
          ? 'Another answer reached the site first. No device was added.'
          : 'The site did not accept the new device. No device was added.';
      await end(state, failed(state.origin, why), true);
      return;
    }
    // The one-time key and the room have done their work.
    await save({
      ...state,
      stage: 'claimed',
      esk: '',
      desktopSecret: '',
      phoneSecret: '',
      claimHash: opened.claimHash,
      fingerprint: opened.fingerprint,
    });
    qr = null;
  }

  async function relayClosed(pairingId: string, why: string): Promise<void> {
    const state = await current();
    if (!state || state.pairingId !== pairingId || state.stage !== 'waiting') return;
    await end(state, failed(state.origin, `${why}. No device was added.`), true);
  }

  // Step 5: the code the person typed, and the confirmation signed by the key that signed in.
  async function confirm(code: unknown): Promise<PairAnswer> {
    const state = await current();
    if (!state || state.stage !== 'claimed') return status();
    if (!isPairCode(code)) return withError('Type the six digits your phone shows');
    const seed = await deps.seed();
    if (!seed) return withError('LOCKED');
    if (getPublicKeyHex(seed) !== state.initKey) {
      await end(state, failed(state.origin, 'Your key changed during the pairing. No device was added.'), true);
      return status();
    }
    let confirm_sig: SignedMessage;
    try {
      confirm_sig = signMessage(seed, 'pair', await pairConfirmContent(state.pairingId, state.claimHash));
    } catch {
      await end(state, failed(state.origin, 'Keystone could not confirm. No device was added.'), true);
      return status();
    }
    const res = await site(state.origin, 'POST', '/pair/confirm', {
      pairing_id: state.pairingId,
      claim_token: state.claimToken,
      code,
      confirm_sig,
    });
    if (res.status === 0) return withError('Could not reach the site. Try again.');
    if (res.status === 200) {
      const added: PairResult = {
        origin: state.origin,
        outcome: 'added',
        message: 'The new device was added.',
        fingerprint: state.fingerprint,
        at: Date.now(),
      };
      await end(state, added, false);
      return status();
    }
    if (res.json?.['error'] === 'wrong_code' && state.wrongCodes + 1 < MAX_WRONG_CODES) {
      await save({ ...state, wrongCodes: state.wrongCodes + 1 });
      return withError('WRONG_CODE');
    }
    const why =
      res.json?.['error'] === 'wrong_code'
        ? 'Three wrong codes. The pairing was ended and no device was added.'
        : 'The site did not add the device.';
    await end(state, failed(state.origin, why), true);
    return status();
  }

  async function cancel(): Promise<PairAnswer> {
    const state = await load();
    if (state) await end(state, null, true);
    return status();
  }

  async function dismiss(): Promise<PairAnswer> {
    await chrome.storage.session.remove(RESULT_KEY).catch(() => undefined);
    return status();
  }

  return {
    /** Answers a PAIR_* message from one of the extension's own pages; null for any other. */
    handle(msg: Record<string, unknown>): Promise<PairAnswer> | null {
      switch (msg['type']) {
        case 'PAIR_STATUS': return serial(status);
        case 'PAIR_START': return serial(() => start(msg['origin']));
        case 'PAIR_CONTINUE': return serial(() => proceed(msg['relay']));
        case 'PAIR_CONFIRM': return serial(() => confirm(msg['code']));
        case 'PAIR_CANCEL': return serial(cancel);
        case 'PAIR_DISMISS': return serial(dismiss);
        default: return null;
      }
    },

    /**
     * A worker that starts may find a pairing left by the one before it. Out of time: ended.
     * Waiting on the relay: the socket went with the old worker and the relay gives the
     * desktop's place once, so the pairing ends. Otherwise it carries on.
     */
    resume(): Promise<void> {
      return serial(async () => {
        const state = await current();
        if (!state) return;
        if (state.stage === 'waiting' && socket === null) {
          await end(
            state,
            failed(state.origin, 'Keystone was restarted while waiting for the phone. No device was added. Start again.'),
            true,
          );
          return;
        }
        armExpiry(state);
      });
    },
  };
}
