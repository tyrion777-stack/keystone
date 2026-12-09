// Adding a device, from the worker's side (src/pair-flow.ts, wired in src/background.ts),
// against a front desk built on keystone-core's own PairingSession (test/fake-desk.ts), a
// stand-in relay with rooms and secrets, and a phone on the same WebAssembly (test/fake-phone.ts).
//
// What must hold: the secrets of a pairing (the one-time secret key, the claim token, the
// desktop's room secret, the pairing id) stay in the worker and chrome.storage.session and are
// in no answer to the popup; the pairing goes on with no popup at all; the secrets are gone
// when it is confirmed, cancelled, refused or out of time; the pins are enforced; and a site
// without pair/init gets nothing, least of all an older flow or a bare signature.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import jsQR from 'jsqr';
import { hexToBytes } from '@noble/hashes/utils';
import { keyFingerprint, verifyAs, verifySignIn, type SignedMessage } from '../../wasm/js/keystone-core';
import { installFakeChrome } from './test/fake-chrome';
import { FakeDesk } from './test/fake-desk';
import { phoneAnswer, type PhoneAnswer } from './test/fake-phone';
import type { PairAnswer, QrGrid } from './pair-flow';

// Counts every signature the worker makes, and still makes it.
const spy = vi.hoisted(() => ({ signed: [] as unknown[][] }));
vi.mock('./crypto', async importOriginal => {
  const actual = await importOriginal<typeof import('./crypto')>();
  return {
    ...actual,
    signMessage: (...args: Parameters<typeof actual.signMessage>) => {
      spy.signed.push(args);
      return actual.signMessage(...args);
    },
  };
});

vi.setConfig({ testTimeout: 60_000 });

const fake = installFakeChrome();
const PASSWORD = 'correct horse battery';
const SEED_HEX = '11'.repeat(32);
const PHONE_SEED = hexToBytes('22'.repeat(32));
const SERVICE_SEED = hexToBytes('33'.repeat(32));
const A = 'https://desk.example.com';
const RELAY = 'wss://relay.example.com/ws';
const RELAY_ORIGIN = 'https://relay.example.com';
const UNSUPPORTED = 'This site does not support secure device pairing yet';

let pubkey = '';
let unlocked: unknown;
let desk: FakeDesk;

// The relay: rooms asked for by id, a secret for each side, one frame from phone to desktop.
interface FakeRoom { desktop: string; phone: string; socket: FakeSocket | null; joined: boolean }
const relay = {
  rooms: new Map<string, FakeRoom>(),
  sockets: [] as FakeSocket[],
  refuse: 0,
  create(id: string): Response {
    if (this.refuse) return new Response('', { status: this.refuse });
    if (this.rooms.has(id)) return new Response('room id is in use', { status: 409 });
    const hex = (n: number) => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
    const room = { desktop: hex(32), phone: hex(32), socket: null, joined: false };
    this.rooms.set(id, room);
    return new Response(
      JSON.stringify({ room: id, desktop_secret: room.desktop, phone_secret: room.phone, expires_in: 300 }),
      { status: 201 },
    );
  },
  /** The phone joins with its secret and sends one frame. */
  phone(id: string, secret: string, frame: string) {
    const room = this.rooms.get(id);
    if (!room) throw new Error('4404 no such room');
    if (secret !== room.phone) throw new Error('4401 wrong secret');
    if (!room.joined || !room.socket) throw new Error('the desktop has not joined');
    room.socket.onmessage?.({ data: frame });
    room.socket.onclose?.({ code: 1000 });
  },
};

class FakeSocket {
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: ((e: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  readonly id: string;
  constructor(readonly url: string) {
    this.id = url.slice(url.lastIndexOf('/') + 1);
    relay.sockets.push(this);
    setTimeout(() => this.onopen?.(), 0);
  }
  send(data: string) {
    const join = JSON.parse(data) as { type: string; role: string; secret: string };
    const room = relay.rooms.get(this.id);
    if (!this.url.startsWith(`${RELAY}/`) || !room) return this.onclose?.({ code: 4404 });
    if (join.type !== 'ks_join' || join.role !== 'desktop') return this.onclose?.({ code: 4400 });
    if (join.secret !== room.desktop) return this.onclose?.({ code: 4401 });
    if (room.joined) return this.onclose?.({ code: 4409 });
    room.joined = true;
    room.socket = this;
  }
  close() { this.closed = true; }
}

// Everything the worker asks the network for.
async function network(input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const url = new URL(String(input));
  if (url.origin === A) {
    const r = await desk.handle(init?.method ?? 'GET', url.pathname + url.search, (init?.body as string | undefined) ?? '');
    return new Response(JSON.stringify(r.body), { status: r.status });
  }
  if (url.origin === RELAY_ORIGIN && url.pathname === '/rooms' && init?.method === 'POST') {
    return relay.create((JSON.parse(init.body as string) as { room: string }).room);
  }
  throw new TypeError('Failed to fetch');
}
const net = vi.fn(network);
vi.stubGlobal('fetch', net);
vi.stubGlobal('WebSocket', FakeSocket);

const settle = (ms = 10) => new Promise(r => setTimeout(r, ms));
async function until(what: () => boolean) {
  for (let i = 0; i < 500 && !what(); i++) await settle(5);
  expect(what()).toBe(true);
}

// A worker start: the module runs from the top with nothing in memory; chrome.storage stays.
async function startWorker() {
  vi.resetModules();
  await import('./background');
  await settle();
}

// Every answer the popup ever gets, kept to search for secrets.
const answers: unknown[] = [];
async function popup(msg: Record<string, unknown>): Promise<PairAnswer> {
  const a = await fake.sendFromPopup(msg);
  answers.push(a);
  return a as unknown as PairAnswer;
}

interface Stored {
  stage: string; pairingId: string; claimToken: string; esk: string; desktopSecret: string; phoneSecret: string;
}
const stored = () => fake.session.get('pairing') as Stored | undefined;

// Reads the QR code as a camera would: paints the grid and decodes the picture.
function scan(qr: QrGrid): string {
  const scale = 4;
  const quiet = 4;
  const side = (qr.size + 2 * quiet) * scale;
  const px = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.modules[y * qr.size + x] !== '1') continue;
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          const i = (((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx) * 4;
          px[i] = px[i + 1] = px[i + 2] = 0;
        }
      }
    }
  }
  const read = jsQR(px, side, side);
  if (!read) throw new Error('the QR code does not scan');
  return read.data;
}

async function toRelayStep() {
  const a = await popup({ type: 'PAIR_START', origin: A });
  expect(a.error).toBeUndefined();
  expect(a.stage).toBe('relay');
  return a as Extract<PairAnswer, { stage: 'relay' }>;
}

async function toWaiting() {
  const r = await toRelayStep();
  const w = await popup({ type: 'PAIR_CONTINUE', relay: r.relay });
  expect(w.error).toBeUndefined();
  expect(w.stage).toBe('waiting');
  await settle();
  return w as Extract<PairAnswer, { stage: 'waiting' }>;
}

async function toClaimed(seed = PHONE_SEED): Promise<PhoneAnswer> {
  const w = await toWaiting();
  const phone = await phoneAnswer(scan(w.qr), seed);
  relay.phone(phone.pairingId, phone.relaySecret, phone.envelope);
  await until(() => stored()?.stage === 'claimed');
  return phone;
}

const paths = () => desk.calls.map(c => `${c.method} ${c.path} ${c.status}`);
// The kinds the worker signed with the person's key (the desk and the phone sign too, with theirs).
const workerSigned = () =>
  spy.signed.filter(s => Buffer.from(s[0] as Uint8Array).toString('hex') === SEED_HEX).map(s => s[1]);
const posted = (name: string) => desk.calls.filter(c => c.path.endsWith(`/pair/${name}`));

beforeAll(async () => {
  await startWorker();
  const r = await fake.sendFromPopup({ type: 'SETUP_IMPORT', privkeyHex: SEED_HEX, password: PASSWORD });
  expect(r['ok']).toBe(true);
  pubkey = r['pubkeyHex'] as string;
  unlocked = fake.session.get('session');
});

beforeEach(async () => {
  vi.restoreAllMocks();
  net.mockReset();
  net.mockImplementation(network);
  fake.session.clear();
  fake.session.set('session', { ...(unlocked as object), exp: Date.now() + 1_800_000 });
  fake.local.delete('pins');
  fake.active.url = `${A}/account`;
  fake.granted.clear();
  fake.granted.add(`${A}/*`);
  fake.granted.add(`${RELAY_ORIGIN}/*`);
  desk = new FakeDesk({ origin: A, relay: RELAY, serviceSeed: SERVICE_SEED });
  desk.accounts.set('account-1', [pubkey]);
  relay.rooms.clear();
  relay.sockets.length = 0;
  relay.refuse = 0;
  spy.signed.length = 0;
  answers.length = 0;
  await startWorker();
});

describe('a whole pairing', () => {
  it('adds the phone’s key once, by the code typed from the phone', async () => {
    const phone = await toClaimed();

    const claimed = await popup({ type: 'PAIR_STATUS' });
    expect(claimed).toMatchObject({ stage: 'claimed', origin: A, service: 'Front desk', wrongCodes: 0 });
    expect((claimed as { fingerprint: string }).fingerprint).toBe(phone.fingerprint);
    expect(phone.fingerprint).toBe(await keyFingerprint(phone.pubkey));
    // Handed in, not yet added.
    expect(desk.keys()).toEqual([pubkey]);

    const done = await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    expect(done).toMatchObject({
      stage: 'idle',
      result: { outcome: 'added', origin: A, fingerprint: phone.fingerprint },
    });
    expect(done.error).toBeUndefined();
    expect(desk.keys()).toEqual([pubkey, phone.pubkey]);
    expect(desk.events).toHaveLength(1);
    expect(desk.events[0]).toMatchObject({ account: 'account-1', origin: A, fingerprint: phone.fingerprint });
    expect(desk.sessions.size).toBe(0);
    expect(stored()).toBeUndefined();

    expect(paths()).toEqual([
      'GET /api/auth/keystone 200',
      'POST /api/auth/keystone/pair/init 200',
      'POST /api/auth/keystone/pair/claim 200',
      'POST /api/auth/keystone/pair/confirm 200',
    ]);
    // A second confirm finds nothing to confirm.
    await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    expect(posted('confirm')).toHaveLength(1);
    expect(desk.keys()).toEqual([pubkey, phone.pubkey]);
  });

  it('signs in with the site’s origin and the time, as kind signin, and nothing else until confirm', async () => {
    await toWaiting();
    expect(workerSigned()).toEqual(['signin']);
    const init = posted('init')[0]!.body as { challenge: string; signed: SignedMessage };
    const content = JSON.parse(init.signed.content);
    expect(content).toMatchObject({ kind: 'keystone.signin', origin: A, challenge: init.challenge });
    expect(Math.abs(content.iat - Date.now() / 1000)).toBeLessThan(30);
    expect(await verifySignIn(init.signed, A, init.challenge, undefined, 'reject')).toBe(pubkey);
    // What was signed is never the bare challenge.
    expect(init.signed.content).not.toBe(init.challenge);
  });

  it('signs the confirmation as kind pair, with the key that signed in, over this pairing and claim', async () => {
    const phone = await toClaimed();
    await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    expect(workerSigned()).toEqual(['signin', 'pair']);
    const body = posted('confirm')[0]!.body as { pairing_id: string; claim_token: string; code: string; confirm_sig: SignedMessage };
    expect(Object.keys(body).sort()).toEqual(['claim_token', 'code', 'confirm_sig', 'pairing_id']);
    expect(body.code).toBe(phone.code);
    expect(body.confirm_sig.author).toBe(pubkey);
    expect(JSON.parse(body.confirm_sig.content)).toEqual({
      kind: 'keystone.pair-confirm', v: 1, pairing_id: phone.pairingId, claim: phone.claim.content_hash,
    });
    await verifyAs(body.confirm_sig, 'pair', 'reject');
  });

  it('hands in the claim exactly as the phone signed it, with the token', async () => {
    const phone = await toClaimed();
    const body = posted('claim')[0]!.body as { pairing_id: string; claim_token: string; claim: SignedMessage };
    expect(Object.keys(body).sort()).toEqual(['claim', 'claim_token', 'pairing_id']);
    expect(body.claim).toEqual(phone.claim);
    expect(body.pairing_id).toBe(phone.pairingId);
  });
});

describe('the QR code', () => {
  it('scans to exactly type, v, request, epk and relaySecret, at error correction M', async () => {
    const w = await toWaiting();
    const text = scan(w.qr);
    const code = JSON.parse(text);
    expect(Object.keys(code)).toEqual(['type', 'v', 'request', 'epk', 'relaySecret']);
    expect(code).toMatchObject({ type: 'ks_pair', v: 1 });
    const s = stored()!;
    expect(code.relaySecret).toBe(relay.rooms.get(s.pairingId)!.phone);
    expect(code.epk).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.parse(code.request.content)).toMatchObject({
      purpose: 'pair', origin: A, relay: RELAY, pairing_id: s.pairingId, channel: s.pairingId,
    });
    expect(code.request.author).toBe(desk.serviceKey);
    // No token, no secret key, no desktop secret.
    expect(text).not.toContain(s.claimToken);
    expect(text).not.toContain(s.esk);
    expect(text).not.toContain(s.desktopSecret);

    const { create } = await import('qrcode');
    const same = create(text, { errorCorrectionLevel: 'M' });
    expect(same.errorCorrectionLevel.bit).toBe(0);
    expect(w.qr.size).toBe(same.modules.size);
    expect(w.qr.modules).toBe([...same.modules.data].map(b => (b ? '1' : '0')).join(''));
    for (const level of ['L', 'Q', 'H'] as const) {
      const other = create(text, { errorCorrectionLevel: level });
      expect([...other.modules.data].map(b => (b ? '1' : '0')).join('')).not.toBe(w.qr.modules);
    }
  });

  it('opens the room named by the pairing id on the signed relay, and joins it as the desktop', async () => {
    await toWaiting();
    const s = stored()!;
    const rooms = net.mock.calls.filter(([u]) => String(u).startsWith(RELAY_ORIGIN));
    expect(rooms).toHaveLength(1);
    expect(String(rooms[0]![0])).toBe(`${RELAY_ORIGIN}/rooms`);
    expect(JSON.parse(rooms[0]![1]!.body as string)).toEqual({ room: s.pairingId });
    expect(relay.sockets.map(x => x.url)).toEqual([`${RELAY}/${s.pairingId}`]);
    expect(relay.rooms.get(s.pairingId)!.joined).toBe(true);
  });
});

describe('the secrets stay in the worker', () => {
  it('no answer to the popup carries the token, the secret key, a room secret or the pairing id', async () => {
    const r = await toRelayStep();
    const first = { ...stored()! };
    await popup({ type: 'PAIR_STATUS' });
    const w = await popup({ type: 'PAIR_CONTINUE', relay: r.relay });
    await settle();
    const waiting = { ...stored()! };
    await popup({ type: 'PAIR_STATUS' });
    const phone = await phoneAnswer(scan((w as { qr: QrGrid }).qr), PHONE_SEED);
    relay.phone(phone.pairingId, phone.relaySecret, phone.envelope);
    await until(() => stored()?.stage === 'claimed');
    await popup({ type: 'PAIR_STATUS' });
    await popup({ type: 'PAIR_CONFIRM', code: '000000' === phone.code ? '000001' : '000000' });
    await popup({ type: 'PAIR_STATUS' });
    await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    await popup({ type: 'PAIR_STATUS' });

    expect(first.esk).toMatch(/^[0-9a-f]{64}$/);
    expect(first.claimToken).toMatch(/^[0-9a-f]{64}$/);
    expect(waiting.desktopSecret).toMatch(/^[0-9a-f]{64}$/);
    const all = JSON.stringify(answers);
    expect(answers.length).toBeGreaterThanOrEqual(9);
    for (const secret of [first.esk, first.claimToken, first.pairingId, waiting.desktopSecret, waiting.phoneSecret]) {
      expect(all).not.toContain(secret);
    }
    // Nor the code: the extension never has it to show.
    expect(all).not.toContain(`"${phone.code}"`);
    for (const a of answers) {
      expect(Object.keys(a as object)).not.toEqual(expect.arrayContaining(['esk']));
      expect(a).not.toHaveProperty('code');
      expect(a).not.toHaveProperty('claimToken');
      expect(a).not.toHaveProperty('pairingId');
    }
  });

  it('keeps them in chrome.storage.session only, never in chrome.storage.local', async () => {
    await toClaimed();
    const s = stored()!;
    const local = JSON.stringify([...fake.local.entries()]);
    expect(local).not.toContain(s.claimToken);
    expect(local).not.toContain(s.pairingId);
    // Once the claim is in, the one-time key and the room secrets have gone already.
    expect(s.esk).toBe('');
    expect(s.desktopSecret).toBe('');
    expect(s.phoneSecret).toBe('');
  });

  it('answers PAIR_ messages from the extension’s own pages only', async () => {
    await toClaimed();
    const from = { origin: A, tabId: 7, frameId: 0, documentId: 'DOC-A' };
    for (const type of ['PAIR_STATUS', 'PAIR_START', 'PAIR_CONTINUE', 'PAIR_CONFIRM', 'PAIR_CANCEL', 'PAIR_DISMISS']) {
      expect(await fake.sendFromPage({ type, origin: A, code: '123456' }, from), type).toBeUndefined();
    }
    expect(stored()?.stage).toBe('claimed');
    expect(posted('confirm')).toHaveLength(0);
    expect(posted('cancel')).toHaveLength(0);
  });
});

describe('with the popup closed', () => {
  it('takes the phone’s answer and hands in the claim with no message from any page', async () => {
    const w = await toWaiting();
    const before = answers.length;
    // The popup is gone: nothing asks the worker anything from here on.
    const phone = await phoneAnswer(scan(w.qr), PHONE_SEED);
    relay.phone(phone.pairingId, phone.relaySecret, phone.envelope);
    await until(() => posted('claim').length === 1);
    await until(() => stored()?.stage === 'claimed');
    expect(answers.length).toBe(before);

    // Opened again, it shows where the pairing stands, and the pairing completes.
    const again = await popup({ type: 'PAIR_STATUS' });
    expect(again).toMatchObject({ stage: 'claimed', fingerprint: phone.fingerprint });
    expect(await popup({ type: 'PAIR_CONFIRM', code: phone.code })).toMatchObject({ result: { outcome: 'added' } });
    expect(desk.keys()).toEqual([pubkey, phone.pubkey]);
  });

  it('a worker restarted after the claim still confirms, from what is in storage.session', async () => {
    const phone = await toClaimed();
    await startWorker();
    expect(await popup({ type: 'PAIR_STATUS' })).toMatchObject({ stage: 'claimed', fingerprint: phone.fingerprint });
    expect(await popup({ type: 'PAIR_CONFIRM', code: phone.code })).toMatchObject({ result: { outcome: 'added' } });
    expect(desk.keys()).toEqual([pubkey, phone.pubkey]);
    expect(stored()).toBeUndefined();
  });

  it('a worker restarted while waiting on the relay ends the pairing and clears it', async () => {
    await toWaiting();
    expect(desk.sessions.size).toBe(1);
    await startWorker();
    await until(() => stored() === undefined);
    await until(() => posted('cancel').length === 1);
    expect(desk.sessions.size).toBe(0);
    const a = await popup({ type: 'PAIR_STATUS' });
    expect(a).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
    // It does not try to take the desktop's place in the room a second time.
    expect(relay.sockets).toHaveLength(1);
    expect(desk.keys()).toEqual([pubkey]);
  });
});

describe('cleared when it ends', () => {
  it('on cancel, at every stage, and the site is told', async () => {
    for (const reach of [toRelayStep, toWaiting, toClaimed]) {
      await reach();
      expect(stored()).toBeDefined();
      const a = await popup({ type: 'PAIR_CANCEL' });
      expect(a).toMatchObject({ stage: 'idle', result: null });
      expect(stored()).toBeUndefined();
      expect(desk.sessions.size).toBe(0);
      const cancel = posted('cancel').at(-1)!;
      expect(cancel.status).toBe(200);
      expect(Object.keys(cancel.body as object).sort()).toEqual(['claim_token', 'pairing_id']);
      relay.rooms.clear();
    }
    expect(posted('cancel')).toHaveLength(3);
    expect(relay.sockets.every(s => s.closed)).toBe(true);
    expect(desk.keys()).toEqual([pubkey]);
  });

  it('when its time runs out, even with nobody asking in time', async () => {
    const phone = await toClaimed();
    const real = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => real + 121_000);
    const a = await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    expect(a).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
    expect(stored()).toBeUndefined();
    expect(posted('confirm')).toHaveLength(0);
    expect(desk.keys()).toEqual([pubkey]);
  });

  it('a worker that starts after the time ran out clears what the last one left', async () => {
    await toClaimed();
    const real = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => real + 121_000);
    await startWorker();
    await until(() => stored() === undefined);
  });

  it('a stored pairing that is not well formed is no pairing', async () => {
    await toClaimed();
    fake.session.set('pairing', { ...stored()!, expiresAt: 'never' });
    expect(await popup({ type: 'PAIR_CONFIRM', code: '123456' })).toMatchObject({ stage: 'idle' });
    expect(posted('confirm')).toHaveLength(0);
  });
});

describe('the code', () => {
  it('a wrong code three times ends the pairing; the right code is then too late', async () => {
    const phone = await toClaimed();
    const wrong = phone.code === '111111' ? '222222' : '111111';
    const one = await popup({ type: 'PAIR_CONFIRM', code: wrong });
    expect(one).toMatchObject({ stage: 'claimed', error: 'WRONG_CODE', wrongCodes: 1 });
    const two = await popup({ type: 'PAIR_CONFIRM', code: wrong });
    expect(two).toMatchObject({ stage: 'claimed', error: 'WRONG_CODE', wrongCodes: 2 });
    const three = await popup({ type: 'PAIR_CONFIRM', code: wrong });
    expect(three).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
    expect(stored()).toBeUndefined();
    expect(desk.sessions.size).toBe(0);

    await popup({ type: 'PAIR_CONFIRM', code: phone.code });
    expect(posted('confirm')).toHaveLength(3);
    expect(desk.keys()).toEqual([pubkey]);
    expect(desk.events).toHaveLength(0);
  });

  it('two wrong codes, then the right one, still adds the key once', async () => {
    const phone = await toClaimed();
    const wrong = phone.code === '111111' ? '222222' : '111111';
    await popup({ type: 'PAIR_CONFIRM', code: wrong });
    await popup({ type: 'PAIR_CONFIRM', code: wrong });
    expect(await popup({ type: 'PAIR_CONFIRM', code: phone.code })).toMatchObject({ result: { outcome: 'added' } });
    expect(desk.keys()).toEqual([pubkey, phone.pubkey]);
  });

  it('what is not six digits is never sent', async () => {
    await toClaimed();
    for (const code of ['', '12345', '1234567', 'abcdef', 123456, null, undefined, { code: '123456' }]) {
      const a = await popup({ type: 'PAIR_CONFIRM', code });
      expect(a.stage).toBe('claimed');
      expect(a.error).toBeTruthy();
    }
    expect(posted('confirm')).toHaveLength(0);
    expect(workerSigned()).toEqual(['signin']);
  });

  it('cannot be confirmed before the phone has answered', async () => {
    await toWaiting();
    const a = await popup({ type: 'PAIR_CONFIRM', code: '123456' });
    expect(a.stage).toBe('waiting');
    expect(posted('confirm')).toHaveLength(0);
  });

  it('asks to unlock when the key was locked meanwhile, and keeps the pairing', async () => {
    const phone = await toClaimed();
    fake.session.delete('session');
    expect(await popup({ type: 'PAIR_CONFIRM', code: phone.code })).toMatchObject({ stage: 'claimed', error: 'LOCKED' });
    expect(posted('confirm')).toHaveLength(0);
    fake.session.set('session', { ...(unlocked as object), exp: Date.now() + 1_800_000 });
    expect(await popup({ type: 'PAIR_CONFIRM', code: phone.code })).toMatchObject({ result: { outcome: 'added' } });
  });
});

describe('the pins', () => {
  const pin = () => (fake.local.get('pins') as Record<string, { serviceKey: string; relay?: string; since: number }> | undefined)?.[A];

  it('first use pins the service key and the relay, once the pairing goes ahead', async () => {
    await toRelayStep();
    expect(pin()).toBeUndefined();
    await popup({ type: 'PAIR_CONTINUE', relay: RELAY });
    expect(pin()).toMatchObject({ serviceKey: desk.serviceKey, relay: RELAY, service: 'Front desk' });
  });

  it('a different service key is blocked: no room, no QR code, and the site’s pairing is cancelled', async () => {
    fake.local.set('pins', { [A]: { serviceKey: 'cd'.repeat(32), service: 'Front desk', since: 5, relay: RELAY } });
    const a = await popup({ type: 'PAIR_START', origin: A });
    expect(a.stage).toBe('idle');
    expect(a.error).toMatch(/key changed/);
    expect(stored()).toBeUndefined();
    expect(posted('cancel')).toHaveLength(1);
    expect(desk.sessions.size).toBe(0);
    expect(net.mock.calls.filter(([u]) => String(u).startsWith(RELAY_ORIGIN))).toHaveLength(0);
    expect(pin()!.serviceKey).toBe('cd'.repeat(32));
    // Nothing the popup can send gets past it.
    expect((await popup({ type: 'PAIR_CONTINUE', relay: RELAY })).stage).toBe('idle');
  });

  it('a changed relay under the same key waits for an explicit yes to that very relay', async () => {
    const OLD = 'wss://old-relay.example.com/ws';
    fake.local.set('pins', { [A]: { serviceKey: desk.serviceKey, service: 'Front desk', since: 5, relay: OLD } });
    const r = await toRelayStep();
    expect(r).toMatchObject({ relayChanged: true, pinnedRelay: OLD, relay: RELAY, relayOrigin: RELAY_ORIGIN });

    for (const relay of [undefined, true, OLD, `${RELAY}/`]) {
      const no = await popup({ type: 'PAIR_CONTINUE', relay });
      expect(no).toMatchObject({ stage: 'relay', error: 'RELAY_NOT_ACCEPTED' });
    }
    expect(net.mock.calls.filter(([u]) => String(u).startsWith(RELAY_ORIGIN))).toHaveLength(0);
    expect(pin()!.relay).toBe(OLD);

    const yes = await popup({ type: 'PAIR_CONTINUE', relay: RELAY });
    expect(yes.stage).toBe('waiting');
    expect(pin()).toMatchObject({ serviceKey: desk.serviceKey, relay: RELAY, since: 5 });
  });

  it('the pinned key and relay pass without a question', async () => {
    fake.local.set('pins', { [A]: { serviceKey: desk.serviceKey, service: 'Front desk', since: 5, relay: RELAY } });
    const r = await toRelayStep();
    expect(r.relayChanged).toBe(false);
    expect((await popup({ type: 'PAIR_CONTINUE' })).stage).toBe('waiting');
  });

  it('a key pinned between the request and the room is still enforced', async () => {
    await toRelayStep();
    fake.local.set('pins', { [A]: { serviceKey: 'cd'.repeat(32), service: 'Front desk', since: 5 } });
    const a = await popup({ type: 'PAIR_CONTINUE', relay: RELAY });
    expect(a).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
    expect(relay.rooms.size).toBe(0);
    expect(stored()).toBeUndefined();
  });
});

describe('a site without secure pairing', () => {
  it('404 on pair/init: says so, and falls back to nothing', async () => {
    desk = new FakeDesk({ origin: A, relay: RELAY, serviceSeed: SERVICE_SEED, noPairing: true });
    desk.accounts.set('account-1', [pubkey]);
    const a = await popup({ type: 'PAIR_START', origin: A });
    expect(a.stage).toBe('idle');
    expect(a.error).toBe(UNSUPPORTED);
    expect(stored()).toBeUndefined();
    // Two calls, and no other: no older device endpoint, no relay, no socket.
    expect(net.mock.calls.map(([u, i]) => `${i?.method} ${new URL(String(u)).pathname}`)).toEqual([
      'GET /api/auth/keystone',
      'POST /api/auth/keystone/pair/init',
    ]);
    expect(net.mock.calls.some(([u]) => String(u).includes('/device'))).toBe(false);
    expect(relay.sockets).toHaveLength(0);
    // The only thing signed was the sign-in: never a bare challenge.
    expect(workerSigned()).toEqual(['signin']);
    for (const [, , content] of spy.signed) expect(JSON.parse(content as string).kind).not.toBe(undefined);
    const mine = spy.signed.filter(s => Buffer.from(s[0] as Uint8Array).toString('hex') === SEED_HEX);
    for (const [, , content] of mine) expect(JSON.parse(content as string).kind).toBe('keystone.signin');
  });

  it('404 on the challenge: the same, with nothing signed', async () => {
    net.mockImplementationOnce(async () => new Response('', { status: 404 }));
    const a = await popup({ type: 'PAIR_START', origin: A });
    expect(a.error).toBe(UNSUPPORTED);
    expect(net).toHaveBeenCalledTimes(1);
    expect(spy.signed).toHaveLength(0);
  });

  it('a challenge that is not a sign-in challenge is never signed', async () => {
    for (const challenge of ['pay 100 to mallory', 'ab'.repeat(8), 'AB'.repeat(32), 7, null]) {
      net.mockImplementationOnce(async () => new Response(JSON.stringify({ challenge }), { status: 200 }));
      const a = await popup({ type: 'PAIR_START', origin: A });
      expect(a.stage).toBe('idle');
      expect(a.error).toBeTruthy();
    }
    expect(workerSigned()).toEqual([]);
    expect(posted('init')).toHaveLength(0);
  });
});

describe('what the site answers is checked', () => {
  async function initAnswering(change: (body: Record<string, unknown>) => unknown, status = 200) {
    net.mockImplementation(async (input, init) => {
      const res = await network(input, init);
      if (!String(input).endsWith('/pair/init')) return res;
      return new Response(JSON.stringify(await change((await res.json()) as Record<string, unknown>)), { status });
    });
    const a = await popup({ type: 'PAIR_START', origin: A });
    net.mockImplementation(network);
    return a;
  }

  it('a request for another site is refused, and nothing is kept', async () => {
    const other = new FakeDesk({ origin: 'https://other.example.com', relay: RELAY, serviceSeed: SERVICE_SEED });
    other.accounts.set('account-1', [pubkey]);
    const real = desk;
    // The site answers with a pair request that a different site issued.
    const a = await initAnswering(async () => {
      const { signMessage } = await vi.importActual<typeof import('./crypto')>('./crypto');
      const { signInContent, nowSeconds } = await import('../../wasm/js/keystone-core');
      const seed = hexToBytes(SEED_HEX);
      const c = (await other.handle('GET', `/api/auth/keystone?pubkey=${pubkey}`)).body as { challenge: string };
      const signed = signMessage(seed, 'signin', await signInContent('https://other.example.com', c.challenge, nowSeconds()));
      return (await other.handle('POST', '/api/auth/keystone/pair/init', JSON.stringify({ challenge: c.challenge, signed }))).body;
    });
    expect(a.stage).toBe('idle');
    expect(a.error).toMatch(/not this site/);
    expect(stored()).toBeUndefined();
    expect(real.keys()).toEqual([pubkey]);
  });

  it('a malformed or tampered answer is refused', async () => {
    const changes: ((b: Record<string, unknown>) => unknown)[] = [
      () => ({}),
      () => [],
      b => ({ ...b, pairing_id: 'ab'.repeat(16) }),
      b => ({ ...b, claim_token: 'short' }),
      b => ({ ...b, request: { ...(b['request'] as object), signature: 'ab'.repeat(64) } }),
      b => ({ ...b, request: { ...(b['request'] as object), content: (b['request'] as SignedMessage).content.replace('relay.example.com', 'relay.evil.example') } }),
      b => ({ ...b, request: undefined }),
    ];
    for (const change of changes) {
      const a = await initAnswering(change);
      expect(a.stage).toBe('idle');
      expect(a.error).toBeTruthy();
      expect(stored()).toBeUndefined();
    }
    // Each of them got as far as the site's answer: it was the answer that was refused.
    expect(posted('init').map(c => c.status)).toEqual(changes.map(() => 200));
    expect(relay.rooms.size).toBe(0);
  });

  it('any status but 200 starts nothing', async () => {
    for (const status of [201, 204, 302, 401, 403, 500]) {
      const a = await initAnswering(b => b, status);
      expect(a.stage, String(status)).toBe('idle');
      expect(a.error).toBeTruthy();
      expect(stored()).toBeUndefined();
    }
    expect(posted('init')).toHaveLength(6);
    expect(relay.rooms.size).toBe(0);
  });
});

describe('what the relay delivers is checked', () => {
  async function deliver(frame: (phone: PhoneAnswer) => Promise<string> | string) {
    const w = await toWaiting();
    const phone = await phoneAnswer(scan(w.qr), PHONE_SEED);
    relay.phone(phone.pairingId, phone.relaySecret, await frame(phone));
    await until(() => stored() === undefined);
    return phone;
  }

  it('a frame that is not an envelope sealed to this pairing’s key never reaches the site', async () => {
    const { pairSeal } = await import('../../wasm/js/keystone-core');
    const frames: ((p: PhoneAnswer) => Promise<string> | string)[] = [
      () => 'hello',
      p => JSON.stringify(p.claim),
      p => JSON.stringify({ type: 'ks_claim', envelope: JSON.parse(p.envelope) }),
      p => p.envelope.replace(/"ct":"(..)/, (_m, b: string) => `"ct":"${b === '00' ? '01' : '00'}`),
      p => pairSeal(p.claim, 'ab'.repeat(32), p.pairingId, new Uint8Array(44).fill(9)),
      p => pairSeal(p.claim, JSON.parse(scanned).epk, 'ab'.repeat(16), new Uint8Array(44).fill(9)),
    ];
    let scanned = '';
    for (const frame of frames) {
      const w = await toWaiting();
      scanned = scan(w.qr);
      const phone = await phoneAnswer(scanned, PHONE_SEED);
      relay.phone(phone.pairingId, phone.relaySecret, await frame(phone));
      await until(() => stored() === undefined);
      expect(posted('claim')).toHaveLength(0);
      expect(await popup({ type: 'PAIR_STATUS' })).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
      relay.rooms.clear();
    }
    expect(desk.keys()).toEqual([pubkey]);
  });

  it('a well-sealed claim for a key already on an account is refused by the site, and the pairing ends', async () => {
    desk.accounts.set('account-2', ['ee'.repeat(32)]);
    const { getPublicKeyHex } = await vi.importActual<typeof import('./crypto')>('./crypto');
    desk.accounts.get('account-2')!.push(getPublicKeyHex(PHONE_SEED));
    await deliver(p => p.envelope);
    expect(posted('claim').map(c => c.status)).toEqual([403]);
    expect(await popup({ type: 'PAIR_STATUS' })).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
  });

  it('a room that closes without an answer ends the pairing', async () => {
    await toWaiting();
    relay.sockets.at(-1)!.onclose?.({ code: 4408 });
    await until(() => stored() === undefined);
    expect(posted('cancel')).toHaveLength(1);
  });

  it('a relay that refuses the room (409, busy, down) ends the pairing before any QR code', async () => {
    for (const status of [409, 429, 500]) {
      relay.refuse = status;
      const r = await toRelayStep();
      const a = await popup({ type: 'PAIR_CONTINUE', relay: r.relay });
      expect(a).toMatchObject({ stage: 'idle', result: { outcome: 'failed' } });
      expect(stored()).toBeUndefined();
      expect(relay.sockets).toHaveLength(0);
    }
    expect(desk.sessions.size).toBe(0);
  });
});

describe('before anything is sent', () => {
  it('locked: nothing is asked of the site', async () => {
    fake.session.delete('session');
    expect(await popup({ type: 'PAIR_START', origin: A })).toMatchObject({ stage: 'idle', error: 'LOCKED' });
    expect(net).not.toHaveBeenCalled();
  });

  it('without permission to reach the site, or the relay, nothing is asked of either', async () => {
    fake.granted.clear();
    expect(await popup({ type: 'PAIR_START', origin: A })).toMatchObject({ stage: 'idle', error: 'PERMISSION' });
    expect(net).not.toHaveBeenCalled();
    fake.granted.add(`${A}/*`);
    await toRelayStep();
    expect(await popup({ type: 'PAIR_CONTINUE', relay: RELAY })).toMatchObject({ stage: 'relay', error: 'PERMISSION' });
    expect(net.mock.calls.filter(([u]) => String(u).startsWith(RELAY_ORIGIN))).toHaveLength(0);
  });

  it('only for the site in the active tab, as Chrome reports it', async () => {
    fake.active.url = 'https://other.example.com/';
    fake.granted.add('https://other.example.com/*');
    expect((await popup({ type: 'PAIR_START', origin: A })).error).toBeTruthy();
    expect(net).not.toHaveBeenCalled();
    expect(await popup({ type: 'PAIR_STATUS' })).toMatchObject({ stage: 'idle', site: { origin: 'https://other.example.com' } });
  });

  it('not on plain http, this machine, or the browser’s own pages (the shipped build)', async () => {
    for (const url of ['http://desk.example.com/', 'http://localhost:8080/', 'http://127.0.0.1:8080/', 'chrome://settings', 'about:blank']) {
      fake.active.url = url;
      let origin = url;
      try { origin = new URL(url).origin; } catch { /* as it is */ }
      fake.granted.add(`${origin}/*`);
      expect(await popup({ type: 'PAIR_STATUS' })).toMatchObject({ stage: 'idle', site: null });
      expect((await popup({ type: 'PAIR_START', origin })).error, url).toBeTruthy();
    }
    expect(net).not.toHaveBeenCalled();
  });

  it('one pairing at a time', async () => {
    await toRelayStep();
    const first = stored()!.pairingId;
    const a = await popup({ type: 'PAIR_START', origin: A });
    expect(a).toMatchObject({ stage: 'relay', error: 'A pairing is already under way' });
    expect(stored()!.pairingId).toBe(first);
    expect(posted('init')).toHaveLength(1);
  });

  it('tells the popup the pinned relay’s origin, so both permissions can be asked in one click', async () => {
    fake.local.set('pins', { [A]: { serviceKey: desk.serviceKey, service: 'Front desk', since: 5, relay: RELAY } });
    expect(await popup({ type: 'PAIR_STATUS' })).toEqual({
      stage: 'idle', site: { origin: A, relayOrigin: RELAY_ORIGIN }, result: null,
    });
  });
});
