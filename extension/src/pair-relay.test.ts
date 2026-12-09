// The relay from the existing device's side (src/pair-relay.ts): it asks for the room named by
// the pairing id, joins as the desktop, and takes one bare frame. The relay is not trusted.
import { describe, expect, it, vi } from 'vitest';
import { Refused } from './requests';
import { openRoom, waitForAnswer, type SocketLike } from './pair-relay';

const ID = '00112233445566778899aabbccddeeff';
const DESK = 'aa'.repeat(32);
const PHONE = 'bb'.repeat(32);
const SHIP = { localhost: false };

function relayAnswering(status: number, body: unknown) {
  return vi.fn(async (_url: string | URL | Request, _init?: RequestInit) =>
    new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }));
}

const good = { room: ID, desktop_secret: DESK, phone_secret: PHONE, expires_in: 300 };

describe('opening the pairing’s room', () => {
  it('asks the signed relay’s origin for exactly the pairing id', async () => {
    const fetchFn = relayAnswering(201, good);
    const room = await openRoom('wss://relay.example.com/ws', ID, SHIP, fetchFn as unknown as typeof fetch);
    expect(room).toEqual({ desktopSecret: DESK, phoneSecret: PHONE });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const [url, init] = fetchFn.mock.calls[0]!;
    expect(url).toBe('https://relay.example.com/rooms');
    expect(init?.method).toBe('POST');
    expect(JSON.parse(init?.body as string)).toEqual({ room: ID });
    expect(init?.credentials).toBe('omit');
    expect(init?.redirect).toBe('error');
  });

  it('refuses a relay on this machine outside a development build, without calling it', async () => {
    const fetchFn = relayAnswering(201, good);
    await expect(openRoom('ws://localhost:4500/ws', ID, SHIP, fetchFn as unknown as typeof fetch)).rejects.toBeInstanceOf(Refused);
    expect(fetchFn).not.toHaveBeenCalled();
    await openRoom('ws://localhost:4500/ws', ID, { localhost: true }, fetchFn as unknown as typeof fetch);
    expect(fetchFn.mock.calls[0]![0]).toBe('http://localhost:4500/rooms');
  });

  it('never takes a room it did not open: 409 and every other status are refused', async () => {
    for (const status of [200, 400, 404, 409, 429, 500, 503]) {
      const fetchFn = relayAnswering(status, good);
      await expect(openRoom('wss://relay.example.com/ws', ID, SHIP, fetchFn as unknown as typeof fetch), String(status))
        .rejects.toBeInstanceOf(Refused);
    }
  });

  it('refuses an answer that is not this room with two well-formed, different secrets', async () => {
    const bad: unknown[] = [
      'not json', '[]', 'null',
      { ...good, room: 'ffeeddccbbaa99887766554433221100' },
      { ...good, room: undefined },
      { ...good, desktop_secret: DESK.slice(2) },
      { ...good, desktop_secret: DESK.toUpperCase() },
      { ...good, phone_secret: 5 },
      { ...good, phone_secret: DESK },
      { ...good, padding: 'x'.repeat(2000) },
    ];
    for (const body of bad) {
      const fetchFn = relayAnswering(201, body);
      await expect(openRoom('wss://relay.example.com/ws', ID, SHIP, fetchFn as unknown as typeof fetch), JSON.stringify(body).slice(0, 50))
        .rejects.toBeInstanceOf(Refused);
    }
  });

  it('refuses when the relay cannot be reached', async () => {
    const fetchFn = vi.fn(async () => { throw new TypeError('Failed to fetch'); });
    await expect(openRoom('wss://relay.example.com/ws', ID, SHIP, fetchFn as unknown as typeof fetch)).rejects.toBeInstanceOf(Refused);
  });
});

class FakeSocket implements SocketLike {
  static last: FakeSocket;
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: ((e: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  sent: string[] = [];
  closed = false;
  constructor(readonly url: string) { FakeSocket.last = this; }
  send(data: string) { this.sent.push(data); }
  close() { this.closed = true; }
}

describe('waiting for the phone', () => {
  it('joins {relay}/{pairing id} as the desktop with its own secret', () => {
    waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
    const ws = FakeSocket.last;
    expect(ws.url).toBe(`wss://relay.example.com/ws/${ID}`);
    expect(ws.sent).toEqual([]);
    ws.onopen?.();
    expect(ws.sent.map(s => JSON.parse(s))).toEqual([{ type: 'ks_join', role: 'desktop', secret: DESK }]);
  });

  it('gives the phone’s frame exactly as it came, and closes', async () => {
    const w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
    const ws = FakeSocket.last;
    ws.onopen?.();
    const frame = '{"v":1,"e":"00","iv":"00","ct":"00"}';
    ws.onmessage?.({ data: frame });
    ws.onclose?.({ code: 1000 });
    expect(await w.answer).toBe(frame);
    expect(ws.closed).toBe(true);
  });

  it('takes one frame only', async () => {
    const w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
    const ws = FakeSocket.last;
    ws.onmessage?.({ data: 'first' });
    ws.onmessage?.({ data: 'second' });
    expect(await w.answer).toBe('first');
  });

  it('refuses a binary or oversized frame', async () => {
    for (const data of [new ArrayBuffer(8), 'x'.repeat(4097)]) {
      const w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
      FakeSocket.last.onmessage?.({ data });
      await expect(w.answer).rejects.toBeInstanceOf(Refused);
      expect(FakeSocket.last.closed).toBe(true);
    }
  });

  it('fails when the room closes without an answer, whatever the code', async () => {
    for (const code of [1000, 1006, 4401, 4404, 4408, 4409, 4410]) {
      const w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
      FakeSocket.last.onclose?.({ code });
      await expect(w.answer, String(code)).rejects.toBeInstanceOf(Refused);
    }
  });

  it('fails when the socket errors or is stopped', async () => {
    let w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
    FakeSocket.last.onerror?.();
    await expect(w.answer).rejects.toBeInstanceOf(Refused);
    w = waitForAnswer('wss://relay.example.com/ws', ID, DESK, FakeSocket);
    w.close();
    await expect(w.answer).rejects.toBeInstanceOf(Refused);
    expect(FakeSocket.last.closed).toBe(true);
  });
});
