// The relay, from the existing device's side of a pairing (relay/src/lib.rs, docs/PAIRING.md).
//
// The phone answers on the relay and channel inside the signed request, and the channel is
// the pairing id. So before the QR code is shown the extension asks that relay for exactly
// that room, `POST {relay's origin}/rooms {"room": <pairing id>}`, keeps the desktop secret,
// and joins `{relay}/{pairing id}` as the desktop. The phone's secret goes in the QR code.
// The relay then delivers one text frame, the phone's sealed envelope, and closes.
//
// The relay is not trusted: what it answers is bounded here, and what it delivers is only
// ever opened with the one-time key (pairing.ts).

import { Refused } from './requests';
import { BUILD_POLICY, MAX_ENVELOPE_BYTES, relayOrigin, type PairPolicy } from './pairing';

export interface Room {
  desktopSecret: string;
  phoneSecret: string;
}

const SECRET = /^[0-9a-f]{64}$/;
const MAX_ANSWER_CHARS = 1024;

/**
 * Ask the relay for the room named by the pairing id. Anything but a 201 with this id and two
 * well-formed secrets is refused; a 409 (the id is in use) is a failed pairing, never a room
 * to join.
 */
export async function openRoom(
  relay: string,
  pairingId: string,
  policy: PairPolicy = BUILD_POLICY,
  fetchFn: typeof fetch = fetch,
): Promise<Room> {
  const unreachable = new Refused('Could not reach this site’s relay');
  let status: number;
  let text: string;
  try {
    const res = await fetchFn(`${relayOrigin(relay, policy)}/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ room: pairingId }),
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(10_000),
    });
    status = res.status;
    text = status === 201 ? await res.text() : '';
  } catch (e) {
    if (e instanceof Refused) throw e;
    throw unreachable;
  }
  if (status === 409) throw new Refused('The relay already has a room for this pairing. Start again.');
  if (status === 429 || status === 503) throw new Refused('The relay is busy. Try again in a few minutes.');
  if (status !== 201 || text.length > MAX_ANSWER_CHARS) throw unreachable;
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw unreachable;
  }
  if (typeof v !== 'object' || v === null || v['room'] !== pairingId) throw unreachable;
  const desktopSecret = v['desktop_secret'];
  const phoneSecret = v['phone_secret'];
  if (typeof desktopSecret !== 'string' || !SECRET.test(desktopSecret)) throw unreachable;
  if (typeof phoneSecret !== 'string' || !SECRET.test(phoneSecret)) throw unreachable;
  if (desktopSecret === phoneSecret) throw unreachable;
  return { desktopSecret, phoneSecret };
}

/** The part of WebSocket used here, so tests can stand in for it. */
export interface SocketLike {
  onopen: (() => void) | null;
  onmessage: ((e: { data: unknown }) => void) | null;
  onclose: ((e: { code: number }) => void) | null;
  onerror: (() => void) | null;
  send(data: string): void;
  close(): void;
}

export type SocketCtor = new (url: string) => SocketLike;

const WHY: Record<number, string> = {
  4401: 'The relay refused this pairing’s secret',
  4404: 'The relay no longer has this pairing’s room',
  4408: 'The pairing ran out of time',
  4409: 'The relay says this pairing’s room is already in use',
  4410: 'The phone left without answering',
};

export interface Waiting {
  /** The one text frame the relay delivers. Rejects if the room closes without one. */
  answer: Promise<string>;
  /** Stop waiting. `answer` then rejects, unless it already settled. */
  close(): void;
}

/** Join the pairing's room as the desktop and wait for the phone's frame. */
export function waitForAnswer(
  relay: string,
  pairingId: string,
  desktopSecret: string,
  Ctor: SocketCtor = globalThis.WebSocket as unknown as SocketCtor,
): Waiting {
  let settled = false;
  let ws: SocketLike | null = null;
  let finish: (frame: string | null, why?: string) => void = () => undefined;
  const answer = new Promise<string>((resolve, reject) => {
    finish = (frame, why) => {
      if (settled) return;
      settled = true;
      try {
        ws?.close();
      } catch {
        // Already closed.
      }
      if (frame !== null) resolve(frame);
      else reject(new Refused(why ?? 'The relay closed before the phone answered'));
    };
  });
  // Nobody may be listening yet when it fails; whoever awaits it later still sees the failure.
  answer.catch(() => undefined);
  try {
    ws = new Ctor(`${relay.replace(/\/+$/, '')}/${encodeURIComponent(pairingId)}`);
    ws.onopen = () => {
      ws?.send(JSON.stringify({ type: 'ks_join', role: 'desktop', secret: desktopSecret }));
    };
    ws.onmessage = e => {
      // Text frames only, and none longer than an envelope can be.
      if (typeof e.data === 'string' && e.data.length <= MAX_ENVELOPE_BYTES) finish(e.data);
      else finish(null, 'The answer from the phone could not be read');
    };
    ws.onclose = e => finish(null, WHY[e.code]);
    ws.onerror = () => finish(null, 'Could not reach this site’s relay');
  } catch {
    finish(null, 'Could not reach this site’s relay');
  }
  return { answer, close: () => finish(null, 'Stopped') };
}
