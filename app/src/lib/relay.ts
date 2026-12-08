// Sending the phone's answer through the relay (relay/src/lib.rs, issue #38).
//
// The relay hands out a room with a secret for each side; the phone's secret travels in the QR
// code or link as `relaySecret`. On open the phone sends
//   {"type":"ks_join","role":"phone","secret":<relaySecret>}
// then its answer as one text frame. The relay closes with 1000 once the answer is accepted;
// any other close means it was not delivered.
//
// The secret is not inside the service's signature, and need not be: it only lets the phone
// into the room the signed relay and channel name. A wrong one is refused (4401), it cannot
// send the answer anywhere else.
//
// A pairing claim (docs/PAIRING.md) is sent as its sealed envelope, the frame byte for byte, and
// counts as delivered on a 1000 close only, with or without a secret (`strict`).
//
// Older codes that carry no secret keep the behaviour they always had (no join, any close is
// done), which a relay serving legacy rooms still accepts.

export interface RelayTarget {
	relay: string;
	channel: string;
	/** The phone's room secret, 64 lowercase hex; null only for an older code without one. */
	secret: string | null;
	/** Delivered on a 1000 close only, even without a secret. Set for a pairing claim. */
	strict?: boolean;
}

/** The part of WebSocket this module uses, so tests can stand in for it. */
export interface SocketLike {
	onopen: (() => void) | null;
	onclose: ((e: { code: number }) => void) | null;
	onerror: (() => void) | null;
	send(data: string): void;
	close(): void;
}

export type SocketCtor = new (url: string) => SocketLike;

const DELIVERED = 1000;

const WHY: Record<number, string> = {
	1009: 'The relay refused the answer: too big',
	4400: 'The relay refused the answer',
	4401: 'The relay refused this code’s secret',
	4404: 'The relay has no such room: the code may have expired',
	4408: 'The relay timed out: the code may have expired',
	4409: 'This code was already answered',
	4429: 'The relay is busy; try again'
};

export function sendAnswer(
	target: RelayTarget,
	message: object | string,
	opts: { WebSocket?: SocketCtor; timeoutMs?: number } = {}
): Promise<void> {
	const Ctor = opts.WebSocket ?? (globalThis.WebSocket as unknown as SocketCtor);
	const url = `${target.relay.replace(/\/+$/, '')}/${encodeURIComponent(target.channel)}`;
	return new Promise((resolve, reject) => {
		let done = false;
		const settle = (err: Error | null) => {
			if (done) return;
			done = true;
			clearTimeout(timer);
			if (err) reject(err);
			else resolve();
		};
		const ws = new Ctor(url);
		const timer = setTimeout(() => {
			ws.close();
			settle(new Error('Relay timed out'));
		}, opts.timeoutMs ?? 15000);

		ws.onopen = () => {
			if (target.secret !== null) {
				ws.send(JSON.stringify({ type: 'ks_join', role: 'phone', secret: target.secret }));
			}
			ws.send(typeof message === 'string' ? message : JSON.stringify(message));
		};
		ws.onclose = e => {
			if (e.code === DELIVERED || (target.secret === null && target.strict !== true)) settle(null);
			else settle(new Error(WHY[e.code] ?? `The relay closed without taking the answer (${e.code})`));
		};
		ws.onerror = () => settle(new Error('Could not reach relay'));
	});
}
