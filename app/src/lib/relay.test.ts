import { describe, expect, it } from 'vitest';
import { sendAnswer, type SocketLike } from './relay';

const SECRET = 'ab'.repeat(32);

/** A WebSocket stand-in: records what is sent, and closes with `code` after `closeAfter` frames. */
function fakeSocket(code: number | 'error', closeAfter = 2) {
	const sockets: { url: string; sent: string[] }[] = [];
	class Fake implements SocketLike {
		onopen: (() => void) | null = null;
		onclose: ((e: { code: number }) => void) | null = null;
		onerror: (() => void) | null = null;
		sent: string[] = [];
		constructor(public url: string) {
			sockets.push(this);
			queueMicrotask(() => this.onopen?.());
		}
		send(data: string) {
			this.sent.push(data);
			if (this.sent.length === closeAfter) {
				queueMicrotask(() => (code === 'error' ? this.onerror?.() : this.onclose?.({ code })));
			}
		}
		close() {}
	}
	return { Fake, sockets };
}

describe('sendAnswer: the hardened relay (issue #38)', () => {
	it('joins as the phone with the secret, then sends the answer, and succeeds on 1000 only', async () => {
		const { Fake, sockets } = fakeSocket(1000);
		await sendAnswer({ relay: 'wss://relay.example.com/ws', channel: 'c0ffee00c0ffee00', secret: SECRET }, { type: 'x' }, { WebSocket: Fake });
		expect(sockets.map(s => s.url)).toEqual(['wss://relay.example.com/ws/c0ffee00c0ffee00']);
		expect(sockets[0].sent.map(s => JSON.parse(s))).toEqual([{ type: 'ks_join', role: 'phone', secret: SECRET }, { type: 'x' }]);
	});

	it('fails on any other close, with the reason the relay gives', async () => {
		for (const [code, words] of [[4401, /secret/i], [4404, /room/i], [4408, /timed out|expired/i], [4409, /already/i], [4400, /refused/i], [1006, /closed/i], [1009, /too big/i]] as const) {
			const { Fake } = fakeSocket(code);
			await expect(sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret: SECRET }, {}, { WebSocket: Fake }), String(code))
				.rejects.toThrow(words);
		}
		const { Fake } = fakeSocket('error');
		await expect(sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret: SECRET }, {}, { WebSocket: Fake }))
			.rejects.toThrow(/reach/i);
	});

	it('times out if the relay never closes', async () => {
		const { Fake } = fakeSocket(1000, 99);
		await expect(sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret: SECRET }, {}, { WebSocket: Fake, timeoutMs: 20 }))
			.rejects.toThrow(/timed out/i);
	});

	it('an older code without a secret behaves as before: no join, any close is done', async () => {
		const { Fake, sockets } = fakeSocket(1005, 1);
		await sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret: null }, { signature: 's' }, { WebSocket: Fake });
		expect(sockets[0].sent.map(s => JSON.parse(s))).toEqual([{ signature: 's' }]);
	});

	it('a pairing claim counts as delivered on 1000 only, secret or not', async () => {
		for (const secret of [SECRET, null]) {
			const { Fake } = fakeSocket(1005, secret === null ? 1 : 2);
			await expect(sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret, strict: true }, '{"v":1}', { WebSocket: Fake }), String(secret))
				.rejects.toThrow(/closed/i);
			const ok = fakeSocket(1000, secret === null ? 1 : 2);
			await sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret, strict: true }, '{"v":1}', { WebSocket: ok.Fake });
		}
	});

	it('sends a string answer byte for byte, as the frame itself', async () => {
		const { Fake, sockets } = fakeSocket(1000);
		const envelope = '{"v":1,"e":"00","iv":"11","ct":"22"}';
		await sendAnswer({ relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00', secret: SECRET, strict: true }, envelope, { WebSocket: Fake });
		expect(sockets[0].sent[1]).toBe(envelope);
	});
});
