import { describe, expect, it } from 'vitest';
import { signMessage } from './crypto';
import { LINK_HOST, linkHostFrom, parseIncomingUrl } from './links';
import { Refused } from './requests';

const HOST = 'links.example.com';
const NOW = 1_800_000_000;
const SECRET = 'ab'.repeat(32);
const service = new Uint8Array(32).fill(0x31);
const req = signMessage(service, 'request', JSON.stringify({
	kind: 'keystone.request', v: 1, service: 'Front desk', origin: 'https://desk.example.com', purpose: 'link',
	nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110,
	relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00'
}));
const b64u = (s: string) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const encoded = b64u(JSON.stringify(req));
const signed = `request=${encoded}&relaySecret=${SECRET}`;

describe('LINK_HOST', () => {
	it('is off unless the build names a plain lowercase host', () => {
		// The test build sets no VITE_KEYSTONE_LINK_HOST: no https links, and no fallback host.
		expect(LINK_HOST).toBeNull();
		expect(linkHostFrom('links.example.com')).toBe('links.example.com');
		expect(linkHostFrom('a-b.links.example.com')).toBe('a-b.links.example.com');
		for (const bad of [undefined, null, '', ' ', 'links', 'Links.example.com', 'https://links.example.com',
			'links.example.com:443', 'links.example.com/', 'user@links.example.com', '-x.example.com',
			'links..example.com', 'links.example.com.', '127.0.0.1', 42]) {
			expect(linkHostFrom(bad), String(bad)).toBeNull();
		}
	});
});

describe('parseIncomingUrl: https App Links', () => {
	it('reads a signed request from the fragment of https://<LINK_HOST>/sign', () => {
		const got = parseIncomingUrl(`https://${HOST}/sign#${signed}&return=${encodeURIComponent('https://desk.example.com/done')}`, HOST);
		expect(got).toEqual({
			scan: { type: 'ks_request', request: req, relaySecret: SECRET },
			returnTo: 'https://desk.example.com/done'
		});
	});

	it('is disabled when no link host is configured', () => {
		expect(parseIncomingUrl(`https://${HOST}/sign#${signed}`, null)).toBeNull();
	});

	it('takes nothing but the exact scheme, host and path', () => {
		for (const url of [
			`http://${HOST}/sign#${signed}`,
			`https://other.example.com/sign#${signed}`,
			`https://${HOST}.example.net/sign#${signed}`,
			`https://evil.${HOST}/sign#${signed}`,
			`https://${HOST}:8443/sign#${signed}`,
			`https://user@${HOST}/sign#${signed}`,
			`https://user:pw@${HOST}/sign#${signed}`,
			`https://${HOST}/sign/#${signed}`,
			`https://${HOST}/Sign#${signed}`,
			`https://${HOST}/signx#${signed}`,
			`https://${HOST}/x/sign#${signed}`,
			`https://${HOST}/#${signed}`,
			// The old handler took any URL whose host was "sign", whatever the scheme.
			`https://sign/?${signed}`,
			`evil://sign?${signed}`,
			`intent://sign?${signed}`,
			`javascript://sign?${signed}`,
			'',
			'not a url',
			'x'.repeat(70000)
		]) {
			expect(parseIncomingUrl(url, HOST), url.slice(0, 80)).toBeNull();
		}
	});

	it('reads parameters from the fragment only, never the query', () => {
		expect(() => parseIncomingUrl(`https://${HOST}/sign?${signed}`, HOST)).toThrow(Refused);
		expect(() => parseIncomingUrl(`https://${HOST}/sign?x=1#${signed}`, HOST)).toThrow(Refused);
	});

	it('carries signed requests only: no old challenge codes', () => {
		expect(() => parseIncomingUrl(`https://${HOST}/sign#challenge=${'ab'.repeat(32)}&origin=https://desk.example.com`, HOST)).toThrow(Refused);
		expect(() => parseIncomingUrl(`https://${HOST}/sign#`, HOST)).toThrow(Refused);
	});

	it('ignores a relay or channel outside the signature', () => {
		const got = parseIncomingUrl(`https://${HOST}/sign#${signed}&relay=wss://evil.example.net&channel=attacker01`, HOST);
		expect(got?.scan).toEqual({ type: 'ks_request', request: req, relaySecret: SECRET });
	});

	it('refuses a malformed request or relay secret', () => {
		for (const frag of [
			`request=!!!&relaySecret=${SECRET}`,
			`request=${b64u('{"author":1}')}&relaySecret=${SECRET}`,
			`request=${encoded}`,
			`request=${encoded}&relaySecret=${SECRET.toUpperCase()}`,
			`request=${encoded}&relaySecret=${SECRET.slice(2)}`,
			`request=${encoded}&relaySecret=${SECRET}00`
		]) {
			expect(() => parseIncomingUrl(`https://${HOST}/sign#${frag}`, HOST), frag.slice(-80)).toThrow(Refused);
		}
	});
});

describe('parseIncomingUrl: keystone://sign during release N', () => {
	it('reads the signed form', () => {
		expect(parseIncomingUrl(`keystone://sign?${signed}&relay=wss://evil.example.net&channel=attacker01`, HOST)).toEqual({
			scan: { type: 'ks_request', request: req, relaySecret: SECRET },
			returnTo: null
		});
		// Works with https links off too.
		expect(parseIncomingUrl(`keystone://sign?${signed}`, null)?.scan.type).toBe('ks_request');
	});

	it('still reads the older challenge form, which live sign-in uses until N+1', () => {
		const old = `keystone://sign?challenge=${'ab'.repeat(32)}&origin=https://desk.example.com&relay=wss://relay.example.com&requestId=c0ffee00c0ffee00&return=https://desk.example.com/x`;
		expect(parseIncomingUrl(old, HOST)).toEqual({
			scan: {
				type: 'ks_sign', challenge: 'ab'.repeat(32), origin: 'https://desk.example.com',
				relay: 'wss://relay.example.com', requestId: 'c0ffee00c0ffee00', relaySecret: null
			},
			returnTo: 'https://desk.example.com/x'
		});
		expect(parseIncomingUrl(`${old}&relaySecret=${SECRET}`, HOST)?.scan).toMatchObject({ relaySecret: SECRET });
		expect(() => parseIncomingUrl(`${old}&relaySecret=nothex`, HOST)).toThrow(Refused);
	});

	it('takes only the host "sign", with no path, port or user', () => {
		for (const url of [
			`keystone://evil?${signed}`,
			`keystone://sign/x?${signed}`,
			`keystone://sign:80?${signed}`,
			`keystone://u@sign?${signed}`,
			`keystone:sign?${signed}`,
			`KEYSTONE-x://sign?${signed}`
		]) {
			expect(parseIncomingUrl(url, HOST), url.slice(0, 40)).toBeNull();
		}
	});

	it('refuses a keystone link with nothing in it', () => {
		expect(() => parseIncomingUrl('keystone://sign', HOST)).toThrow(Refused);
		expect(() => parseIncomingUrl('keystone://sign?foo=bar', HOST)).toThrow(Refused);
	});
});
