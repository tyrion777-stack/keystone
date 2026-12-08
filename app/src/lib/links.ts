// Links that open the app, read strictly. Two forms reach it:
//
//   https://<LINK_HOST>/sign#request=…&relaySecret=…[&return=…]
//     A verified Android App Link (autoVerify): only this app can claim it. Parameters are in
//     the fragment, which browsers do not send to any server. Signed requests only.
//
//   keystone://sign?request=…&relaySecret=…  or  keystone://sign?challenge=…&origin=…
//     The older scheme, which any app can claim. Kept for release N only, because live sign-in
//     still uses its challenge form; removed in N+1 (1.3c).
//
// LINK_HOST comes only from VITE_KEYSTONE_LINK_HOST at build time (the Android manifest takes
// the same variable through gradle's manifestPlaceholders). When it is unset, https links are
// off: there is no fallback host.
//
// Anything else is not a Keystone link and gives null. A Keystone link that is malformed
// throws Refused.

import { parseLinkParams, Refused, type Scan } from './requests';

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const MAX_URL = 65536;

/** A link host as configured, or null unless it is a plain lowercase DNS name. */
export function linkHostFrom(raw: unknown): string | null {
	if (typeof raw !== 'string' || !HOSTNAME.test(raw)) return null;
	// An IP address is not a link host.
	if (/^[0-9.]+$/.test(raw)) return null;
	return raw;
}

export const LINK_HOST: string | null = linkHostFrom(import.meta.env.VITE_KEYSTONE_LINK_HOST);

export interface Incoming {
	scan: Scan;
	/** The `return` parameter as given: not yet checked (see safeReturn in requests.ts). */
	returnTo: string | null;
}

export function parseIncomingUrl(url: string, linkHost: string | null = LINK_HOST): Incoming | null {
	if (typeof url !== 'string' || url.length === 0 || url.length > MAX_URL) return null;
	let u: URL;
	try {
		u = new URL(url);
	} catch {
		return null;
	}
	if (u.username !== '' || u.password !== '' || u.port !== '') return null;

	let params: URLSearchParams;
	let signedOnly: boolean;
	if (u.protocol === 'https:') {
		if (linkHost === null || u.hostname !== linkHost || u.pathname !== '/sign') return null;
		if (u.search !== '') throw new Refused('Not a Keystone link: its parameters belong after #');
		params = new URLSearchParams(u.hash.slice(1));
		signedOnly = true;
	} else if (u.protocol === 'keystone:') {
		if (u.host !== 'sign' || (u.pathname !== '' && u.pathname !== '/')) return null;
		params = u.searchParams;
		signedOnly = false;
	} else {
		return null;
	}

	const scan = parseLinkParams(params, signedOnly);
	if (scan === null) {
		throw new Refused(signedOnly ? 'This link carries no signed request' : 'Not a Keystone request');
	}
	return { scan, returnTo: params.get('return') };
}
