import type { Pins } from './requests';

// What the app keeps in the WebView's localStorage: the service keys it has pinned, and
// nothing else. The key is in the vault (vault.ts), never here; seed-storage.test.ts checks.

const KEY_PINS = 'ks_service_pins';

// Service keys pinned per origin (requests.ts). Unreadable means none: every service is new
// again, which asks more of the person, never less.
export function loadPins(): Pins {
	try {
		const pins = JSON.parse(localStorage.getItem(KEY_PINS) ?? '{}');
		return typeof pins === 'object' && pins !== null ? (pins as Pins) : {};
	} catch {
		return {};
	}
}

export function savePins(pins: Pins): void {
	localStorage.setItem(KEY_PINS, JSON.stringify(pins));
}
