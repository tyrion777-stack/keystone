// See https://svelte.dev/docs/kit/types#app.d.ts
// for information about these interfaces
declare global {
	namespace App {
		// interface Error {}
		// interface Locals {}
		// interface PageData {}
		// interface PageState {}
		// interface Platform {}
	}
}

interface ImportMetaEnv {
	/** The host of the https App Link (docs/APP_LINKS.md). Unset: https links are off. */
	readonly VITE_KEYSTONE_LINK_HOST?: string;
}

export {};
