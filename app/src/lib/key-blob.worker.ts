// The Web Worker that runs Argon2id for key-blob.ts, so the page stays responsive while a key
// is opened or sealed. One request, one reply; key-blob.ts stops the worker after the reply,
// which also lets go of the 64 MiB.

import { handleKdfRequest, type KdfRequest } from './key-blob-kdf';

const scope = self as unknown as {
	onmessage: ((e: MessageEvent<KdfRequest>) => void) | null;
	postMessage(message: unknown): void;
};

scope.onmessage = e => {
	const reply = handleKdfRequest(e.data);
	if (e.data?.password instanceof Uint8Array) e.data.password.fill(0);
	scope.postMessage(reply);
};
