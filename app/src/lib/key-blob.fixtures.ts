// A key blob as this app wrote it before v3, kept so its reader stays tested.
// The seed and the password are dummies made for these tests. They protect nothing.

export const FIXTURE_SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
export const FIXTURE_PASSWORD = 'dummy-fixture-password';

// The app's own v2, as hex: 0x02 || salt(16) || nonce(12) || ct(48), Argon2id at 32 MiB
// (3 passes, 1 lane), no additional data. Written by encryptSeed in src/lib/crypto.ts as it
// was before key-blob.ts. Not the extension's v2, which has the same marker and 64 MiB.
export const APP_V2_HEX =
	'029c986d3d8a0b89418337ca3004673a7518756969cbf5e3318c1eb94c2d8f8019a8b28117010e04aeed67214be22423d4f541938e1d6abc4779e559b3d6f2f73854dacd78a333c621837a4af5';
