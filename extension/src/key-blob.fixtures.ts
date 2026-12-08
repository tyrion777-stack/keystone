// Key blobs as earlier builds wrote them, kept so the readers for the old formats stay tested.
// The seed and the password are dummies made for these tests. They protect nothing.

export const FIXTURE_SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
export const FIXTURE_PASSWORD = 'dummy-fixture-password';

// v1: salt(16) || nonce(12) || ct(48), PBKDF2-SHA256 at 300k iterations, no version byte.
export const V1_BLOB =
  '/xzb0x4/MTzpJqQjRS00is88X6haqcI/0jkvORxstq4YxPS4ptwREoK7rcrXlGNlUQ7clfse9Egvx8Db19SwxIKe4VGaEYMSt7I7aw==';

// v2: 0x02 || salt(16) || nonce(12) || ct(48), Argon2id (64 MiB, 3 passes, 1 lane), no
// additional data. Written only by an unmerged branch.
export const V2_BLOB =
  'At8YWd9oINdVMY4OPK/A6CLqkRjZW22fwlfi7Kx0Rz1h6JAsW9QwKTkNugoZ2X0tr09uyiDQcC5JH2ajR+cYWC08ZxEMfMN4s/5gO+Y=';
