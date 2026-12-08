// The rule for a new password, and a rough strength meter for the setup screen. No dependencies.
//
// Length is counted in Unicode code points, so an emoji is one character, not two UTF-16 units.
// The password is never normalised: what the person types is what derives the key.

export const MIN_PASSWORD_CODE_POINTS = 12;

/** Why a password may not protect a new key, or null if it may. */
export function newPasswordProblem(password: unknown): string | null {
  if (typeof password !== 'string' || password.length === 0) return 'Password is required';
  if ([...password].length < MIN_PASSWORD_CODE_POINTS) {
    return `Password must be at least ${MIN_PASSWORD_CODE_POINTS} characters`;
  }
  return null;
}

export interface Strength {
  /** 0 (too short or very weak) to 4 (very strong). */
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  /** Rough guessing work in bits. Only for ordering; not a security claim. */
  bits: number;
}

const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;

// A few of the words people reach for first. A guesser tries these before anything else.
const COMMON = [
  'password', 'passwort', 'qwerty', 'azerty', 'letmein', 'welcome', 'admin', 'iloveyou',
  'monkey', 'dragon', 'football', 'baseball', 'sunshine', 'princess', 'master', 'shadow',
  'secret', 'keystone', 'abc123', '123456', '654321', '111111', '000000',
];

// Bits for one guess of a word from the list above.
const COMMON_WORD_BITS = 6;

function poolSize(chars: string[]): number {
  let lower = false, upper = false, digit = false, symbol = false, other = false;
  for (const c of chars) {
    if (c >= 'a' && c <= 'z') lower = true;
    else if (c >= 'A' && c <= 'Z') upper = true;
    else if (c >= '0' && c <= '9') digit = true;
    else if (c.codePointAt(0)! < 0x80) symbol = true;
    else other = true;
  }
  return (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
}

export function passwordStrength(password: string): Strength {
  const chars = [...password];
  if (chars.length < MIN_PASSWORD_CODE_POINTS) {
    return { score: 0, label: 'Too short', bits: 0 };
  }

  const perChar = Math.log2(Math.max(poolSize(chars), 2));
  const lower = chars.map(c => c.toLowerCase());

  // Mark the characters inside a common word; the word as a whole costs a few bits.
  const inWord = new Array<boolean>(chars.length).fill(false);
  let bits = 0;
  const joined = lower.join('');
  for (const word of COMMON) {
    let from = 0;
    for (;;) {
      const at = joined.indexOf(word, from);
      if (at < 0) break;
      // joined is indexed in UTF-16 units; the words are ASCII, so map through the prefix.
      const start = [...joined.slice(0, at)].length;
      if (!inWord.slice(start, start + word.length).some(Boolean)) {
        inWord.fill(true, start, start + word.length);
        bits += COMMON_WORD_BITS;
      }
      from = at + 1;
    }
  }

  // Every other character is worth a full pick from the pool, unless it repeats the one before,
  // continues a run (abc, 321), or repeats an earlier block (qwertyqwerty): then about one bit.
  for (let i = 0; i < chars.length; i++) {
    if (inWord[i]) continue;
    const prev = i > 0 ? lower[i - 1].codePointAt(0)! : NaN;
    const cur = lower[i].codePointAt(0)!;
    const repeatOrRun = Math.abs(cur - prev) <= 1;
    const echoesEarlier = i >= 3 && lower.slice(0, i).join('').includes(lower.slice(i - 3, i + 1).join(''));
    bits += repeatOrRun || echoesEarlier ? 1 : perChar;
  }

  const score: Strength['score'] = bits < 36 ? 0 : bits < 50 ? 1 : bits < 64 ? 2 : bits < 80 ? 3 : 4;
  return { score, label: LABELS[score], bits };
}
