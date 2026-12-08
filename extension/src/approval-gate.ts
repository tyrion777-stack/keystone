// The approval window's keystroke gate.
//
// A site opens the approval window; the person may be typing into the site when it
// appears. Without a gate, a keystroke meant for the site (Enter, Space) lands on the
// window and approves. So Approve (and Forget) only work once the window has been
// shown, focused and visible for a full second without interruption. Every focus or
// return to visible restarts the second; losing focus or going hidden disarms at once.
//
// Pure: time and timers are passed in, so the rule is tested without a browser.

export interface GateOptions {
  /** How long the window must be shown and focused before Approve works. */
  delayMs?: number;
  /** Milliseconds from any fixed point (performance.now). */
  now: () => number;
  /** Runs fn after ms; returns a function that cancels it. */
  setTimer: (fn: () => void, ms: number) => () => void;
}

export interface Gate {
  /** True only while a full delay has passed since the last start, with no disarm since. */
  readonly armed: boolean;
  /** Disarm and start the delay again (first show, focus, visible again, after an error). */
  start(): void;
  /** Disarm at once (blur, hidden, signing in progress) until the next start. */
  disarm(): void;
  /** Called with the new state whenever armed changes. */
  onChange(listener: (armed: boolean) => void): void;
}

export const APPROVAL_DELAY_MS = 1000;

export function createGate({ delayMs = APPROVAL_DELAY_MS, now, setTimer }: GateOptions): Gate {
  let armed = false;
  let startedAt = 0;
  let generation = 0;
  let cancel: (() => void) | null = null;
  const listeners: ((armed: boolean) => void)[] = [];

  function set(next: boolean) {
    if (next === armed) return;
    armed = next;
    for (const l of listeners) l(armed);
  }

  function stopTimer() {
    generation++;
    if (cancel) cancel();
    cancel = null;
  }

  function tick(gen: number) {
    // A timer from an earlier start, or one that fired early, never arms the gate.
    if (gen !== generation) return;
    const left = delayMs - (now() - startedAt);
    if (left > 0) {
      cancel = setTimer(() => tick(gen), left);
      return;
    }
    cancel = null;
    set(true);
  }

  return {
    get armed() { return armed; },
    start() {
      stopTimer();
      set(false);
      startedAt = now();
      const gen = generation;
      cancel = setTimer(() => tick(gen), delayMs);
    },
    disarm() {
      stopTimer();
      set(false);
    },
    onChange(listener) { listeners.push(listener); },
  };
}
