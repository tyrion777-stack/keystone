import { describe, expect, it } from 'vitest';
import { createGate } from './approval-gate';

// A clock and timer the test moves by hand.
function fakeClock() {
  let t = 0;
  let timers: { at: number; fn: () => void; live: boolean }[] = [];
  return {
    now: () => t,
    setTimer: (fn: () => void, ms: number) => {
      const timer = { at: t + ms, fn, live: true };
      timers.push(timer);
      return () => { timer.live = false; };
    },
    advance(ms: number) {
      t += ms;
      const due = timers.filter(x => x.live && x.at <= t);
      timers = timers.filter(x => !due.includes(x));
      for (const x of due) { x.live = false; x.fn(); }
    },
    pending: () => timers.filter(x => x.live).length,
  };
}

function setup() {
  const clock = fakeClock();
  const changes: boolean[] = [];
  const gate = createGate({ delayMs: 1000, now: clock.now, setTimer: clock.setTimer });
  gate.onChange(armed => changes.push(armed));
  return { clock, gate, changes };
}

describe('approval gate', () => {
  it('is disarmed until started', () => {
    const { clock, gate } = setup();
    expect(gate.armed).toBe(false);
    clock.advance(5000);
    expect(gate.armed).toBe(false);
  });

  it('arms 1 s after it starts, not before', () => {
    const { clock, gate, changes } = setup();
    gate.start();
    clock.advance(999);
    expect(gate.armed).toBe(false);
    clock.advance(1);
    expect(gate.armed).toBe(true);
    expect(changes).toEqual([true]);
  });

  it('a restart (focus, visible again) waits the full second again', () => {
    const { clock, gate } = setup();
    gate.start();
    clock.advance(800);
    gate.start();
    clock.advance(800);
    expect(gate.armed).toBe(false);
    clock.advance(200);
    expect(gate.armed).toBe(true);
    expect(clock.pending()).toBe(0);
  });

  it('restarting an armed gate disarms it at once', () => {
    const { clock, gate } = setup();
    gate.start();
    clock.advance(1000);
    gate.start();
    expect(gate.armed).toBe(false);
    clock.advance(1000);
    expect(gate.armed).toBe(true);
  });

  it('disarm (blur, hidden) takes effect at once and stays until the next start', () => {
    const { clock, gate, changes } = setup();
    gate.start();
    clock.advance(1000);
    gate.disarm();
    expect(gate.armed).toBe(false);
    clock.advance(5000);
    expect(gate.armed).toBe(false);
    expect(changes).toEqual([true, false]);
  });

  it('disarm cancels a countdown in progress', () => {
    const { clock, gate } = setup();
    gate.start();
    clock.advance(500);
    gate.disarm();
    clock.advance(5000);
    expect(gate.armed).toBe(false);
    expect(clock.pending()).toBe(0);
  });

  it('a timer that fires early does not arm: the clock must agree', () => {
    let t = 0;
    let fire: () => void = () => {};
    const gate = createGate({
      delayMs: 1000,
      now: () => t,
      setTimer: fn => { fire = fn; return () => {}; },
    });
    gate.start();
    t = 400;
    fire();
    expect(gate.armed).toBe(false);
  });

  it('a stale timer from an earlier start does not arm the gate', () => {
    let t = 0;
    const fires: (() => void)[] = [];
    const gate = createGate({
      delayMs: 1000,
      now: () => t,
      setTimer: fn => { fires.push(fn); return () => {}; }, // never cancels
    });
    gate.start();
    t = 900;
    gate.start();
    t = 1000;
    fires[0]();
    expect(gate.armed).toBe(false);
    t = 1900;
    fires[1]();
    expect(gate.armed).toBe(true);
  });

  it('defaults to a 1 s delay', () => {
    const clock = fakeClock();
    const gate = createGate({ now: clock.now, setTimer: clock.setTimer });
    gate.start();
    clock.advance(999);
    expect(gate.armed).toBe(false);
    clock.advance(1);
    expect(gate.armed).toBe(true);
  });
});
