// The manifest that ships must not reach plain-http local pages; the dev build may.
import { describe, expect, it } from 'vitest';
import { manifestFor } from '../manifest.config';

const matchesOf = (m: ReturnType<typeof manifestFor>) =>
  (m.content_scripts ?? []).map(cs => cs.matches ?? []);

describe('manifestFor', () => {
  it('production: content scripts match https pages only', () => {
    const m = manifestFor('production');
    expect(m.content_scripts).toHaveLength(2);
    for (const matches of matchesOf(m)) expect(matches).toEqual(['https://*/*']);
  });

  it('production: no localhost, loopback or <all_urls> anywhere', () => {
    const text = JSON.stringify(manifestFor('production'));
    expect(text).not.toContain('localhost');
    expect(text).not.toContain('127.0.0.1');
    expect(text).not.toContain('<all_urls>');
  });

  it('development: adds http localhost and 127.0.0.1', () => {
    for (const matches of matchesOf(manifestFor('development'))) {
      expect(matches).toEqual(['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*']);
    }
  });

  it('any other mode is treated as production', () => {
    expect(manifestFor('staging')).toEqual(manifestFor('production'));
  });

  it('both modes load the same two content scripts', () => {
    const scripts = (mode: string) =>
      (manifestFor(mode).content_scripts ?? []).map(cs => ({ js: cs.js, world: cs.world, run_at: cs.run_at }));
    expect(scripts('development')).toEqual(scripts('production'));
    expect(scripts('production').map(s => s.js)).toEqual([['src/inject.ts'], ['src/content.ts']]);
  });

  it('declares no web_accessible_resources', () => {
    expect(manifestFor('production').web_accessible_resources).toBeUndefined();
    expect(manifestFor('development').web_accessible_resources).toBeUndefined();
  });
});
