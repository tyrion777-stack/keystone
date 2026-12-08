// The check that stops a production build shipping dev-only origins or static-URL resources.
import { describe, expect, it } from 'vitest';
import { manifestProblems } from './check-manifest.mjs';

const base = {
  manifest_version: 3,
  content_scripts: [{ matches: ['https://*/*'], js: ['assets/content.js'] }],
};

describe('manifestProblems', () => {
  it('a clean production manifest has none', () => {
    expect(manifestProblems(base)).toEqual([]);
  });

  it('flags localhost anywhere', () => {
    const m = { ...base, content_scripts: [{ matches: ['https://*/*', 'http://localhost/*'], js: ['a.js'] }] };
    expect(manifestProblems(m)).toHaveLength(1);
    expect(manifestProblems({ ...base, host_permissions: ['http://localhost:8080/*'] })).toHaveLength(1);
  });

  it('flags 127.0.0.1 anywhere', () => {
    expect(manifestProblems({ ...base, host_permissions: ['http://127.0.0.1/*'] })).toHaveLength(1);
  });

  it('flags web_accessible_resources without use_dynamic_url', () => {
    const war = (extra) => ({ ...base, web_accessible_resources: [{ matches: ['https://*/*'], resources: ['a.js'], ...extra }] });
    expect(manifestProblems(war({}))).toHaveLength(1);
    expect(manifestProblems(war({ use_dynamic_url: false }))).toHaveLength(1);
    expect(manifestProblems(war({ use_dynamic_url: true }))).toEqual([]);
  });
});
