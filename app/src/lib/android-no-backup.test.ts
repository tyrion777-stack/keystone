// The Android app must never hand its data to a backup or a device transfer, and must never show
// its screen in a screenshot or the recents thumbnail. These settings live in files that no other
// test or build step reads, so this test parses them and fails if any of them is lost.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const MAIN = new URL('../../android/app/src/main/', import.meta.url);
const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, MAIN)), 'utf8');

type Element = { name: string; attrs: Record<string, string> };

// Opening and self-closing tags in document order, comments and the XML declaration skipped.
// Enough for these hand-written files; a tag this cannot read fails the test rather than passing.
function elements(xml: string): Element[] {
	const body = xml.replace(/<!--[\s\S]*?-->/g, '').replace(/<\?[\s\S]*?\?>/g, '');
	const out: Element[] = [];
	for (const m of body.matchAll(/<([A-Za-z][\w.-]*)([^<>]*?)\/?>/g)) {
		const attrs: Record<string, string> = {};
		const rest = m[2].replace(/\s+([\w:.-]+)\s*=\s*"([^"]*)"/g, (_, k: string, v: string) => {
			expect(attrs[k], `duplicate ${k} on <${m[1]}>`).toBeUndefined();
			attrs[k] = v;
			return '';
		});
		expect(rest.trim(), `unparsed text in <${m[1]}>`).toBe('');
		out.push({ name: m[1], attrs });
	}
	return out;
}

// Every domain a data extraction rule can name (developer.android.com, "Back up user data with
// Auto Backup", data extraction rules syntax for Android 12 and higher).
const DOMAINS = [
	'root', 'file', 'database', 'sharedpref', 'external',
	'device_root', 'device_file', 'device_database', 'device_sharedpref'
];

describe('AndroidManifest.xml', () => {
	const manifest = elements(read('AndroidManifest.xml'));
	const app = manifest.filter(e => e.name === 'application');

	it('turns off backup on every Android version', () => {
		expect(app).toHaveLength(1);
		const a = app[0].attrs;
		expect(a['android:allowBackup']).toBe('false');
		expect(a['android:fullBackupContent']).toBe('false');
		expect(a['android:dataExtractionRules']).toBe('@xml/data_extraction_rules');
	});

	it('keeps the App Link alias and its build placeholders', () => {
		const alias = manifest.find(e => e.name === 'activity-alias');
		expect(alias?.attrs['android:name']).toBe('.AppLinkActivity');
		expect(alias?.attrs['android:targetActivity']).toBe('.MainActivity');
		expect(alias?.attrs['android:enabled']).toBe('${keystoneLinksEnabled}');
		const data = manifest.filter(e => e.name === 'data' && e.attrs['android:scheme'] === 'https');
		expect(data).toHaveLength(1);
		expect(data[0].attrs['android:host']).toBe('${keystoneLinkHost}');
		expect(data[0].attrs['android:path']).toBe('/sign');
	});
});

describe('res/xml/data_extraction_rules.xml', () => {
	const rules = elements(read('res/xml/data_extraction_rules.xml'));

	it('includes nothing, anywhere', () => {
		expect(rules.filter(e => e.name === 'include')).toEqual([]);
		expect(rules[0].name).toBe('data-extraction-rules');
		expect(rules.filter(e => e.name === 'data-extraction-rules')).toHaveLength(1);
	});

	for (const section of ['cloud-backup', 'device-transfer']) {
		it(`excludes every domain from ${section}`, () => {
			const start = rules.findIndex(e => e.name === section);
			expect(start, `<${section}> missing`).toBeGreaterThan(0);
			expect(rules.filter(e => e.name === section)).toHaveLength(1);
			const next = rules.findIndex((e, i) => i > start && e.name !== 'exclude');
			const excludes = rules.slice(start + 1, next === -1 ? undefined : next);
			expect(excludes.every(e => e.attrs.path === '.')).toBe(true);
			expect(excludes.map(e => e.attrs.domain).sort()).toEqual([...DOMAINS].sort());
		});
	}
});

describe('MainActivity.java', () => {
	it('sets FLAG_SECURE when the activity is created', () => {
		const src = read('java/com/keystone/app/MainActivity.java').replace(/\/\/.*$/gm, '');
		const onCreate = src.match(/void\s+onCreate\s*\([^)]*\)\s*\{([\s\S]*?)\n\s{4}\}/);
		expect(onCreate, 'onCreate missing').not.toBeNull();
		expect(onCreate![1]).toMatch(/getWindow\(\)\s*\.\s*setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*\)/);
		expect(onCreate![1]).toMatch(/super\.onCreate\(/);
	});
});
