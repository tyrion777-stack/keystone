import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	// keystone-core's checks are imported from ../wasm (built by `npm run wasm`).
	server: { fs: { allow: ['../wasm'] } },
	plugins: [
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) => filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// SvelteKit 3 removed the built-in $lib alias (it is #lib now); this keeps the
			// existing imports working without touching the source.
			alias: { $lib: 'src/lib' },
			adapter: adapter({ fallback: 'index.html' })
		})
	]
});
