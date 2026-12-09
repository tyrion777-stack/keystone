<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { App } from '@capacitor/app';
	import { parseIncomingUrl } from '$lib/links';
	import { session } from '$lib/session.svelte';

	let { children } = $props();

	// Only links $lib/links recognises (the https App Link on LINK_HOST, or keystone://sign)
	// open the scan screen, which parses the same URL again and shows what it says or why it
	// was refused. Anything else is ignored.
	function handleDeepLink(url: string) {
		let ours: boolean;
		try {
			ours = parseIncomingUrl(url) !== null;
		} catch {
			ours = true; // a Keystone link, but malformed: the scan screen says why
		}
		if (ours) goto(`/scan?link=${encodeURIComponent(url)}`);
	}

	// The session locks itself (session.svelte.ts); this tells it what happens to the app. The
	// screens send a locked session to /unlock.
	const activity = () => session.activity();

	onMount(async () => {
		App.addListener('pause', () => session.paused());
		App.addListener('resume', () => session.resumed());
		for (const type of ['pointerdown', 'keydown'] as const) {
			window.addEventListener(type, activity, { capture: true, passive: true });
		}

		const launch = await App.getLaunchUrl().catch(() => null);
		if (launch?.url) handleDeepLink(launch.url);
		App.addListener('appUrlOpen', (e) => handleDeepLink(e.url));
	});
</script>

<svelte:head>
	<title>Keystone</title>
	<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
</svelte:head>

{@render children()}

<style>
	:global(*, *::before, *::after) { box-sizing: border-box; margin: 0; padding: 0; }
	:global(body) {
		background: #0d0d1f;
		color: #fff;
		font-family: -apple-system, 'Helvetica Neue', Arial, sans-serif;
		-webkit-font-smoothing: antialiased;
		min-height: 100dvh;
	}
</style>
