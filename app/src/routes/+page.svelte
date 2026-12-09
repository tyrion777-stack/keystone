<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { status } from '$lib/vault';

	let error = $state('');

	onMount(async () => {
		try {
			const s = await status();
			goto(s.state === 'none' ? '/setup' : '/unlock', { replaceState: true });
		} catch {
			error = 'The key store on this phone could not be read. Close the app and open it again.';
		}
	});
</script>

{#if error}<p class="error">{error}</p>{/if}

<style>
	.error { color: #ef4444; font-size: 13px; text-align: center; padding: 48px 32px; }
</style>
