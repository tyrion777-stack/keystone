<script lang="ts">
	import { passwordStrength } from '$lib/password-strength';

	let { password }: { password: string } = $props();
	const strength = $derived(passwordStrength(password));
</script>

{#if password.length > 0}
	<div class="meter" data-score={strength.score} aria-live="polite">
		<div class="bars">
			{#each [0, 1, 2, 3] as i (i)}
				<span class:on={strength.score > i}></span>
			{/each}
		</div>
		<span class="label">{strength.label}</span>
	</div>
{/if}

<style>
	.meter { width: 100%; max-width: 360px; display: flex; align-items: center; gap: 10px; }
	.bars { flex: 1; display: flex; gap: 4px; }
	.bars span { flex: 1; height: 4px; border-radius: 2px; background: #2a2a50; }
	.meter[data-score='1'] .on { background: #ef4444; }
	.meter[data-score='2'] .on { background: #eab308; }
	.meter[data-score='3'] .on, .meter[data-score='4'] .on { background: #22c55e; }
	.label { font-size: 11px; color: #8888aa; min-width: 72px; text-align: right; }
</style>
