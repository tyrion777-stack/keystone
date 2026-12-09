<script lang="ts">
	import { goto } from '$app/navigation';
	import { session } from '$lib/session.svelte';
	import { VaultError, enrolBiometric, removeBiometric, status, wipe, type VaultStatus } from '$lib/vault';

	let copied    = $state(false);
	let showFull  = $state(false);
	let confirmDelete = $state(false);
	let vault     = $state<VaultStatus | null>(null);
	let busy      = $state(false);
	let notice    = $state('');
	let error     = $state('');

	const LEVELS = {
		STRONGBOX: 'a dedicated security chip (StrongBox)',
		TEE: "the phone's secure hardware",
		SOFTWARE: 'software only: this phone has no secure hardware for it',
		UNKNOWN: 'a place this phone does not name'
	} as const;

	async function refresh() {
		try { vault = await status(); } catch { vault = null; }
	}

	$effect(() => {
		if (!session.locked) refresh();
	});

	async function biometricOn() {
		const seed = session.seed;
		if (!seed) return;
		error = ''; notice = ''; busy = true;
		try {
			await enrolBiometric(seed);
			notice = 'Biometric unlock is on.';
		} catch (e: unknown) {
			if (!(e instanceof VaultError && e.code === 'CANCELLED')) {
				error = e instanceof VaultError && (e.code === 'NOT_ENROLLED' || e.code === 'NO_HARDWARE')
					? 'No fingerprint or face is set up on this phone.'
					: e instanceof VaultError && (e.code === 'LOCKOUT' || e.code === 'LOCKOUT_PERMANENT')
						? 'Too many attempts. Try again later.'
						: 'Biometric unlock could not be turned on.';
			}
		} finally {
			busy = false;
			await refresh();
		}
	}

	async function biometricOff() {
		error = ''; notice = ''; busy = true;
		try {
			await removeBiometric();
			notice = 'Biometric unlock is off. The password unlocks the app.';
		} catch {
			error = 'Biometric unlock could not be turned off.';
		} finally {
			busy = false;
			await refresh();
		}
	}

	$effect(() => {
		if (session.locked) goto('/unlock', { replaceState: true });
	});

	async function copyPubkey() {
		if (!session.pubkey) return;
		await navigator.clipboard.writeText(session.pubkey);
		copied = true;
		setTimeout(() => copied = false, 1800);
	}

	function lock() {
		session.lock();
		goto('/unlock', { replaceState: true });
	}

	async function deleteIdentity() {
		error = ''; busy = true;
		try {
			await wipe();
			session.lock();
			goto('/setup', { replaceState: true });
		} catch {
			error = 'The key could not be deleted from this phone.';
		} finally {
			busy = false;
		}
	}
</script>

<div class="page">
	<h1>Keystone</h1>
	<p class="label">Your identity</p>

	<!-- svelte-ignore a11y_click_events_have_key_events a11y_no_static_element_interactions -->
	<div class="card" onclick={copyPubkey}>
		<p class="pubkey" class:full={showFull}>
			{session.pubkey ?? '—'}
		</p>
		<div class="card-footer">
			<button class="ghost small" onclick={(e) => { e.stopPropagation(); showFull = !showFull; }}>
				{showFull ? 'Show less' : 'Show full'}
			</button>
			<span class="copy-hint">{copied ? 'Copied ✓' : 'Tap to copy'}</span>
		</div>
	</div>

	<a href="/scan" class="btn">Scan to sign</a>

	<a href="/backup" class="btn outline">Back up key</a>

	{#if vault?.state === 'vault'}
		{#if vault.biometricEnrolled}
			<button class="outline" disabled={busy} onclick={biometricOff}>Turn off biometric unlock</button>
		{:else if vault.biometricAvailable === 'OK'}
			<button class="outline" disabled={busy} onclick={biometricOn}>Turn on biometric unlock</button>
		{:else if vault.biometricAvailable === 'NOT_ENROLLED'}
			<p class="hint">To unlock with a fingerprint or face, add one in the phone's settings first.</p>
		{/if}
	{/if}
	{#if notice}<p class="hint" data-testid="notice">{notice}</p>{/if}
	{#if error}<p class="warning">{error}</p>{/if}

	<button class="outline" onclick={lock}>Lock</button>

	{#if vault?.securityLevel}
		<p class="hint" data-testid="security-level">Key protection: {LEVELS[vault.securityLevel]}.</p>
	{/if}

	{#if !confirmDelete}
		<button class="danger-ghost" onclick={() => confirmDelete = true}>
			Delete identity from device
		</button>
	{:else}
		<p class="warning">Make sure you have a backup. This cannot be undone.</p>
		<div class="row">
			<button class="outline" onclick={() => confirmDelete = false}>Cancel</button>
			<button class="danger" disabled={busy} onclick={deleteIdentity}>Delete</button>
		</div>
	{/if}
</div>

<style>
	.page {
		min-height: 100dvh;
		display: flex; flex-direction: column;
		align-items: center; justify-content: center;
		padding: 32px; gap: 14px;
	}
	h1 { font-size: 28px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; }
	.label { font-size: 11px; color: #8888aa; letter-spacing: 2px; text-transform: uppercase; }

	.card {
		width: 100%; max-width: 360px;
		background: #181835; border: 1px solid #2a2a50; border-radius: 12px;
		padding: 20px; cursor: pointer; margin-bottom: 8px;
	}
	.card:hover { border-color: #5c6bc0; }
	.pubkey {
		font-family: monospace; font-size: 12px; line-height: 1.7;
		color: #fff; word-break: break-all;
		display: -webkit-box; -webkit-box-orient: vertical;
		-webkit-line-clamp: 2; overflow: hidden;
	}
	.pubkey.full { -webkit-line-clamp: unset; overflow: visible; }
	.card-footer {
		display: flex; justify-content: space-between; align-items: center;
		margin-top: 12px;
	}
	.copy-hint { font-size: 10px; color: #8888aa; letter-spacing: 1px; text-transform: uppercase; }

	.btn {
		display: block; width: 100%; max-width: 360px; text-align: center;
		background: #5c6bc0; color: #fff; border: none; border-radius: 8px;
		padding: 15px; font-family: inherit; font-size: 14px; font-weight: 700;
		letter-spacing: 1px; cursor: pointer; text-decoration: none;
	}
	.btn:hover { background: #6979d0; }
	.btn.outline { background: transparent; border: 1px solid #2a2a50; color: #8888aa; }

	button {
		width: 100%; max-width: 360px;
		background: #5c6bc0; color: #fff; border: none; border-radius: 8px;
		padding: 15px; font-family: inherit; font-size: 14px; font-weight: 700;
		letter-spacing: 1px; cursor: pointer;
	}
	button.outline { background: transparent; border: 1px solid #2a2a50; color: #8888aa; }
	button.ghost   { background: none; color: #8888aa; font-weight: 400; padding: 4px 0; }
	button.small   { font-size: 10px; width: auto; padding: 4px 8px; }
	button.danger-ghost { background: none; color: #ef4444; font-weight: 400; font-size: 12px; margin-top: 8px; }
	button.danger  { background: #ef4444; width: auto; flex: 1; }

	.hint { font-size: 12px; color: #8888aa; text-align: center; max-width: 320px; line-height: 1.5; }
	button:disabled { opacity: 0.5; }
	.warning { font-size: 12px; color: #ef4444; text-align: center; max-width: 300px; }
	.row { display: flex; gap: 10px; width: 100%; max-width: 360px; }
	.row button { width: auto; flex: 1; }
</style>
