<script lang="ts">
	import { goto } from '$app/navigation';
	import { getPublicKeyHex } from '$lib/crypto';
	import { lastKdfTiming, openStoredSeed } from '$lib/key-blob';
	import { backupFileName, createBackupFile } from '$lib/backup-file';
	import { MIN_PASSWORD_CODE_POINTS, newPasswordProblem } from '$lib/password-strength';
	import { SeedVault } from '$lib/seed-vault';
	import { loadEncryptedSeed } from '$lib/storage';
	import { session } from '$lib/session.svelte';
	import StrengthMeter from '$lib/StrengthMeter.svelte';

	// Being unlocked is not enough to take the key out of the app: the app password is asked for
	// again ('auth'), then the password that seals the backup ('password'), then where to save.
	type Step = 'auth' | 'password' | 'done';
	let step        = $state<Step>('auth');
	let appPassword = $state('');
	let password    = $state('');
	let confirm     = $state('');
	let loading     = $state(false);
	let error       = $state('');
	let notice      = $state('');
	// The sealed file, kept while the person picks a place, so backing out of the picker does not
	// cost another key derivation.
	let fileText    = $state('');
	let kdfSeconds  = $state('');

	$effect(() => {
		if (session.locked) goto('/unlock', { replaceState: true });
	});

	async function confirmAppPassword() {
		error = ''; loading = true;
		await tick();
		try {
			const stored = loadEncryptedSeed();
			if (!stored || !session.pubkey) { goto('/unlock', { replaceState: true }); return; }
			const seed = await openStoredSeed(stored, appPassword);
			const same = getPublicKeyHex(seed) === session.pubkey;
			seed.fill(0);
			if (!same) throw new Error('The stored key is not the one that is unlocked.');
			appPassword = '';
			step = 'password';
		} catch (e: unknown) {
			error = e instanceof Error ? e.message : 'Could not confirm the password.';
		} finally {
			loading = false;
		}
	}

	async function save() {
		error = ''; notice = '';
		const seed = session.seed;
		const pubkey = session.pubkey;
		if (!seed || !pubkey) { goto('/unlock', { replaceState: true }); return; }
		if (!fileText) {
			const problem = newPasswordProblem(password);
			if (problem) { error = `${problem}.`; return; }
			if (password !== confirm) { error = 'Passwords do not match.'; return; }
		}
		loading = true;
		await tick();
		try {
			if (!fileText) {
				fileText = await createBackupFile(seed, password);
				const t = lastKdfTiming();
				kdfSeconds = t ? (t.ms / 1000).toFixed(1) : '';
				password = ''; confirm = '';
			}
			const { saved } = await SeedVault.saveBackupFile({ name: backupFileName(pubkey), text: fileText });
			if (!saved) { notice = 'Nothing was saved. Choose a place to keep the file.'; return; }
			fileText = '';
			step = 'done';
		} catch (e: unknown) {
			error = e instanceof Error ? e.message : 'The backup could not be saved.';
		} finally {
			loading = false;
		}
	}

	function leave() {
		appPassword = ''; password = ''; confirm = ''; fileText = '';
		goto('/home', { replaceState: true });
	}

	function tick() { return new Promise(r => setTimeout(r, 30)); }
</script>

<div class="page">
	<h1>Back up key</h1>
	{#if error}<p class="error">{error}</p>{/if}

	{#if step === 'auth'}
		<p class="note">Enter the password you unlock this app with.</p>
		<input
			type="password"
			bind:value={appPassword}
			placeholder="App password"
			autocomplete="current-password"
			data-testid="app-password"
			onkeydown={e => e.key === 'Enter' && !loading && confirmAppPassword()}
		/>
		{#if loading}
			<p class="hint">Checking…</p>
		{:else}
			<button onclick={confirmAppPassword}>Continue</button>
			<button class="ghost" onclick={leave}>Cancel</button>
		{/if}

	{:else if step === 'password'}
		{#if !fileText}
			<p class="note">
				Choose a password for the backup file. Anyone with the file and this password has your
				key, and without the password the file is useless: it cannot be reset.
			</p>
			<input
				type="password"
				bind:value={password}
				placeholder={`Backup password (at least ${MIN_PASSWORD_CODE_POINTS} characters)`}
				autocomplete="new-password"
				data-testid="backup-password"
			/>
			<StrengthMeter {password} />
			<input
				type="password"
				bind:value={confirm}
				placeholder="Confirm backup password"
				autocomplete="new-password"
				data-testid="backup-confirm"
			/>
		{:else}
			<p class="note">The backup is sealed. Choose where to keep the file.</p>
		{/if}
		{#if notice}<p class="hint">{notice}</p>{/if}
		{#if loading}
			<p class="hint">Sealing the backup…</p>
		{:else}
			<button onclick={save}>{fileText ? 'Choose where to save' : 'Save backup file'}</button>
			<button class="ghost" onclick={leave}>Cancel</button>
		{/if}

	{:else}
		<p class="sub">Backup saved</p>
		<p class="note">
			Keep the file somewhere other than this phone, and remember its password. To restore,
			choose “Import from a backup file” when setting up Keystone.
		</p>
		{#if kdfSeconds}<p class="hint" data-testid="kdf-timing">Sealing took {kdfSeconds} s on this device.</p>{/if}
		<button onclick={leave}>Done</button>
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
	.sub { font-size: 13px; color: #8888aa; }
	.note { font-size: 12px; color: #8888aa; text-align: center; max-width: 320px; line-height: 1.5; }
	input {
		width: 100%; max-width: 360px;
		border: 1px solid #2a2a50; border-radius: 8px;
		padding: 14px; background: #181835; color: #fff;
		font-family: inherit; font-size: 14px;
	}
	input::placeholder { color: #8888aa; }
	button {
		width: 100%; max-width: 360px;
		background: #5c6bc0; color: #fff; border: none;
		border-radius: 8px; padding: 15px;
		font-family: inherit; font-size: 14px; font-weight: 700;
		letter-spacing: 1px; cursor: pointer;
	}
	button:hover { background: #6979d0; }
	button.ghost { background: none; color: #8888aa; font-weight: 400; }
	.error { color: #ef4444; font-size: 12px; text-align: center; max-width: 320px; }
	.hint  { color: #8888aa; font-size: 12px; text-align: center; max-width: 320px; }
</style>
