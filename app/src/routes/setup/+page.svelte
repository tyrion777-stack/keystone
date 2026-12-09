<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { generateSeed, seedFromHex } from '$lib/crypto';
	import { parseBackupFile } from '$lib/backup-file';
	import { MIN_PASSWORD_CODE_POINTS, newPasswordProblem } from '$lib/password-strength';
	import { VaultError, create, enrolBiometric, importBackup, pickBackupFile, status } from '$lib/vault';
	import { session } from '$lib/session.svelte';
	import StrengthMeter from '$lib/StrengthMeter.svelte';

	// 'hex' is the raw private key typed or pasted; 'file' is a backup file made by this app or
	// the extension. 'done' is the screen after a new key is stored: the nudge to back it up.
	// 'biometric' comes after it, on a phone that has a fingerprint or face set up.
	type Mode = 'choose' | 'generate' | 'hex' | 'file' | 'done' | 'biometric';
	let mode      = $state<Mode>('choose');
	let password  = $state('');
	let confirm   = $state('');
	let importHex = $state('');
	let revealHex = $state(false);
	let loading   = $state(false);
	let error     = $state('');

	// A backup file that has been picked and read strictly, and the password it was sealed with.
	let backupText     = $state('');
	let backupPubkey   = $state('');
	let backupPassword = $state('');

	const titles: Record<Mode, string> = {
		choose: 'Keystone', generate: 'New identity', hex: 'Import key', file: 'Import backup', done: 'Identity ready',
		biometric: 'Biometric unlock'
	};

	// Whether this phone can unlock with a biometric, asked once a key is stored.
	let canBiometric = $state(false);
	// Where to go once the biometric question is answered.
	let after = $state('/home');

	// A device that already has a key does not set up another over it.
	onMount(async () => {
		try {
			if ((await status()).state !== 'none' && session.locked) goto('/unlock', { replaceState: true });
		} catch {
			error = 'The key store on this phone could not be read.';
		}
	});

	function validate(): boolean {
		const problem = newPasswordProblem(password);
		if (problem) { error = `${problem}.`; return false; }
		if (password !== confirm) { error = 'Passwords do not match.'; return false; }
		return true;
	}

	function reset(next: Mode) {
		mode = next; error = '';
		password = ''; confirm = ''; importHex = ''; revealHex = false;
		backupText = ''; backupPubkey = ''; backupPassword = '';
	}

	// Stores the key in the vault, sealed with the app password, and unlocks the session with
	// it. The password fields are emptied.
	async function stored(seed: Uint8Array, pubkey: string): Promise<void> {
		session.unlock(seed, pubkey);
		password = ''; confirm = ''; importHex = ''; backupPassword = ''; backupText = '';
		canBiometric = await status().then(s => s.biometricAvailable === 'OK', () => false);
	}

	async function store(seed: Uint8Array): Promise<void> {
		let pubkey: string;
		try {
			pubkey = await create(seed, password);
		} catch (e) {
			seed.fill(0);
			throw e;
		}
		await stored(seed, pubkey);
	}

	// After the backup nudge: offer biometric unlock where the phone has it, then go on.
	function proceed(target: string) {
		after = target;
		if (canBiometric && !session.locked) { error = ''; mode = 'biometric'; }
		else goto(target, { replaceState: true });
	}

	async function turnOnBiometric() {
		const seed = session.seed;
		if (!seed) { goto('/unlock', { replaceState: true }); return; }
		error = ''; loading = true;
		try {
			await enrolBiometric(seed);
			goto(after, { replaceState: true });
		} catch (e: unknown) {
			// Backing out of the system prompt leaves the choice on screen.
			if (!(e instanceof VaultError && e.code === 'CANCELLED')) {
				error = 'Biometric unlock could not be turned on. You can try again from the home screen.';
			}
		} finally {
			loading = false;
		}
	}

	async function run(what: () => Promise<void>, failed: string) {
		if (!validate()) return;
		error = ''; loading = true;
		await tick();
		try {
			await what();
		} catch (e: unknown) {
			error = e instanceof Error ? e.message : failed;
		} finally {
			loading = false;
		}
	}

	const handleGenerate = () => run(async () => {
		await store(generateSeed());
		mode = 'done';
	}, 'Setup failed.');

	const handleHex = () => run(async () => {
		await store(seedFromHex(importHex.trim().toLowerCase()));
		mode = 'done';
	}, 'Import failed.');

	async function chooseFile() {
		error = '';
		try {
			const text = await pickBackupFile();
			if (text === null) return;
			// Read strictly before anything is shown or any password is asked for.
			const parsed = parseBackupFile(text);
			backupText   = text;
			backupPubkey = parsed.pubkey;
		} catch (e: unknown) {
			backupText = ''; backupPubkey = '';
			error = e instanceof Error ? e.message : 'The file could not be read.';
		}
	}

	const handleFile = () => run(async () => {
		const opened = await importBackup(backupText, backupPassword, password);
		await stored(opened.seed, opened.pubkey);
		// The key came from a backup, so there is one already: no nudge.
		proceed('/home');
	}, 'Import failed.');

	// Let the UI render the loading state in case Argon2id has to run on this thread
	function tick() { return new Promise(r => setTimeout(r, 30)); }
</script>

<div class="page">
	<h1>{titles[mode]}</h1>

	{#if mode === 'choose'}
		<p class="sub">Your cryptographic identity</p>
		<button onclick={() => reset('generate')}>Generate new identity</button>
		<button class="outline" onclick={() => reset('file')}>Import from a backup file</button>
		<button class="outline" onclick={() => reset('hex')}>Import a raw private key</button>

	{:else if mode === 'done'}
		<p class="sub">Your key is stored on this phone only.</p>
		<p class="note">
			If this phone is lost or reset, the key is gone unless you have a backup. A backup is a
			file sealed with a password you choose.
		</p>
		<button onclick={() => proceed('/backup')}>Back up now</button>
		<button class="ghost" onclick={() => proceed('/home')}>Skip</button>

	{:else if mode === 'biometric'}
		<p class="sub">Unlock with your fingerprint or face?</p>
		<p class="note">
			The key is then also kept behind this phone's biometric check, in its secure hardware.
			Your password still unlocks the app, and is needed again if the phone's fingerprints or
			face change.
		</p>
		{#if error}<p class="error">{error}</p>{/if}
		{#if loading}
			<p class="hint">Waiting for the phone…</p>
		{:else}
			<button onclick={turnOnBiometric}>Turn on</button>
			<button class="ghost" onclick={() => goto(after, { replaceState: true })}>Not now</button>
		{/if}

	{:else}
		{#if error}<p class="error">{error}</p>{/if}

		{#if mode === 'hex'}
			<div class="field">
				<input
					class="mono"
					type={revealHex ? 'text' : 'password'}
					bind:value={importHex}
					placeholder="Private key (64 hex characters)"
					autocomplete="off"
					autocapitalize="off"
					spellcheck="false"
					data-testid="import-hex"
				/>
				<button type="button" class="ghost small" onclick={() => revealHex = !revealHex}>
					{revealHex ? 'Hide' : 'Reveal'}
				</button>
			</div>
		{/if}

		{#if mode === 'file'}
			{#if !backupPubkey}
				<p class="note">Choose the backup file you saved from Keystone.</p>
				<button onclick={chooseFile}>Choose backup file</button>
			{:else}
				<p class="label">This file says it holds the key</p>
				<p class="pubkey" data-testid="backup-pubkey">{backupPubkey}</p>
				<p class="note">Check that this is your identity. It is confirmed once the file is opened.</p>
				<input
					type="password"
					bind:value={backupPassword}
					placeholder="Backup password"
					autocomplete="off"
					autocapitalize="off"
					spellcheck="false"
					data-testid="backup-password"
				/>
				<p class="label">A password for this phone</p>
			{/if}
		{/if}

		{#if mode !== 'file' || backupPubkey}
			<input
				type="password"
				bind:value={password}
				placeholder={`Password (at least ${MIN_PASSWORD_CODE_POINTS} characters)`}
				autocomplete="new-password"
			/>
			<StrengthMeter {password} />
			<input type="password" bind:value={confirm} placeholder="Confirm password" autocomplete="new-password" />

			{#if loading}
				<p class="hint">Securing key…</p>
			{:else}
				<button onclick={mode === 'generate' ? handleGenerate : mode === 'hex' ? handleHex : handleFile}>
					{mode === 'generate' ? 'Create identity' : 'Import'}
				</button>
			{/if}
		{/if}

		{#if !loading}
			<button class="ghost" onclick={() => reset('choose')}>← Back</button>
		{/if}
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
	.sub { font-size: 13px; color: #8888aa; margin-bottom: 16px; }
	.note { font-size: 12px; color: #8888aa; text-align: center; max-width: 320px; line-height: 1.5; }
	.label { font-size: 11px; color: #8888aa; letter-spacing: 2px; text-transform: uppercase; }
	.pubkey {
		width: 100%; max-width: 360px;
		font-family: monospace; font-size: 12px; line-height: 1.7; word-break: break-all;
		background: #181835; border: 1px solid #2a2a50; border-radius: 8px; padding: 14px;
	}
	input {
		width: 100%; max-width: 360px;
		border: 1px solid #2a2a50; border-radius: 8px;
		padding: 14px; background: #181835; color: #fff;
		font-family: inherit; font-size: 14px;
	}
	input.mono { font-family: monospace; font-size: 12px; }
	input::placeholder { color: #8888aa; }
	.field { width: 100%; max-width: 360px; display: flex; flex-direction: column; align-items: flex-end; gap: 4px; }
	button {
		width: 100%; max-width: 360px;
		background: #5c6bc0; color: #fff; border: none;
		border-radius: 8px; padding: 15px;
		font-family: inherit; font-size: 14px; font-weight: 700;
		letter-spacing: 1px; cursor: pointer;
	}
	button:hover { background: #6979d0; }
	button.outline {
		background: transparent; border: 1px solid #2a2a50; color: #8888aa;
	}
	button.ghost { background: none; color: #8888aa; font-weight: 400; }
	button.small { width: auto; font-size: 11px; padding: 4px 8px; }
	.error { color: #ef4444; font-size: 12px; text-align: center; max-width: 320px; }
	.hint  { color: #8888aa; font-size: 12px; }
</style>
