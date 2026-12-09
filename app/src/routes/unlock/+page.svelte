<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { MIN_PASSWORD_CODE_POINTS, newPasswordProblem } from '$lib/password-strength';
	import { session } from '$lib/session.svelte';
	import StrengthMeter from '$lib/StrengthMeter.svelte';
	import {
		NewPasswordNeeded, VaultError, enrolBiometric, status, unlockWithBiometric, unlockWithPassword, wipe,
		type VaultStatus
	} from '$lib/vault';

	let vault       = $state<VaultStatus | null>(null);
	let password    = $state('');
	let newPassword = $state('');
	let confirm     = $state('');
	let loading     = $state(false);
	let error       = $state('');
	let notice      = $state('');
	// The password field is shown: there is no biometric slot, or the person asked for it.
	let usePassword = $state(false);
	// An earlier build's password is too short for the vault: a new one is asked for.
	let needNew     = $state(false);
	// The phone's biometrics changed and the slot was removed: offer to turn it on again.
	let reEnrol     = $state(false);
	let offerEnrol  = $state(false);
	let confirmWipe = $state(false);

	const biometric = $derived(vault?.state === 'vault' && vault.biometricEnrolled);

	async function refresh(): Promise<VaultStatus | null> {
		try {
			vault = await status();
		} catch {
			vault = null;
			error = 'The key store on this phone could not be read. Close the app and open it again.';
		}
		return vault;
	}

	onMount(async () => {
		if (!session.locked) { goto('/home', { replaceState: true }); return; }
		const s = await refresh();
		if (!s) return;
		if (s.state === 'none') { goto('/setup', { replaceState: true }); return; }
		// Biometric first, where it is set up.
		if (s.state === 'vault' && s.biometricEnrolled) await byBiometric();
		else usePassword = true;
	});

	function done() {
		password = ''; newPassword = ''; confirm = '';
		goto('/home', { replaceState: true });
	}

	async function byBiometric() {
		error = ''; notice = ''; loading = true;
		try {
			const opened = await unlockWithBiometric();
			session.unlock(opened.seed, opened.pubkey);
			done();
		} catch (e: unknown) {
			const code = e instanceof VaultError ? e.code : null;
			if (code === 'CANCELLED') {
				// Backed out, or chose the password. Nothing changed.
			} else if (code === 'INVALIDATED') {
				notice = 'The fingerprints or face on this phone changed, so biometric unlock was turned off. '
					+ 'Unlock with your password; you can turn it on again afterwards.';
				reEnrol = true;
			} else if (code === 'LOCKOUT') {
				notice = 'Too many attempts. Wait a moment and try again, or use your password.';
			} else if (code === 'LOCKOUT_PERMANENT') {
				notice = "Biometrics are locked until you unlock the phone with its PIN, pattern or password. "
					+ 'Use your app password here.';
			} else if (code === 'NOT_ENROLLED' || code === 'NO_HARDWARE') {
				notice = 'Biometric unlock is not available on this phone right now. Use your password.';
			} else {
				error = 'Biometric unlock failed. Use your password.';
			}
			usePassword = true;
			await refresh();
		} finally {
			loading = false;
		}
	}

	async function byPassword() {
		error = '';
		if (needNew) {
			const problem = newPasswordProblem(newPassword);
			if (problem) { error = `${problem}.`; return; }
			if (newPassword !== confirm) { error = 'Passwords do not match.'; return; }
		}
		loading = true;
		await tick();
		try {
			const opened = await unlockWithPassword(password, needNew ? newPassword : undefined);
			session.unlock(opened.seed, opened.pubkey);
			password = ''; newPassword = ''; confirm = '';
			const s = await refresh();
			if (reEnrol && s?.state === 'vault' && s.biometricAvailable === 'OK' && !s.biometricEnrolled) {
				notice = ''; offerEnrol = true;
			} else {
				done();
			}
		} catch (e: unknown) {
			if (e instanceof NewPasswordNeeded) {
				needNew = true;
				notice = `This version needs a password of at least ${MIN_PASSWORD_CODE_POINTS} characters. `
					+ 'Your password was right; choose a new one to go on.';
			} else if (e instanceof VaultError && e.code === 'CORRUPT') {
				error = 'The key stored on this phone is damaged and cannot be opened.';
				await refresh();
			} else {
				error = e instanceof Error ? e.message : 'Unlock failed.';
			}
		} finally {
			loading = false;
		}
	}

	async function turnOnAgain() {
		const seed = session.seed;
		if (!seed) return;
		error = ''; loading = true;
		try {
			await enrolBiometric(seed);
			done();
		} catch (e: unknown) {
			if (!(e instanceof VaultError && e.code === 'CANCELLED')) {
				error = 'Biometric unlock could not be turned on. You can try again from the home screen.';
			}
		} finally {
			loading = false;
		}
	}

	async function deleteDamaged() {
		error = ''; loading = true;
		try {
			await wipe();
			goto('/setup', { replaceState: true });
		} catch {
			error = 'The key could not be deleted from this phone.';
		} finally {
			loading = false;
		}
	}

	// Let the UI render the loading state in case Argon2id has to run on this thread
	function tick() { return new Promise(r => setTimeout(r, 30)); }
</script>

<div class="page">
	<h1>Keystone</h1>

	{#if offerEnrol}
		<p class="sub">Unlocked</p>
		<p class="hint">Turn biometric unlock on again, with the fingerprints or face now on this phone?</p>
		{#if error}<p class="error">{error}</p>{/if}
		{#if loading}
			<p class="hint">Waiting for the phone…</p>
		{:else}
			<button onclick={turnOnAgain}>Turn on</button>
			<button class="ghost" onclick={done}>Not now</button>
		{/if}

	{:else if vault?.state === 'corrupt'}
		<p class="sub">The key on this phone cannot be opened</p>
		<p class="error" data-testid="corrupt">
			The stored key is damaged, or the phone's key store was reset. It cannot be recovered
			from this phone. If you have a backup file, delete the damaged key and import the backup.
		</p>
		{#if error}<p class="error">{error}</p>{/if}
		{#if !confirmWipe}
			<button class="ghost" onclick={() => confirmWipe = true}>Delete the damaged key</button>
		{:else if loading}
			<p class="hint">Deleting…</p>
		{:else}
			<p class="hint">This cannot be undone.</p>
			<button onclick={deleteDamaged}>Delete</button>
			<button class="ghost" onclick={() => confirmWipe = false}>Cancel</button>
		{/if}

	{:else}
		<p class="sub">Unlock your identity</p>

		{#if notice}<p class="hint" data-testid="notice">{notice}</p>{/if}
		{#if error}<p class="error">{error}</p>{/if}

		{#if usePassword}
			<input
				type="password"
				bind:value={password}
				placeholder="Password"
				autocomplete="current-password"
				readonly={needNew}
				onkeydown={e => e.key === 'Enter' && !loading && !needNew && byPassword()}
			/>
			{#if needNew}
				<input
					type="password"
					bind:value={newPassword}
					placeholder={`New password (at least ${MIN_PASSWORD_CODE_POINTS} characters)`}
					autocomplete="new-password"
					data-testid="new-password"
				/>
				<StrengthMeter password={newPassword} />
				<input
					type="password"
					bind:value={confirm}
					placeholder="Confirm new password"
					autocomplete="new-password"
					data-testid="new-confirm"
				/>
			{/if}
		{/if}

		{#if loading}
			<p class="hint">Unlocking…</p>
		{:else if vault}
			{#if usePassword}
				<button onclick={byPassword}>{needNew ? 'Set password and unlock' : 'Unlock'}</button>
			{/if}
			{#if biometric}
				<button class={usePassword ? 'outline' : ''} onclick={byBiometric}>Unlock with biometrics</button>
				{#if !usePassword}
					<button class="ghost" onclick={() => usePassword = true}>Use password</button>
				{/if}
			{/if}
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
	button.outline { background: transparent; border: 1px solid #2a2a50; color: #8888aa; }
	button.ghost { background: none; color: #8888aa; font-weight: 400; }
	.error { color: #ef4444; font-size: 12px; text-align: center; max-width: 320px; line-height: 1.5; }
	.hint  { color: #8888aa; font-size: 12px; text-align: center; max-width: 320px; line-height: 1.5; }
</style>
