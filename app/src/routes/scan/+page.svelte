<script lang="ts">
	// No signer is imported here: signApproved() in $lib/requests is the one place that signs,
	// after keystone-core has checked the request again (src/lib/signer-imports.test.ts).
	import { goto } from '$app/navigation';
	import { tick, onMount, onDestroy } from 'svelte';
	import { session } from '$lib/session.svelte';
	import { loadPins, savePins } from '$lib/storage';
	import { parseIncomingUrl } from '$lib/links';
	import { sendAnswer } from '$lib/relay';
	import {
		parseQr,
		prepare,
		Refused,
		returnFor,
		signApproved,
		type Pending,
		type Scan
	} from '$lib/requests';
	import { keyFingerprint } from '../../../../wasm/js/keystone-core';

	let videoEl     = $state<HTMLVideoElement | undefined>(undefined);
	let scanning    = $state(false);
	let error       = $state('');
	let notice      = $state('');
	let pending     = $state<Pending | null>(null);
	let signed      = $state(false);
	let signature   = $state('');
	let relaying    = $state(false);
	let relayError  = $state('');
	let returnUrl   = $state('');
	let fingerprint = $state('');
	let showFullKey = $state(false);
	// A pairing: this phone's own key fingerprint, the person's OK for a changed relay, and the
	// code to show once the claim is delivered.
	let ownFingerprint = $state('');
	let relayOk     = $state(false);
	let pairCode    = $state('');
	let nowSec      = $state(Math.floor(Date.now() / 1000));
	// The `return` parameter of the link that opened this screen, unchecked until shown.
	let rawReturn: string | null = null;

	const clock = setInterval(() => { nowSec = Math.floor(Date.now() / 1000); }, 1000);
	onDestroy(() => clearInterval(clock));

	const purposeText = { link: 'Link your Keystone to', 'check-in': 'Check in at', sign: 'Sign this for' } as const;

	$effect(() => {
		if (session.locked) goto('/unlock');
	});

	function refusal(e: unknown): string {
		return e instanceof Refused ? e.message : 'Keystone could not check that request.';
	}

	async function show(scan: Scan) {
		try {
			const p = await prepare(scan, loadPins());
			pending = p;
			returnUrl = returnFor(p, rawReturn) ?? '';
			fingerprint = '';
			showFullKey = false;
			relayOk = false;
			pairCode = '';
			if (p.kind === 'approve' || p.kind === 'blocked' || p.kind === 'pair') {
				fingerprint = await keyFingerprint(p.serviceKey).catch(() => '');
			}
			if (p.kind === 'pair' && session.pubkey) {
				ownFingerprint = await keyFingerprint(session.pubkey).catch(() => '');
			}
		} catch (e) {
			error = refusal(e);
		}
	}

	// A link or a scanned code: an App Link or keystone:// URL, or the JSON of a QR code.
	function open(text: string) {
		try {
			const t = text.trim();
			if (/^(https|keystone):/i.test(t)) {
				const incoming = parseIncomingUrl(t);
				if (!incoming) throw new Refused('Not a Keystone link');
				rawReturn = incoming.returnTo;
				show(incoming.scan);
			} else {
				rawReturn = null;
				show(parseQr(t));
			}
		} catch (e) {
			error = refusal(e);
		}
	}

	onMount(() => {
		// The layout passes an incoming link here whole; it is parsed only by $lib/links.
		const link = new URLSearchParams(window.location.search).get('link');
		if (link !== null) open(link);
	});

	async function startCamera() {
		error = '';
		try {
			const stream = await navigator.mediaDevices.getUserMedia({
				video: { facingMode: 'environment' },
			});
			scanning = true;
			await tick();
			if (videoEl) {
				videoEl.srcObject = stream;
				await videoEl.play();
				scanLoop();
			}
		} catch (e: unknown) {
			scanning = false;
			error = e instanceof Error ? e.message : 'Camera access failed.';
		}
	}

	function stopCamera() {
		scanning = false;
		const stream = videoEl?.srcObject as MediaStream | null;
		stream?.getTracks().forEach(t => t.stop());
		if (videoEl) videoEl.srcObject = null;
	}

	async function scanLoop() {
		if (!videoEl || !scanning) return;

		// BarcodeDetector API — available in Chrome/Android WebView
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		const detector = new (window as any).BarcodeDetector({ formats: ['qr_code'] });

		const detect = async () => {
			if (!scanning || !videoEl) return;
			try {
				// eslint-disable-next-line @typescript-eslint/no-explicit-any
				const codes = await detector.detect(videoEl) as any[];
				if (codes.length > 0) {
					handleQR(codes[0].rawValue as string);
					return;
				}
			} catch { /* detector not ready yet */ }
			requestAnimationFrame(detect);
		};
		requestAnimationFrame(detect);
	}

	function handleQR(data: string) {
		stopCamera();
		open(data);
	}

	async function approve() {
		if (!pending || !session.seed || pending.kind === 'blocked') return;
		const p = pending;

		let answer;
		try {
			// A changed relay is signed for only when the person ticked that they accept it.
			const acceptRelay = p.kind === 'pair' && p.relayChanged && relayOk ? p.relay : undefined;
			answer = await signApproved(p, session.seed, loadPins(), undefined, undefined, { acceptRelay });
		} catch (e) {
			error = refusal(e);
			return;
		}
		if (answer.pins) savePins(answer.pins);
		signature = answer.signature ?? '';
		signed = true;

		if (answer.target) {
			relaying = true;
			relayError = '';
			try {
				await sendAnswer(answer.target, answer.message);
				// The code means something only once the claim reached the other device's relay.
				if (answer.pair) {
					pairCode = answer.pair.code;
					ownFingerprint = answer.pair.fingerprint;
				}
			} catch (e) {
				relayError = e instanceof Error ? e.message : 'Relay failed';
			} finally {
				relaying = false;
			}
		}
	}

	// The person chose to forget a service's old key after seeing it change. Nothing is signed;
	// the next code from that origin is treated as new.
	function forgetOldKey() {
		if (pending?.kind !== 'blocked') return;
		const pins = loadPins();
		delete pins[pending.origin];
		savePins(pins);
		pending = null;
		notice = 'Old key forgotten. Scan the code again if you trust the new one.';
	}

	function deny() {
		pending = null;
		signed  = false;
	}

	function shownOrigin(p: Pending): string {
		return p.kind === 'legacy-sign' ? p.claimedOrigin : p.origin;
	}

	/**
	 * An origin in three parts, so the end of the host can stand out. The emphasis is on the
	 * last two labels of the host: close to the registrable domain, though not exact for
	 * suffixes like co.uk (there is no public suffix list in the app).
	 */
	function originParts(origin: string): { head: string; site: string; tail: string } {
		try {
			const u = new URL(origin);
			const labels = u.hostname.split('.');
			const site = labels.slice(-2).join('.');
			const sub = labels.length > 2 ? labels.slice(0, -2).join('.') + '.' : '';
			return { head: `${u.protocol}//${sub}`, site, tail: u.port ? `:${u.port}` : '' };
		} catch {
			return { head: '', site: origin, tail: '' };
		}
	}

	function countdown(left: number): string {
		if (left <= 0) return 'Expired';
		const m = Math.floor(left / 60);
		const s = left % 60;
		return `Expires in ${m}:${String(s).padStart(2, '0')}`;
	}

	function date(seconds: number): string {
		return new Date(seconds * 1000).toLocaleDateString();
	}
</script>

<div class="page">
	<div class="header">
		<a href="/home" class="back">← Back</a>
		<h1>Scan to sign</h1>
	</div>

	{#if error}
		<p class="error">{error}</p>
		<button onclick={() => { error = ''; pending = null; signed = false; }}>Try again</button>

	{:else if pending?.kind === 'blocked'}
		<div class="card warning">
			<p class="label">Blocked: key changed</p>
			<p class="origin">{pending.origin}</p>
			<p class="hint left">This code calls itself “{pending.service}”, but it is signed by a different key than this origin used since {date(pending.pinned.since)}. Nothing will be signed. Someone may be pretending to be this service.</p>
			{#if fingerprint}<p class="key">New key {fingerprint}</p>{/if}
			<p class="key">Old: {pending.pinned.serviceKey}</p>
			<p class="key">New: {pending.serviceKey}</p>
		</div>
		<button class="outline" onclick={deny}>Close</button>
		<button class="danger" onclick={forgetOldKey}>Forget old key</button>

	{:else if signed && pending}
		<div class="card">
			<p class="origin">{shownOrigin(pending)}</p>
			{#if relaying}
				<p class="label">Sending…</p>
			{:else if relayError}
				<p class="label" style="color:#ef4444">Relay failed</p>
				<p class="hint">{relayError}</p>
				{#if pending.kind === 'legacy-sign' && !pending.relay}
					<p class="hint" style="margin-top:8px">Copy signature manually:</p>
					<textarea readonly rows="4">{signature}</textarea>
				{/if}
			{:else if pending.kind === 'pair'}
				{@const left = pending.expiresAt - nowSec}
				<p class="label">Pairing code</p>
				<p class="pair-code" aria-label="Pairing code">{pairCode.slice(0, 3)} {pairCode.slice(3)}</p>
				<p class="hint left">Type this code on your other device.</p>
				<p class="key">This phone's key {ownFingerprint}</p>
				<p class="hint left">Your other device shows the key it is adding: it must be this one.</p>
				<p class="expiry" class:expired={left <= 0}>{countdown(left)}</p>
			{:else if pending.relay}
				<p class="label">Signed and sent</p>
			{:else}
				<p class="label">Signed — no relay</p>
				<p class="hint">Copy the signature and paste it on the desktop.</p>
				<textarea readonly rows="4">{signature}</textarea>
			{/if}
		</div>
		{#if !relaying}
			<button onclick={() => {
				if (returnUrl) window.open(returnUrl, '_system');
				else goto('/home');
			}}>Done</button>
		{/if}

	{:else if pending}
		<div class="card">
			{#if pending.kind === 'approve'}
				{@const o = originParts(pending.origin)}
				{@const left = pending.expiresAt - nowSec}
				<p class="label">{purposeText[pending.purpose]}</p>
				<p class="origin">{o.head}<strong class="site-name">{o.site}</strong>{o.tail}</p>
				<p class="site">calls itself “{pending.service}”</p>
				{#if pending.payload !== null}
					<p class="payload">{pending.payload}</p>
				{/if}
				{#if pending.pinnedSince === null}
					<p class="hint left">✓ Signed by this service. First time Keystone sees it: only approve if you are really dealing with {pending.origin}. Its key will be remembered.</p>
				{:else}
					<p class="hint left verified">✓ Signed by this service, with the same key since {date(pending.pinnedSince)}.</p>
				{/if}
				<button class="key-button" onclick={() => showFullKey = !showFullKey}>
					Service key {fingerprint || '…'}
					{#if showFullKey}<span class="key">{pending.serviceKey}</span>{/if}
				</button>
				<p class="expiry" class:expired={left <= 0}>{countdown(left)}</p>
			{:else if pending.kind === 'pair'}
				{@const o = originParts(pending.origin)}
				{@const left = pending.expiresAt - nowSec}
				<p class="label">Pair this phone</p>
				<p class="hint left">Add this phone to your account on</p>
				<p class="origin">{o.head}<strong class="site-name">{o.site}</strong>{o.tail}</p>
				<p class="site">calls itself “{pending.service}”</p>
				{#if pending.pinnedSince === null}
					<p class="hint left">✓ Signed by this service. First time Keystone sees it: only approve if you just asked {pending.origin} to add a device. Its key and relay will be remembered.</p>
				{:else}
					<p class="hint left verified">✓ Signed by this service, with the same key since {date(pending.pinnedSince)}.</p>
				{/if}
				{#if pending.relayChanged}
					<div class="relay-change">
						<p class="hint left">This service now uses a different relay to reach your other device.</p>
						<p class="key">Before: {pending.pinnedRelay}</p>
						<p class="key">Now: {pending.relay}</p>
						<label class="hint left"><input type="checkbox" bind:checked={relayOk} /> I expected this change: use the new relay</label>
					</div>
				{/if}
				<button class="key-button" onclick={() => showFullKey = !showFullKey}>
					Service key {fingerprint || '…'}
					{#if showFullKey}<span class="key">{pending.serviceKey}</span>{/if}
				</button>
				<p class="key">This phone's key {ownFingerprint || '…'}</p>
				<p class="expiry" class:expired={left <= 0}>{countdown(left)}</p>
			{:else}
				<p class="label">Older, unverified kind of code</p>
				<p class="hint left">Sign in at</p>
				<p class="origin">{pending.claimedOrigin}</p>
				<p class="hint left">This older kind of code doesn't prove who made it. Only approve if you just asked to sign in there yourself.</p>
			{/if}
		</div>
		<button onclick={approve} disabled={((pending.kind === 'approve' || pending.kind === 'pair') && pending.expiresAt - nowSec <= 0)
			|| (pending.kind === 'pair' && pending.relayChanged && !relayOk)}>Approve</button>
		<button class="outline" onclick={deny}>Deny</button>

	{:else if scanning}
		<!-- svelte-ignore a11y_media_has_caption -->
		<video bind:this={videoEl} class="viewfinder" playsinline></video>
		<p class="hint">Point at a Keystone QR code</p>
		<button class="outline" onclick={stopCamera}>Cancel</button>

	{:else}
		{#if notice}<p class="hint">{notice}</p>{/if}
		<p class="hint">Scan a QR code from a Keystone-enabled site to sign in.</p>
		<button onclick={startCamera}>Start camera</button>
		<a href="/home" class="btn-outline">Back</a>
	{/if}
</div>

<style>
	.page {
		min-height: 100dvh;
		display: flex; flex-direction: column;
		align-items: center; padding: 32px; gap: 14px;
	}
	.header { width: 100%; max-width: 360px; margin-bottom: 8px; }
	.back { color: #8888aa; text-decoration: none; font-size: 13px; display: block; margin-bottom: 8px; }
	h1 { font-size: 22px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; }

	.viewfinder {
		width: 100%; max-width: 360px; aspect-ratio: 1;
		border-radius: 12px; object-fit: cover;
		border: 2px solid #5c6bc0;
	}

	.card {
		width: 100%; max-width: 360px;
		background: #181835; border: 1px solid #2a2a50; border-radius: 12px;
		padding: 20px; display: flex; flex-direction: column; gap: 8px;
	}
	.label { font-size: 10px; color: #8888aa; letter-spacing: 2px; text-transform: uppercase; }
	.origin { font-size: 16px; font-weight: 600; color: #fff; }
	.site { font-size: 12px; color: #8888aa; word-break: break-all; }
	.payload {
		white-space: pre-wrap; word-break: break-word; font-size: 13px; color: #fff;
		background: #0d0d1f; border: 1px solid #2a2a50; border-radius: 6px; padding: 10px;
		max-height: 160px; overflow-y: auto;
	}
	.card.warning { border-color: #7f1d1d; background: #2a1215; }
	.key { font-family: monospace; font-size: 10px; color: #8888aa; word-break: break-all; }
	.verified { color: #4ade80; }
	.site-name { font-size: 20px; color: #fff; }
	.expiry { font-size: 12px; color: #8888aa; }
	.pair-code { font-family: monospace; font-size: 40px; font-weight: 700; letter-spacing: 6px; color: #fff; text-align: center; }
	.relay-change { border: 1px solid #7f1d1d; border-radius: 6px; padding: 10px; display: flex; flex-direction: column; gap: 6px; }
	.expiry.expired { color: #ef4444; }
	button.key-button {
		background: #0d0d1f; border: 1px solid #2a2a50; color: #8888aa; text-align: left;
		font-family: monospace; font-size: 12px; font-weight: 400; letter-spacing: 0; padding: 10px;
		display: flex; flex-direction: column; gap: 6px;
	}
	button:disabled { opacity: 0.5; cursor: not-allowed; }

	button {
		width: 100%; max-width: 360px;
		background: #5c6bc0; color: #fff; border: none; border-radius: 8px;
		padding: 15px; font-family: inherit; font-size: 14px; font-weight: 700;
		letter-spacing: 1px; cursor: pointer;
	}
	button:hover { background: #6979d0; }
	button.outline { background: transparent; border: 1px solid #2a2a50; color: #8888aa; }
	button.danger { background: transparent; border: 1px solid #7f1d1d; color: #f87171; }
	.btn-outline {
		display: block; text-align: center; width: 100%; max-width: 360px;
		background: transparent; border: 1px solid #2a2a50; color: #8888aa;
		border-radius: 8px; padding: 15px; font-size: 14px; text-decoration: none;
	}

	textarea {
		width: 100%; background: #0d0d1f; border: 1px solid #2a2a50; border-radius: 6px;
		color: #8888aa; font-family: monospace; font-size: 10px; padding: 10px; resize: none;
	}
	.error { color: #ef4444; font-size: 12px; }
	.hint  { color: #8888aa; font-size: 13px; text-align: center; max-width: 300px; }
	.hint.left { text-align: left; max-width: none; }
</style>
