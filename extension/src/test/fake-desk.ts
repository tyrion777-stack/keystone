// A stand-in front desk for tests: the service's side of pairing (docs/PAIRING.md), built on
// keystone-core's own PairingSession through WebAssembly, so every check a real service would
// make is made here. One method, `handle`, answers a request; the unit tests call it from a
// stubbed fetch, the browser test puts it behind an http server.
//
// What it answers, which the extension relies on:
//   GET  /api/auth/keystone?pubkey=<key>     200 {challenge}
//   POST /api/auth/keystone/pair/init        {challenge, signed}                200 {pairing_id, claim_token, request}
//   POST /api/auth/keystone/pair/claim       {pairing_id, claim_token, claim}   200 {ok:true}
//   POST /api/auth/keystone/pair/confirm     {pairing_id, claim_token, code, confirm_sig}  200 {ok:true}
//   POST /api/auth/keystone/pair/cancel      {pairing_id, claim_token}          200 {ok:true}
// A refusal is 403 (409 for a second claim) with {error: <the refusal's name>} and no more.
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
  nowSeconds,
  pairClaim,
  pairConfirm,
  pairIssue,
  verifySignIn,
  type DeviceAdded,
  type PairingSession,
  type SignedMessage,
} from '../../../wasm/js/keystone-core';
import { getPublicKeyHex, signMessage } from '../crypto';

export interface DeskOptions {
  origin: string;
  relay: string;
  /** The service's Ed25519 seed: signs the pair requests. */
  serviceSeed: Uint8Array;
  service?: string;
  /** Answer 404 on pair/*: a site that has not got secure pairing yet. */
  noPairing?: boolean;
  now?: () => number;
}

export interface DeskReply {
  status: number;
  body: unknown;
}

export interface DeskCall {
  method: string;
  path: string;
  body: unknown;
  status: number;
}

const API = '/api/auth/keystone';
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export class FakeDesk {
  readonly serviceKey: string;
  /** account -> its keys, wire form. */
  readonly accounts = new Map<string, string[]>();
  /** pairing id -> the stored session. */
  readonly sessions = new Map<string, PairingSession>();
  readonly events: DeviceAdded[] = [];
  readonly calls: DeskCall[] = [];
  private readonly challenges = new Map<string, string>();

  constructor(readonly opts: DeskOptions) {
    this.serviceKey = getPublicKeyHex(opts.serviceSeed);
  }

  private now(): number {
    return this.opts.now ? this.opts.now() : nowSeconds();
  }

  private accountOf(key: string): string | null {
    for (const [account, keys] of this.accounts) if (keys.includes(key)) return account;
    return null;
  }

  /** Every key on every account, in order. */
  keys(): string[] {
    return [...this.accounts.values()].flat();
  }

  async handle(method: string, pathAndQuery: string, bodyText = ''): Promise<DeskReply> {
    const url = new URL(pathAndQuery, this.opts.origin);
    let body: Record<string, unknown> = {};
    if (bodyText !== '') {
      try {
        body = JSON.parse(bodyText) as Record<string, unknown>;
      } catch {
        body = {};
      }
    }
    const reply = await this.route(method, url, body);
    this.calls.push({ method, path: url.pathname, body, status: reply.status });
    return reply;
  }

  private store(pairingId: string, session: PairingSession | null) {
    if (session === null) this.sessions.delete(pairingId);
    else this.sessions.set(pairingId, session);
  }

  private async route(method: string, url: URL, body: Record<string, unknown>): Promise<DeskReply> {
    const refuse = (error: string, status = 403): DeskReply => ({ status, body: { error } });
    if (method === 'GET' && url.pathname === API) {
      const pubkey = url.searchParams.get('pubkey') ?? '';
      const challenge = bytesToHex(random(32));
      this.challenges.set(pubkey, challenge);
      return { status: 200, body: { challenge } };
    }
    if (method !== 'POST' || !url.pathname.startsWith(`${API}/pair/`)) return refuse('not_found', 404);
    if (this.opts.noPairing) return refuse('not_found', 404);
    const now = this.now();

    switch (url.pathname.slice(`${API}/pair/`.length)) {
      case 'init': {
        const signed = body['signed'] as SignedMessage;
        const challenge = body['challenge'];
        if (typeof challenge !== 'string' || this.challenges.get(signed?.author) !== challenge) {
          return refuse('bad_sign_in');
        }
        this.challenges.delete(signed.author);
        let person: string;
        try {
          person = await verifySignIn(signed, this.opts.origin, challenge, now, 'reject');
        } catch {
          return refuse('bad_sign_in');
        }
        const account = this.accountOf(person);
        if (!account) return refuse('unknown_key');
        // One live pairing per account.
        for (const [id, s] of this.sessions) if (s['account'] === account) this.sessions.delete(id);
        const issued = await pairIssue(
          {
            service: this.opts.service ?? 'Front desk',
            origin: this.opts.origin,
            relay: this.opts.relay,
            account,
            initKey: person,
          },
          random(48),
          now,
        );
        this.sessions.set(issued.pairingId, issued.session);
        return {
          status: 200,
          body: {
            pairing_id: issued.pairingId,
            claim_token: issued.claimToken,
            request: signMessage(this.opts.serviceSeed, 'request', issued.request),
          },
        };
      }

      case 'claim': {
        const id = body['pairing_id'] as string;
        const session = this.sessions.get(id);
        if (!session) return refuse('closed');
        const claim = body['claim'] as SignedMessage;
        const res = await pairClaim(
          session, body['claim_token'] as string, claim, this.keys().includes(claim?.author), now,
        );
        this.store(id, res.session);
        if (!res.accepted) return refuse(res.refusal, res.refusal === 'conflict' ? 409 : 403);
        return { status: 200, body: { ok: true } };
      }

      case 'confirm': {
        const id = body['pairing_id'] as string;
        const session = this.sessions.get(id);
        if (!session) return refuse('closed');
        const res = await pairConfirm(
          session, body['claim_token'] as string, body['code'] as string, body['confirm_sig'] as SignedMessage, now,
        );
        this.store(id, res.session);
        if (!res.accepted) return refuse(res.refusal);
        // Delete the pairing and add the key together; the store refuses a key it already has.
        if (this.keys().includes(res.newKey)) return refuse('key_registered');
        this.accounts.get(res.event.account)?.push(res.newKey);
        this.events.push(res.event);
        return { status: 200, body: { ok: true } };
      }

      case 'cancel': {
        const id = body['pairing_id'] as string;
        const session = this.sessions.get(id);
        if (!session) return refuse('closed');
        const token = body['claim_token'];
        const hash =
          typeof token === 'string' && /^[0-9a-f]{64}$/.test(token) ? bytesToHex(blake3(hexToBytes(token))) : '';
        if (hash !== session['token_hash']) return refuse('bad_token');
        this.sessions.delete(id);
        return { status: 200, body: { ok: true } };
      }

      default:
        return refuse('not_found', 404);
    }
  }
}
