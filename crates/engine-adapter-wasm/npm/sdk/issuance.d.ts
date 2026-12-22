// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type {
  AvailableCredential, FlowStash, IssuanceOutcome, IssuanceReceipt, IssueOffer,
  TxCodePrompt, VerifiedIssuanceBatch, Wallet, WalletHost, WalletNetwork,
} from './engine_adapter_wasm.js';

/** Only the account's protected store receives these values, including any renewal grant. */
export type VerifiedIssuanceReceipt = Omit<IssuanceReceipt, 'batches'> & {
  batches: VerifiedIssuanceBatch[];
};

/** Account-scoped capabilities. Call check immediately before each irreversible effect. */
export interface IssuanceServices {
  /** Allocate a distinct P-256 holder key. Keep the private key in the keystore. */
  createKey(check: () => void): Promise<{ keyId: string; publicKey: JsonWebKey }>;
  /** Sign one approved OpenID4VCI proof and return the 64-byte ES256 signature. */
  signProof(keyId: string, data: Uint8Array, check: () => void): Promise<Uint8Array>;
  /** Commit all verified copies, their protected metadata and renewal in one transaction. */
  save(receipt: VerifiedIssuanceReceipt, check: () => void): Promise<void>;
}

/** Interaction for a single offer. No credentials or renewal grants reach these callbacks. */
export interface IssuanceHandlers {
  signal?: AbortSignal;
  /** Choose offered configuration IDs, or return null to decline. */
  select(offer: {
    issuer: string;
    configurations: readonly AvailableCredential[];
  }): Promise<readonly string[] | null>;
  txCode?(prompt: TxCodePrompt): Promise<string>;
  /** Return the full callback URI to resume immediately, or resume separately after navigation. */
  authorize?(url: string): Promise<string | void>;
}

/** @internal One operation, dispatched by the account session. */
export function createIssuance(options: {
  account: string;
  network: WalletNetwork;
  check(): void;
  signal: AbortSignal;
  kv?: FlowStash;
  issuance: IssuanceServices;
  handlers?: IssuanceHandlers;
}): {
  host: Required<Pick<WalletHost, 'credentialSelection' | 'txCode' | 'openAuthorization' |
    'signingKey' | 'sign' | 'receiveIssuance'>>;
  issue(wallet: Wallet, offer: IssueOffer): Promise<IssuanceOutcome>;
  resume(wallet: Wallet, redirect: string): Promise<IssuanceOutcome>;
};
