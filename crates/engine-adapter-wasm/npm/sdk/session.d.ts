// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type {
  AuthenticationParams, AuthenticationResult, FlowStash, IssuanceOutcome, IssueOffer,
  JsonValue, PresentationOutcome, PresentationRequest, ReviewChoice, ReviewOption,
  ReviewScreen, WalletHost, WalletNetwork,
} from './engine_adapter_wasm.js';
import type { InventorySource, ProofSupport, WalletInventory } from './inventory.js';
import type { IssuanceHandlers, IssuanceServices } from './issuance.js';
import type { RemotePresentation } from './wmp.js';

export type ProofProvider = ProofSupport & Required<Pick<WalletHost, 'seed' | 'prove'>> & {
  close(): void;
};
type OptionalProofs = ProofProvider | undefined;
export type OpenProofs = (scope: { account: string; signal: AbortSignal }) =>
  OptionalProofs | Promise<OptionalProofs>;

export interface PresentationSigningRequest {
  readonly credentialId: string;
  readonly kid: string;
  readonly purpose: 'sd_jwt_key_binding' | 'zkp_statement' | 'mdoc_device_authentication';
  readonly algorithm: string;
}
/** Call once inside the key lock, immediately before signing. Clear the bytes afterwards. */
export function consumePresentationSignature(request: PresentationSigningRequest): Uint8Array;

export interface PresentationHandlers {
  signal?: AbortSignal;
  /** Rows from the pending native selection only. Never accept from request parameters. */
  pickerRows?: unknown;
  review(screen: ReviewScreen): Promise<ReviewChoice | null>;
  heldError: NonNullable<WalletHost['act']>;
  /** Return after handing a Digital Credentials response to its original caller. */
  deliver?(response: JsonValue): void | Promise<void>;
}

export interface SessionOptions {
  account: string;
  /** Throw if this unlock, tenant or account has ended. */
  check(): void;
  network(signal: AbortSignal): WalletNetwork;
  inventory?: InventorySource;
  /** Explicit confirmation on the system biometric prompt, limited to short, exact disclosures. */
  confirmPicker?(details: { host: string; summary: string; unregistered: boolean }, signal: AbortSignal): Promise<AuthenticationResult | null>;
  authenticate?(request: AuthenticationParams, signal: AbortSignal): Promise<AuthenticationResult | null>;
  sign?(request: PresentationSigningRequest): Promise<Uint8Array>;
  openProofs?: OpenProofs;
  save?(audience: string, selected: ReviewOption[], check: () => void): Promise<void>;
  /** QR/link policy. Local-first chooses before starting the request. */
  mode?: 'local' | 'remote' | 'local-first' | (() => 'local' | 'remote' | 'local-first');
  localAvailable?(): boolean;
  createRemote?(signal: AbortSignal): Promise<RemotePresentation | undefined>;
  issuance?: IssuanceServices;
  /** Protected account-specific storage for authorization across page reloads. */
  kv?: FlowStash;
}
export interface WalletSession extends Pick<WalletInventory, 'account' | 'picker' | 'match' | 'matchDcApi'> {
  present(request: PresentationRequest, handlers: PresentationHandlers):
    Promise<PresentationOutcome & { historyWarning?: boolean }>;
  issue(offer: IssueOffer, handlers: IssuanceHandlers): Promise<IssuanceOutcome>;
  resume(redirect: string, handlers?: IssuanceHandlers): Promise<IssuanceOutcome>;
  /** Background refresh, independent of requests. Match and review never trigger this. */
  refreshStatus(options?: { onlyStale?: boolean }): Promise<void>;
  /** Abort active work, wait for the engine to return, then release all account state. */
  dispose(): Promise<void>;
}

/** Initialize Wasm first. Open one session per unlock, dispose on lock or account change. */
export function openWallet(options: SessionOptions): WalletSession;

export * from './review.js';
