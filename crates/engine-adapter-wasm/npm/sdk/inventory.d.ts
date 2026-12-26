// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type {
  DcqlQuery, InstanceStatus, LiveWallet, MatchDocuments, StoredCredential, WalletMatches,
  WalletNetwork, WalletResult,
} from './engine_adapter_wasm.js';

export interface ProofSupport {
  proofSystems: readonly string[];
  /** A local availability check. Do not fetch a seed or start proving here. */
  available?(id: string): boolean;
}

export interface InventoryEntry {
  record: StoredCredential;
  /** Verified issuer identity saved at issuance, independent of status declarations. */
  issuer?: string;
  key: InstanceStatus;
  /** Change when this copy's usage, identity or key version changes outside the record. */
  revision?: string | number | readonly (string | number)[];
}

export interface InventorySnapshot {
  entries: readonly InventoryEntry[];
  documents?: MatchDocuments;
  settings?: LiveWallet['settings'];
}

export interface InventorySource {
  readonly account: string;
  /** Read the latest state. Throw after lock, logout or account change. */
  read(): InventorySnapshot;
  /** Optional, cheaper account check for effect callbacks. Defaults to read(). */
  check?(): void;
  locales?(): readonly string[];
  proofs?: ProofSupport;
}

export interface InventoryReading {
  readonly result: WalletResult;
  /** Refuse changes to the chosen copies, their availability or the review context. */
  check(ids: Iterable<string>): void;
  /** Call only after approval and authentication. Refresh expired evidence for these copies. */
  refreshStatus(network: WalletNetwork, ids: Iterable<string>, active?: () => void): Promise<void>;
  key(id: string, algorithm: string): string;
}

export interface PickerCard {
  type: string;
  ancestors?: string[];
  systems: string[];
  ordinary: boolean;
  titles: Record<string, string>;
  subtitles: Record<string, string>;
  claimLabels: Record<string, Record<string, string>>;
}

export interface WalletInventory {
  /** Value-free shapes and public wording for the currently usable copies. */
  picker(): Map<string, PickerCard>;
  readonly account: string;
  check(): void;
  read(proofs?: ProofSupport): InventoryReading;
  match(query: string | DcqlQuery, proofs?: ProofSupport): WalletMatches;
  matchDcApi(protocol: string, data: string, verifiedOrigin: string, proofs?: ProofSupport): WalletMatches;
  /** Independent of presentation. A scheduler can skip still-fresh observations.
   * If supplied, active() must throw on cancellation, including after a late network reply. */
  refreshStatus(network: WalletNetwork, active?: () => void, onlyStale?: boolean): Promise<void>;
  close(): void;
}

/** Initialize Wasm first. Own one inventory per unlocked account and close it on lock. */
export function createInventory(source: InventorySource): WalletInventory;
