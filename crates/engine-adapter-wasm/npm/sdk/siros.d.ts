// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type { InstanceStatus, LiveWallet, MatchDocuments, StoredCredential } from './engine_adapter_wasm.js';
import type { InventorySource, ProofSupport } from './inventory.js';
import type { OpenProofs, ProofProvider } from './session.js';

interface Copy {
  credentialId: number;
  format: string;
  data: string;
  kid: string;
  batchId: number;
  instanceId: number;
  credentialIssuerIdentifier: string;
  credentialConfigurationId: string;
}

/** Public display fields and transaction declarations for storage on one newly issued copy. */
export function sirosTransactionMetadata(sources: {
  issuer_display?: unknown;
  configuration?: unknown;
  response?: unknown;
  type_metadata?: unknown;
}): { type: string; value: string }[];

export interface SirosMatching {
  locales?(): readonly string[];
  documents?(): MatchDocuments;
  settings?(): LiveWallet['settings'];
  key?(copy: Copy): InstanceStatus | undefined;
  metadata?(copy: Copy): Partial<Pick<StoredCredential,
    'type_metadata' | 'extends' | 'issuer_display' | 'configuration' | 'response'>> | undefined;
  proofs?: ProofSupport;
}

interface SirosSource extends SirosMatching {
  account: string;
  /** Throw after this unlock ends. Read committed records and public key references only. */
  read(): {
    credentials: readonly (Copy & { metadata?: readonly { type: string; value: unknown }[] })[];
    presentations: readonly { presentationId: number; usedCredentialIds: readonly number[] }[];
    keys?: readonly { kid: string; algorithm?: string; version: string }[];
  };
  /** Optional prover factory. The module is loaded only for an approved proof. */
  prover?: {
    proofSystems: readonly string[];
    load(): Promise<() => Pick<ProofProvider, 'prove' | 'close'>>;
  };
  openProofs?: OpenProofs;
}

/** Adapt SIROS wallet-state records to openWallet. Private keys stay with the host. */
export function sirosInventory(source: SirosSource): { inventory: InventorySource; openProofs?: OpenProofs };
