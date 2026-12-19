/** Public IDs of the proof systems compiled into this package. */
export function availablePlugins(): Promise<string[]>;

export interface Options {
  /** Enabled system IDs. Defaults to the stable systems. */
  plugins?: readonly string[];
  /** A complete compressed archive. Rust checks its length and SHA-256. */
  loadCircuit?: (descriptor: { system: string; file: string }) => Uint8Array | Promise<Uint8Array>;
  /** Use a module worker. Defaults to true in a browser window. */
  worker?: boolean;
}

export type Request = {
  /** One authenticated DCQL credential query, unchanged. */
  query: object;
  clientMetadata: object;
  clientId: string;
  nonce: string;
  channel: { responseUri: string } | { origin: string };
  /** Approved zero-based index, required by prove for multiple alternatives. */
  option?: number;
  verifierIdForm?: "x509_san_dns" | "semantic";
  verifierInfo?: object[];
  verifierFacts?: object;
} & ({ responseKey: JsonWebKey; jwkThumbprint?: never } | { jwkThumbprint: string; responseKey?: never });

export interface Credential {
  /** IssuerSigned as unpadded base64url. */
  issuerSigned: string;
  seed: Uint8Array;
  issuerTrustStore?: object[];
}

/** Raw ES256 r || s over the supplied signing input. */
export type Signer = (input: Uint8Array) =>
  Uint8Array | ArrayBuffer | Promise<Uint8Array | ArrayBuffer>;

export interface Trust {
  /** Issuer anchors as DER certificates, from the verifier's own policy. */
  anchors: Uint8Array[];
  /** Positive proof lifetime and allowed future clock skew, in seconds. */
  maxAge: number;
  skew: number;
}

export interface Verified {
  system: string;
  proofBackend: string;
  proofTime: number;
  reqSet?: number;
  /** True when a verified option established an age condition. */
  ageCheck: boolean;
  results: Record<string, Uint8Array | true>;
}

/** Local diagnostic for the wallet only. */
export type Compatibility =
  | { compatible: true; system: string }
  | { compatible: false; reason: string };

export interface Zkp {
  /** Check the requested assertions and credential without signing or loading a circuit. */
  canProve(request: Request, credential: Credential): Promise<Compatibility>;
  /** Returns a complete CBOR ZkpPresentation. */
  prove(request: Request, credential: Credential, signer: Signer): Promise<Uint8Array>;
  /** Rejects on any verification failure. */
  verify(request: Request, presentation: Uint8Array, trust: Trust): Promise<Verified>;
  /** Raw CBOR job from the engine. Keep it local and ephemeral. */
  answer(job: Uint8Array): Promise<Uint8Array>;
  /** Adapter for the published engine's base64url proof callback. */
  proofHost(ask: { job: string }): Promise<{ answer: string }>;
  close(): void;
}

export function createZkp(options?: Options): Zkp;
