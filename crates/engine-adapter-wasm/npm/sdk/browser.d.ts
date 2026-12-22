// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type { WalletNetwork } from './engine_adapter_wasm.js';

export interface BrowserSession {
  /** Service root, including any deployment prefix. */
  url: string;
  tenant: string;
  signal: AbortSignal;
  /** Called before each authenticated request. The principal must remain stable. */
  authorize(): Promise<{ authorization: string; principal: string }>;
  onUnauthorized?(): void;
  /** Throw if the original account, unlock or transport policy is no longer valid. */
  check?(): void;
}

export interface ObliviousTransport {
  url: string;
  /** Encrypt the inner request, submit once and decode the relay's bHTTP reply. */
  encrypt(
    request: { url: string; method: 'GET' | 'POST'; headers: Record<string, string> },
    transport: { rawBody: Uint8Array; submit(ciphertext: ArrayBuffer): Promise<ArrayBuffer> },
  ): Promise<{ status: number; headers: HeadersInit; body: Uint8Array } | undefined>;
}

export interface BrowserNetworkOptions extends BrowserSession {
  /** Permit sending requests directly to issuers and verifiers. Off by default. */
  direct?: boolean;
  /** Permit the SIROS backend's /proxy. Off by default. */
  proxy?: boolean;
  /** For development only. Engine requests must separately allow plaintext. */
  allowHttp?: boolean;
  /** Return undefined only if oblivious transport is optional. Throw when required but unavailable. */
  oblivious?(): ObliviousTransport | undefined;
  /** Optional account-scoped key for transient CORS hints across operations. */
  session?: object;
  owner?: string | null;
}

/** Use with the initialized Wasm module. One instance per operation. */
export function createBrowserNetwork(options: BrowserNetworkOptions): WalletNetwork;
export function forgetCors(session: object): void;
/** Stop waiting on an asynchronous UI or host callback when cancelled. The host still owns cleanup. */
export function abortable<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T>;
export function browserFetch(url: URL | string, init: RequestInit): Promise<Response>;
export function boundedReply(
  response: Response,
  maxBytes: number,
): Promise<{ status: number; headers: Headers; body: Uint8Array }>;
