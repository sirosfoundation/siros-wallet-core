// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type { PresentationChannel } from './engine_adapter_wasm.js';
import type { BrowserSession } from './browser.js';

export type RemotePresentation = PresentationChannel & { readonly failed: AbortSignal };

/**
 * Negotiate one session before sending a link. Returns undefined only when the
 * endpoint or required capabilities are unavailable. Never retries a flow.
 */
export function createWmpPresentation(options: BrowserSession): Promise<RemotePresentation | undefined>;
