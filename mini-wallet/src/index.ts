// @sirosfoundation/mini-wallet — the whole wallet a page hosts.
// See the README for the design: the engine is the published wasm, the
// storage is pluggable (localStorage now, the passkey-encrypted
// private-data library later — with NO onboarding required first and a
// migration between backends), and every UI decision is the page's.

export { MiniWallet } from "./wallet.js";
export type { MiniWalletOptions } from "./wallet.js";
export {
  LocalStorageWalletStorage,
  MemoryWalletStorage,
  memoryStore,
} from "./storage.js";
export { migrateWalletStorage } from "./migration.js";
export { AlwaysTrustedPlugin, AuthzenTrustPlugin, asPdp, DemoAlwaysTrustedPlugin } from "./trust.js";
export type { TrustPlugin, TrustAsk, TrustAnswer } from "./trust.js";
export { GoWalletBackendTarget, NullCipher } from "./adopt.js";
export type { AdoptAsk, AdoptReport, AdoptTarget, AdoptUi, PrivateDataCipher } from "./adopt.js";
// The modal CONTRACT only (types.ts): the library ships no renderer —
// every UX string, style and layout is the hosting page's (the design
// brief: "the library renders nothing"). The example carries a
// reference implementation (examples/realeyes/adopt-modal.mjs).
export type { AdoptModal } from "./types.js";
export type { MigrationReport } from "./migration.js";
export {
  isOfferUri,
  normalizeOffer,
  unwrapOffer,
  unwrapAuthorizationRequest,
} from "./offer.js";
export type { NormalizedOffer, OfferSource } from "./offer.js";
export { ZkpPresenterPort, fromEngineJson, asRecord, openId4VpHandover, secretSeedOf, sscOf, seedCommitsToRecordSsc, extractClaims } from "./presenter.js";
export type { PresenterOptions, PresenterRefusal, PresenterRefusalCause, VpAskParams, MatchAskParams } from "./presenter.js";
export type {
  MiniWalletEvent,
  MiniWalletFetch,
  MiniWalletPdp,
  MiniWalletPdpOption,
  MiniWalletUi,
  StoredCredential,
  WalletStorage,
} from "./types.js";

// The credential display metadata model — the SDK's card logic, host-agnostic:
// what a card says (labels, issuer, badge) and what colors it may safely use.
export {
  parseCredentialMetadata,
  cardLabels,
  issuerLabel,
  credentialTypeBadge,
  typeTintColor,
  contrastingTextColor,
  contrastRatio,
  luminance,
  parseColor,
  MIN_READABLE_CONTRAST_RATIO,
} from "./metadata.js";
export type {
  CredentialMetadata,
  IssuerInfo,
  LogoInfo,
  SvgTemplateInfo,
  Rgb,
  CardLabels,
} from "./metadata.js";

// The TS11 credential-type registry client — the resolution contract
// (docs/ts11-registry.md) over the wallet's injected seams: which
// document, from where, validated how. The card truth (what it says)
// is the metadata module above.
export {
  Ts11TypeMetadataClient,
  type Ts11CacheStorage,
  type TypeResolutionInput,
  type CredentialMetadataDocument,
  type Ts11Diagnostic,
} from "./ts11.js";
