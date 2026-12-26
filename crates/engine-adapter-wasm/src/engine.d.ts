/** Any JSON value (RFC 8259). */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [member: string]: JsonValue };
/** A whole number. A value with a fraction is refused. */
export type Integer = number;

/** One instance can serve wallet flows, status resolution and receipt verification. */
export interface WalletNetwork {
  /** Send once, respecting the request's purpose, time, size and redirect limits. */
  fetch(request: EngineHttpRequest): Promise<EngineHttpResponse>;
  /** The wallet's trusted policy service. */
  pdp: TrustPdp;
}

/** Configure HTTP and trust together, or supply both callbacks directly. */
export type WasmEngineConfig = WalletOptions & (
  | { network: WalletNetwork; fetch?: never; pdp?: never }
  | (WalletNetwork & { network?: never })
);

interface WalletOptions {
  /** The wallet's callbacks, or `"mini"` for the built-in conformance host. */
  host: WalletHost | "mini";
  /** The flow stash. Without it the stash is in-memory. */
  kv?: FlowStash;
  /**
   * Each `wmp.flow.progress` and `wmp.flow.complete`, as JSON-RPC text. Without it, the engine
   * drops them. A failed flow rejects its `request` call with the JSON-RPC error.
   */
  onNotification?(message: string): void;
  /**
   * The clock in seconds since the Unix epoch, for a fixed clock in tests. Each request reads it
   * once, at its start. The WMP sessions and the flows read that time. A call that throws or
   * answers no finite number fails the request with `-32603`.
   */
  now?(): number;
  /** The mini host's transaction code. */
  txCode?: string;
  /** The mini host's navigation to the authorization URL. */
  openAuthorization?(url: string): Promise<void>;
  /** The mini host's client key, a private JWK as JSON text. */
  clientKeyJwk?: string;
  /** The mini host's PID signing key, a private JWK as JSON text. */
  pidSigningJwk?: string;
  /** The wording of the presentation core's screens; the mini host gives its wallet with it. */
  wording?: Wording;
  /** The deployment policies. An unknown member or value fails the construction. */
  policy?: EnginePolicy;
}

/**
 * The deployment policies, each a setting of the Go engine. An absent member keeps the Go
 * engine's default.
 */
export interface EnginePolicy {
  /** `http_client.metadata_type`; default `"prefer-signed"`. */
  metadataType?: "prefer-signed" | "require-signed" | "prefer-unsigned" | "require-unsigned" | "any";
  /** `security.require_authorization_response_issuer`; default `false`. */
  requireAuthorizationResponseIssuer?: boolean;
  /** The negation of `features.disable_opportunistic_request_encryption`; default `true`. */
  opportunisticRequestEncryption?: boolean;
  /** Accepted for compatibility. The core validates consent on every presentation. */
  consentCheck?: "" | "off" | "warn" | "enforce";
  /** The backend proxy's registration policy; default `"notify"`. */
  registrationPolicy?: "off" | "notify" | "enforce";
  /** `server.engine_issuance_selection_policy`; default `"issue_all"`. */
  issuanceSelection?: "issue_all" | "user_selects";
}

/** Why the engine fetches. */
export type FetchPurpose =
  | "IssuerMetadata"
  | "AsMetadata"
  | "Offer"
  | "Nonce"
  | "Token"
  | "Credential"
  | "Deferred"
  | "Notification"
  | "RequestObject"
  | "ClientMetadata"
  | "DirectPost"
  | "Jwks"
  | "Logo"
  | "Pdp"
  | "AsJwks"
  | "StatusList";

/** One request the page's `fetch` performs. */
export interface EngineHttpRequest {
  method: string;
  url: string;
  /** The header fields, flat: `[name, value, name, value, ...]`. */
  headers: string[];
  /** The body's bytes. */
  body: number[];
  purpose: FetchPurpose;
  /** The most bytes the answer's body may hold. */
  max_response_bytes: Integer;
  /** `"none"`, or `"max:N"` for at most N hops. */
  redirects: string;
  /** Whether plain `http` is allowed. */
  allow_plaintext: boolean;
  timeout_ms: Integer;
}

/** The answer of the page's `fetch`. */
export interface EngineHttpResponse {
  status: Integer;
  /** The header fields, flat: `[name, value, name, value, ...]`. */
  headers: string[];
  /** The body's bytes. */
  body: number[];
}

/**
 * The wallet's callbacks. Each answers in a Promise. A Promise that rejects with
 * `{ declined: true }` is the End-User's decline; any other rejection fails the ask.
 */
export interface WalletHost {
  sign(ask: SignParams): Promise<SignResult>;
  /** @deprecated OpenID4VP uses the presentation core and review. */
  match?(ask: MatchParams): Promise<MatchResult>;
  /** @deprecated OpenID4VP uses the presentation core and review. */
  consent?(ask: ConsentParams): Promise<ConsentResult>;
  txCode?(ask: FlowAsk): Promise<string>;
  openAuthorization?(ask: AuthorizationAsk): Promise<void>;
  /** @deprecated OpenID4VP uses the presentation core and review. */
  vp?(ask: VpParams): Promise<VpResult>;
  dpopProof?(ask: DpopProofParams): Promise<DpopProofResult>;
  attestation?(ask: AttestationParams): Promise<AttestationResult>;
  /** The proof key's public JWK. Without it, or on a `{declined: true}` rejection, the proofs name no key. Another rejection fails the issuance. */
  signingKey?(ask: SigningKeyParams): Promise<SigningKeyResult>;
  responseEncryptionKey?(ask: ResponseEncryptionKeyParams): Promise<ResponseEncryptionKeyResult>;
  decryptCredentialResponse?(
    ask: DecryptCredentialResponseParams,
  ): Promise<DecryptCredentialResponseResult>;
  /** Mandatory for wallet.issue. Approve a subset of this issuer's offered configurations. */
  credentialSelection?(ask: CredentialSelectionParams): Promise<CredentialSelectionResult>;
  /** The Key Attestation of `count` fresh WSCD keys, for an `attestation` key proof. */
  keyAttestation?(ask: KeyAttestationParams): Promise<KeyAttestationResult>;
  /** The SIROS `psc` commitment of `org.siros.holder_commitments`. */
  holderCommitment?(ask: HolderCommitmentParams): Promise<HolderCommitmentResult>;
  /** The values of the `to_issuer` Credential Auxiliary Data entries. */
  auxiliaryData?(ask: AuxiliaryDataParams): Promise<AuxiliaryDataResult>;
  /** Stage in the unlocked wallet's protected store. Rejection stops completion. */
  receiveIssuance?(receipt: IssuanceReceipt): Promise<void>;
  /**
   * Supply all four callbacks for OpenID4VP. Omit all four for issuance only.
   * Without them, starting oid4vp fails with -31006 (request_wallet unavailable).
   */
  wallet?(ask: WalletParams): Promise<WalletResult>;
  /** Optional operation-scoped status checks. Only wallet() supplies records for actual use. */
  status?: {
    /** Include pending copies for planning only. Return null if no checks are needed. */
    candidates(ask: WalletParams): Promise<WalletResult | null>;
    /** Resolve only status references among these eligible wallet IDs. */
    refresh(credentialIds: readonly string[]): Promise<void>;
  };
  review?(screen: ReviewScreen): Promise<ReviewChoice>;
  authentication?(ask: AuthenticationParams): Promise<AuthenticationResult>;
  act?(ask: ActParams): Promise<ActResult>;
  /**
   * Supply both seed and prove for zkp_req in addition to the four presentation callbacks.
   * Proof requests stop before consent if these callbacks are absent.
   * Return disposable byte arrays. The bridge clears each callback's byte buffers
   * after copying the result. The seed must be exactly 16 bytes.
   */
  seed?(credentialId: string): Promise<Uint8Array>;
  prove?(job: Uint8Array): Promise<Uint8Array>;
  /** Circuit IDs from the prover package. Omission enables the original systems only. */
  proofSystems?: readonly string[];
}

/** The decline a callback rejects with. */
export interface Declined {
  declined: true;
}

/** The trust decisions. */
export interface TrustPdp {
  evaluate(request: EvaluationRequest): Promise<EvaluationResponse>;
  /**
   * The DID document of a DID-identified Verifier, as the trust proxy's `/v1/resolve` answers
   * it. Without it, a DID-identified Verifier's request is refused.
   */
  resolve?(request: ResolveRequest): Promise<Resolution>;
}

/** Encode the backend request and interpret its answer using the shared trust policy. */
export function authzenEvaluation(request: EvaluationRequest): JsonValue;
export function authzenDecision(reply: JsonValue): EvaluationResponse;
export function authzenResolution(request: ResolveRequest): JsonValue;
export function authzenResolved(reply: JsonValue): Resolution;

export interface ResolveRequest {
  uri: string;
  resource_type: string;
}

/** The resolved document, as `/v1/resolve` states it under `context.trust_metadata`. */
export interface Resolution {
  metadata: JsonValue;
}

/**
 * The flow stash and the WMP sessions' records: text by key. The three callbacks go together: the
 * engine refuses a `kv` that gives some of them.
 */
export interface FlowStash {
  get(key: string): Promise<string | null>;
  /** `ttlSecs`: the entry's time to live, when it has one. */
  put(key: string, value: string, ttlSecs?: number): Promise<void>;
  del(key: string): Promise<void>;
}

/** An ask that names its flow alone. */
export interface FlowAsk {
  flow_id: string;
}

/**
 * A URL the host opens in the user's browser. For an issuance flow, `url` is the
 * authorization-code grant's authorization URL. For a presentation flow, it is the
 * `redirect_uri` that the verifier answered. `flow_id` names the flow.
 */
export interface AuthorizationAsk {
  flow_id: string;
  url: string;
}

/**
 * What a sign ask's `to_sign` is. A JWS purpose's bytes are a JWS Signing Input (RFC 7515
 * §5.1): `BASE64URL(header) "." BASE64URL(payload)`, whose header's `alg` is the ask's
 * `algorithm`. A COSE purpose's bytes are a `Sig_structure` (RFC 9052 §4.4).
 * - `key_proof`: the OpenID4VCI key proof (OpenID4VCI 1.0 Appendix F.1), a JWS whose `typ` is
 *   `openid4vci-proof+jwt`, under the key the credential binds to.
 * - `client_assertion`: the RFC 7523 client assertion, a JWS whose `typ` is `JWT`, under the
 *   wallet's client key.
 * - `dpop_proof`: the RFC 9449 DPoP proof, a JWS whose `typ` is `dpop+jwt`.
 * - `sd_jwt_key_binding`: the SD-JWT Key Binding JWT (RFC 9901 §4.3), a JWS whose `typ` is
 *   `kb+jwt`, under the credential's `cnf.jwk`.
 * - `mdoc_device_authentication`: the mdoc device signature (ISO/IEC 18013-5 §9.1.3.6), the
 *   COSE `Sig_structure` `["Signature1", protected, h'', DeviceAuthenticationBytes]`, under the
 *   mdoc's `deviceKey`.
 * - `zkp_statement`: the `zkp_req` statement (nym_auth rulebook, "Binding"), the
 *   `mdoc_device_authentication` structure under ES256 with an empty `DeviceNameSpaces`, under
 *   the mdoc's `deviceKey`. The signature stays inside the zero-knowledge proof.
 */
export type SignPurpose =
  | "key_proof"
  | "client_assertion"
  | "dpop_proof"
  | "sd_jwt_key_binding"
  | "mdoc_device_authentication"
  | "zkp_statement";

/**
 * A sign ask. A key store signs only the purposes it expects, and checks that `to_sign` has the
 * purpose's structure. A host may ignore `purpose`.
 */
export interface SignParams {
  flow_id: string;
  /** What `to_sign` is. */
  purpose: SignPurpose;
  /** The bytes to sign, as `purpose` defines them. */
  to_sign: number[];
  credential_configuration_id?: string;
  key_id?: string | null;
  algorithm: string;
}

export interface SignResult {
  /** The signature's bytes. */
  signature: number[];
}

export interface SigningKeyParams {
  flow_id: string;
  credential_configuration_id?: string;
  key_id?: string | null;
  fresh?: boolean;
  algorithm: string;
}

export interface SigningKeyResult {
  /** The public JWK. */
  jwk?: JsonValue;
}

export interface ResponseEncryptionKeyParams {
  flow_id: string;
  credential_configuration_id: string;
  alg: string;
  enc: string;
  /**
   * `true` when the issuer requires encryption, or when the configuration's
   * `auxiliary_data_supported.to_wallet` lists a Secret Values type (WMP OpenID4x §3.1.5.1).
   * Absent or `false` lets the host answer no key.
   */
  required?: boolean;
}

export interface ResponseEncryptionKeyResult {
  /** The public JWK. */
  public_jwk?: JsonValue;
}

export interface DecryptCredentialResponseParams {
  flow_id: string;
  credential_configuration_id: string;
  deferred: boolean;
  jwe: string;
}

export interface DecryptCredentialResponseResult {
  response?: JsonValue;
}

/** The client_id scheme, inferred from the client_id's prefix. */
export type ClientIdScheme =
  | "X509SanDns"
  | "X509SanUri"
  | "X509Hash"
  | "DecentralizedIdentifier"
  | "VerifierAttestation"
  | "RedirectUri"
  | { Unknown: string };

export type RegistrationFindingCode =
  | "unregistered"
  | "over_request"
  | "not_evaluated"
  | "intended_use_mismatch";

export interface RegistrationFinding {
  code: RegistrationFindingCode;
  over_request?: JsonValue;
  intended_use?: JsonValue;
}

export interface VerifierInfo {
  name: string;
  client_id: string;
  client_id_scheme: ClientIdScheme;
  domain: string;
  logo_uri?: string;
  trusted: boolean;
  framework?: string;
  reason?: string;
  trust_context?: JsonValue;
  registration?: RegistrationFinding;
}

export interface VpSelection {
  credential_query_id?: string;
  credential_id: string;
  disclosed_claims?: string[];
}

export interface MatchParams {
  flow_id: string;
  dcql_query?: JsonValue;
  scope?: string;
  verifier: VerifierInfo;
  transaction_data?: string[];
  client_metadata?: JsonValue;
}

export interface MatchResult {
  selections?: VpSelection[];
}

export interface ConsentParams {
  verifier: VerifierInfo;
  flow_id: string;
  purpose: string;
  requested_claims: string[];
  transaction_data: string[];
}

export interface ConsentResult {
  consented: boolean;
}

export interface VpVerifiedRequest {
  client_id?: string;
  client_id_scheme?: string;
  response_mode?: string;
  response_uri?: string;
  signed?: boolean;
  signature_verification?: string;
  request_jwt?: string;
}

export interface VpResponseEncryption {
  jwk: JsonValue;
  alg?: string;
  enc?: string;
}

export interface VpParams {
  flow_id: string;
  audience: string;
  nonce: string;
  selections: VpSelection[];
  response_uri: string;
  verifier_jwk_thumbprint?: string;
  verifier_session_id?: string;
  transaction_data?: string[];
  dcql_query?: JsonValue;
  origin?: string;
  verified_request?: VpVerifiedRequest;
  response_encryption?: VpResponseEncryption;
}

export interface SignRefusal {
  code: string;
}

export interface VpResult {
  vp_token?: string;
  refusal?: SignRefusal;
}

export interface DpopProofParams {
  /** Negotiated in wallet preference order. Empty when the AS publishes no list. */
  algorithms?: string[];
  flow_id: string;
  key_id?: string | null;
  htm: string;
  htu: string;
  access_token?: string;
  nonce?: string;
}

export interface DpopProofResult {
  proof?: string;
}

export interface AttestationParams {
  /** Negotiated in wallet preference order. Empty when the AS publishes no list. */
  algorithms?: string[];
  flow_id: string;
  audience: string;
  client_id: string;
  challenge?: string;
}

export interface AttestationResult {
  wia?: string;
  pop?: string;
}

export interface EvaluationRequest {
  subject: string;
  /** The key material's bytes. */
  key_material: number[];
  /**
   * The IACA certificates of an mdoc issuer, each the standard base64 of one DER X.509
   * certificate. The issuance's evaluation of the IACAs fills them and leaves `key_material`
   * empty.
   */
  mdoc_iacas?: string[];
  resource_type?: string | null;
  context?: JsonValue;
}

export interface EvaluationResponse {
  trusted: boolean;
  decision?: string | null;
  context?: JsonValue;
}

export interface WalletParams {
  flow_id: string;
}

export interface WalletResult {
  credentials?: RegisteredCredential[];
  wording: Wording;
  paso?: PasoState;
  /** siros-trust's record of the issuers' trust store, as JSON text. */
  issuer_trust_store?: string;
}

/** A credential as the core reads it; `registerCredential` writes it. */
export interface RegisteredCredential {
  id: string;
  format: string;
  /** The format plug-in's view, as JSON text. */
  view: string;
  documents?: RegisteredDocument[];
  bound: boolean;
  authorities?: HeldAuthority[];
  usable: boolean;
}

/**
 * `registerCredential`'s answer for a format the core path reads: the credential under each
 * format it registers under, or the reason the credential is unusable. The page puts each
 * registered form in `wallet`, and leaves an unusable credential out.
 */
export type Registration =
  | { registered: RegisteredCredential[]; refused?: RefusedForm[] }
  | { unusable: string };

/**
 * A form the registration left out, and why. The credential registers under its other forms.
 * `ts12`: siros-ts12 refused an SCA attestation's Type Metadata; the reserving `ts12` document
 * lists no type. `zkp_req`: the engine verifies no ES256 signature under an item-layout
 * credential's device key.
 */
export interface RefusedForm {
  form: "ts12" | "zkp_req";
  reason: string;
}

export interface RegisteredDocument {
  key: string;
  /** base64url without padding. */
  content: string;
}

export interface HeldAuthority {
  type: string;
  values: string[];
}

export interface Wording {
  /** BCP 47 tags, preferred first. */
  locales: string[];
  /** MessageFormat 2 resources, loaded in order. */
  sources: string[];
}

export interface PasoState {
  version: string;
  signals?: SignalMeasurement[];
}

export interface SignalMeasurement {
  type: string;
  collected_at: Integer;
  reading: SignalReading;
}

export type SignalReading = SignalOk | SignalUnavailable | SignalDenied;

export interface SignalOk {
  status: "ok";
  value: JsonValue;
}

export interface SignalUnavailable {
  status: "unavailable";
}

export interface SignalDenied {
  status: "denied";
}

export interface ReviewChoice {
  /** Zero-based plan index. */
  plan: number;
  /** Option indices per slot, in order. Use [] for an omitted optional slot. */
  slots: number[][];
}

export type ReviewText = string | {
  text: string;
  spans: {start: number; end: number; style: "bold" | "italic" | "underline"}[];
};
export type ReviewImage =
  | { kind: "embedded"; data: string; media: string; width: number; height: number }
  | { kind: "pending" }
  | { kind: "wallet"; media: string; alt_text?: string };
export interface ReviewItem {
  id: (string | number)[];
  label: ReviewText;
  value?: ReviewText | ReviewImage;
  value_type?: string;
  raw?: string | number | boolean | null;
  items?: ReviewItem[];
}
export interface ReviewOption {
  credential_id: string;
  format: string;
  type: string;
  card: {
    title: ReviewText;
    subtitle?: ReviewText;
    description?: ReviewText;
    icon: ReviewImage;
    background_color?: string;
    text_color?: string;
    background_image?: ReviewImage;
  };
  items: ReviewItem[];
}
export interface ReviewSlot {
  required: boolean;
  multiple: boolean;
  selected: number[];
  transaction?: {
    type: string;
    ui_labels: Record<string, ReviewText>;
    payment?: { counterparty: ReviewItem; amount: ReviewItem };
    items: ReviewItem[];
  };
  options: ReviewOption[];
}
export interface ReviewScreen {
  verifier: {
    type: string;
    id: string;
    name?: ReviewText;
    client_name?: ReviewText;
    domain?: string;
    icon?: ReviewImage;
    items?: ReviewItem[];
  };
  ui_labels: Record<string, ReviewText>;
  plans: { slots: ReviewSlot[] }[];
}

export type AuthenticationStrength = "presence" | "strong";

export interface AuthenticationParams {
  flow_id: string;
  need: AuthenticationStrength;
}

export interface AuthenticationResult {
  /** Seconds since the Unix epoch. */
  completed_at: Integer;
  factors: AuthenticationFactor[];
}

export type AuthenticationFactor = KnowledgeFactor | PossessionFactor | InherenceFactor;

export type KnowledgeMethod = "pin" | "passphrase" | "pattern" | "unknown";

export interface KnowledgeFactor {
  category: "knowledge";
  method: KnowledgeMethod;
  /** At least 1. */
  length?: Integer;
}

export type KeyHolder =
  | "remote_wscd"
  | "local_external_wscd"
  | "local_internal_wscd"
  | "local_native_wscd"
  | "software";

export interface PossessionFactor {
  category: "possession";
  holder: KeyHolder;
}

export type InherenceModality = "fingerprint" | "face" | "iris" | "unknown";
export type InherenceIsolation = "hardware" | "none" | "unreported";
export type AttackDetectionReport = "present" | "absent" | "unreported";

export interface InherenceFactor {
  category: "inherence";
  modality: InherenceModality;
  external_sensor: boolean;
  isolation: InherenceIsolation;
  /** At least 1. */
  false_accepts_one_in?: Integer;
  attack_detection: AttackDetectionReport;
}

export type Recipient = RecipientDcApi | RecipientVerifier | RecipientUnverified;

export interface RecipientDcApi {
  kind: "dc_api";
}

export interface RecipientVerifier {
  kind: "verifier";
  host: string;
}

export interface RecipientUnverified {
  kind: "unverified";
  host: string;
}

export interface ActParams {
  flow_id: string;
  /** The held error's code. */
  error: string;
  recipient: Recipient;
}

export type Act = "return" | "dismiss";

export interface ActResult {
  act: Act;
}

export interface AvailableCredential {
  id: string;
  /** The configuration's first `display` entry, as the issuer wrote it. */
  display?: JsonValue;
  format?: string;
  vct?: string;
  doc_type?: string;
}

export interface TxCodePrompt {
  description?: string;
  length?: number;
  input_mode: string;
}

export interface CredentialSelectionParams {
  flow_id: string;
  /** Present on local offers after issuer evaluation. */
  credential_issuer?: string;
  tx_code?: TxCodePrompt;
  available: AvailableCredential[];
}

export interface CredentialSelectionResult {
  /** A one-element set, for hosts that answer one configuration. */
  credential_configuration_id?: string;
  credential_configuration_ids?: string[];
}

export interface KeyAttestationParams {
  flow_id: string;
  credential_configuration_id: string;
  credential_issuer: string;
  /** The issuer's `c_nonce`, which the attestation carries. */
  nonce?: string;
  count: Integer;
  algorithm: string;
  /** The issuer's `key_attestations_required`, as it wrote it. */
  key_attestations_required?: JsonValue;
  /** The `to_issuer` auxiliary data entries the attestation carries. */
  auxiliary_data?: JsonValue[];
}

export interface KeyAttestationResult {
  /** A compact JWT of type `key-attestation+jwt`. */
  key_attestation: string;
}

export interface HolderCommitmentParams {
  flow_id: string;
  credential_configuration_id: string;
  holder_commitments: string[];
  credential_type: string;
  credential_issuer: string;
}

export interface HolderCommitmentResult {
  /** base64url of 32 bytes. */
  psc: string;
}

export interface AuxiliaryDataParams {
  flow_id: string;
  credential_configuration_id: string;
  credential_issuer: string;
  credential_type: string;
  /** Every advertised `to_issuer` entry, as the issuer wrote it. The page answers those it knows. */
  entries: JsonValue[];
}

export interface AuxiliaryDataResult {
  values: AuxiliaryDataValue[];
}

export interface AuxiliaryDataValue {
  /** The asked entry, as the ask holds it. */
  entry: JsonValue;
  /**
   * A `commitment` entry's base64url commitment, a `claim_value` entry's value, or, for another
   * type, an object of the members its type adds to the entry.
   */
  value: JsonValue;
}

/** Local storage only. Keep credential bytes and secret openings out of views and logs. */
export interface IssuanceReceipt {
  flow_id: string;
  credential_issuer: string;
  issuer_display?: string;
  batches: IssuedBatch[];
  renewal?: ProtectedRenewal;
}

/** Persist this grant exclusively in the protected store. */
export interface ProtectedRenewal {
  refresh_token: string;
  dpop_key_id?: string;
  /** Engine-held fallback key as a private JWK. */
  dpop_jwk?: string;
}

export interface IssuedBatch {
  credential_configuration_id: string;
  format: string;
  /** Sanitized JSON sources for registration. */
  configuration?: string;
  response?: string;
  credentials: IssuedInstance[];
  /** Match the credential's actual binding key to its thumbprint, independently of order. */
  proof_keys: ProofKey[];
  protected: ProtectedMetadata;
}

export interface IssuedInstance {
  data: string;
  auxiliary_data?: JsonValue;
}

export interface ProofKey {
  thumbprint: string;
  key_id?: string;
}

export interface ProtectedMetadata {
  encrypted: boolean;
  auxiliary_data?: JsonValue;
  secret_seed?: JsonValue;
}

/** A credential as the page stores it, for `registerCredential`. */
export interface StoredCredential {
  id: string;
  /** `dc+sd-jwt`, `vc+sd-jwt` or `mso_mdoc`. */
  format: string;
  /** The compact SD-JWT, or the base64url of an mdoc. */
  data: string;
  key_id?: string;
  /** An SD-JWT VC's effective Type Metadata, JSON text. */
  type_metadata?: string;
  extends?: string[];
  /** The Credential Issuer Metadata's `display`, JSON text. */
  issuer_display?: string;
  /** The configuration's `credential_metadata`, JSON text. */
  configuration?: string;
  /** The Credential Response's `credential_metadata`, JSON text. */
  response?: string;
}

/** One wallet-local instance in the original order of the selected queries. */
export interface PickerSlot {
  /** Zero-based index in dcql_query.credentials. */
  queryIndex: Integer;
  /** Resolved by the trusted wallet against the active account. */
  credentialId: string;
}

/** A QR/link URI or a request supplied by the trusted platform adapter. */
export type PresentationRequest = string | {
  protocol: string;
  /** Exact original data, including any signed request. */
  data: string;
  /** The calling origin determined independently by the platform. */
  verifiedOrigin: string;
  /** Omit to open the wallet chooser. Every selection still requires wallet review. */
  selection?: readonly [PickerSlot, ...PickerSlot[]];
};

/** The transport correlates a child prompt to its authenticated session and parent flow. */
export interface PresentationPrompt {
  sessionId: string;
  flowId: string;
  params: JsonValue;
  trust: JsonValue;
}

/** One WMP presentation. Forward prompts and answers unchanged. Never retry a submission. */
export interface PresentationChannel {
  start(link: string): Promise<PresentationPrompt>;
  matched(): Promise<void>;
  unmatched(): Promise<void>;
  /** Return the optional redirect_uri from the terminal refusal for the wallet to check. */
  decline(): Promise<void | string>;
  select(decision: { consent: true; selections: { query_id: string }[] }): Promise<PresentationPrompt>;
  submit(result: { vp_token: Record<string, string[]> } | { response_jwe: string }): Promise<{
    redirect_uri?: string;
    response_code?: string;
  }>;
  /** Stop outstanding callbacks and release the session. Safe to repeat after a decline. */
  cancel(): Promise<void>;
}

/** How to finish an approved presentation or an error the user released. */
export type PresentationDelivery =
  | { channel: "dc_api"; response: JsonValue }
  | { channel: "redirect"; uri: string; response_code: string | null }
  | { channel: "posted" | "unavailable" }
  | { channel: "invalid_answer"; reason: string };

export type PresentationOutcome =
  | { status: "presented"; credential_ids: string[]; delivery: PresentationDelivery }
  | { status: "refused"; reason: string | null; rule: string | null; delivery: PresentationDelivery }
  | { status: "cancelled"; delivery: PresentationDelivery };

/** A credential offer URI, optionally with authorization and chosen configurations. */
export type IssueOffer = string | {
  uri: string;
  authorization?: { redirectUri: string; clientId?: string };
  configurations?: readonly string[];
};

/** The protected credential instances go only to host.receiveIssuance. */
export type IssuanceOutcome =
  | { status: "authorization_required" | "cancelled" }
  | {
      status: "issued";
      credential_issuer: string;
      credentials: { credential_configuration_id: string; format: string; deferred: boolean }[];
      failures: { credential_configuration_id: string; code: string | null }[];
    };

/** Rejection codes of the local wallet methods. */
export type WalletErrorCode =
  | "wallet_host_required" | "issuance_storage_unavailable" | "clock_unavailable"
  | "missing_account" | "busy" | "random_unavailable" | "storage_unavailable"
  | "invalid_redirect" | "invalid_origin" | "invalid_selection" | "invalid_request"
  | "invalid_offer" | "authorization_failed" | "issuance_failed"
  | "presentation_failed" | "incomplete_operation";

/** One wallet's host-fetched metadata, with the original UTF-8 text preserved. */
export interface MatchDocuments {
  types?: { key: string; text: string }[];
  transactions?: { key: string; text: string }[];
}

/** An unverified issuer declaration. Missing list means status is unknown. */
export interface StatusCheck {
  id: string;
  list?: { uri: string; idx: number; issuer: string };
}

/** Fresh issuer-signed result for one unchanged registration. Times are Unix seconds. */
export interface StatusObservation {
  id: string;
  status: "valid" | "revoked" | "suspended";
  issuedAt: number;
  expiresAt: number | null;
}

export type InstanceStatus =
  | { status: "unbound" | "suspended" | "revoked" | "key_unavailable" }
  | { status: "signature"; key_id: string; algorithm: string }
  | { status: "device_mac"; key_id: string };

export interface LiveWallet {
  /** Missing instances are ineligible. */
  instances: ({ id: string } & InstanceStatus)[];
  settings?: {
    wording?: Wording;
    paso?: PasoState;
    payment_metadata?: { id: string; jwt: string; served_from: string; iss: string; keys?: Record<string, JsonValue> }[];
    issuer_trust_store?: string;
    proofs?: boolean;
    proof_systems?: readonly string[];
    /** Only instances with a protected witness can supply proofs. */
    proof_credentials?: readonly string[];
    exhausted?: { limit: "all" | "disclosures"; ids: string[] };
  };
}

export interface DcqlQuery {
  credentials: { id: string; format: string; [field: string]: JsonValue }[];
  credential_sets?: { options: string[][]; required?: boolean }[];
}

export interface WalletMatches {
  satisfiable: boolean;
  /** All candidates per query, even when another query remains unsatisfied. */
  candidates: { query: string; ids: string[] }[];
  omitted: {
    id: string;
    reason: "registration" | "unsupported" | "outside_validity" | "suspended" |
      "revoked" | "status_unknown" | "key_unavailable" | "signed_metadata" | "proof_unavailable" | "consumed";
  }[];
}

/** Encrypted storage only. The grant is shared by the receipt's batches. */
export interface VerifiedIssuanceBatch {
  credential_configuration_id: string;
  format: string;
  configuration?: string;
  response?: string;
  /** Issuer order, with the actual holder key and protected openings for each copy. */
  credentials: (IssuedInstance & { key_id?: string })[];
}
