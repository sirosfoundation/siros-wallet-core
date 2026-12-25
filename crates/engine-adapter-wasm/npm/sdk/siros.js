// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import { proofSeed } from './engine_adapter_wasm.js';

// SIROS wallet state v4. Keep each display source separate for the registrar's
// locale precedence. Never copy arbitrary wallet metadata into a registration.
const display = new Set(['display', 'claims', 'category', 'transaction_data_types']);
const protectedNames = new Set(['org.siros.secret_seed', 'org.siros.holder_commitments',
  'org.siros.psc', 'holder_commitments', 'secret_members', 'auxiliary_data', 'secret_seed', 'refresh_token', 'dpop_jwk']);

function publicJson(value) {
  return JSON.stringify(value, (name, field) => {
    if (protectedNames.has(name) || (name === 'type' && protectedNames.has(field))) {
      throw new Error('Protected metadata');
    }
    return field;
  });
}

// Persist display names only, never rendered cards, auxiliary data or claim
// values. OpenID4VCI §12.2.4 uses name, SD-JWT VC type metadata uses label.
function names(display, field = 'name') {
  if (!Array.isArray(display)) return;
  const entries = display.flatMap(row => {
    const locale = row?.locale ?? row?.lang;
    const name = row?.[field] ?? row?.name ?? row?.label;
    return typeof name === 'string' && name.trim() && (locale == null || typeof locale === 'string')
      ? [{ locale: locale || undefined, [field]: name }] : [];
  });
  return entries.length ? entries : undefined;
}

// Keep issuer declarations separate. An explicit empty response overrides defaults.
export function sirosTransactionMetadata({ configuration, response, type_metadata, issuer_display }) {
  const entries = [];
  const issuer = names(issuer_display);
  if (issuer) entries.push({ type: 'org.siros.issuance.issuer_display', value: publicJson(issuer) });
  for (const [source, fields] of Object.entries({ configuration, response, type_metadata })) {
    const { category, transaction_data_types } = fields ?? {};
    const claims = Array.isArray(fields?.claims) && fields.claims.flatMap(claim => {
      const display = names(claim?.display, source === 'type_metadata' ? 'label' : 'name');
      const path = claim?.path;
      return display && Array.isArray(path) && path.length && path.every(s =>
        s === null || typeof s === 'string' || (Number.isSafeInteger(s) && s >= 0)) ? [{ path, display }] : [];
    });
    const value = publicJson({
      category: typeof category === 'string' ? category : undefined, transaction_data_types,
      display: names(fields?.display), claims: claims?.length ? claims : undefined,
    });
    if (value !== '{}') entries.push({ type: 'org.siros.issuance.' + source, value });
  }
  return entries;
}

function displaySources(metadata) {
  const sources = {};
  const legacy = {};
  const seen = new Set();
  for (const entry of Array.isArray(metadata) ? metadata : []) {
    const type = entry?.type;
    if (typeof type !== 'string') continue;
    const source = /^org\.siros\.issuance\.(issuer_display|configuration|response|type_metadata)$/.exec(type)?.[1];
    if (!source && !display.has(type)) continue;
    if (seen.has(type)) throw new Error('Ambiguous credential metadata');
    seen.add(type);
    try {
      if (!source) {
        legacy[type] = JSON.parse(publicJson(entry.value));
      } else {
        const input = JSON.parse(entry.value);
        if (source === 'issuer_display') {
          if (Array.isArray(input)) sources[source] = publicJson(input);
        } else if (input && typeof input === 'object' && !Array.isArray(input)) {
          sources[source] = publicJson(Object.fromEntries(Object.entries(input).filter(([k]) => display.has(k))));
        }
      }
    } catch { /* Omit malformed or protected display data without reporting its contents. */ }
  }
  if (Object.keys(legacy).length) sources.response ??= publicJson(legacy);
  return sources;
}

function readEntries(source, settings) {
  const { credentials, presentations, keys = [] } = source.read();
  const byKey = new Map();
  for (const key of keys) byKey.set(key.kid, byKey.has(key.kid) ? undefined : key);
  const uses = new Map();
  for (const { presentationId, usedCredentialIds } of presentations) {
    for (const id of new Set(usedCredentialIds)) {
      if (!uses.has(id)) uses.set(id, []);
      uses.get(id).push(presentationId);
    }
  }
  return credentials.flatMap(entry => {
    const { credentialId, format, data, kid, batchId, instanceId, credentialIssuerIdentifier, credentialConfigurationId } = entry;
    if (!Number.isSafeInteger(credentialId) || credentialId < 0) throw new Error('Invalid SIROS credential ID');
    const copy = { credentialId, format, data, kid, batchId, instanceId, credentialIssuerIdentifier, credentialConfigurationId };
    const meta = source.metadata?.(copy);
    const fields = displaySources(entry.metadata);
    // PaSO Proof Metadata §§6–7. Only the wallet's enrolled issuer material
    // belongs here, never keys supplied by a presentation request or display data.
    // Rust verifies the original JWT against this copy on every read.
    if (settings.paso && Array.isArray(entry.metadata)) {
      const held = entry.metadata.filter(item => item?.type === 'paso.jwt');
      if (held.length > 1) return [];
      if (held.length) {
        try {
          const { jwt, served_from, keys } = JSON.parse(held[0].value);
          if (typeof jwt !== 'string' || typeof served_from !== 'string') return [];
          settings.payment_metadata.push({ id: String(credentialId), iss: credentialIssuerIdentifier, jwt, served_from, keys });
        } catch { return []; } // A corrupt record excludes only this copy.
      }
    }
    const local = byKey.get(kid);
    const key = source.key ? source.key(copy) : !kid ? { status: 'unbound' } :
      local?.algorithm && { status: 'signature', key_id: kid, algorithm: local.algorithm };
    return {
      record: {
        id: String(credentialId), format, data, key_id: kid || undefined,
        type_metadata: meta?.type_metadata ?? fields.type_metadata, extends: meta?.extends,
        issuer_display: meta?.issuer_display ?? fields.issuer_display,
        configuration: meta?.configuration ?? fields.configuration,
        response: meta?.response ?? fields.response,
      },
      issuer: credentialIssuerIdentifier, key: key ?? { status: 'key_unavailable' },
      revision: [batchId, instanceId, credentialConfigurationId, local?.version ?? '', ...(uses.get(credentialId) ?? [])],
    };
  });
}

// Discovery checks the entry type only. Read a witness only from the copy
// approved by the session, and only through its authenticated seed callback.
function witnesses(source) {
  const { prover } = source;
  const index = new WeakMap();
  function find(id) {
    const { credentials } = source.read();
    if (!index.has(credentials)) {
      const byId = new Map();
      for (const copy of credentials) {
        const key = String(copy.credentialId);
        const aux = Array.isArray(copy.metadata) ? copy.metadata.filter(entry => entry?.type === 'auxiliary_data') : [];
        byId.set(key, !byId.has(key) && aux.length === 1 ? { copy, entry: aux[0] } : undefined);
      }
      index.set(credentials, byId);
    }
    return index.get(credentials).get(id);
  }
  const support = { proofSystems: prover.proofSystems, available: id => !!find(id) };
  function openProofs({ account, signal }) {
    let worker, closed;
    function check() {
      signal.throwIfAborted();
      if (closed || account !== source.account) throw new Error('Proof operation ended');
      source.read();
    }
    return {
      ...support,
      async seed(id) {
        check();
        try {
          const { copy, entry } = find(id);
          const value = entry.value;
          if (Array.isArray(value)) return proofSeed(copy.data, value);
        } catch { /* No diagnostic may include the opening. */ }
        throw Object.assign(new Error('Proof unavailable'), { declined: true });
      },
      async prove(job) {
        check();
        if (!worker) {
          const create = await prover.load();
          check();
          worker ??= create();
        }
        return worker.prove(job);
      },
      close() {
        closed = true;
        worker?.close();
      },
    };
  }
  return { support, openProofs };
}

export function sirosInventory(source) {
  const proofs = !source.openProofs && source.prover?.proofSystems.length ? witnesses(source) : undefined;
  return {
    inventory: {
      account: source.account, locales: source.locales, proofs: source.proofs ?? proofs?.support,
      check: () => { source.read(); },
      read() {
        const settings = { ...source.settings?.() };
        if (settings.paso) settings.payment_metadata = [...(settings.payment_metadata ?? [])];
        return { entries: readEntries(source, settings), documents: source.documents?.(), settings };
      },
    },
    openProofs: source.openProofs ?? proofs?.openProofs,
  };
}
