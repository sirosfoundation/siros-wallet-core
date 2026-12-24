// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import { createMatcher, pickerSystems } from './engine_adapter_wasm.js';
import { wording } from './wording.js';

// Plain data only. Compare the host's current fields against owned copies, including
// arrays that a metadata or policy cache may have mutated in place.
function same(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  const keys = Object.keys(a);
  return Array.isArray(a) === Array.isArray(b) && keys.length === Object.keys(b).length &&
    keys.every(key => Object.hasOwn(b, key) && same(a[key], b[key]));
}

function settingsFor(source, settings = {}, proofs) {
  const systems = proofs?.proofSystems.filter(id => settings.proof_systems?.includes(id) ?? true) ?? [];
  return {
    ...settings,
    wording: settings.wording ?? wording(source.locales?.()),
    proofs: settings.proofs !== false && systems.length > 0,
    proof_systems: systems,
  };
}

// A verified list without either an expiry or a refresh deadline cannot establish
// freshness for a later presentation. Never turn a missing observation into 'valid'.
function fresh(observation, now) {
  return observation?.expiresAt != null && observation.issuedAt <= now && now < observation.expiresAt;
}

// Project the same registered forms used by matching. Paths describe presence,
// never the values. An mdoc data element is atomic (OpenID4VP B.2).
function paths(values, mdoc, labels, parent = [], out = {}) {
  if (values && typeof values === 'object') {
    for (const key of Object.keys(values)) {
      if (mdoc && parent[0] === 'eu.nym_auth.v1' && ['bsc', 'psc'].includes(key)) continue;
      const path = [...parent, Array.isArray(values) ? Number(key) : key];
      if (!mdoc || path.length === 2) {
        const key = JSON.stringify(path);
        const schema = JSON.stringify(path.map(s => typeof s === 'number' ? null : s));
        out[key] = { ...labels[schema], ...labels[key] };
      }
      if (!mdoc || path.length < 2) paths(values[key], mdoc, labels, path, out);
    }
  }
  return out;
}

function translations(entries) {
  return Object.fromEntries((entries ?? []).flatMap(({ locale, lang, label, name }) => {
    const text = label ?? name;
    return typeof text === 'string' && text.trim() ? [[locale ?? lang ?? '', text]] : [];
  }));
}

export function createInventory(source) {
  const account = source.account;
  if (!account) throw new Error('Wallet locked');
  source.check?.();
  const matcher = createMatcher();
  let closed = false;
  let records = new Map();
  let documents;
  let checks;

  function close() {
    if (closed) return;
    closed = true;
    records.clear();
    documents = checks = undefined;
    matcher.free();
  }

  function check() {
    if (closed || source.account !== account) throw new Error('Wallet session ended');
    if (source.check) source.check();
    else source.read();
  }

  // Registration order is observable. A withdrawal or append is incremental, while
  // a reorder or changed metadata documents require Rust's ordered reconciliation.
  function synchronize() {
    if (closed || source.account !== account) throw new Error('Wallet session ended');
    const snapshot = source.read();
    const trust = snapshot.settings?.issuer_trust_store;
    const next = new Map();
    const changed = [];
    for (const { record, issuer } of snapshot.entries) {
      if (!record.id || next.has(record.id)) throw new Error('Ambiguous credential identifier');
      const old = records.get(record.id);
      const unchanged = old && same(old.record, record);
      if (!unchanged) changed.push(record);
      next.set(record.id, unchanged && old.issuer === issuer && old.trust === trust ? old : {
        token: Symbol(), record: structuredClone(record), issuer, trust,
      });
    }
    const removed = [...records.keys()].filter(id => !next.has(id));
    const order = [...records.keys()].filter(id => next.has(id));
    for (const id of next.keys()) if (!records.has(id)) order.push(id);
    const replace = !checks || !same(documents, snapshot.documents) || !same(order, [...next.keys()]);
    if (replace || changed.length || removed.length) {
      // Rebuild on the next read if the host supplied invalid documents or IDs.
      checks = undefined;
      if (replace) {
        matcher.register(snapshot.entries.map(entry => entry.record), snapshot.documents);
        documents = structuredClone(snapshot.documents);
      } else {
        for (const id of removed) matcher.remove(id);
        for (const record of changed) matcher.update(record, documents);
      }
      checks = new Map(matcher.statusChecks().map(check => [check.id, check]));
    }
    records = next;
    return snapshot;
  }

  function snapshot(proofs = source.proofs) {
    const input = synchronize();
    const settings = settingsFor(source, input.settings, proofs);
    const { proof_credentials, exhausted, ...policy } = settings;
    const allowed = proof_credentials && new Set(proof_credentials);
    const consumed = new Set(exhausted?.ids);
    const instances = [];
    const revisions = new Map();
    const now = Math.floor(Date.now() / 1000);
    settings.proof_credentials = [];
    for (const { record: { id }, key, revision } of input.entries) {
      const { token, evidence } = records.get(id);
      const proof = settings.proofs && (!allowed || allowed.has(id)) && (proofs.available?.(id) ?? true);
      if (proof) settings.proof_credentials.push(id);
      revisions.set(id, {
        token, revision: Array.isArray(revision) ? [...revision] : revision,
        key: { ...key }, proof, limit: consumed.has(id) && exhausted.limit,
      });
      if (checks.has(id)) {
        if (!fresh(evidence, now)) continue;
        if (evidence.status !== 'valid') {
          instances.push({ id, status: evidence.status });
          continue;
        }
      }
      instances.push({ ...key, id });
    }
    return { live: { instances, settings }, revisions, policy };
  }

  // Capture exact registrations before yielding. The Wasm batch authenticates the
  // declaration, issuer and signed list. A late reply cannot resurrect a removed
  // copy or replace a newer revocation, including conflicting lists with equal iat.
  async function refresh(network, selected, guard, onlyStale) {
    const pending = new Map();
    const now = Math.floor(Date.now() / 1000);
    for (const [id, { list }] of checks) {
      const slot = records.get(id);
      if (!list || !slot.issuer) continue;
      if (selected && !selected.has(id)) continue;
      if (onlyStale && fresh(slot.evidence, now)) continue;
      pending.set(id, slot);
    }
    if (!pending.size) return;
    async function guarded(callback) {
      guard();
      const result = await callback();
      guard();
      return result;
    }
    const results = await matcher.resolveStatus(
      Object.fromEntries([...pending].map(([id, slot]) => [id, slot.issuer])),
      {
        fetch: request => guarded(() => network.fetch(request)),
        pdp: { evaluate: request => guarded(() => network.pdp.evaluate(request)) },
      },
    );
    guard();
    synchronize();
    for (const result of results) {
      const slot = pending.get(result.id);
      if (!slot || slot !== records.get(result.id)) continue;
      const previous = slot.evidence;
      if (!previous || result.issuedAt > previous.issuedAt ||
          (result.issuedAt === previous.issuedAt && result.status !== 'valid' && previous.status !== 'revoked')) {
        slot.evidence = result;
      }
    }
  }

  function read(proofs) {
    const before = snapshot(proofs);
    const context = structuredClone([documents, before.policy]);
    let checkedAt = Math.floor(Date.now() / 1000);
    const result = matcher.read(before.live);
    const offered = new Set(result.credentials?.map(copy => copy.id));
    let usable = offered;

    // Rust owns matching and approval. Pin host-only inputs across asynchronous
    // callbacks, even when the key, usage or policy changes during a signature.
    function verify(ids, refreshing = false) {
      const current = snapshot(proofs);
      if (!same(context, [documents, current.policy])) throw new Error('Review metadata changed');
      const now = Math.floor(Date.now() / 1000);
      // A key operation may have queued across a validity boundary. Delegate
      // the time check to the matcher, using its same Unix-second precision.
      if (!refreshing && checkedAt !== now) {
        usable = new Set(matcher.read(current.live).credentials?.map(copy => copy.id));
        checkedAt = now;
      }
      for (const id of ids) {
        if (!offered.has(id) || !same(before.revisions.get(id), current.revisions.get(id))) {
          throw new Error('Approved wallet copy changed');
        }
        if (!refreshing && !usable.has(id)) throw new Error('Approved wallet copy expired');
        if (!checks.has(id)) continue;
        const { evidence } = records.get(id);
        if (evidence?.status !== 'valid' || (!refreshing && !fresh(evidence, now))) {
          throw new Error('Approved wallet status unavailable');
        }
      }
    }

    return {
      result,
      check: ids => verify(ids),
      async refreshStatus(network, ids, active) {
        const selected = new Set(ids);
        const guard = () => {
          active?.();
          verify(selected, true);
        };
        guard();
        await refresh(network, selected, guard, true);
        active?.();
        verify(selected);
      },
      key(id, algorithm) {
        verify([id]);
        const { key } = before.revisions.get(id);
        if (key.status !== 'signature' || key.algorithm !== algorithm) throw new Error('Key unavailable');
        return key.key_id;
      },
    };
  }

  return {
    account, check, read, close,
    picker() {
      const { live } = snapshot();
      const cards = new Map();
      for (const { id, format, view, usable } of matcher.read(live).credentials ?? []) {
        if (!usable) continue;
        const { record } = records.get(id);
        const { type, values, metadata, issuer_display } = JSON.parse(view);
        const card = cards.get(id) ?? {
          type, ancestors: record.extends, systems: [], ordinary: false, titles: {}, subtitles: {}, claimLabels: {},
        };
        if (format === 'zkp_req') {
          if (live.settings.proof_credentials.includes(id)) {
            card.systems = pickerSystems(record.data).filter(s => live.settings.proof_systems.includes(s));
          }
        } else {
          card.ordinary = true;
          const labels = {};
          card.subtitles = translations(issuer_display);
          // The credential response may personalize display data. Use the public
          // layers only for the locked sheet in that case.
          const response = record.response && JSON.parse(record.response);
          const sources = response?.display || response?.claims
            ? [record.type_metadata, record.configuration].filter(Boolean).map(s => JSON.parse(s)) : [metadata];
          for (const source of sources) {
            Object.assign(card.titles, translations(source?.display));
            for (const claim of source?.claims ?? []) {
              const key = JSON.stringify(claim.path);
              labels[key] = { ...labels[key], ...translations(claim.display) };
            }
          }
          card.claimLabels = paths(values, format === 'mso_mdoc', labels);
        }
        if (card.ordinary || card.systems.length) cards.set(id, card);
      }
      return cards;
    },
    match(query, proofs) {
      return matcher.match(query, snapshot(proofs).live);
    },
    matchDcApi(protocol, data, verifiedOrigin, proofs) {
      return matcher.matchDcApi(protocol, data, verifiedOrigin, snapshot(proofs).live);
    },
    async refreshStatus(network, active, onlyStale = false) {
      const guard = () => {
        active?.();
        check();
      };
      active?.();
      synchronize();
      await refresh(network, undefined, guard, onlyStale);
      guard();
    },
  };
}
