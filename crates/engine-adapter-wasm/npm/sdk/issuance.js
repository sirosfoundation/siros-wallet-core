// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import { abortable } from './browser.js';
import { verifyIssuanceBatch } from './engine_adapter_wasm.js';

// Without a durable FlowStash a redirect can return only to the same unlocked handle.
const pending = new WeakMap();

function requireApproval(ok) {
  if (!ok) throw new Error('issuance_failed');
}

function supported({ id, format, vct, doc_type }) {
  return id && (format === 'mso_mdoc' ? doc_type?.trim() :
    (format === 'dc+sd-jwt' || format === 'vc+sd-jwt') && vct?.trim());
}

// The keystore accepts only the engine's OpenID4VCI 1.0 Appendix F.1 signing input
// for this issuer and fresh holder key. The engine owns its RFC 7638 thumbprint.
function proofInput(bytes, issuer, publicKey) {
  const decode = part => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(
    Uint8Array.from(atob(part.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)),
  ));
  const parts = new TextDecoder().decode(bytes).split('.');
  requireApproval(parts.length === 2 && parts.every(p => /^[A-Za-z0-9_-]+$/.test(p)));
  const { alg, typ, jwk } = decode(parts[0]);
  requireApproval(alg === 'ES256' && typ === 'openid4vci-proof+jwt' &&
    jwk?.kty === 'EC' && jwk.crv === 'P-256' && jwk.x === publicKey.x && jwk.y === publicKey.y &&
    jwk.kid && decode(parts[1]).aud === issuer);
  return jwk.kid;
}

export function createIssuance({ account, network, check: current, signal, kv, issuance, handlers }) {
  let approval, prompt, authorizationUrl, resuming, saved = false;
  const keys = new Map();

  function check() {
    signal.throwIfAborted();
    current();
  }

  // Rust checks the complete redirect, state and account before asking for a key or
  // delivering a receipt. Recover the exact choices by the resulting flow ID only.
  const key = flow => JSON.stringify(['oid4vci:approval', account, flow]);
  async function scope(flow) {
    check();
    if (!approval && resuming) {
      const restored = kv ? JSON.parse(await kv.get(key(flow))) : pending.get(resuming);
      check();
      requireApproval(restored?.account === account && restored.flow === flow);
      if (kv) await kv.del(key(flow));
      else pending.delete(resuming);
      check();
      approval = restored;
    }
    requireApproval(approval?.flow === flow && !saved);
    return approval;
  }

  const host = {
    async credentialSelection({ flow_id: flow, credential_issuer: issuer, available, tx_code }) {
      check();
      requireApproval(!approval && !resuming && issuer?.startsWith('https://') && handlers?.select);
      const configurations = available.filter(supported);
      const offered = new Map(configurations.map(c => [c.id, c]));
      requireApproval(offered.size && offered.size === configurations.length);
      const ids = await handlers.select({ issuer, configurations: structuredClone(configurations) });
      check();
      if (!ids?.length) throw { declined: true };
      requireApproval(Array.isArray(ids) && new Set(ids).size === ids.length);
      const choices = ids.map(id => {
        requireApproval(offered.has(id));
        const { format, vct, doc_type } = offered.get(id);
        return { id, format, vct, doc_type };
      });
      approval = { account, flow, issuer, choices };
      prompt = tx_code;
      return { credential_configuration_ids: [...ids] };
    },

    async txCode({ flow_id }) {
      await scope(flow_id);
      requireApproval(prompt && handlers?.txCode);
      const code = prompt;
      prompt = undefined;
      const answer = await handlers.txCode(code);
      check();
      return answer;
    },

    async openAuthorization({ flow_id, url }) {
      await scope(flow_id);
      requireApproval(!resuming && !authorizationUrl && handlers?.authorize);
      authorizationUrl = url;
    },

    async signingKey({ flow_id, credential_configuration_id: id, algorithm, key_id }) {
      const { choices } = await scope(flow_id);
      requireApproval(choices.some(c => c.id === id) && algorithm === 'ES256' && key_id == null);
      const { keyId, publicKey } = await issuance.createKey(check);
      check();
      const { kty, crv, x, y } = publicKey;
      requireApproval(keyId && !keys.has(keyId) && kty === 'EC' && crv === 'P-256' && x && y);
      const jwk = { kty, crv, x, y, kid: keyId };
      keys.set(keyId, { id, jwk });
      return { jwk: { ...jwk } };
    },

    async sign({ flow_id, credential_configuration_id: id, purpose, algorithm, key_id, to_sign }) {
      const { issuer } = await scope(flow_id);
      const holder = keys.get(key_id);
      requireApproval(purpose === 'key_proof' && algorithm === 'ES256' && holder?.jwk && holder.id === id);
      const bytes = Uint8Array.from(to_sign);
      const thumbprint = proofInput(bytes, issuer, holder.jwk);
      delete holder.jwk; // Each generated key authorizes exactly one proof.
      const signature = await issuance.signProof(key_id, bytes, check);
      check();
      requireApproval(signature.length === 64);
      holder.thumbprint = thumbprint;
      return { signature: Array.from(signature) };
    },

    async receiveIssuance(receipt) {
      const { issuer, choices } = await scope(receipt.flow_id);
      requireApproval(issuer === receipt.credential_issuer && receipt.batches.length);
      const remaining = new Map(choices.map(c => [c.id, c]));
      const batches = [];
      for (const batch of receipt.batches) {
        const id = batch.credential_configuration_id;
        const choice = remaining.get(id);
        requireApproval(choice);
        remaining.delete(id);
        // An invalid_nonce retry can leave unused keys. The successful request's
        // proof set must still belong to this flow and configuration.
        requireApproval(batch.proof_keys.length || ![...keys.values()].some(holder => holder.id === id));
        for (const { key_id, thumbprint } of batch.proof_keys) {
          const holder = keys.get(key_id);
          requireApproval(holder?.id === id && thumbprint && holder.thumbprint === thumbprint);
        }
        batches.push(await verifyIssuanceBatch(issuer, choice, batch, network));
        check();
      }
      requireApproval(!remaining.size);
      await issuance.save({ ...receipt, batches }, check);
      saved = true;
    },
  };

  function completed(result) {
    check();
    requireApproval(result.status !== 'issued' || saved);
    return result;
  }

  async function resume(wallet, redirect) {
    check();
    resuming = wallet;
    approval = undefined;
    return completed(await wallet.resume(redirect));
  }

  async function issue(wallet, offer) {
    check();
    const result = await wallet.issue(offer);
    if (result.status !== 'authorization_required') return completed(result);
    // resume clears its working copy before recovering the exact approval.
    const approvalKey = key(approval.flow);
    try {
      check();
      requireApproval(authorizationUrl);
      // Persist before handing control to the browser. Match the engine grant's ten-minute TTL.
      if (kv) await kv.put(approvalKey, JSON.stringify(approval), 600);
      else pending.set(wallet, approval);
      check();
      const redirect = await abortable(signal, () => handlers.authorize(authorizationUrl));
      check();
      if (redirect === undefined) return result;
      return await resume(wallet, redirect);
    } catch (error) {
      try {
        await wallet.cancel();
      } finally {
        if (kv) await kv.del(approvalKey);
        else pending.delete(wallet);
      }
      throw error;
    }
  }
  return { host, issue, resume };
}
