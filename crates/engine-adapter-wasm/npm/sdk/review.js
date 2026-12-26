// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
export function reviewText(value) {
  return typeof value === 'string' ? value : value?.text;
}

// The wallet supplies direction isolates. Keep them on screen, ignore them for comparisons.
export function reviewLabel(value) {
  return reviewText(value)?.replace(/^\u2068|\u2069$/g, '');
}

const readable = value => Boolean(reviewLabel(value)?.trim());

export function imageSource(image) {
  if (image?.kind === 'embedded' && image.media.startsWith('image/') &&
      image.data.startsWith(`data:${image.media};base64,`)) return image.data;
}

// Only the standard verifier finding can be replaced by localized wording.
// Preserve any additional information from the trust service (wallet contract §10.4).
export function registrationFinding(item) {
  const child = item.items?.length === 1 && item.items[0];
  if (!child || item.value != null || child.items?.length ||
      child.id.length !== 2 || child.id[0] !== 'registration' || child.id[1] !== 'code' ||
      reviewLabel(item.label) !== 'registration' || reviewLabel(child.label) !== 'code') return;
  const code = reviewLabel(child.value);
  if (['unregistered', 'not_evaluated', 'over_request', 'intended_use_mismatch'].includes(code)) return code;
}

/** One screen, one immutable selection at a time. Rust still checks the returned choice. */
export function beginReview(screen, strongAuthentication = false, channel = 'link') {
  function start(plan, loaded) {
    const slots = screen.plans[plan]?.slots ?? [];
    return view(plan, slots.map(slot => [...slot.selected]), false, loaded);
  }

  function view(plan, picks, confirmed, loaded) {
    // PaSO Generic §3.1 allows label-only items. Amounts, payees and proof statements need text.
    function visible(items = [], requireText = false) {
      return items.every(item => {
        if (!readable(item?.label) || !visible(item.items, requireText)) return false;
        const { value, raw } = item;
        if (value == null) return !requireText && raw == null;
        if (typeof value === 'object' && 'kind' in value) return !requireText && loaded.has(value);
        return readable(value);
      });
    }

    const slots = screen.plans[plan]?.slots ?? [];
    const transactions = slots.flatMap((slot, i) => slot.transaction && picks[i].length ? [slot.transaction] : []);
    const confirming = !confirmed && transactions.length === 1;
    const labels = confirming ? transactions[0].ui_labels : screen.ui_labels;
    const actions = Object.fromEntries(Object.entries(labels).filter(([, label]) => readable(label)));
    // A DC API confirmation includes every disclosure. Check and approve the same set.
    const final = !confirming || channel === 'dc_api';
    const shown = slots.flatMap((slot, index) => final || slot.transaction
      ? [{ slot, index, picks: [...picks[index]] }] : []);

    // Wallet contract §§4.3, 4.10.2 and 5.3. Never combine transactions or authorize
    // a payment or TS12 transaction with presence alone.
    const missingAuthentication = !strongAuthentication &&
      transactions.some(({ payment, type }) => payment || type.startsWith('urn:eudi:sca:'));
    const complete = readable(screen.verifier.id) && visible(screen.verifier.items)
      && [actions.transaction_title, actions.affirmative_action_label, actions.denial_action_label].every(Boolean)
      && transactions.length <= 1 && transactions.every(({ items, payment }) => visible(items)
        && (payment ? visible([payment.counterparty, payment.amount], true) : items?.length > 0))
      && shown.every(({ slot, picks }) => picks.every(index => {
        const option = slot.options[index];
        // OpenID4VP §8.4: a card may bind the transaction without disclosing extra attributes.
        return readable(option?.card.title) && Array.isArray(option.items)
          && (option.items.length > 0 || (slot.transaction && option.format === 'dc+sd-jwt'))
          && visible(option.items, option.format === 'zkp_req');
      }));
    const ready = complete && !missingAuthentication && picks.some(row => row.length)
      && shown.every(({ slot, picks }) => !slot.required || picks.length);

    return {
      plan, slots: shown, actions, transactions, confirming,
      ready, complete, missingAuthentication,
      choice: ready && final ? { plan, slots: picks.map(row => [...row]) } : undefined,
      selectPlan: index => start(index, loaded),
      select(index, option) {
        const { multiple, options } = slots[index];
        const positions = picks[index];
        const selected = positions.includes(option);
        const next = picks.slice();
        if (selected) next[index] = positions.filter(i => i !== option);
        else if (!multiple) next[index] = [option];
        else if (!positions.some(i => options[i].credential_id === options[option].credential_id)) {
          next[index] = [...positions, option];
        }
        return view(plan, next, confirmed && !slots[index].transaction, loaded);
      },
      confirm: () => view(plan, picks, confirmed || (ready && confirming), loaded),
      back: () => view(plan, picks, false, loaded),
      image(value, ok) {
        const next = new Set(loaded);
        if (ok && imageSource(value)) next.add(value);
        else next.delete(value);
        return view(plan, picks, confirmed, next);
      },
    };
  }
  return start(screen.plans.length === 1 ? 0 : undefined, new Set());
}

// A picker result only narrows the offer. Compare every selected row to the
// wallet's current, authenticated review before offering biometric confirmation.
export function pickerConfirmation(screen, request, shown) {
  const { verifier, plans } = screen;
  if (!request?.selection || !Array.isArray(shown) || plans.length !== 1 ||
      !request.verifiedOrigin.startsWith('https://') ||
      !['origin', 'x509_san_dns'].includes(verifier.type) ||
      verifier.name || verifier.client_name || verifier.icon) return;
  const findings = verifier.items ?? [];
  if (findings.length && (findings.length !== 1 || registrationFinding(findings[0]) !== 'unregistered')) return;
  const { slots, choice } = beginReview(screen, false, 'dc_api');
  if (!choice || slots.length !== shown.length || slots.length !== request.selection.length) return;
  const labels = [];
  for (const { slot, index, picks } of slots) {
    if (slot.transaction || !slot.required || slot.multiple || slot.options.length !== 1 ||
        picks.length !== 1 || picks[0] !== 0) return;
    const [option] = slot.options;
    const rows = shown[index];
    if (option.credential_id !== request.selection[index]?.credentialId || !Array.isArray(rows) ||
        rows.length !== option.items.length || !rows.length) return;
    for (const [i, item] of option.items.entries()) {
      if (item.items?.length || !Array.isArray(rows[i])) return;
      const [path, label] = rows[i];
      if (JSON.stringify(item.id) !== path || reviewLabel(item.label) !== label) return;
      // MF2 isolates each number in a localized age range. Only unwrap those
      // complete pairs. Unmatched or other direction controls still require review.
      const text = option.format === 'zkp_req'
        ? reviewText(item.value)?.replace(/\u2068(\p{Nd}+)\u2069/gu, '$1') : label;
      if (!text?.trim()) return;
      labels.push(text);
    }
  }
  const host = new URL(request.verifiedOrigin).host;
  const summary = labels.join(' · ');
  if (!summary || summary.length > 80 || host.length > 48 || /[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/u.test(summary)) return;
  return { choice, details: { host, summary, unregistered: findings.length === 1 } };
}
