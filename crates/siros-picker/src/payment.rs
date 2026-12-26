// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Untrusted request preview, never a transaction record or a consent decision.
//! The wallet still authenticates the request and applies issuer metadata, PaSO
//! coverage, review and authentication to the original bytes.

use android_credman::{C8String, C8StringExt};
use serde_json::value::RawValue;
use siros_openid4vp::{json::Node, request::Entry};
use siros_paso::rulebook::PAYMENT_CLAIMS;
use siros_syntax::{Schema, Tables};

use crate::snapshot::safe_text;

#[derive(Clone)]
pub(crate) struct Payment {
    pub query: String,
    pub merchant: C8String,
    pub amount: C8String,
}

// TS12 §4.2, §4.3.1 and CS-12 §8.1. Preview a single, simple payment
// for one named query. Never summarize recurring or estimated payments.
pub(crate) fn preview(raw: &RawValue) -> Option<Payment> {
    if raw.get().len() > 4096 {
        return None;
    }
    let [encoded] = serde_json::from_str::<[String; 1]>(raw.get()).ok()?;
    let entry = Entry::decode(encoded.into()).ok()?;
    let [query] = entry.credential_ids() else {
        return None;
    };
    if entry.kind().as_str() != "urn:eudi:sca:payment:1" {
        return None;
    }
    let payload = entry.members().get("payload")?;
    let payee = payload.get("payee")?.as_object()?;
    if !payload.as_object()?.names().all(|n| {
        matches!(
            n,
            "transaction_id" | "date_time" | "payee" | "amount" | "currency"
        )
    }) || !payee.names().all(|n| matches!(n, "name" | "id"))
        || !safe_text(payee.get("id")?.as_str()?)
    {
        return None;
    }
    let at = |path: &[&str]| path.iter().try_fold(payload, |node, key| node.get(key));
    let merchant = at(PAYMENT_CLAIMS.counterparty.keys())?.as_str()?;
    if merchant.len() > 80 || !safe_text(merchant) || merchant.trim() != merchant {
        return None;
    }
    let Node::Number(number) = at(PAYMENT_CLAIMS.amount.keys())? else {
        return None;
    };
    // PaSO View §3. Validate the original decimal and ISO 4217 minor
    // units without rounding, guessing a currency or localizing via a float.
    let currency = payload.get("currency")?.as_str()?;
    let amount = format!("{} {currency}", number.text());
    if amount.len() > 24 {
        return None;
    }
    let schema = Schema::new(
        "paso_currency_amount",
        include_bytes!(concat!(env!("OUT_DIR"), "/amount")),
        Tables::new(include_bytes!(concat!(env!("OUT_DIR"), "/tables"))),
    )
    .ok()?;
    let _ = schema.try_read(&amount).ok()?.ok()?;
    Some(Payment {
        query: query.as_str().to_owned(),
        merchant: C8String::from_str_lossy(merchant),
        amount: C8String::from_string(amount).ok()?,
    })
}
