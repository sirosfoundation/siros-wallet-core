//! Wallet review preserves the transaction the user sees and binds every selected slot.

use engine_adapter_sdk::review::{
    Review, ReviewChoice, ReviewImage, ReviewRaw, ReviewStep, ReviewStyle, ReviewValue,
};
use engine_adapter_sdk::SdkError;
use engine_ports::CoreConsentParams;
use serde_json::json;

#[test]
fn transaction_review_preserves_the_display_and_exact_multi_slot_choice() {
    let labels = json!({
        "transaction_title":"Transfer", "affirmative_action_label":"Pay",
        "denial_action_label":"Cancel", "security_hint":"**Check the recipient**",
        "more":"Details"
    });
    let payment = json!({
        "counterparty":{"id":["payee"],"label":"Payee","value":"Alex"},
        "amount":{"id":["amount"],"label":"Total","value":{
            "text":"💶 10", "spans":[{"style":"bold","start":3,"end":5}]},
            "value_type":"amount","raw":10}
    });
    let option = |id: &str, credential: &str| {
        json!({
            "id":id,"credential_id":credential,"type":"pid","format":"dc+sd-jwt",
            "card":{"title":"ID","icon":{"kind":"wallet","media":"image/png"}},
            "items":[{"id":["images"],"label":"Images","items":[
                {"id":["images",0],"label":"Portrait","value":{
                    "kind":"embedded","data":"data:image/png;base64,AP8=",
                    "media":"image/png","width":1,"height":1}}
            ]}]
        })
    };
    let params = CoreConsentParams {
        flow_id: "tx".into(),
        consents: json!({
            "verifier":{"type":"origin","id":"https://shop.example"},
            "ui_labels":labels,
            "plans":[{"slots":[
                {"required":true,"multiple":false,"selected":[0],"options":[option("payment","A")],
                    "transaction":{"type":"payment","ui_labels":labels,"payment":payment,"items":[]}},
                {"required":false,"multiple":true,"selected":[],
                    "options":[option("profile","A"),option("address","B")]}
            ]},{"slots":[{"required":true,"multiple":false,"selected":[0],
                "options":[option("profile","A")]}]}]
        }),
    };

    let (screen, review) = Review::from_params(params).expect("native review");
    let slots = &screen.plans[0].slots;
    let transaction = slots[0].transaction.as_ref().expect("transaction");
    assert_eq!(
        transaction.ui_labels.security_hint.as_deref(),
        Some("**Check the recipient**")
    );
    assert_eq!(transaction.ui_labels.others[0].value.text, "Details");
    let amount = &transaction.payment.as_ref().expect("payment").amount;
    assert!(matches!(&amount.raw, Some(ReviewRaw::Number(n)) if n == "10"));
    let span = &amount.value.spans[0];
    assert!(matches!(span.style, ReviewStyle::Bold));
    assert_eq!((span.start, span.end), (3, 5));
    let image = &slots[0].options[0].items[0].items[0];
    assert!(matches!(image.path[1], ReviewStep::Index(0)));
    assert!(
        matches!(&image.value, Some(ReviewValue::Image(ReviewImage::Embedded { bytes, .. })) if bytes == &[0,255])
    );

    let choose = |slots| review.choose(&ReviewChoice { plan: 0, slots });
    assert_eq!(
        choose(vec![vec![0], vec![1, 0]]).expect("allowed").ids,
        ["payment", "address", "profile"]
    );
    for invalid in [
        vec![vec![0], vec![0, 0]],
        vec![vec![0]],
        vec![vec![1], vec![]],
        vec![vec![], vec![0]],
    ] {
        assert!(matches!(choose(invalid), Err(SdkError::Declined)));
    }
}
