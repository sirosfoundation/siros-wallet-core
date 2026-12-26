pub fn approve<'a>(
    request: engine_oid4vp::RemoteRequest<'a>,
    query_id: &str,
) -> engine_oid4vp::RemoteApproval<'a> {
    let matched =
        serde_json::value::to_raw_value(&serde_json::json!({"satisfiable":true})).unwrap();
    let selection = serde_json::value::to_raw_value(&serde_json::json!({
        "consent":true, "selections":[{"query_id":query_id}]
    }))
    .unwrap();
    request
        .matched(&matched)
        .and_then(|prompt| prompt.decide(Some(&selection)))
        .unwrap_or_else(|_| panic!("wallet approval for {query_id}"))
}
