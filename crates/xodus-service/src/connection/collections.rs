//! The Store account's active durables, from Microsoft's collections service.
//!
//! A licence-only add-on (a "key" DLC that unlocks content already in the
//! game) ships no package, so there is no content ID to request a licence
//! for, and the per-package licence check cannot answer for it. The
//! collections service can: it lists what the account has bought. Only
//! entries the service reports as `Active` count.
//!
//! Authorization is the Store account's compact device ticket; the
//! beneficiary is its Microsoft account ticket, the only identity type the
//! endpoint accepts. Neither ticket is logged.
//!
//! A bundle bought as one product (Trailmakers' Supporter Pack holds Skin
//! Pack and Skin Pack 2) appears in the collection only as the bundle, while
//! a title asks about the products inside it. The bundle's own catalog SKUs
//! list what it includes, so an owned bundle's included products count as
//! owned too, as they do for the Store on Windows.
use super::b2b_key::user_ticket;
use crate::simple_context::SimpleContext;
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;
use xodus::models::secrets::Token;
use xodus::models::soap;

const COLLECTIONS_QUERY: &str = "https://collections.mp.microsoft.com/v6.0/collections/query";
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_PAGES: usize = 50;
type Error = &'static str;

/// The Store account's device ticket in the compact form the Store wants.
async fn device_ticket(context: &SimpleContext) -> Result<String, Error> {
    let (issued, _) = xodus::api::live::exchange_device_token_managed(
        &context.client,
        context.store_context().tokens(),
        "{d6d5a677-0872-4ab0-9442-bb792fce85c5}".to_string(),
        "www.microsoft.com".to_owned(),
        Some(soap::PolicyReference::mbi_ssl()),
    )
    .await
    .map_err(|_| "Store device authentication failed")?;
    match Token::from(issued) {
        Token::Compact(ticket) => Ok(xodus::licensing::store_ticket::device_ticket(ticket)),
        Token::Legacy(_) => Err("Store device ticket has an unsupported form"),
    }
}

/// Product IDs (upper case) of the durables in one collections page that the
/// service reports as active.
pub(crate) fn active_durables(page: &Value) -> HashSet<String> {
    page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            item["status"].as_str() == Some("Active")
                && item["productType"].as_str() == Some("Durable")
        })
        .filter_map(|item| item["productId"].as_str())
        .filter(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_ascii_uppercase)
        .collect()
}

/// Every active durable the Store account owns.
pub(super) async fn owned_durables(context: &SimpleContext) -> Result<HashSet<String>, Error> {
    let auth = device_ticket(context).await?;
    let identity = user_ticket(context).await?;
    let mut owned = HashSet::new();
    let mut continuation: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut body = serde_json::json!({
            "maxPageSize": 100,
            "excludeDuplicates": true,
            "productTypes": ["Durable"],
            "beneficiaries": [{
                "identitytype": "msa",
                "identityValue": identity,
                "localTicketReference": "1",
            }],
        });
        if let Some(token) = &continuation {
            body["continuationToken"] = Value::String(token.clone());
        }
        let response = context
            .client
            .post(COLLECTIONS_QUERY)
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .timeout(HTTP_TIMEOUT)
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| "collections transport failed")?;
        if !response.status().is_success() {
            return Err("collections query was refused");
        }
        let page: Value = response
            .json()
            .await
            .map_err(|_| "collections answered with something that is not JSON")?;
        owned.extend(active_durables(&page));
        continuation = page["continuationToken"].as_str().map(str::to_string);
        if continuation.is_none() {
            add_bundle_contents(&mut owned).await;
            return Ok(owned);
        }
    }
    Err("collections paging did not end")
}

/// Store IDs a bundle includes, from the bundle's own catalog SKUs. Anything
/// that is not a bundle includes nothing.
pub(crate) fn bundled_products(entry: &Value) -> Vec<String> {
    entry["DisplaySkuAvailabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|availability| &availability["Sku"]["Properties"])
        .filter(|properties| properties["IsBundle"].as_bool() == Some(true))
        .filter_map(|properties| properties["BundledSkus"].as_array())
        .flatten()
        .filter_map(|bundled| bundled["BigId"].as_str())
        .filter(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_ascii_uppercase)
        .collect()
}

/// Add the products inside each owned bundle. When the catalog cannot be
/// reached, the directly owned products still stand.
async fn add_bundle_contents(owned: &mut HashSet<String>) {
    let ids: Vec<String> = owned.iter().cloned().collect();
    for chunk in ids.chunks(256) {
        match super::catalog::relationships(chunk.to_vec()).await {
            Ok(entries) => {
                for entry in &entries {
                    owned.extend(bundled_products(entry));
                }
            }
            Err(cause) => {
                tracing::warn!("could not read owned bundles from the Store catalog: {cause}");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_active_durables_with_store_ids_count() {
        let page = serde_json::json!({ "items": [
            {"productId": "9TESTADDON01", "productType": "Durable", "status": "Active"},
            {"productId": "9testaddon02", "productType": "Durable", "status": "Active"},
            {"productId": "9TESTADDON03", "productType": "Durable", "status": "Expired"},
            {"productId": "9TESTADDON04", "productType": "Durable", "status": "Revoked"},
            {"productId": "9TESTGAME001", "productType": "Game", "status": "Active"},
            {"productId": "not-a-store-id", "productType": "Durable", "status": "Active"},
            {"productType": "Durable", "status": "Active"}
        ]});
        let owned = active_durables(&page);
        assert_eq!(
            owned,
            HashSet::from(["9TESTADDON01".to_string(), "9TESTADDON02".to_string()])
        );
    }

    #[test]
    fn a_bundle_includes_its_bundled_skus_and_nothing_else_does() {
        let bundle = serde_json::json!({"ProductId": "9TESTBUNDLE1", "DisplaySkuAvailabilities": [
            {"Sku": {"Properties": {"IsBundle": true, "BundledSkus": [
                {"BigId": "9TESTADDON01"}, {"BigId": "9testaddon02"}, {"BigId": "bad id"}
            ]}}}
        ]});
        assert_eq!(
            bundled_products(&bundle),
            vec!["9TESTADDON01", "9TESTADDON02"]
        );
        let not_a_bundle = serde_json::json!({"ProductId": "9TESTADDON03", "DisplaySkuAvailabilities": [
            {"Sku": {"Properties": {"IsBundle": false, "BundledSkus": [{"BigId": "9TESTADDON04"}]}}}
        ]});
        assert!(bundled_products(&not_a_bundle).is_empty());
        assert!(bundled_products(&serde_json::json!({"ProductId": "9TESTADDON05"})).is_empty());
    }

    #[test]
    fn a_page_without_items_owns_nothing() {
        assert!(active_durables(&serde_json::json!({})).is_empty());
        assert!(active_durables(&serde_json::json!({"items": null})).is_empty());
    }
}
