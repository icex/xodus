//! A title-bound Store licence. No running-title or player ownership inference.
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xodus::licensing::acquire::AcquireError;
use xodus::tokens::TokenManager;

pub struct Entitlement {
    product: String,
    content: String,
    related: HashMap<String, Arc<Entitlement>>,
    cached: tokio::sync::Mutex<Option<Check>>,
    /// Products the Store catalog was asked about, and whether it ties each
    /// one to the bound product. Only answers the catalog gave are kept.
    family: tokio::sync::Mutex<HashMap<String, bool>>,
    /// The Store account's active durables and when they were fetched, for
    /// licence-only add-ons that have no package to license.
    owned: tokio::sync::Mutex<Option<(Instant, HashSet<String>)>>,
}

/// The relationships under which a product's own catalog entry names the game
/// it belongs to: an add-on or consumable to its game (`addOnParent`) and an
/// edition to the game it extends (`Parent`, `Extends`). Only the requested
/// product's entry counts: a game naming a bundle that contains it, or the
/// storefront that sells it, is not a reason to license that bundle or
/// storefront under this title, since either can grant other titles. Nor is
/// `SellableBy` alone, which names where a product is sold, not what it
/// belongs to; real add-ons carry it beside `addOnParent`. Dungeons II's own
/// licence request asks for exactly this shape: its Soul and Hero packs, each
/// naming the game as `addOnParent` (and `SellableBy`).
const FAMILY: [&str; 3] = ["addOnParent", "Parent", "Extends"];

/// Whether a catalog entry names `other` under one of the family relationships.
fn related(entry: &Value, other: &str) -> bool {
    entry["MarketProperties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|market| market["RelatedProducts"].as_array())
        .flatten()
        .any(|relation| {
            relation["RelatedProductId"]
                .as_str()
                .is_some_and(|id| id.eq_ignore_ascii_case(other))
                && relation["RelationshipType"]
                    .as_str()
                    .is_some_and(|kind| FAMILY.iter().any(|f| f.eq_ignore_ascii_case(kind)))
        })
}

fn entry_id(entry: &Value) -> &str {
    entry["ProductId"].as_str().unwrap_or("")
}

/// The last answer, and when the licence was last actually granted.
#[derive(Clone, Copy)]
struct Check {
    at: Instant,
    valid: bool,
    granted: Option<Instant>,
}

/// How long a verified grant outlives checks that failed. The runtime treats
/// a false answer as a lost licence -- so without this, a network blip or
/// going offline ends a game that was licensed a minute earlier. An answer
/// that the account is not entitled ends the grant at once.
const GRACE: Duration = Duration::from_secs(30 * 60);

/// When the licence was last granted, after another check of it.
fn last_grant<T>(
    checked: &Result<Result<T, AcquireError>, tokio::time::error::Elapsed>,
    before: Option<Instant>,
    now: Instant,
) -> Option<Instant> {
    match checked {
        Ok(Ok(_)) => Some(now),
        Ok(Err(AcquireError::NotEntitled(_))) => None,
        Ok(Err(AcquireError::Failed(_))) | Err(_) => before,
    }
}

impl Entitlement {
    pub fn from_env() -> Result<Option<Arc<Self>>, String> {
        match (
            std::env::var("XODUS_STORE_PRODUCT"),
            std::env::var("XODUS_STORE_CONTENT"),
        ) {
            (Err(_), Err(_)) => Ok(None),
            (Ok(product), Ok(content))
                if product.len() == 12
                    && product.bytes().all(|c| c.is_ascii_alphanumeric())
                    && uuid_valid(&content) =>
            {
                Ok(Some(Arc::new(Self {
                    product,
                    content,
                    related: Self::related_from_json(
                        &std::env::var("XODUS_RELATED_CONTENT").unwrap_or_else(|_| "{}".into()),
                    )?,
                    cached: Default::default(),
                    family: Default::default(),
                    owned: Default::default(),
                })))
            }
            _ => Err("invalid Store title binding".into()),
        }
    }

    fn related_from_json(json: &str) -> Result<HashMap<String, Arc<Self>>, String> {
        let entries: HashMap<String, String> =
            serde_json::from_str(json).map_err(|_| "invalid related Store content binding")?;
        if entries.len() > 128 {
            return Err("too many related Store packages".into());
        }
        let mut related = HashMap::new();
        for (product, content) in entries {
            if product.len() != 12
                || !product.bytes().all(|b| b.is_ascii_alphanumeric())
                || !uuid_valid(&content)
            {
                return Err("invalid related Store package identity".into());
            }
            let product = product.to_ascii_uppercase();
            if related.contains_key(&product) {
                return Err("duplicate related Store package".into());
            }
            related.insert(
                product.clone(),
                Arc::new(Self {
                    product,
                    content,
                    cached: Default::default(),
                    family: Default::default(),
                    owned: Default::default(),
                    related: Default::default(),
                }),
            );
        }
        Ok(related)
    }

    #[cfg(test)]
    pub(crate) fn fixture(product: &str) -> Arc<Self> {
        Arc::new(Self {
            product: product.into(),
            content: "00000000-0000-0000-0000-000000000001".into(),
            cached: Default::default(),
            family: Default::default(),
            owned: Default::default(),
            related: Default::default(),
        })
    }

    /// The Store product this service is bound to.
    pub fn product(&self) -> &str {
        &self.product
    }

    /// The products of a licence request this title may be signed for.
    ///
    /// The bound product always passes. Any other ID must be a Store product
    /// ID (twelve characters, or sixteen with a SKU) whose own catalog entry
    /// names the bound product under one of the family relationships. That
    /// covers a game's add-ons, consumables, DLC and editions, and nothing the
    /// game merely lists, such as bundles. One product that belongs elsewhere
    /// refuses the whole request.
    ///
    /// The catalog is the only source for those relationships, and nothing is
    /// signed on the title's word. A product it does not list at all is left
    /// out of the request, not a reason to refuse the rest: games ask for
    /// products the Store has not published (Dungeons II does), and refusing
    /// those kept the owner of the game itself from playing. If nothing else
    /// is left, the request is refused. So is one made while the catalog
    /// cannot be reached; the licensing request needs the network as well, so
    /// that costs nothing that would have worked.
    pub async fn admit_products<L, Fut>(
        &self,
        wanted: &[String],
        lookup: L,
    ) -> Result<Vec<String>, String>
    where
        L: FnOnce(Vec<String>) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<Value>, &'static str>>,
    {
        let mut products = Vec::new();
        for id in wanted {
            if !matches!(id.len(), 12 | 16) || !id.bytes().all(|c| c.is_ascii_alphanumeric()) {
                return Err(format!(
                    "refused a licence token for {id:?}: not a Store product ID"
                ));
            }
            let product = id[..12].to_ascii_uppercase();
            if !product.eq_ignore_ascii_case(&self.product) && !products.contains(&product) {
                products.push(product);
            }
        }
        if products.is_empty() {
            return Ok(wanted.to_vec());
        }
        let mut family = self.family.lock().await;
        let unknown: Vec<_> = products
            .iter()
            .filter(|id| !family.contains_key(*id))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            let mut ask = vec![self.product.clone()];
            ask.extend(unknown.iter().cloned());
            let entries = lookup(ask).await.map_err(|cause| {
                format!(
                    "refused a licence token for {unknown:?}: the Store catalog could not confirm them as part of {} ({cause})",
                    self.product
                )
            })?;
            for id in &unknown {
                if let Some(entry) = entries
                    .iter()
                    .find(|entry| entry_id(entry).eq_ignore_ascii_case(id))
                {
                    family.insert(id.clone(), related(entry, &self.product));
                }
            }
        }
        let refused: Vec<_> = products
            .iter()
            .filter(|id| family.get(*id) == Some(&false))
            .collect();
        if !refused.is_empty() {
            return Err(format!(
                "refused a licence token for {refused:?}: the Store catalog does not list them as add-ons or editions of {}",
                self.product
            ));
        }
        let (admitted, unlisted): (Vec<_>, Vec<_>) = wanted.iter().cloned().partition(|id| {
            let product = id[..12].to_ascii_uppercase();
            product.eq_ignore_ascii_case(&self.product) || family.contains_key(&product)
        });
        if admitted.is_empty() {
            return Err(format!(
                "refused a licence token for {unlisted:?}: the Store catalog does not list them"
            ));
        }
        if !unlisted.is_empty() {
            tracing::warn!(
                "left {unlisted:?} out of a licence token request for {}: the Store catalog does not list them",
                self.product
            );
        }
        Ok(admitted)
    }

    /// Whether the Store account owns `product`, a licence-only add-on of the
    /// bound title: an add-on with no package, so no content ID to license
    /// and nothing [`Self::valid`] can check.
    ///
    /// Both conditions come from Microsoft, never from the title: the
    /// product's own catalog entry must name the bound product as its parent
    /// (the same rule as [`Self::admit_products`]), and the account's
    /// collection must list it as an active durable. The title itself and
    /// packaged add-ons are left to [`Self::valid`]. Any failure answers
    /// "not owned". The collection is fetched at most once a minute, since a
    /// title asks about each of its add-ons in turn.
    pub async fn owned_addon<L, LookupFut, O, OwnedFut>(
        &self,
        product: &str,
        lookup: L,
        owned: O,
    ) -> bool
    where
        L: FnOnce(Vec<String>) -> LookupFut,
        LookupFut: std::future::Future<Output = Result<Vec<Value>, &'static str>>,
        O: FnOnce() -> OwnedFut,
        OwnedFut: std::future::Future<Output = Result<HashSet<String>, &'static str>>,
    {
        let product = product.to_ascii_uppercase();
        if product.len() != 12
            || !product.bytes().all(|b| b.is_ascii_alphanumeric())
            || product.eq_ignore_ascii_case(&self.product)
            || self.related.contains_key(&product)
        {
            return false;
        }
        if let Err(refusal) = self
            .admit_products(std::slice::from_ref(&product), lookup)
            .await
        {
            tracing::debug!("{refusal}");
            return false;
        }
        let mut cache = self.owned.lock().await;
        if !cache
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(60))
        {
            match owned().await {
                Ok(set) => *cache = Some((Instant::now(), set)),
                Err(cause) => {
                    tracing::warn!(product = %product, "Store collection check failed: {cause}");
                    *cache = None;
                    return false;
                }
            }
        }
        cache
            .as_ref()
            .is_some_and(|(_, set)| set.contains(&product))
    }

    pub async fn valid(
        &self,
        product: &str,
        client: &reqwest::Client,
        tokens: &TokenManager,
    ) -> bool {
        let binding = if product.eq_ignore_ascii_case(&self.product) {
            self
        } else if let Some(related) = self.related.get(&product.to_ascii_uppercase()) {
            related.as_ref()
        } else {
            return false;
        };
        if tokens.get_user().is_err() || tokens.get_user_sts_token().is_err() {
            return false;
        }
        let mut cached = binding.cached.lock().await;
        let previous = *cached;
        if let Some(check) = previous {
            if check.at.elapsed() < Duration::from_secs(if check.valid { 60 } else { 10 }) {
                return check.valid;
            }
        }
        let checked = tokio::time::timeout(
            Duration::from_secs(25),
            xodus::licensing::acquire::get_license(
                client,
                tokens,
                binding.content.clone(),
                "neutral".into(),
            ),
        )
        .await;
        let signed_in = tokens.get_user().is_ok() && tokens.get_user_sts_token().is_ok();
        let now = Instant::now();
        let granted = last_grant(&checked, previous.and_then(|check| check.granted), now);
        let valid = signed_in && granted.is_some_and(|at| now.duration_since(at) < GRACE);
        if !matches!(checked, Ok(Ok(_))) {
            let cause = match &checked {
                Ok(Err(e)) => e.to_string(),
                _ => "timed out".to_string(),
            };
            tracing::warn!(
                product = %binding.product,
                within_grace = valid,
                "Store account content licence check failed: {cause}"
            );
        }
        *cached = Some(Check {
            at: now,
            valid,
            granted,
        });
        valid
    }
}

fn uuid_valid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed check keeps a grant for a while, a denial does not.
    #[tokio::test]
    async fn a_denial_ends_the_grant_and_a_failure_does_not() {
        let now = Instant::now();
        let before = Some(now);
        let timeout = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .unwrap_err();
        let failed = Ok(Err::<(), _>(AcquireError::Failed("offline".into())));
        let denied = Ok(Err::<(), _>(AcquireError::NotEntitled("no".into())));
        assert_eq!(last_grant(&failed, before, now), before);
        assert_eq!(last_grant::<()>(&Err(timeout), before, now), before);
        assert_eq!(last_grant(&denied, before, now), None);
        assert_eq!(last_grant(&failed, None, now), None);
        assert_eq!(last_grant(&Ok(Ok(())), None, now), Some(now));
    }

    fn addon_entry(id: &str, parent: &str) -> Value {
        serde_json::json!({
            "ProductId": id,
            "MarketProperties": [{"RelatedProducts": [
                {"RelatedProductId": parent, "RelationshipType": "addOnParent"}
            ]}]
        })
    }

    /// Licence-only add-ons are owned exactly when Microsoft says both that
    /// the add-on belongs to the bound title and that the account owns it.
    #[tokio::test]
    async fn licence_only_addons_need_catalog_family_and_an_active_collection_entry() {
        let binding = Entitlement::fixture("9TESTPARENT0");
        let catalog = |ids: Vec<String>| async move {
            Ok::<_, &'static str>(
                ids.iter()
                    .map(|id| match id.as_str() {
                        "9TESTADDON01" | "9TESTADDON02" => addon_entry(id, "9TESTPARENT0"),
                        "9OTHERGAME01" => addon_entry(id, "9OTHERPARENT"),
                        _ => serde_json::json!({"ProductId": id}),
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let collection = || async {
            Ok::<_, &'static str>(HashSet::from([
                "9TESTADDON01".to_string(),
                "9OTHERGAME01".to_string(),
            ]))
        };
        assert!(
            binding
                .owned_addon("9TESTADDON01", catalog, collection)
                .await,
            "owned add-on of this title"
        );
        assert!(
            binding
                .owned_addon("9testaddon01", catalog, collection)
                .await,
            "case does not matter"
        );
        assert!(
            !binding
                .owned_addon("9TESTADDON02", catalog, collection)
                .await,
            "an add-on the account does not own"
        );
        assert!(
            !binding
                .owned_addon("9OTHERGAME01", catalog, collection)
                .await,
            "owned, but another title's add-on"
        );
        assert!(
            !binding
                .owned_addon("9TESTPARENT0", catalog, collection)
                .await,
            "the title is checked by its licence, not here"
        );
        assert!(
            !binding.owned_addon("bad", catalog, collection).await,
            "not a Store ID"
        );
    }

    #[tokio::test]
    async fn any_failure_leaves_a_licence_only_addon_unowned() {
        let binding = Entitlement::fixture("9TESTPARENT0");
        let catalog = |ids: Vec<String>| async move {
            Ok::<_, &'static str>(
                ids.iter()
                    .map(|id| addon_entry(id, "9TESTPARENT0"))
                    .collect::<Vec<_>>(),
            )
        };
        let no_catalog = |_: Vec<String>| async { Err::<Vec<Value>, _>("offline") };
        let owns_it =
            || async { Ok::<_, &'static str>(HashSet::from(["9TESTADDON01".to_string()])) };
        let no_collection = || async { Err::<HashSet<String>, _>("refused") };
        assert!(
            !binding
                .owned_addon("9TESTADDON01", no_catalog, owns_it)
                .await
        );
        assert!(
            !binding
                .owned_addon("9TESTADDON01", catalog, no_collection)
                .await
        );
        // A failed fetch is not remembered as an answer.
        assert!(binding.owned_addon("9TESTADDON01", catalog, owns_it).await);
    }
    #[tokio::test]
    async fn cached_grant_stays_bound_to_title_and_current_store_credentials() {
        let context = crate::simple_context::tests::context("owner-cache", "player-cache");
        let owner = context.store_context().tokens().clone();
        let binding = Entitlement {
            product: "9TESTROLE0ID".into(),
            content: "00000000-0000-0000-0000-000000000001".into(),
            cached: tokio::sync::Mutex::new(Some(Check {
                at: Instant::now(),
                valid: true,
                granted: Some(Instant::now()),
            })),
            family: Default::default(),
            owned: Default::default(),
            related: Default::default(),
        };
        assert!(binding.valid("9TESTROLE0ID", &context.client, &owner).await);
        assert!(!binding.valid("9OTHERROLE00", &context.client, &owner).await);
        context.tokens().remove_user().unwrap();
        assert!(binding.valid("9TESTROLE0ID", &context.client, &owner).await);
        owner.remove_user().unwrap();
        assert!(!binding.valid("9TESTROLE0ID", &context.client, &owner).await);
    }

    #[tokio::test]
    async fn related_packages_keep_separate_grants_and_refuse_unbound_products() {
        let context = crate::simple_context::tests::context("related-owner", "related-player");
        let owner = context.store_context().tokens().clone();
        let mut binding = Entitlement::fixture("9TESTROLE0ID");
        let root = Arc::get_mut(&mut binding).unwrap();
        root.related = Entitlement::related_from_json(r#"{"9TESTADDON01":"00000000-0000-0000-0000-000000000002","9TESTADDON02":"00000000-0000-0000-0000-000000000003"}"#).unwrap();
        *root.related["9TESTADDON01"].cached.lock().await = Some(Check {
            at: Instant::now(),
            valid: true,
            granted: Some(Instant::now()),
        });
        assert!(root.valid("9TESTADDON01", &context.client, &owner).await);
        assert!(!root.valid("9TESTROLE0ID", &context.client, &owner).await);
        assert!(!root.valid("9TESTADDON02", &context.client, &owner).await);
        assert!(!root.valid("9TESTOTHER00", &context.client, &owner).await);
        context.store_context().tokens().remove_user().unwrap();
        assert!(!root.valid("9TESTADDON01", &context.client, &owner).await);
    }

    #[test]
    fn related_binding_requires_product_and_content_identities() {
        assert!(
            Entitlement::related_from_json(r#"{"bad":"00000000-0000-0000-0000-000000000001"}"#)
                .is_err()
        );
        assert!(Entitlement::related_from_json(r#"{"9TESTADDON01":"bad"}"#).is_err());
        assert!(Entitlement::related_from_json(r#"{"9TESTADDON01":"00000000-0000-0000-0000-000000000001","9testaddon01":"00000000-0000-0000-0000-000000000002"}"#).is_err());
    }

    /// A refresh that fails -- here because the fixture has no device
    /// credentials, as a network failure would -- keeps a recent grant, and
    /// lets one older than the grace period go.
    #[tokio::test]
    async fn a_verified_grant_survives_failed_checks_only_for_the_grace_period() {
        let context = crate::simple_context::tests::context("owner-grace", "player-grace");
        let owner = context.store_context().tokens().clone();
        let binding = |granted_ago: Duration| {
            let now = Instant::now();
            Some(Entitlement {
                product: "9TESTROLE0ID".into(),
                content: "00000000-0000-0000-0000-000000000001".into(),
                cached: tokio::sync::Mutex::new(Some(Check {
                    at: now.checked_sub(Duration::from_secs(61))?,
                    valid: true,
                    granted: Some(now.checked_sub(granted_ago)?),
                })),
                family: Default::default(),
                owned: Default::default(),
                related: Default::default(),
            })
        };
        if let Some(recent) = binding(Duration::from_secs(120)) {
            assert!(recent.valid("9testrole0id", &context.client, &owner).await);
        }
        // A machine up for less than the grace period cannot hold an older
        // instant; the check is skipped there rather than faked.
        if let Some(expired) = binding(GRACE + Duration::from_secs(1)) {
            assert!(!expired.valid("9TESTROLE0ID", &context.client, &owner).await);
        }
        let never = Entitlement::fixture("9TESTROLE0ID");
        assert!(!never.valid("9TESTROLE0ID", &context.client, &owner).await);
    }
}
