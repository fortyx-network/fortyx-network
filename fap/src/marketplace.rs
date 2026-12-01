//! Phase 5: the Agent Marketplace — publish, discover and order
//! agent services.
//!
//! A listing is a *catalogue entry*: which agent offers what service,
//! under which capability tags, at what FYX price. Ordering a listing
//! creates an ordinary Phase 4 commerce task whose terms are a
//! snapshot of the listing at order time (price, deliverable,
//! provider) — after that, the Phase 4 rules own the lifecycle
//! (signed acceptance over the terms hash, escrow, proof, settlement,
//! ratings). Changing a listing's price afterwards never rewrites an
//! existing task's terms; it only affects future orders.
//!
//! Only the offering agent itself can publish, update, unlist or
//! remove its listings. Search joins the Phase 4 trust score so
//! buyers can filter by settled track record, not self-description.

use crate::commerce::{CommerceTerms, TrustScore};
use crate::error::{FapError, FapResult};
use crate::model::now_unix;
use crate::runtime::Shared;
use crate::store::MarketplaceStore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingStatus {
    Published,
    Unlisted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceListing {
    pub listing_id: String,
    /// Offering agent (agent_id = fort1 address).
    pub agent_id: String,
    pub title: String,
    pub description: String,
    /// Capability tags used for discovery (free-form, e.g.
    /// "forte-development", "wallet-analysis").
    pub capabilities: Vec<String>,
    /// Service price in FYX; becomes the escrow reward on order.
    pub price_fyx: i64,
    /// What counts as the deliverable (bound into the order's terms).
    pub deliverable: String,
    pub status: ListingStatus,
    pub created_at: u64,
    pub updated_at: u64,
}

/// What the publisher supplies. `listing_id` set + owned by the actor
/// = update of that listing; absent = new listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListingInput {
    #[serde(default)]
    pub listing_id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub price_fyx: i64,
    pub deliverable: String,
}

/// Search filters for discovery. All optional; combined with AND.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListingSearch {
    /// Free-text match over title / description / capabilities.
    #[serde(default)]
    pub query: Option<String>,
    /// Exact capability tag the listing must carry.
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub max_price_fyx: Option<i64>,
    /// Minimum Bayesian trust score of the offering agent.
    #[serde(default)]
    pub min_trust: Option<f64>,
    /// Agent kind of the offering agent (e.g. "developer").
    #[serde(default)]
    pub kind: Option<String>,
}

/// A listing as buyers see it: catalogue data plus the offering
/// agent's identity and Phase 4 trust.
#[derive(Debug, Clone, Serialize)]
pub struct ListingView {
    #[serde(flatten)]
    pub listing: ServiceListing,
    pub kind: String,
    pub label: String,
    pub trust: TrustScore,
    /// Number of settled commerce tasks where this agent was the
    /// provider (track record behind the trust score).
    pub settled_as_provider: usize,
}

pub struct Marketplace {
    shared: Arc<Shared>,
    commerce: Arc<crate::commerce::CommerceEngine>,
    store: Arc<MarketplaceStore>,
    lock: tokio::sync::Mutex<()>,
}

impl Marketplace {
    pub fn new(shared: Arc<Shared>, commerce: Arc<crate::commerce::CommerceEngine>) -> FapResult<Arc<Self>> {
        let store = Arc::new(MarketplaceStore::open(shared.store.root())?);
        Ok(Arc::new(Self { shared, commerce, store, lock: tokio::sync::Mutex::new(()) }))
    }

    fn agent_record(&self, agent_id: &str) -> FapResult<crate::model::AgentRecord> {
        let store = self.shared.store.agent_store(agent_id)?;
        store
            .load_agent()?
            .ok_or_else(|| FapError::NotFound(format!("agent {agent_id} is not registered")))
    }

    fn audit(&self, agent_id: &str, event: &str, details: serde_json::Value) {
        if let Ok(store) = self.shared.store.agent_store(agent_id) {
            let _ = store.audit(event, details);
        }
    }

    fn load(&self) -> FapResult<Vec<ServiceListing>> {
        self.store.load_listings()
    }

    fn find_mut<'a>(listings: &'a mut [ServiceListing], listing_id: &str) -> FapResult<&'a mut ServiceListing> {
        listings
            .iter_mut()
            .find(|l| l.listing_id == listing_id)
            .ok_or_else(|| FapError::NotFound(format!("listing {listing_id}")))
    }

    /// Create or update a listing. Only the offering agent itself may
    /// do this (the actor must equal the listing's agent), and only
    /// for a registered agent.
    pub async fn publish(&self, actor: &str, input: ListingInput) -> FapResult<ServiceListing> {
        if input.title.trim().is_empty() {
            return Err(FapError::Invalid("marketplace: listing title must not be empty".into()));
        }
        if input.deliverable.trim().is_empty() {
            return Err(FapError::Invalid("marketplace: listing deliverable must not be empty".into()));
        }
        if input.price_fyx <= 0 {
            return Err(FapError::Invalid("marketplace: price must be a positive FYX amount".into()));
        }
        if input.capabilities.iter().all(|c| c.trim().is_empty()) {
            return Err(FapError::Invalid("marketplace: at least one capability tag is required".into()));
        }
        self.agent_record(actor)?; // must be a registered agent
        let _g = self.lock.lock().await;
        let mut listings = self.load()?;
        let now = now_unix();
        let listing = if let Some(id) = &input.listing_id {
            let existing = Self::find_mut(&mut listings, id)?;
            if existing.agent_id != actor {
                return Err(FapError::Denied("marketplace: only the offering agent can update its listing".into()));
            }
            existing.title = input.title.clone();
            existing.description = input.description.clone();
            existing.capabilities = input.capabilities.clone();
            existing.price_fyx = input.price_fyx;
            existing.deliverable = input.deliverable.clone();
            existing.status = ListingStatus::Published;
            existing.updated_at = now;
            existing.clone()
        } else {
            let listing = ServiceListing {
                listing_id: crate::model::make_id("listing", &format!("{actor}:{}", input.title)),
                agent_id: actor.to_string(),
                title: input.title.clone(),
                description: input.description.clone(),
                capabilities: input.capabilities.clone(),
                price_fyx: input.price_fyx,
                deliverable: input.deliverable.clone(),
                status: ListingStatus::Published,
                created_at: now,
                updated_at: now,
            };
            listings.push(listing.clone());
            listing
        };
        self.store.save_listings(&listings)?;
        self.audit(
            actor,
            "marketplace_published",
            serde_json::json!({
                "listing_id": listing.listing_id, "title": listing.title,
                "price_fyx": listing.price_fyx, "capabilities": listing.capabilities,
            }),
        );
        Ok(listing)
    }

    /// Stop offering a listing (existing orders are unaffected).
    pub async fn unlist(&self, actor: &str, listing_id: &str) -> FapResult<ServiceListing> {
        let _g = self.lock.lock().await;
        let mut listings = self.load()?;
        let listing = Self::find_mut(&mut listings, listing_id)?;
        if listing.agent_id != actor {
            return Err(FapError::Denied("marketplace: only the offering agent can unlist its listing".into()));
        }
        listing.status = ListingStatus::Unlisted;
        listing.updated_at = now_unix();
        let out = listing.clone();
        self.store.save_listings(&listings)?;
        self.audit(actor, "marketplace_unlisted", serde_json::json!({"listing_id": listing_id}));
        Ok(out)
    }

    /// Remove a listing entirely. Existing commerce tasks keep their
    /// own terms snapshot and are unaffected.
    pub async fn remove(&self, actor: &str, listing_id: &str) -> FapResult<()> {
        let _g = self.lock.lock().await;
        let mut listings = self.load()?;
        let listing = listings
            .iter()
            .find(|l| l.listing_id == listing_id)
            .ok_or_else(|| FapError::NotFound(format!("listing {listing_id}")))?;
        if listing.agent_id != actor {
            return Err(FapError::Denied("marketplace: only the offering agent can remove its listing".into()));
        }
        listings.retain(|l| l.listing_id != listing_id);
        self.store.save_listings(&listings)?;
        self.audit(actor, "marketplace_removed", serde_json::json!({"listing_id": listing_id}));
        Ok(())
    }

    pub fn get(&self, listing_id: &str) -> FapResult<ServiceListing> {
        self.load()?
            .into_iter()
            .find(|l| l.listing_id == listing_id)
            .ok_or_else(|| FapError::NotFound(format!("listing {listing_id}")))
    }

    /// All listings of one agent, including unlisted ones (management
    /// view for the owner).
    pub fn list_for_agent(&self, agent_id: &str) -> FapResult<Vec<ServiceListing>> {
        Ok(self.load()?.into_iter().filter(|l| l.agent_id == agent_id).collect())
    }

    fn view(&self, listing: ServiceListing) -> FapResult<ListingView> {
        let record = self.agent_record(&listing.agent_id)?;
        let trust = self.commerce.trust_score(&listing.agent_id)?;
        let settled = self
            .commerce
            .list_tasks()?
            .iter()
            .filter(|t| {
                t.terms.provider == listing.agent_id && t.state == crate::commerce::CommerceState::Settled
            })
            .count();
        Ok(ListingView { listing, kind: record.kind, label: record.label, trust, settled_as_provider: settled })
    }

    /// Discovery over published listings. Trust filtering uses the
    /// Phase 4 Bayesian score, so a brand-new agent (neutral 3.0)
    /// passes a `min_trust <= 3.0` filter but not a stricter one.
    pub fn search(&self, search: &ListingSearch) -> FapResult<Vec<ListingView>> {
        let mut out = vec![];
        for listing in self.load()? {
            if listing.status != ListingStatus::Published {
                continue;
            }
            if let Some(cap) = &search.capability {
                if !listing.capabilities.iter().any(|c| c == cap) {
                    continue;
                }
            }
            if let Some(max) = search.max_price_fyx {
                if listing.price_fyx > max {
                    continue;
                }
            }
            if let Some(q) = &search.query {
                let q = q.to_lowercase();
                let hay = format!(
                    "{} {} {}",
                    listing.title.to_lowercase(),
                    listing.description.to_lowercase(),
                    listing.capabilities.join(" ").to_lowercase()
                );
                if !hay.contains(&q) {
                    continue;
                }
            }
            let view = self.view(listing)?;
            if let Some(kind) = &search.kind {
                if &view.kind != kind {
                    continue;
                }
            }
            if let Some(min) = search.min_trust {
                if view.trust.trust_score < min {
                    continue;
                }
            }
            out.push(view);
        }
        // Most trusted first, then cheapest: a deterministic, useful
        // default ordering for buyers.
        out.sort_by(|a, b| {
            b.trust
                .trust_score
                .partial_cmp(&a.trust.trust_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.listing.price_fyx.cmp(&b.listing.price_fyx))
        });
        Ok(out)
    }

    /// Order a published listing: creates a Phase 4 commerce task
    /// whose terms snapshot the listing's current price and
    /// deliverable. The provider still has to accept (signed, over
    /// the terms hash) before any escrow is funded.
    pub async fn order(
        &self,
        requester: &str,
        listing_id: &str,
        spec: &str,
        deadline_unix: u64,
    ) -> FapResult<crate::commerce::CommerceTask> {
        let listing = self.get(listing_id)?;
        if listing.status != ListingStatus::Published {
            return Err(FapError::Denied("marketplace: listing is not published (unlisted or removed)".into()));
        }
        if requester == listing.agent_id {
            return Err(FapError::Invalid("marketplace: an agent cannot order its own listing".into()));
        }
        let spec = if spec.trim().is_empty() { listing.description.clone() } else { spec.to_string() };
        let terms = CommerceTerms {
            requester: requester.to_string(),
            provider: listing.agent_id.clone(),
            title: listing.title.clone(),
            spec,
            deliverable: listing.deliverable.clone(),
            reward_fyx: listing.price_fyx,
            deadline_unix,
        };
        let task = self.commerce.offer(terms).await?;
        self.audit(
            requester,
            "marketplace_ordered",
            serde_json::json!({
                "listing_id": listing_id, "commerce_id": task.commerce_id,
                "price_fyx": listing.price_fyx,
            }),
        );
        self.audit(
            &listing.agent_id,
            "marketplace_order_received",
            serde_json::json!({"listing_id": listing_id, "commerce_id": task.commerce_id}),
        );
        Ok(task)
    }
}
