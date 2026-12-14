//! Share ordinary execution capacity across chat and media. At saturation,
//! protect part of the same memory budget for currently paid relay accounts.

use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

pub(crate) struct ExecutionSlots {
    shared: Arc<Semaphore>,
    paid: Arc<Semaphore>,
    lookups: Semaphore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Eligibility {
    paid: bool,
}

impl ExecutionSlots {
    pub(crate) fn new(limit: usize) -> Self {
        // Keep at least one general permit for small deployments.
        let reserved = limit.div_ceil(4).min(limit.saturating_sub(1));
        Self {
            shared: Arc::new(Semaphore::new(limit - reserved)),
            paid: Arc::new(Semaphore::new(reserved)),
            lookups: Semaphore::new(limit),
        }
    }

    pub(crate) async fn acquire(
        &self,
        http: &reqwest::Client,
        backend: &str,
        relay: &str,
        cancellation: &CancellationToken,
    ) -> Option<OwnedSemaphorePermit> {
        if cancellation.is_cancelled() {
            return None;
        }
        if let Ok(slot) = self.shared.clone().try_acquire_owned() {
            return Some(slot);
        }
        if self.paid.available_permits() == 0 || relay.is_empty() {
            return None;
        }
        // Never let a speculative lookup occupy a paid execution permit or
        // hold the active-request lock. Bound concurrent probes separately.
        let _lookup = self.lookups.try_acquire().ok()?;
        let eligible = tokio::select! {
            biased;
            () = cancellation.cancelled() => return None,
            result = check_eligibility(http, backend, relay) => result.unwrap_or(false),
        };
        // A shared slot may have been released while the API was answering.
        self.shared.clone().try_acquire_owned().ok().or_else(|| {
            if eligible {
                self.paid.clone().try_acquire_owned().ok()
            } else {
                None
            }
        })
    }
}

async fn check_eligibility(http: &reqwest::Client, backend: &str, relay: &str) -> Option<bool> {
    let mut response = http
        .get(format!("{backend}/api/v1/web-gateway/admission"))
        .bearer_auth(relay)
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > 64 {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(serde_json::from_slice::<Eligibility>(&body).ok()?.paid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::get};
    use tokio::{sync::Notify, task::JoinSet};

    #[tokio::test]
    async fn reserved_capacity_requires_current_positive_eligibility() {
        let api = Router::new()
            .route(
                "/paid/api/v1/web-gateway/admission",
                get(|| async { r#"{"paid":true}"# }),
            )
            .route(
                "/revoked/api/v1/web-gateway/admission",
                get(|| async { (StatusCode::UNAUTHORIZED, r#"{"paid":true}"#) }),
            )
            .route(
                "/invalid/api/v1/web-gateway/admission",
                get(|| async { r#"{"paid":"true"}"# }),
            )
            .route(
                "/large/api/v1/web-gateway/admission",
                get(|| async { format!("{}{}", " ".repeat(64), r#"{"paid":true}"#) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let http = reqwest::Client::new();
        let slots = Arc::new(ExecutionSlots::new(4));
        let _all_shared = slots.shared.clone().try_acquire_many_owned(3).unwrap();
        let token = CancellationToken::new();
        for path in ["revoked", "invalid", "large", "missing"] {
            assert!(
                slots
                    .acquire(&http, &format!("{origin}/{path}"), "fixture", &token)
                    .await
                    .is_none()
            );
        }
        let mut contenders = JoinSet::new();
        for _ in 0..32 {
            let slots = slots.clone();
            let http = http.clone();
            let backend = format!("{origin}/paid");
            let cancellation = token.clone();
            contenders.spawn(async move {
                slots
                    .acquire(&http, &backend, "fixture", &cancellation)
                    .await
            });
        }
        let mut held = vec![];
        while let Some(result) = contenders.join_next().await {
            if let Some(permit) = result.unwrap() {
                held.push(permit);
            }
        }
        assert_eq!(held.len(), 1);
        assert_eq!(slots.paid.available_permits(), 0);
        drop(held);
        assert_eq!(slots.paid.available_permits(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn cancelled_lookup_never_holds_an_execution_permit() {
        let started = Arc::new(Notify::new());
        let signal = Arc::clone(&started);
        let api = Router::new().route(
            "/api/v1/web-gateway/admission",
            get(move || async move {
                signal.notify_one();
                std::future::pending::<String>().await
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let http = reqwest::Client::new();
        let slots = ExecutionSlots::new(2);
        let cancel = CancellationToken::new();
        let _first = slots
            .acquire(&http, &origin, "fixture", &cancel)
            .await
            .unwrap();
        let (slot, ()) = tokio::join!(slots.acquire(&http, &origin, "fixture", &cancel), async {
            tokio::time::timeout(Duration::from_secs(3), started.notified())
                .await
                .unwrap();
            assert_eq!(slots.paid.available_permits(), 1);
            cancel.cancel();
        });
        assert!(slot.is_none());
        assert_eq!(slots.paid.available_permits(), 1);
        assert_eq!(slots.lookups.available_permits(), 2);
        server.abort();
    }
}
