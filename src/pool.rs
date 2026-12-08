//! Several credentials for one upstream, taken in turn.
//!
//! An upstream with a `pool` holds `1 + pool.len()` credentials for the same
//! service. Each request starts on the next one in rotation, so N keys share
//! the load evenly; a credential the upstream answers with `429` (rate limited)
//! or `401` (rejected) is set aside for a while and the same request is sent
//! again on the next one, so an agent sees one exhausted key as nothing at all
//! rather than as an error it has to retry itself.
//!
//! The proxy and the MCP gateway both send through [`send`], so the two
//! surfaces cannot disagree about which key a request went out on or when one
//! is given a rest. An upstream without a pool goes through the same function
//! and makes exactly one attempt on `auth`, as it always did.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http::StatusCode;

use crate::config::UpstreamConfig;
use crate::state::AppState;

/// How long a rate-limited credential rests when the upstream did not say.
pub const DEFAULT_RATE_LIMIT_REST: Duration = Duration::from_secs(30);
/// How long a credential the upstream rejected rests before it is tried again.
/// Long enough not to spend a request on it every turn of the rotation; short
/// enough that a key rotated behind its reference comes back by itself.
pub const REJECTED_REST: Duration = Duration::from_secs(300);
/// The longest any credential is set aside, whatever `retry-after` says.
pub const MAX_REST: Duration = Duration::from_secs(600);

/// Where each pooled upstream's rotation stands. Process state, not policy:
/// it starts over on restart, and a reload that changes a pool's size starts
/// that pool over.
#[derive(Default)]
pub struct Rotation {
    pools: Mutex<HashMap<String, Cursor>>,
}

struct Cursor {
    next: usize,
    /// Per credential: rested until this instant.
    resting: Vec<Option<Instant>>,
}

impl Rotation {
    /// The order to try `upstream`'s `count` credentials in for one request,
    /// and the rotation advanced by one.
    ///
    /// Credentials that are not resting come first, in rotation order from the
    /// cursor. Resting ones follow, the soonest-rested first: when every key is
    /// exhausted the request still goes out on the one most likely to answer,
    /// rather than being refused by the proxy on the upstream's behalf.
    pub fn order(&self, upstream: &str, count: usize) -> Vec<usize> {
        if count <= 1 {
            return vec![0];
        }
        let now = Instant::now();
        let mut pools = self.pools.lock().expect("rotation lock");
        let cursor = pools
            .entry(upstream.to_string())
            .or_insert_with(|| Cursor::new(count));
        if cursor.resting.len() != count {
            *cursor = Cursor::new(count);
        }
        let start = cursor.next % count;
        cursor.next = (start + 1) % count;

        let rotation = (0..count).map(|offset| (start + offset) % count);
        let (mut ready, mut resting): (Vec<usize>, Vec<usize>) =
            rotation.partition(|&i| cursor.resting[i].is_none_or(|until| until <= now));
        resting.sort_by_key(|&i| cursor.resting[i]);
        ready.append(&mut resting);
        ready
    }

    /// Set credential `index` of `upstream` aside for `rest`.
    pub fn rest(&self, upstream: &str, count: usize, index: usize, rest: Duration) {
        let mut pools = self.pools.lock().expect("rotation lock");
        let cursor = pools
            .entry(upstream.to_string())
            .or_insert_with(|| Cursor::new(count));
        if cursor.resting.len() != count {
            *cursor = Cursor::new(count);
        }
        if let Some(slot) = cursor.resting.get_mut(index) {
            *slot = Some(Instant::now() + rest.min(MAX_REST));
        }
    }

    /// Credentials of `upstream` resting right now, for diagnostics and tests.
    pub fn resting(&self, upstream: &str) -> Vec<usize> {
        let now = Instant::now();
        let pools = self.pools.lock().expect("rotation lock");
        pools
            .get(upstream)
            .map(|cursor| {
                (0..cursor.resting.len())
                    .filter(|&i| cursor.resting[i].is_some_and(|until| until > now))
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Cursor {
    fn new(count: usize) -> Self {
        Cursor {
            next: 0,
            resting: vec![None; count],
        }
    }
}

/// Whether an answer means *this credential* should rest, and for how long.
///
/// `429` is the credential's quota; `401` is the credential itself. Nothing
/// else qualifies: a `403` is as often about the resource as about the key, a
/// `5xx` (Anthropic's `529 overloaded` included) is the service, and resting a
/// healthy key for either would only move the same failure onto the next one.
pub fn rest_for(status: StatusCode, headers: &http::HeaderMap) -> Option<Duration> {
    match status {
        StatusCode::TOO_MANY_REQUESTS => Some(
            retry_after(headers)
                .unwrap_or(DEFAULT_RATE_LIMIT_REST)
                .min(MAX_REST),
        ),
        StatusCode::UNAUTHORIZED => Some(REJECTED_REST),
        _ => None,
    }
}

/// `retry-after` in seconds. The HTTP-date form is not read: no API this
/// proxy fronts sends it on a 429, and a wrong guess only costs the default.
fn retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let value = headers.get(http::header::RETRY_AFTER)?.to_str().ok()?;
    let seconds: f64 = value.trim().parse().ok()?;
    (seconds.is_finite() && seconds >= 0.0).then(|| Duration::from_secs_f64(seconds))
}

/// A response, and which of the upstream's credentials it came back on.
pub struct Sent {
    pub response: reqwest::Response,
    /// Index into `auth` + `pool`; `None` for an upstream that does not pool.
    pub credential: Option<usize>,
    /// Earlier attempts this request made on credentials that were then set
    /// aside: `(credential, status)`.
    pub set_aside: Vec<(usize, u16)>,
}

pub enum SendError {
    /// A credential reference did not resolve.
    Credential(anyhow::Error),
    /// The upstream did not answer.
    Upstream(reqwest::Error),
}

/// Attach a credential and send — the one place either surface does both.
///
/// `request` is everything but the credential. For a pooled upstream it is
/// cloned per attempt, which needs a body already in memory; both surfaces
/// buffer theirs before they get here. A request that cannot be cloned gets
/// one attempt, on the first credential in rotation.
pub async fn send(
    state: &AppState,
    upstream: &UpstreamConfig,
    request: reqwest::Request,
) -> Result<Sent, SendError> {
    let count = upstream.credential_count();
    let order = state.rotation.order(&upstream.name, count);
    let mut set_aside = Vec::new();
    let mut pending = Some(request);

    for (attempt, &index) in order.iter().enumerate() {
        let last = attempt + 1 == order.len();
        let Some(template) = pending.take() else {
            break;
        };
        // Keep a copy for the next attempt before this one consumes it.
        let mut outbound = if last {
            template
        } else {
            match template.try_clone() {
                Some(copy) => {
                    pending = Some(template);
                    copy
                }
                None => template,
            }
        };
        let auth = upstream.credential(index);
        state
            .injector
            .apply(&upstream.name, &auth, &mut outbound)
            .await
            .map_err(SendError::Credential)?;

        let response = state
            .http()
            .execute(outbound)
            .await
            .map_err(SendError::Upstream)?;

        // A minted token the upstream just rejected is worth nothing; which
        // answers mean that is the injector's to decide, not this function's.
        state
            .injector
            .note_upstream_status(&upstream.name, response.status(), &auth);

        if count > 1 {
            if let Some(rest) = rest_for(response.status(), response.headers()) {
                state.rotation.rest(&upstream.name, count, index, rest);
                tracing::warn!(
                    upstream = %upstream.name,
                    credential = index,
                    status = response.status().as_u16(),
                    rest_secs = rest.as_secs(),
                    "pooled credential set aside"
                );
                if pending.is_some() {
                    set_aside.push((index, response.status().as_u16()));
                    continue;
                }
            }
        }

        return Ok(Sent {
            response,
            credential: (count > 1).then_some(index),
            set_aside,
        });
    }
    unreachable!("`order` is never empty and its last attempt always returns")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_is_taken_in_turn() {
        let rotation = Rotation::default();
        let firsts: Vec<usize> = (0..6).map(|_| rotation.order("a", 3)[0]).collect();
        assert_eq!(firsts, [0, 1, 2, 0, 1, 2]);
        assert_eq!(rotation.order("a", 3), [0, 1, 2]);
        assert_eq!(rotation.order("a", 3), [1, 2, 0]);
    }

    #[test]
    fn a_single_credential_is_always_the_only_one() {
        let rotation = Rotation::default();
        assert_eq!(rotation.order("a", 1), [0]);
        assert_eq!(rotation.order("a", 1), [0]);
    }

    #[test]
    fn a_resting_credential_goes_to_the_back() {
        let rotation = Rotation::default();
        rotation.rest("a", 3, 0, Duration::from_secs(60));
        assert_eq!(rotation.order("a", 3), [1, 2, 0]);
        // Cursor is on 1 now; 0 is still resting, so it is still last.
        assert_eq!(rotation.order("a", 3), [1, 2, 0]);
        assert_eq!(rotation.order("a", 3), [2, 1, 0]);
        assert_eq!(rotation.resting("a"), [0]);
    }

    #[test]
    fn when_everything_rests_the_soonest_back_goes_first() {
        let rotation = Rotation::default();
        rotation.rest("a", 3, 0, Duration::from_secs(300));
        rotation.rest("a", 3, 1, Duration::from_secs(10));
        rotation.rest("a", 3, 2, Duration::from_secs(60));
        assert_eq!(rotation.order("a", 3), [1, 2, 0]);
    }

    #[test]
    fn a_pool_that_changes_size_starts_over() {
        let rotation = Rotation::default();
        rotation.rest("a", 2, 1, Duration::from_secs(60));
        assert_eq!(rotation.order("a", 3), [0, 1, 2]);
        assert!(rotation.resting("a").is_empty());
    }

    #[test]
    fn only_quota_and_rejection_set_a_credential_aside() {
        let none = http::HeaderMap::new();
        assert_eq!(
            rest_for(StatusCode::TOO_MANY_REQUESTS, &none),
            Some(DEFAULT_RATE_LIMIT_REST)
        );
        assert_eq!(
            rest_for(StatusCode::UNAUTHORIZED, &none),
            Some(REJECTED_REST)
        );
        for status in [200, 400, 403, 404, 500, 503, 529] {
            assert_eq!(
                rest_for(StatusCode::from_u16(status).unwrap(), &none),
                None,
                "{status}"
            );
        }
    }

    #[test]
    fn retry_after_sets_the_rest_within_bounds() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(
            rest_for(StatusCode::TOO_MANY_REQUESTS, &headers),
            Some(Duration::from_secs(7))
        );
        headers.insert(http::header::RETRY_AFTER, "86400".parse().unwrap());
        assert_eq!(
            rest_for(StatusCode::TOO_MANY_REQUESTS, &headers),
            Some(MAX_REST)
        );
        headers.insert(
            http::header::RETRY_AFTER,
            "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(
            rest_for(StatusCode::TOO_MANY_REQUESTS, &headers),
            Some(DEFAULT_RATE_LIMIT_REST)
        );
    }
}
