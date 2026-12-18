//! An HTTPS request over the mixnet for a consumer: a GET, or a POST of a
//! JSON body.
//!
//! The call makes one attempt and records exit health only when a
//! response arrives.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use zl_netutils::conduit::{ConduitDial, MixnetConduit};
use zl_netutils::socks5_fetch::{HttpResponse, HttpResponseError, Socks5FetchError};

use crate::mixnet::acquire::TransportError;
use crate::mixnet::pools::Pools;
use crate::mixnet::roles::Role;
use crate::mixnet::speed::Member;

/// The maximum time to establish the connection.
pub const FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const MIB: usize = 1024 * 1024;

/// The maximum size of a response body, in bytes.
pub const FETCH_BODY_LIMIT: usize = MIB;

/// The largest body limit a caller may ask of a POST, in bytes.
pub const POST_BODY_LIMIT_MAX: usize = 4 * MIB;

/// Acquires a client on the fetch exit and its SOCKS5 address. The first
/// run of a session uses the client that boot verified. Each later run
/// creates a new client.
pub(crate) async fn acquire_fetch_client(
    pools: Arc<Pools>,
) -> Result<(Member, SocketAddr), TransportError> {
    let acquirer = pools.acquirer().ok_or(TransportError::NoAcquirer)?;
    let created = pools
        .conduit_for(Role::PriceFetch, acquirer.as_ref())
        .await?;
    let member = Member::new(created.transport, created.lease);
    let addr = member.addr().ok_or(TransportError::DiedBeforeUse)?;
    Ok((member, addr))
}

/// - Spawns a task that retires `member`.
pub(crate) fn close_unrecorded(member: Member) {
    tokio::spawn(async move {
        member.retire().await;
    });
}

/// - Spawns a task that probes the Sentinel through `member` over the
///   network, until `pools` ends its arbitrations.
/// - Convicts the exit of `member` in `pools` when the Sentinel is silent.
/// - Retires `member` in that task.
pub(crate) fn close_arbitrated(pools: Arc<Pools>, member: Member) {
    let ended = pools.arbitration_end();
    tokio::spawn(async move {
        pools.retire_arbitrated(member, ended).await;
    });
}

fn suspects_exit(failure: &MixnetFetchError) -> bool {
    matches!(failure, MixnetFetchError::Request(_))
}

/// The result of a fetch over the mixnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixnetFetch {
    /// The HTTP status code.
    pub status: u16,
    /// The response body as text.
    pub body: String,
    /// The time from the start of the call to the response.
    pub round_trip: Duration,
    /// The local SOCKS5 address that the request used.
    pub via_socks5: String,
}

/// The reason a fetch over the mixnet returned no response.
#[derive(Debug, thiserror::Error)]
pub enum MixnetFetchError {
    /// The URL is not `https` on port 443.
    #[error("fetch targets must be https on port 443; got '{0}'")]
    Ineligible(http::Uri),
    /// The timeout is zero.
    #[error("the fetch timeout must be greater than zero")]
    ZeroTimeout,
    /// The body limit asked of a POST is over [`POST_BODY_LIMIT_MAX`].
    #[error("a POST body limit is at most {POST_BODY_LIMIT_MAX} bytes; got {0}")]
    BodyLimitTooLarge(usize),
    /// The deadline passed before the request started.
    #[error("the fetch exceeded its {}ms deadline before the request started", timeout.as_millis())]
    DeadlineExceeded {
        /// The timeout of the call.
        timeout: Duration,
    },
    /// No client could be acquired.
    #[error("the fetch acquired no client.")]
    Transport(#[source] TransportError),
    /// The request failed.
    #[error(transparent)]
    Request(Box<Socks5FetchError>),
    /// The body is larger than the limit of the call.
    #[error("the response body is larger than {limit} bytes")]
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
}

impl From<HttpResponseError> for MixnetFetchError {
    fn from(error: HttpResponseError) -> Self {
        match error {
            HttpResponseError::Transport(failure) => Self::Request(Box::new(failure)),
            HttpResponseError::BodyTooLarge { limit } => Self::BodyTooLarge { limit },
        }
    }
}

/// What one request sends: the URL, the JSON body of a POST (none for a
/// GET), the deadline of the whole call, the longest the connection may take
/// within it, and the largest body it accepts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FetchRequest<'a> {
    pub(crate) url: &'a http::Uri,
    pub(crate) json_body: Option<&'a str>,
    pub(crate) timeout: Duration,
    pub(crate) connect_timeout: Duration,
    pub(crate) body_limit: usize,
}

impl FetchRequest<'_> {
    /// The refusals that need no route: a URL the exit policy rejects, a zero
    /// timeout, a body limit above [`POST_BODY_LIMIT_MAX`].
    pub(crate) fn check(&self) -> Result<(), MixnetFetchError> {
        if !crate::mixnet::probe::probe_eligible(self.url) {
            return Err(MixnetFetchError::Ineligible(self.url.clone()));
        }
        if self.timeout.is_zero() {
            return Err(MixnetFetchError::ZeroTimeout);
        }
        if self.body_limit > POST_BODY_LIMIT_MAX {
            return Err(MixnetFetchError::BodyLimitTooLarge(self.body_limit));
        }
        Ok(())
    }
}

async fn request_by_deadline(
    dial: ConduitDial,
    request: FetchRequest<'_>,
    deadline: tokio::time::Instant,
) -> Result<HttpResponse, MixnetFetchError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(MixnetFetchError::DeadlineExceeded {
            timeout: request.timeout,
        });
    }
    let url = request.url.to_string();
    let connect_timeout = remaining.min(request.connect_timeout);
    Ok(match request.json_body {
        None => {
            dial.fetch_response(&url, remaining, connect_timeout, request.body_limit)
                .await?
        }
        Some(body) => {
            dial.post_json_response(&url, body, remaining, connect_timeout, request.body_limit)
                .await?
        }
    })
}

/// - Acquires a mixnet client for this call when the session can create
///   one, else dials `session_dial`.
/// - Sends one request over the mixnet.
/// - Spawns a task that retires the acquired client, convicting its exit
///   when the request failed in transit.
pub(crate) async fn fetch_url(
    pools: &Arc<Pools>,
    session_dial: ConduitDial,
    request: FetchRequest<'_>,
) -> Result<MixnetFetch, MixnetFetchError> {
    let timeout = request.timeout;
    let dispatched = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    let acquired = if pools.acquirer().is_some() {
        let client = tokio::time::timeout_at(deadline, acquire_fetch_client(pools.clone()))
            .await
            .map_err(|_| MixnetFetchError::DeadlineExceeded { timeout })?
            .map_err(MixnetFetchError::Transport)?;
        Some(client)
    } else {
        None
    };
    let dial = match &acquired {
        Some((_, addr)) => MixnetConduit::over(*addr).dial(),
        None => session_dial,
    };
    let via_socks5 = dial.socks5().to_string();
    let response = request_by_deadline(dial, request, deadline).await;
    if let Some((member, _)) = acquired {
        match &response {
            Err(failure) if suspects_exit(failure) => close_arbitrated(pools.clone(), member),
            Ok(_) | Err(_) => close_unrecorded(member),
        }
    }
    let response = response?;
    Ok(MixnetFetch {
        status: response.status,
        body: response.body,
        round_trip: dispatched.elapsed(),
        via_socks5,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_over_the_limit_keeps_its_limit_across_the_conversion() {
        let converted = MixnetFetchError::from(HttpResponseError::BodyTooLarge { limit: 8 });
        assert!(matches!(
            converted,
            MixnetFetchError::BodyTooLarge { limit: 8 }
        ));
    }

    const A_TIMEOUT: Duration = Duration::from_millis(1);

    fn get(url: &http::Uri, timeout: Duration) -> FetchRequest<'_> {
        FetchRequest {
            url,
            json_body: None,
            timeout,
            connect_timeout: FETCH_CONNECT_TIMEOUT,
            body_limit: FETCH_BODY_LIMIT,
        }
    }

    const ZNS_URL: &str = "https://light.zcash.me/zns-testnet";
    const RPC_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"resolve","params":{}}"#;

    fn post(url: &http::Uri, timeout: Duration, body_limit: usize) -> FetchRequest<'_> {
        FetchRequest {
            url,
            json_body: Some(RPC_BODY),
            timeout,
            connect_timeout: timeout,
            body_limit,
        }
    }

    #[test]
    fn a_post_within_the_rules_passes_the_check() {
        let url: http::Uri = ZNS_URL.parse().expect("static uri");
        assert!(post(&url, A_TIMEOUT, POST_BODY_LIMIT_MAX).check().is_ok());
        assert!(get(&url, A_TIMEOUT).check().is_ok());
    }

    #[test]
    fn a_post_body_limit_above_the_maximum_is_refused() {
        let url: http::Uri = ZNS_URL.parse().expect("static uri");
        let refusal = post(&url, A_TIMEOUT, POST_BODY_LIMIT_MAX + 1)
            .check()
            .expect_err("a limit above the server's own maximum must refuse");
        assert!(matches!(
            refusal,
            MixnetFetchError::BodyLimitTooLarge(limit) if limit == POST_BODY_LIMIT_MAX + 1
        ));
    }

    #[test]
    fn a_post_with_a_zero_timeout_is_refused() {
        let url: http::Uri = ZNS_URL.parse().expect("static uri");
        let refusal = post(&url, Duration::ZERO, POST_BODY_LIMIT_MAX)
            .check()
            .expect_err("a zero timeout must refuse");
        assert!(matches!(refusal, MixnetFetchError::ZeroTimeout));
    }

    #[test]
    fn a_post_to_anything_but_https_on_443_is_refused() {
        for url in [
            "http://light.zcash.me/zns-testnet",
            "https://light.zcash.me:8443/zns-testnet",
        ] {
            let url: http::Uri = url.parse().expect("static uri");
            let refusal = post(&url, A_TIMEOUT, POST_BODY_LIMIT_MAX)
                .check()
                .expect_err("the exit policy allows https on 443 only");
            assert!(matches!(refusal, MixnetFetchError::Ineligible(_)), "{url}");
        }
    }

    #[test]
    fn a_failure_that_never_used_the_exit_does_not_suspect_it() {
        assert!(!suspects_exit(&MixnetFetchError::DeadlineExceeded {
            timeout: A_TIMEOUT
        }));
    }

    #[test]
    fn a_body_over_the_limit_does_not_suspect_the_exit_that_carried_it() {
        assert!(!suspects_exit(&MixnetFetchError::BodyTooLarge {
            limit: FETCH_BODY_LIMIT
        }));
    }

    #[tokio::test]
    async fn a_request_that_failed_in_transit_suspects_the_exit() {
        let conduit = MixnetConduit::over("127.0.0.1:1".parse().expect("a static address"));
        let url: http::Uri = "https://rates.test/latest".parse().expect("static uri");

        let failure = request_by_deadline(
            conduit.dial(),
            get(&url, FETCH_CONNECT_TIMEOUT),
            tokio::time::Instant::now() + FETCH_CONNECT_TIMEOUT,
        )
        .await
        .expect_err("nothing listens on the conduit's port");

        assert!(matches!(failure, MixnetFetchError::Request(_)));
        assert!(suspects_exit(&failure));
    }

    #[tokio::test]
    async fn a_deadline_that_already_elapsed_refuses_before_any_request() {
        let conduit = MixnetConduit::over("127.0.0.1:1".parse().expect("a static address"));
        let url: http::Uri = "https://rates.test/latest".parse().expect("static uri");
        let timeout = Duration::from_millis(1);

        let error = request_by_deadline(
            conduit.dial(),
            get(&url, timeout),
            tokio::time::Instant::now(),
        )
        .await
        .expect_err("no time remains for the request");
        assert!(
            matches!(error, MixnetFetchError::DeadlineExceeded { timeout: given } if given == timeout),
            "the refusal must report the caller's deadline: {error}"
        );
    }
}
