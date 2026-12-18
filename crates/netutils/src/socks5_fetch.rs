#![forbid(unsafe_code)]

use std::sync;
use std::time::Duration;

use crate::diag::{NetOpFailure, NetOpStage, chain_texts};
use crate::dns;

use crate::conduit::ConduitDial;
use crate::crypto::ensure_default_crypto_provider;

/// One conduit-guarded HTTP request that did not return a body.
#[derive(Debug, thiserror::Error)]
#[error("fetch failed at {} to {}", failure.stage, failure.target)]
pub struct Socks5FetchError {
    failure: NetOpFailure,
    #[source]
    source: reqwest::Error,
}

impl Socks5FetchError {
    /// The typed record of which stage failed, against what target.
    pub fn net_op_failure(&self) -> NetOpFailure {
        self.failure.clone()
    }
}

/// The content type of a POST body.
const JSON_CONTENT_TYPE: &str = "application/json";

/// The scheme a SOCKS5 proxy URL carries so the destination host resolves at
/// the exit rather than locally.
const SOCKS5_REMOTE_DNS_SCHEME: &str = "socks5h";

#[derive(Clone, Copy, Debug, Default)]
struct RequestSignals {
    is_timeout: bool,
    is_connect: bool,
    is_status: bool,
    is_decode_or_body: bool,
}

impl RequestSignals {
    fn of(error: &reqwest::Error) -> Self {
        RequestSignals {
            is_timeout: error.is_timeout(),
            is_connect: error.is_connect(),
            is_status: error.is_status(),
            is_decode_or_body: error.is_decode() || error.is_body(),
        }
    }
}

fn classify_stage(
    signals: RequestSignals,
    chain: &[String],
    socks5_proxy: Option<&str>,
    bound: Duration,
) -> NetOpStage {
    let chain_mentions = |needle: &str| {
        chain
            .iter()
            .any(|layer| layer.to_ascii_lowercase().contains(needle))
    };
    if signals.is_timeout {
        return NetOpStage::TimedOut {
            after_ms: bound.as_millis().try_into().unwrap_or(u64::MAX),
        };
    }
    if signals.is_connect && socks5_proxy.is_some_and(chain_mentions) {
        return NetOpStage::LocalProxyConnect;
    }
    if chain_mentions("socks") {
        return NetOpStage::SocksHandshake;
    }
    if chain_mentions("tls") || chain_mentions("certificate") || chain_mentions("handshake") {
        if chain_mentions("handshake eof") {
            return NetOpStage::TunnelTransport;
        }
        return NetOpStage::RemoteTls;
    }
    if signals.is_status {
        return NetOpStage::RemoteHttp;
    }
    if signals.is_decode_or_body {
        return NetOpStage::PayloadDecode;
    }
    if signals.is_connect {
        return NetOpStage::RemoteConnect;
    }
    NetOpStage::TunnelTransport
}

fn classify_error(
    error: &reqwest::Error,
    socks5_proxy: Option<&str>,
    url: &str,
    bound: Duration,
) -> NetOpFailure {
    let chain = chain_texts(error);
    let stage = classify_stage(RequestSignals::of(error), &chain, socks5_proxy, bound);
    let target = match (&stage, socks5_proxy) {
        (NetOpStage::LocalProxyConnect | NetOpStage::SocksHandshake, Some(addr)) => {
            addr.to_string()
        }
        _ => url.to_string(),
    };
    NetOpFailure {
        stage,
        target,
        cause_chain: chain,
    }
}

/// The parameters of an HTTP request: a GET, or a POST of a JSON body.
struct HttpRequest<'a> {
    socks5_proxy: Option<&'a str>,
    url: &'a str,
    json_body: Option<&'a str>,
    request_timeout: Duration,
    connect_timeout: Duration,
}

impl HttpRequest<'_> {
    fn error(&self, source: reqwest::Error) -> Socks5FetchError {
        Socks5FetchError {
            failure: classify_error(&source, self.socks5_proxy, self.url, self.request_timeout),
            source,
        }
    }

    async fn send(&self) -> Result<reqwest::Response, Socks5FetchError> {
        ensure_default_crypto_provider();
        let mut builder = reqwest::Client::builder()
            .dns_resolver(sync::Arc::new(dns::EncryptedResolver))
            .timeout(self.request_timeout)
            .connect_timeout(self.connect_timeout);
        if let Some(addr) = self.socks5_proxy {
            let proxy = reqwest::Proxy::all(format!("{SOCKS5_REMOTE_DNS_SCHEME}://{addr}"))
                .map_err(|source| self.error(source))?;
            builder = builder.proxy(proxy);
        }
        if self.json_body.is_some() {
            // A redirect could carry the body to a host the caller never named.
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        let client = builder.build().map_err(|source| self.error(source))?;
        let request = match self.json_body {
            None => client.get(self.url),
            Some(body) => client
                .post(self.url)
                .header(reqwest::header::CONTENT_TYPE, JSON_CONTENT_TYPE)
                .body(body.to_owned()),
        };
        request.send().await.map_err(|source| self.error(source))
    }

    async fn text(&self) -> Result<String, Socks5FetchError> {
        self.send()
            .await?
            .text()
            .await
            .map_err(|source| self.error(source))
    }

    async fn response(&self, body_limit: usize) -> Result<HttpResponse, HttpResponseError> {
        let mut response = self.send().await?;
        let status = response.status().as_u16();
        let declared_over_limit = response.content_length().is_some_and(|length| {
            !usize::try_from(length).is_ok_and(|length| length <= body_limit)
        });
        if declared_over_limit {
            return Err(HttpResponseError::BodyTooLarge { limit: body_limit });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|source| self.error(source))?
        {
            if body.len() + chunk.len() > body_limit {
                return Err(HttpResponseError::BodyTooLarge { limit: body_limit });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

/// An HTTP response. An error status is also a response, so the caller
/// must check [`Self::status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The body as text, decoded as lossy UTF-8.
    pub body: String,
}

/// The reason an HTTP request returned no [`HttpResponse`].
#[derive(Debug, thiserror::Error)]
pub enum HttpResponseError {
    /// The request failed.
    #[error(transparent)]
    Transport(#[from] Socks5FetchError),
    /// The body is larger than the limit.
    #[error("the response body is larger than {limit} bytes")]
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
}

impl ConduitDial {
    /// The body at `url`, fetched through this use of the conduit.
    pub async fn fetch_text(
        &self,
        url: &str,
        request_timeout: Duration,
        connect_timeout: Duration,
    ) -> Result<String, Socks5FetchError> {
        let proxy = self.socks5().to_string();
        HttpRequest {
            socks5_proxy: Some(&proxy),
            url,
            json_body: None,
            request_timeout,
            connect_timeout,
        }
        .text()
        .await
    }

    /// Sends a GET request to `url` and returns the response. The body can
    /// be at most `body_limit` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the body is larger than
    /// `body_limit`.
    pub async fn fetch_response(
        &self,
        url: &str,
        request_timeout: Duration,
        connect_timeout: Duration,
        body_limit: usize,
    ) -> Result<HttpResponse, HttpResponseError> {
        self.response(url, None, request_timeout, connect_timeout, body_limit)
            .await
    }

    /// - Sends a POST of `json_body` to `url` through the conduit's SOCKS5
    ///   proxy, without following a redirect.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the body is larger than
    /// `body_limit`.
    pub async fn post_json_response(
        &self,
        url: &str,
        json_body: &str,
        request_timeout: Duration,
        connect_timeout: Duration,
        body_limit: usize,
    ) -> Result<HttpResponse, HttpResponseError> {
        self.response(
            url,
            Some(json_body),
            request_timeout,
            connect_timeout,
            body_limit,
        )
        .await
    }

    async fn response(
        &self,
        url: &str,
        json_body: Option<&str>,
        request_timeout: Duration,
        connect_timeout: Duration,
        body_limit: usize,
    ) -> Result<HttpResponse, HttpResponseError> {
        let proxy = self.socks5().to_string();
        HttpRequest {
            socks5_proxy: Some(&proxy),
            url,
            json_body,
            request_timeout,
            connect_timeout,
        }
        .response(body_limit)
        .await
    }
}

/// The body at `url`, fetched untunneled, disclosing the client IP: the
/// nakednet leg of the price fetch a switched-off Mixnet Mode consents
/// to.
pub async fn fetch_text_untunneled(
    url: &str,
    request_timeout: Duration,
    connect_timeout: Duration,
) -> Result<String, Socks5FetchError> {
    HttpRequest {
        socks5_proxy: None,
        url,
        json_body: None,
        request_timeout,
        connect_timeout,
    }
    .text()
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const REQUEST_BOUND: Duration = Duration::from_secs(5);

    fn untunneled(url: &str) -> HttpRequest<'_> {
        HttpRequest {
            socks5_proxy: None,
            url,
            json_body: None,
            request_timeout: REQUEST_BOUND,
            connect_timeout: REQUEST_BOUND,
        }
    }

    fn untunneled_post<'a>(url: &'a str, json_body: &'a str) -> HttpRequest<'a> {
        HttpRequest {
            json_body: Some(json_body),
            ..untunneled(url)
        }
    }

    const HEADER_END: &[u8] = b"\r\n\r\n";
    const READ_CHUNK: usize = 2048;

    /// The declared body length of a request whose headers are complete.
    fn declared_length(head: &str) -> usize {
        head.lines()
            .find_map(|line| {
                let (name, length) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| length.trim().parse().ok())?
            })
            .unwrap_or_default()
    }

    /// Reads one request: its headers and as much body as they declare.
    async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            let read = socket.read(&mut chunk).await.unwrap_or_default();
            request.extend_from_slice(&chunk[..read]);
            let complete = request
                .windows(HEADER_END.len())
                .position(|window| window == HEADER_END)
                .is_some_and(|end| {
                    let head = String::from_utf8_lossy(&request[..end]);
                    request.len() >= end + HEADER_END.len() + declared_length(&head)
                });
            if read == 0 || complete {
                return String::from_utf8_lossy(&request).into_owned();
            }
        }
    }

    /// - Binds an ephemeral port and spawns a task that answers one
    ///   connection with `response`, then sends the request it read.
    async fn serve_recording(response: String) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("an ephemeral port is free on loopback");
        let address = listener
            .local_addr()
            .expect("a bound listener has an address");
        let (sent, received) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("the test connects once");
            let request = read_request(&mut socket).await;
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = sent.send(request);
        });
        (format!("http://{address}/"), received)
    }

    async fn serve_raw(response: String) -> String {
        serve_recording(response).await.0
    }

    fn ok_response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    const RPC_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"resolve","params":{}}"#;

    #[tokio::test]
    async fn a_post_carries_its_json_body_and_content_type() {
        let (url, request) = serve_recording(ok_response("[]")).await;

        let response = untunneled_post(&url, RPC_BODY)
            .response(READ_CHUNK)
            .await
            .expect("the server answers 200");
        let request = request.await.expect("the server read one request");

        assert_eq!(response.body, "[]");
        assert!(request.starts_with("POST / HTTP/1.1\r\n"), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains(&format!("content-type: {JSON_CONTENT_TYPE}")),
            "{request}"
        );
        assert!(
            request.ends_with(&format!("\r\n\r\n{RPC_BODY}")),
            "{request}"
        );
    }

    #[tokio::test]
    async fn a_get_stays_a_get_without_a_body() {
        let (url, request) = serve_recording(ok_response("ok")).await;

        untunneled(&url)
            .response(READ_CHUNK)
            .await
            .expect("the server answers 200");
        let request = request.await.expect("the server read one request");

        assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
        assert!(request.ends_with("\r\n\r\n"), "{request}");
    }

    #[tokio::test]
    async fn a_post_does_not_follow_a_redirect() {
        let (elsewhere, followed) = serve_recording(ok_response("followed")).await;
        let redirect = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (url, _) = serve_recording(redirect).await;

        let response = untunneled_post(&url, RPC_BODY)
            .response(READ_CHUNK)
            .await
            .expect("a redirect is a response");

        assert_eq!(response.status, 307);
        drop(response);
        assert!(
            tokio::time::timeout(REQUEST_BOUND / 10, followed)
                .await
                .is_err(),
            "the redirect target must never be reached"
        );
    }

    #[tokio::test]
    async fn a_post_reply_over_the_limit_is_refused() {
        let url = serve_raw(ok_response("123456789")).await;

        let error = untunneled_post(&url, RPC_BODY)
            .response(8)
            .await
            .expect_err("a body over the limit is refused");
        assert!(
            matches!(error, HttpResponseError::BodyTooLarge { limit: 8 }),
            "the refusal must report the limit: {error}"
        );
    }

    async fn serve_once(status_line: &'static str, body: &'static str) -> String {
        serve_raw(format!(
            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ))
        .await
    }

    #[tokio::test]
    async fn an_error_status_is_a_response_with_its_status_code() {
        let url = serve_once("404 Not Found", "no such rate").await;

        let response = untunneled(&url)
            .response(1024)
            .await
            .expect("a 404 is a response");

        assert_eq!(
            response,
            HttpResponse {
                status: 404,
                body: "no such rate".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn a_body_of_undeclared_length_is_refused_past_the_limit() {
        let url =
            serve_raw("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n123456789".to_string()).await;

        let error = untunneled(&url)
            .response(8)
            .await
            .expect_err("a body over the limit is refused");
        assert!(
            matches!(error, HttpResponseError::BodyTooLarge { limit: 8 }),
            "the refusal must report the limit: {error}"
        );
    }

    #[tokio::test]
    async fn a_body_at_the_limit_is_returned_and_one_byte_more_is_refused() {
        let at_limit = serve_once("200 OK", "12345678").await;
        let response = untunneled(&at_limit)
            .response(8)
            .await
            .expect("a body at the limit is returned");
        assert_eq!(response.body, "12345678");

        let over_limit = serve_once("200 OK", "123456789").await;
        let error = untunneled(&over_limit)
            .response(8)
            .await
            .expect_err("a body over the limit is refused");
        assert!(
            matches!(error, HttpResponseError::BodyTooLarge { limit: 8 }),
            "the refusal must report the limit: {error}"
        );
    }

    /// The client-side bound every fabricated case shares, so a timeout
    /// verdict names a value the case can assert.
    const BOUND: Duration = Duration::from_millis(300);

    /// The local SOCKS5 address the proxied cases name in their chains.
    const PROXY: &str = "127.0.0.1:43210";

    /// The cause chain as the classifier reads it, one text per layer.
    fn chain(layers: &[&str]) -> Vec<String> {
        layers.iter().map(|layer| (*layer).to_string()).collect()
    }

    /// The signals for an error the transport reported as connect-related.
    fn connect() -> RequestSignals {
        RequestSignals {
            is_connect: true,
            ..Default::default()
        }
    }

    /// One fabricated input and the stage the table must reach from it.
    struct Case {
        why: &'static str,
        signals: RequestSignals,
        chain: Vec<String>,
        proxy: Option<&'static str>,
        expected: NetOpStage,
    }

    /// Every stage this classifier can reach is reached by one fabricated
    /// input, so a new arm must earn a case here before it can hide.
    #[test]
    fn every_reachable_stage_has_a_fabricated_input() {
        let cases = vec![
            Case {
                why: "an elapsed bound outranks every other signal",
                signals: RequestSignals {
                    is_timeout: true,
                    is_connect: true,
                    ..Default::default()
                },
                chain: chain(&["operation timed out"]),
                proxy: Some(PROXY),
                expected: NetOpStage::TimedOut { after_ms: 300 },
            },
            Case {
                why: "a connect failure naming the local proxy is the proxy's",
                signals: connect(),
                chain: chain(&[&format!("tcp connect error to {PROXY}")]),
                proxy: Some(PROXY),
                expected: NetOpStage::LocalProxyConnect,
            },
            Case {
                why: "a chain naming socks negotiation is the tunnel's handshake",
                signals: RequestSignals::default(),
                chain: chain(&["socks connect error: host unreachable"]),
                proxy: None,
                expected: NetOpStage::SocksHandshake,
            },
            Case {
                why: "a certificate rejection reached the target",
                signals: RequestSignals::default(),
                chain: chain(&["invalid peer certificate: Expired"]),
                proxy: None,
                expected: NetOpStage::RemoteTls,
            },
            Case {
                why: "a mid-handshake eof broke underneath the handshake",
                signals: RequestSignals::default(),
                chain: chain(&["tls handshake eof"]),
                proxy: None,
                expected: NetOpStage::TunnelTransport,
            },
            Case {
                why: "a status the server chose is the server's",
                signals: RequestSignals {
                    is_status: true,
                    ..Default::default()
                },
                chain: chain(&["HTTP status server error (502) for url"]),
                proxy: None,
                expected: NetOpStage::RemoteHttp,
            },
            Case {
                why: "a body that arrived and would not decode is the payload's",
                signals: RequestSignals {
                    is_decode_or_body: true,
                    ..Default::default()
                },
                chain: chain(&["error decoding response body"]),
                proxy: None,
                expected: NetOpStage::PayloadDecode,
            },
            Case {
                why: "a connect failure naming no proxy is the remote's",
                signals: connect(),
                chain: chain(&["tcp connect error: connection refused"]),
                proxy: None,
                expected: NetOpStage::RemoteConnect,
            },
            Case {
                why: "an unrevealing failure is the tunnel's",
                signals: RequestSignals::default(),
                chain: chain(&["connection reset by peer"]),
                proxy: None,
                expected: NetOpStage::TunnelTransport,
            },
        ];

        let mut reached = Vec::new();
        for case in cases {
            let verdict = classify_stage(case.signals, &case.chain, case.proxy, BOUND);
            assert_eq!(verdict, case.expected, "{}", case.why);
            reached.push(verdict);
        }

        for stage in [
            NetOpStage::TimedOut { after_ms: 300 },
            NetOpStage::LocalProxyConnect,
            NetOpStage::SocksHandshake,
            NetOpStage::RemoteTls,
            NetOpStage::RemoteHttp,
            NetOpStage::PayloadDecode,
            NetOpStage::RemoteConnect,
            NetOpStage::TunnelTransport,
        ] {
            assert!(
                reached.contains(&stage),
                "no fabricated input reaches {stage}"
            );
        }
    }

    /// The TLS arm fires on chain text alone, where the design's table at
    /// `docs/agents/net-diag-design.md` conjoins it with `is_connect()`.
    #[test]
    fn the_tls_arm_needs_no_connect_signal() {
        assert_eq!(
            classify_stage(
                RequestSignals::default(),
                &chain(&["invalid peer certificate: UnknownIssuer"]),
                None,
                BOUND,
            ),
            NetOpStage::RemoteTls,
            "chain text alone reaches the TLS arm"
        );
    }

    /// The TLS arm outranks `is_status()`, so a status error whose chain
    /// happens to name a certificate never reaches `RemoteHttp`.
    #[test]
    fn a_status_error_naming_a_certificate_classifies_as_tls() {
        assert_eq!(
            classify_stage(
                RequestSignals {
                    is_status: true,
                    ..Default::default()
                },
                &chain(&["HTTP status client error (400)", "certificate required"]),
                None,
                BOUND,
            ),
            NetOpStage::RemoteTls,
            "the earlier arm wins the error the later arm was written for"
        );
    }
}
