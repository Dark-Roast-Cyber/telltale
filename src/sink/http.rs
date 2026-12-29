//! Minimal HTTP client for network sinks: endpoint validation, transport and
//! HTTP status classification, the best-effort request retry budget, TLS
//! options and batch chunking. Sinks interpret only successful response
//! bodies.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use crate::sink::batches::leaves_it_open;
use crate::sink::{DeliveryError, DeliveryErrorClass};

/// Retry policy for network sink requests: `max_attempts` total attempts with
/// exponential backoff starting at `base_delay_ms`.
#[derive(Debug, Clone)]
pub(crate) struct RetryConfig {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 500,
        }
    }
}

/// TLS options for network sinks. `ca_file` replaces the built-in webpki roots
/// with the PEM certificates in the file (corporate CA). `insecure_skip_verify`
/// disables certificate verification entirely and is only for lab use.
#[derive(Debug, Clone, Default)]
pub(crate) struct TlsOptions {
    pub ca_file: Option<PathBuf>,
    pub insecure_skip_verify: bool,
    /// Explicit lab-only consent to send telemetry and credentials over remote HTTP.
    pub allow_insecure_http: bool,
}

pub(crate) fn validate_endpoint(
    endpoint: &str,
    allow_insecure_http: bool,
) -> Result<ureq::http::Uri, &'static str> {
    let uri: ureq::http::Uri = endpoint.parse().map_err(|_| "invalid HTTP endpoint")?;
    if endpoint.contains('#')
        || uri.authority().is_none()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
    {
        return Err("HTTP endpoint must not contain credentials or fragments");
    }
    let host = uri.host().ok_or("HTTP endpoint requires a host")?;
    let loopback = host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if loopback || allow_insecure_http => Ok(uri),
        Some("http") => Err(
            "non-loopback HTTP requires explicit lab-only tls.allow_insecure_http consent; use HTTPS",
        ),
        _ => Err("endpoint must use http:// or https://"),
    }
}

/// A 2xx response.
#[derive(Debug)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Synchronous HTTP client shared by the network sinks: ureq with rustls, a
/// global timeout, no redirects, and the sink's retry configuration.
pub(crate) struct HttpClient {
    agent: ureq::Agent,
    retry: RetryConfig,
    allow_insecure_http: bool,
}

impl HttpClient {
    /// A fresh attempt budget for one best-effort request.
    pub(crate) fn retry_budget(&self) -> RetryBudget {
        RetryBudget::new(&self.retry)
    }

    pub(crate) fn new(
        timeout: Duration,
        retry: RetryConfig,
        tls: &TlsOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::new_with_warning(timeout, retry, tls, true)
    }

    pub(crate) fn new_with_warning(
        timeout: Duration,
        retry: RetryConfig,
        tls: &TlsOptions,
        emit_warning: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut builder = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false);
        if tls.allow_insecure_http && emit_warning {
            eprintln!(
                "warning: remote plaintext HTTP is enabled; credentials and telemetry are exposed outside a lab"
            );
        }
        if tls.ca_file.is_some() || tls.insecure_skip_verify {
            let mut tls_builder = ureq::tls::TlsConfig::builder();
            if let Some(ca_file) = &tls.ca_file {
                let pem = fs::read(ca_file).map_err(|err| {
                    format!("could not read tls ca_file {}: {err}", ca_file.display())
                })?;
                let mut certs = Vec::new();
                for item in ureq::tls::parse_pem(&pem) {
                    let item = item.map_err(|err| {
                        format!("invalid PEM in tls ca_file {}: {err}", ca_file.display())
                    })?;
                    if let ureq::tls::PemItem::Certificate(cert) = item {
                        certs.push(cert);
                    }
                }
                if certs.is_empty() {
                    return Err(format!(
                        "tls ca_file {} contains no certificates",
                        ca_file.display()
                    )
                    .into());
                }
                tls_builder = tls_builder.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
            }
            if tls.insecure_skip_verify {
                if emit_warning {
                    eprintln!(
                        "warning: TLS certificate verification is disabled (insecure_skip_verify); this is unsafe outside a lab"
                    );
                }
                tls_builder = tls_builder.disable_verification(true);
            }
            builder = builder.tls_config(tls_builder.build());
        }
        Ok(Self {
            agent: builder.build().new_agent(),
            retry,
            allow_insecure_http: tls.allow_insecure_http,
        })
    }

    /// POST a body exactly once; never sleeps or retries. A transport failure
    /// or a non-2xx status becomes a classified error naming `operation`, and
    /// response text never reaches its diagnostic. Durable delivery calls
    /// this directly because the outbox owns retry scheduling.
    pub(crate) fn post_once(
        &self,
        operation: &str,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: &[u8],
    ) -> Result<HttpResponse, DeliveryError> {
        let uri = validate_endpoint(url, self.allow_insecure_http).map_err(|message| {
            DeliveryError::new(
                DeliveryErrorClass::TransportNoResponse,
                0,
                format!("{operation} failed: {message}"),
            )
        })?;
        let mut request = self.agent.post(url).content_type(content_type);
        if uri.scheme_str() == Some("http") {
            // Never let an ambient proxy turn loopback's plaintext exemption
            // into remote delivery. HTTPS retains its established proxy support.
            request = request.config().proxy(None).build();
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut response = request.send(body).map_err(|err| {
            let class = if matches!(&err, ureq::Error::Timeout(_)) {
                DeliveryErrorClass::Timeout
            } else {
                DeliveryErrorClass::TransportNoResponse
            };
            DeliveryError::new(class, 1, format!("{operation} failed: {err}"))
        })?;
        let status = response.status().as_u16();
        let retry_after = response.headers().get("retry-after");
        let retry_after = retry_after.and_then(|value| value.to_str().ok()?.trim().parse().ok());
        let body = response.body_mut().read_to_string();
        let class = match status {
            200..=299 => {
                let body = match body {
                    Ok(body) => body,
                    Err(err) => match lost_answer(&err) {
                        Some(class) => {
                            let message = format!("{operation} failed: {err}");
                            return Err(DeliveryError::new(class, 1, message));
                        }
                        None => format!("<unreadable response body: {err}>"),
                    },
                };
                return Ok(HttpResponse { status, body });
            }
            300..=399 => DeliveryErrorClass::SinkResponseBlocked,
            401 | 403 => DeliveryErrorClass::AuthenticationBlocked { status },
            status => DeliveryErrorClass::HttpStatus { status },
        };
        let message = format!("{operation} failed with HTTP {status}");
        let mut error = DeliveryError::new(class, 1, message);
        error.retry_after = retry_after.map(Duration::from_secs);
        Err(error)
    }
}

/// The class of an answer that broke off or did not come to its end in time. The
/// receiver may have stored the events or not, as with no answer at all. `None` for
/// an answer that arrived but breaks the protocol or is too large: it would again.
fn lost_answer(error: &ureq::Error) -> Option<DeliveryErrorClass> {
    match error {
        ureq::Error::Timeout(_) => Some(DeliveryErrorClass::Timeout),
        ureq::Error::Io(error) if error.kind() != io::ErrorKind::InvalidData => {
            Some(DeliveryErrorClass::TransportNoResponse)
        }
        _ => None,
    }
}

/// A scan does not wait longer than this for a receiver that asks for it.
const MAX_WAIT: Duration = Duration::from_secs(30);

/// One best-effort request's attempt cap and exponential backoff. The first
/// attempt does not sleep; each later attempt sleeps the current delay and
/// doubles it. Elasticsearch item resends draw from the same budget as the
/// request retries of their chunk.
#[derive(Debug)]
pub(crate) struct RetryBudget {
    max_attempts: u32,
    used: u32,
    delay: Duration,
    /// How long the receiver asked to wait before the next attempt.
    retry_after: Duration,
    met_uncertainty: bool,
}

impl RetryBudget {
    fn new(retry: &RetryConfig) -> Self {
        Self {
            max_attempts: retry.max_attempts.max(1),
            used: 0,
            delay: Duration::from_millis(retry.base_delay_ms),
            retry_after: Duration::ZERO,
            met_uncertainty: false,
        }
    }

    pub(crate) fn used(&self) -> u32 {
        self.used
    }

    /// The wait before another attempt, if there were one.
    pub(super) fn next_delay(&self) -> Duration {
        self.delay
    }

    /// Whether the receiver may have taken a request that counted as failed.
    pub(super) fn met_uncertainty(&self) -> bool {
        self.met_uncertainty
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.used >= self.max_attempts
    }

    fn begin_attempt(&mut self) {
        if self.used > 0 {
            thread::sleep(self.delay.max(self.retry_after));
            self.delay = self.delay.saturating_mul(2);
        }
        self.used += 1;
    }

    /// Run `attempt` until it succeeds, fails in a way the request layer does
    /// not retry, or the budget is exhausted. A failure without a response
    /// never replaces an earlier failure that had one. The returned error
    /// reports the budget's running total. Must be called with attempts
    /// remaining.
    pub(crate) fn retry<T>(
        &mut self,
        mut attempt: impl FnMut() -> Result<T, DeliveryError>,
    ) -> Result<T, DeliveryError> {
        debug_assert!(!self.exhausted(), "retry needs an attempt left");
        let mut last_response_error = None;
        loop {
            self.begin_attempt();
            let error = match attempt() {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            self.met_uncertainty |= leaves_it_open(error.class);
            let no_response = matches!(
                error.class,
                DeliveryErrorClass::TransportNoResponse | DeliveryErrorClass::Timeout
            );
            self.retry_after = error.retry_after.unwrap_or_default();
            // Sooner than asked is no answer to a receiver that is busy.
            let is_too_long = self.retry_after > MAX_WAIT;
            if !retries_request(error.class) || self.exhausted() || is_too_long {
                let mut error = if no_response {
                    last_response_error.unwrap_or(error)
                } else {
                    error
                };
                error.attempts = self.used;
                return Err(error);
            }
            if !no_response {
                last_response_error = Some(error);
            }
        }
    }
}

/// The best-effort request layer retries no response, 429, 5xx and retryable
/// application answers. Unlike durable scheduling and Elasticsearch item
/// resends, it does not retry 408.
fn retries_request(class: DeliveryErrorClass) -> bool {
    match class {
        DeliveryErrorClass::HttpStatus { status } => status == 429 || (500..600).contains(&status),
        class => class.is_retryable(),
    }
}

/// Group per-event payload segments, in order, into the index ranges of request
/// bodies of at most `max_bytes` once joined by [`join_segments`] (each segment
/// counts its trailing newline, as the Elasticsearch bulk API requires and
/// Splunk HEC tolerates). A single oversized segment is sent alone rather than
/// split.
pub(crate) fn chunk_segment_ranges(
    segments: &[Vec<u8>],
    max_bytes: usize,
) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut current_len = 0_usize;
    for (index, segment) in segments.iter().enumerate() {
        if current_len != 0 && current_len + segment.len() + 1 > max_bytes {
            ranges.push(start..index);
            start = index;
            current_len = 0;
        }
        current_len += segment.len() + 1;
    }
    if start < segments.len() {
        ranges.push(start..segments.len());
    }
    ranges
}

/// Join segments into one request body, each followed by a newline.
pub(crate) fn join_segments<S: AsRef<[u8]>>(segments: &[S]) -> Vec<u8> {
    let mut body = Vec::with_capacity(segments.iter().map(|s| s.as_ref().len() + 1).sum());
    for segment in segments {
        body.extend_from_slice(segment.as_ref());
        body.push(b'\n');
    }
    body
}

#[cfg(test)]
mod tests;
