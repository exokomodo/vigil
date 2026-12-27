//! How a device that is being set up finds its server.
//!
//! On a computer that had Vigil before, the system may already send every lookup to the DNS proxy of the daemon. It does
//! not run before the device is enrolled, because there are no rules yet to answer by.

use std::net::{IpAddr, SocketAddr};

use reqwest::Client;
use uuid::Uuid;
use vigil_core::{DnsMessage, TYPE_A, TYPE_AAAA, answered_addresses, build_query};

use super::{CONNECT_TIMEOUT, http_client, http_client_builder};
use crate::dns_proxy::{DnsProxyError, UpstreamResolver};

/// A client for the requests of the setup. If the system cannot look up the name in `server_url`, the client uses the
/// addresses that `upstream` has for it. That is for this name and this client only. It answers no other program.
pub(super) async fn client_for_setup(server_url: &str, upstream: &dyn UpstreamResolver) -> Client {
    let url = reqwest::Url::parse(server_url).ok();
    // An address made of numbers has no domain.
    let Some(name) = url.as_ref().and_then(reqwest::Url::domain) else {
        return http_client();
    };
    if system_knows(name).await {
        return http_client();
    }
    let mut addresses = Vec::new();
    for record_type in [TYPE_A, TYPE_AAAA] {
        match ask(upstream, name, record_type).await {
            Ok(found) => addresses.extend(found),
            Err(err) => {
                tracing::warn!(error = %err, "could not ask the upstream DNS for the server");
            }
        }
    }
    if addresses.is_empty() {
        return http_client();
    }
    tracing::info!("the system could not look up the server, so the upstream DNS was asked");
    // The port is the one in the URL.
    let addresses: Vec<_> = addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, 0))
        .collect();
    http_client_builder()
        .resolve_to_addrs(name, &addresses)
        .build()
        .expect("HTTP client")
}

async fn system_knows(name: &str) -> bool {
    let lookup = tokio::net::lookup_host((name, 0));
    match tokio::time::timeout(CONNECT_TIMEOUT, lookup).await {
        Ok(Ok(mut found)) => found.next().is_some(),
        _ => false,
    }
}

async fn ask(
    upstream: &dyn UpstreamResolver,
    name: &str,
    record_type: u16,
) -> Result<Vec<IpAddr>, DnsProxyError> {
    let [high, low, ..] = Uuid::new_v4().into_bytes();
    let query = build_query(u16::from_be_bytes([high, low]), name, record_type)?;
    let answer = DnsMessage::parse(&upstream.forward(&query).await?)?;
    if !answer.is_response_to(&DnsMessage::parse(&query)?) {
        return Err(DnsProxyError::Upstream(
            "the answer is to another question".to_owned(),
        ));
    }
    let found = answered_addresses(&answer)?;
    Ok(found.into_iter().map(|(address, _)| address).collect())
}
