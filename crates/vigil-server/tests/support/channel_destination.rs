//! A stand-in for the service that alert channels send to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, Uri};
use tokio::net::TcpListener;

/// A web server on loopback, on which each channel has a path of its own.
#[derive(Clone, Default)]
pub struct Destination {
    /// How many more messages a channel refuses.
    refusals: Arc<Mutex<HashMap<String, usize>>>,
    got: Arc<Mutex<Vec<(String, String)>>>,
}

impl Destination {
    pub async fn start(&self) -> String {
        let this = self.clone();
        let router = Router::new().fallback(move |uri: Uri, text: String| {
            std::future::ready(this.answer(uri.path().trim_start_matches('/'), text))
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, router).await });
        url
    }

    fn answer(&self, channel: &str, text: String) -> StatusCode {
        if let Some(left) = self.refusals.lock().expect("refusals").get_mut(channel)
            && *left > 0
        {
            *left -= 1;
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let entry = (channel.to_owned(), text);
        self.got.lock().expect("got").push(entry);
        StatusCode::OK
    }

    pub fn refuse(&self, channel: &str, times: usize) {
        let mut refusals = self.refusals.lock().expect("refusals");
        refusals.insert(channel.to_owned(), times);
    }

    /// Channel and text of what arrived since the last call.
    pub fn texts(&self) -> Vec<(String, String)> {
        let mut got = std::mem::take(&mut *self.got.lock().expect("got"));
        got.sort();
        got
    }
}
