//! The server fetches the lists of sites itself: only good ones take the place of the last, only from where it may
//! connect, and with their licences and original texts for whoever gets them.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use tower::ServiceExt;
use vigil_core::{
    BlocklistRef, ListSource, ListSources, ModeratorKeypair, ServerKeypair, StarterProfileKind,
    build_starter_policy, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, FetchedList, PolicyRecord};
use vigil_server::destination::{DestinationPolicy, HostResolver};
use vigil_server::list_fetch::{ListFetcher, ListProblem};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const ADULT: &str = "# Last modified: 27 Dec 2026 15:20 UTC\nadult.test\na1.test\na2.test\na3.test";
const BETS: &str = "bets.test\nb1.test\nb2.test\nb3.test";

#[derive(Clone)]
enum Answer {
    Text(String),
    Status(StatusCode),
    Moved(String),
    Endless,
}

/// A website with lists, which a test can change.
#[derive(Default)]
struct Publisher {
    answers: Mutex<HashMap<String, Answer>>,
    requests: AtomicUsize,
}

impl Publisher {
    fn set(&self, name: &str, answer: Answer) {
        let mut answers = self.answers.lock().expect("answers");
        answers.insert(name.to_owned(), answer);
    }

    fn text(&self, name: &str, text: &str) {
        self.set(name, Answer::Text(text.to_owned()));
    }
}

async fn publish(State(site): State<Arc<Publisher>>, Path(name): Path<String>) -> Response {
    site.requests.fetch_add(1, Ordering::SeqCst);
    let answer = site.answers.lock().expect("answers").get(&name).cloned();
    match answer {
        None => StatusCode::NOT_FOUND.into_response(),
        Some(Answer::Text(text)) => text.into_response(),
        Some(Answer::Status(status)) => (status, BETS).into_response(),
        Some(Answer::Moved(to)) => Redirect::temporary(&to).into_response(),
        Some(Answer::Endless) => vec![b'a'; 33 * 1024 * 1024].into_response(),
    }
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    site: Arc<Publisher>,
    address: SocketAddr,
    fetcher: ListFetcher,
}

fn source(address: SocketAddr, id: &str, category: &str) -> ListSource {
    ListSource {
        id: id.to_owned(),
        categories: vec![category.to_owned()],
        url: format!("http://{address}/{id}"),
        homepage: format!("https://{id}.example.test"),
        licence: "GPL-3.0".to_owned(),
        covers_subdomains: true,
        min_entries: 2,
        must_have: vec![format!("{id}.test")],
        blocks_ordinary_sites: Vec::new(),
    }
}

fn sources(address: SocketAddr) -> ListSources {
    ListSources {
        schema_version: 1,
        license: "CC0-1.0".to_owned(),
        help_sites: Vec::new(),
        ordinary_sites: vec!["news.test".to_owned()],
        sources: vec![
            source(address, "adult", "adult"),
            source(address, "bets", "gambling"),
        ],
    }
}

impl Harness {
    async fn new() -> Self {
        let site = Arc::new(Publisher::default());
        site.text("adult", ADULT);
        site.text("bets", BETS);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let website = Router::new()
            .route("/{name}", get(publish))
            .with_state(Arc::clone(&site));
        tokio::spawn(async move { axum::serve(listener, website).await });

        let clock = Arc::new(ManualServerClock::new(T0));
        let state = AppState::with_components(
            Database::open_in_memory(generate_master_key()).expect("db"),
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new(),
        );
        let allowed = vec![format!("http://{address}").parse().expect("destination")];
        let fetcher = ListFetcher::new(sources(address), DestinationPolicy::new(allowed));
        let state = Arc::new(state.with_list_fetcher(fetcher.clone()));
        Self {
            app: build_app(Arc::clone(&state)),
            state,
            clock,
            site,
            address,
            fetcher,
        }
    }

    async fn fetch(&self) {
        self.fetcher.fetch_due(&self.state).await.expect("fetch");
    }

    fn requests(&self) -> usize {
        self.site.requests.load(Ordering::SeqCst)
    }

    fn newest(&self) -> FetchedList {
        let newest = self.state.db.newest_fetched_list().expect("db");
        newest.expect("a list")
    }

    fn problem(&self, id: &str) -> Option<ListProblem> {
        let source = self.state.db.list_source(id).expect("db");
        source.expect("tried").problem
    }

    /// Whether the newest list blocks each of `sites`.
    fn blocks<const N: usize>(&self, sites: [&str; N]) -> [bool; N] {
        let bytes = self.state.db.fetched_list_bytes(&self.newest().sha256);
        let bytes = bytes.expect("db").expect("bytes");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        sites.map(|site| list.lookup_mask(site) != 0)
    }

    async fn get(&self, path: &str) -> (StatusCode, HeaderMap, String) {
        let request = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let body = to_bytes(body, usize::MAX).await.expect("body");
        let body = String::from_utf8(body.to_vec()).expect("text");
        (parts.status, parts.headers, body)
    }

    fn publish_policy(&self, version: u64, digest: &str) {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", "usr_sam", None, T0, 90);
        policy.policy_version = version;
        policy.categories.list_bundle_sha256 = Some(digest.to_uppercase());
        let envelope = sign_policy(&policy, &ModeratorKeypair::generate()).expect("sign");
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: format!("pol_{version}"),
                user_id: "usr_sam".to_owned(),
                device_id: None,
                version,
                payload_jcs: envelope.payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: "key".to_owned(),
                signature_b64: envelope.signature_ed25519,
                created_at: T0,
            })
            .expect("policy");
    }
}

#[test]
fn only_the_program_fetches_by_default() {
    // The other tests and the demo make their state like this, and must never contact the publishers.
    let state = AppState::new(Database::open_in_memory(generate_master_key()).expect("db"));
    assert!(state.list_fetcher.is_none());
}

#[tokio::test]
async fn one_list_is_made_of_all_sources_and_says_what_is_in_it() {
    let h = Harness::new().await;
    assert_eq!(h.state.db.newest_fetched_list().expect("db"), None);
    h.fetch().await;
    let list = h.newest();
    assert_eq!(list.made_at, T0);
    assert_eq!(list.facts.categories["adult"], 4);
    assert_eq!(list.facts.categories["gambling"], 4);
    let [adult, bets] = &list.facts.sources[..] else {
        panic!("two sources");
    };
    assert_eq!((adult.id.as_str(), adult.entries), ("adult", 4));
    assert_eq!(adult.modified_at, Some(1_798_384_800));
    assert_eq!(bets.modified_at, None);
    assert_eq!((adult.fetched_at, bets.fetched_at), (T0, T0));
    assert_eq!(
        h.blocks(["www.adult.test", "b1.test", "news.test"]),
        [true, true, false]
    );

    // Nothing is due for a week.
    h.clock.advance(7 * DAY - 1);
    h.fetch().await;
    assert_eq!(h.requests(), 2);
    h.clock.advance(1);
    h.site.text("bets", &format!("{BETS}\nb4.test"));
    h.fetch().await;
    assert_eq!(h.requests(), 4);
    assert_ne!(h.newest().sha256, list.sha256);
    assert_eq!(h.blocks(["b4.test"]), [true]);
}

#[tokio::test]
async fn the_page_for_renewing_has_what_is_different_from_each_older_list() {
    let h = Harness::new().await;
    h.fetch().await;
    let first = h.newest().sha256;
    assert!(h.state.db.fetched_list_changes().expect("db").is_empty());

    h.clock.advance(7 * DAY);
    h.site
        .text("bets", "bets.test\nb1.test\nb2.test\nnew.test\nnewer.test");
    h.fetch().await;
    let second = h.newest().sha256;
    let changes = h.state.db.fetched_list_changes().expect("db");
    assert_eq!(changes.keys().collect::<Vec<_>>(), [&first]);
    let bets = &changes[&first]["gambling"];
    assert_eq!((bets.before, bets.added, bets.removed), (4, 2, 1));
    assert_eq!(bets.examples_removed, ["*.b3.test"]);
    assert_eq!(bets.examples_added.len(), 2);
    let adult = &changes[&first]["adult"];
    assert_eq!((adult.before, adult.added, adult.removed), (4, 0, 0));
    let (_, _, page) = h.get("/rules-renew").await;
    for shown in [&first, &second, "newer.test"] {
        assert!(page.contains(shown), "the page lacks a fact");
    }

    // The older ones are always compared with the newest, and one that is the newest again is not older.
    h.clock.advance(7 * DAY);
    h.site.text("bets", BETS);
    h.fetch().await;
    assert_eq!(h.newest().sha256, first);
    let changes = h.state.db.fetched_list_changes().expect("db");
    assert_eq!(changes.keys().collect::<Vec<_>>(), [&second]);
    assert_eq!(changes[&second]["gambling"].removed, 2);

    // One that is no longer kept is not compared either.
    for round in 0..4 {
        h.clock.advance(7 * DAY);
        h.site.text("bets", &format!("{BETS}\nround{round}.test"));
        h.fetch().await;
    }
    let changes = h.state.db.fetched_list_changes().expect("db");
    assert!(!changes.contains_key(&second));
    assert_eq!(
        changes.len() + 1,
        h.state.db.fetched_lists().expect("db").len()
    );
}

#[tokio::test]
async fn a_bad_answer_never_replaces_a_good_list_and_the_other_source_goes_on() {
    let h = Harness::new().await;
    h.fetch().await;
    let elsewhere = format!("http://{}/adult", h.address);
    let bad = [
        (
            Answer::Status(StatusCode::INTERNAL_SERVER_ERROR),
            ListProblem::BadAnswer,
        ),
        (
            Answer::Status(StatusCode::NO_CONTENT),
            ListProblem::BadAnswer,
        ),
        (Answer::Moved(elsewhere), ListProblem::BadAnswer),
        (Answer::Endless, ListProblem::TooLarge),
        (
            Answer::Text("<html>Not here any more</html>".to_owned()),
            ListProblem::FailedCheck,
        ),
        (Answer::Text(String::new()), ListProblem::FailedCheck),
        (
            Answer::Text("b1.test\nb2.test\nb3.test".to_owned()),
            ListProblem::FailedCheck,
        ),
        (
            Answer::Text(format!("{BETS}\nnews.test")),
            ListProblem::FailedCheck,
        ),
    ];
    for (round, (answer, problem)) in bad.into_iter().enumerate() {
        h.site.set("bets", answer);
        h.site.text("adult", &format!("{ADULT}\nround{round}.test"));
        h.clock.advance(7 * DAY);
        h.fetch().await;
        assert_eq!(h.problem("bets"), Some(problem), "{round}");
        assert_eq!(h.problem("adult"), None, "{round}");
        assert_eq!(
            h.blocks(["bets.test", &format!("round{round}.test"), "news.test"]),
            [true, true, false]
        );
        // The age of the old text is not hidden.
        let sources = h.newest().facts.sources;
        assert_eq!(sources[1].fetched_at, T0);
        assert!(sources[0].fetched_at > T0);
    }

    // It is tried again after a day, and the problem ends with a good answer.
    let before = h.requests();
    h.clock.advance(DAY - 1);
    h.fetch().await;
    assert_eq!(h.requests(), before);
    h.clock.advance(1);
    h.site.text("bets", BETS);
    h.fetch().await;
    assert_eq!(h.requests(), before + 1);
    assert_eq!(h.problem("bets"), None);
    assert!(h.newest().facts.sources[1].fetched_at > T0);
}

#[tokio::test]
async fn a_list_that_lost_more_than_half_of_its_sites_is_not_taken() {
    let h = Harness::new().await;
    h.site.text("bets", &format!("{BETS}\nb4.test\nb5.test"));
    h.fetch().await;
    h.clock.advance(7 * DAY);
    h.site.text("bets", "bets.test\nb1.test");
    h.fetch().await;
    assert_eq!(h.problem("bets"), Some(ListProblem::Shrunk));
    assert_eq!(h.blocks(["b5.test"]), [true]);
    h.clock.advance(DAY);
    h.site.text("bets", "bets.test\nb1.test\nb2.test");
    h.fetch().await;
    assert_eq!(h.problem("bets"), None);
    assert_eq!(h.blocks(["b1.test", "b5.test"]), [true, false]);
}

#[tokio::test]
async fn a_stored_text_that_fails_a_newer_check_stops_the_new_list_and_opens_nothing() {
    let h = Harness::new().await;
    h.fetch().await;
    let first = h.newest();
    assert!(!h.fetcher.remake_failed());

    // A newer version of the server wants one more site on the list, and the publisher does not answer.
    let mut stricter = sources(h.address);
    stricter.sources[1].must_have.push("b9.test".to_owned());
    let allowed = vec![
        format!("http://{}", h.address)
            .parse()
            .expect("destination"),
    ];
    let newer = ListFetcher::new(stricter, DestinationPolicy::new(allowed));
    h.clock.advance(7 * DAY);
    h.site.text("adult", &format!("{ADULT}\nnew.test"));
    h.site.set("bets", Answer::Status(StatusCode::BAD_GATEWAY));
    for _ in 0..2 {
        assert!(newer.fetch_due(&h.state).await.is_err());
        assert!(newer.remake_failed());
        assert_eq!(h.newest(), first);
        assert_eq!(h.blocks(["adult.test", "bets.test"]), [true, true]);
    }

    h.clock.advance(DAY);
    h.site.text("bets", &format!("{BETS}\nb9.test"));
    newer.fetch_due(&h.state).await.expect("fetch");
    assert!(!newer.remake_failed());
    assert_eq!(h.blocks(["new.test", "b9.test"]), [true, true]);
}

#[tokio::test]
async fn a_text_that_fails_a_newer_check_is_fetched_again_after_a_day() {
    let h = Harness::new().await;
    h.fetch().await;
    let mut stricter = sources(h.address);
    stricter.sources[1].must_have.push("b9.test".to_owned());
    let allowed = vec![
        format!("http://{}", h.address)
            .parse()
            .expect("destination"),
    ];
    let newer = ListFetcher::new(stricter, DestinationPolicy::new(allowed));
    // The first source has a new text, so a new list is due while the second one is not.
    let text = format!("{ADULT}\nnew.test");
    let digest = vigil_server::db::sha256_hex(text.as_bytes());
    let now = T0 + 60;
    let db = &h.state.db;
    db.store_list_text("adult", (&digest, &text), 5, now)
        .expect("text");
    h.clock.advance(60);
    for _ in 0..3 {
        assert!(newer.fetch_due(&h.state).await.is_err());
        h.clock.advance(3_600);
    }
    assert_eq!(h.problem("bets"), Some(ListProblem::FailedCheck));
    assert_eq!(h.requests(), 2);
    h.site.text("bets", &format!("{BETS}\nb9.test"));
    h.clock.advance(DAY);
    newer.fetch_due(&h.state).await.expect("fetch");
    assert_eq!(h.problem("bets"), None);
    assert_eq!(h.blocks(["new.test", "b9.test"]), [true, true]);
}

#[tokio::test]
async fn a_list_is_made_without_a_source_that_never_worked() {
    let h = Harness::new().await;
    h.site.set("adult", Answer::Status(StatusCode::NOT_FOUND));
    h.fetch().await;
    assert_eq!(h.problem("adult"), Some(ListProblem::BadAnswer));
    let categories: Vec<String> = h.newest().facts.categories.into_keys().collect();
    assert_eq!(categories, ["gambling"]);
}

/// Every host is this computer.
struct Loopback;

#[async_trait]
impl HostResolver for Loopback {
    async fn resolve(&self, _: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    }
}

#[tokio::test]
async fn only_public_addresses_over_https_are_contacted() {
    let h = Harness::new().await;
    let port = h.address.port();
    let mut unsafe_sources = sources(h.address);
    unsafe_sources.sources[1].url = format!("https://lists.example.test:{port}/bets");
    let policy = DestinationPolicy::default().with_resolver(Arc::new(Loopback));
    let fetcher = ListFetcher::new(unsafe_sources, policy);
    fetcher.fetch_due(&h.state).await.expect("fetch");
    assert_eq!(h.problem("adult"), Some(ListProblem::NotAllowed));
    assert_eq!(h.problem("bets"), Some(ListProblem::NotAllowed));
    assert_eq!(h.requests(), 0);
    assert_eq!(h.state.db.newest_fetched_list().expect("db"), None);

    for source in ListFetcher::bundled().expect("sources").sources() {
        vigil_core::validate_https_url(&source.url).expect("https");
    }
}

#[tokio::test]
async fn an_old_list_and_its_texts_stay_while_rules_in_force_name_it() {
    let h = Harness::new().await;
    h.state
        .db
        .create_user("usr_sam", "Sam", None, T0)
        .expect("user");
    h.fetch().await;
    let first = h.newest();
    h.publish_policy(1, &first.sha256);
    let texts = async || {
        h.get(&format!(
            "/lists/texts/{}",
            first.facts.sources[1].text_sha256
        ))
        .await
        .0
    };
    let is_kept = || {
        h.state
            .db
            .fetched_list_bytes(&first.sha256)
            .expect("db")
            .is_some()
    };
    let mut digests = Vec::new();
    for round in 0..5 {
        h.clock.advance(7 * DAY);
        h.site.text("bets", &format!("{BETS}\nround{round}.test"));
        h.fetch().await;
        digests.push(h.newest().sha256);
    }
    assert!(is_kept());
    assert_eq!(texts().await, StatusCode::OK);
    // The first, the newest, and the three that were replaced in the last two weeks.
    assert_eq!(h.state.db.fetched_lists().expect("db").len(), 5);

    h.publish_policy(2, &digests[4]);
    h.clock.advance(7 * DAY);
    h.site.text("bets", &format!("{BETS}\nlast.test"));
    h.fetch().await;
    assert!(!is_kept());
    assert_eq!(texts().await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn whoever_gets_a_list_can_read_its_licences_and_save_the_original_texts() {
    let h = Harness::new().await;
    let (status, headers, page) = h.get("/lists").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("has fetched no lists"));
    let policy = headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("text");
    assert!(policy.starts_with("default-src 'none'; style-src 'self'; form-action 'none'"));

    h.fetch().await;
    let (_, _, page) = h.get("/lists").await;
    for shown in [
        "https://adult.example.test",
        "under the licence GPL-3.0",
        "4 sites. Last changed by the publisher 2026-12-27 15:20 UTC",
        "The publisher does not say when it was last changed",
        &h.newest().sha256,
    ] {
        assert!(page.contains(shown), "the page lacks a fact");
    }
    assert!(!page.contains("<script"));
    assert!(page.contains(&format!("/lists/compiled/{}", h.newest().sha256)));
    let (status, _, licence) = h.get("/lists/gpl-3.0.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        licence.contains("GNU GENERAL PUBLIC LICENSE")
            && licence.contains("Version 3, 29 June 2007")
    );

    let text = format!("/lists/texts/{}", h.newest().facts.sources[0].text_sha256);
    let (status, headers, body) = h.get(&text).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, ADULT));
    let disposition = &headers[header::CONTENT_DISPOSITION];
    assert!(
        disposition
            .to_str()
            .expect("text")
            .starts_with("attachment")
    );

    let unknown = format!("/lists/texts/{}", "ab".repeat(32));
    assert_eq!(h.get(&unknown).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        h.get("/lists/texts/newest").await.0,
        StatusCode::BAD_REQUEST
    );
    for _ in 0..28 {
        h.get(&text).await;
    }
    assert_eq!(h.get(&text).await.0, StatusCode::TOO_MANY_REQUESTS);
    h.clock.advance(3_600);
    assert_eq!(h.get(&text).await.0, StatusCode::OK);
}
