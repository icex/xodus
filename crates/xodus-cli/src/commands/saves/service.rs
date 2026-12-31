//! Xbox connected storage: every request to it, and nothing else of `saves`.
//!
//! Neither the routes nor what they answer is documented by Microsoft for
//! programs like this one. They are written from `docs/xbox/titlestorage.md`
//! and from what other projects report of their own use, no code taken; see
//! `docs/saves.md` for what is known and what is a guess. It is all in this
//! file so that it can be corrected in one place.
//!
//! The lock is never taken by force, and a refusal is never gone around: a 403
//! ends the command.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, Url};
use serde_json::{Value, json};
use tokio::time::Instant;
use uuid::Uuid;
use xodus::api::xbox::{RequestSigner, path_and_query};

use super::snapshot::{Blob, Plan, Put};
use super::*;

pub const SERVICE: &str = "https://titlestorage.xboxlive.com";
const CONTRACT: &str = "107";
/// The signature policy that the client signs its authentication with.
const SIGNATURE_POLICY: u32 = 1;
const SIGNED_BODY: usize = 8192;
/// What the lock's answer means when it names no quota.
const DEFAULT_QUOTA: u64 = 256 * 1024 * 1024;
/// "No saves yet", in a 404.
const NEVER_SAVED: u64 = 2005;
/// "Locked by another device", in a 409.
const HELD_ELSEWHERE: u64 = 2019;

const PAGE: usize = 100;
const MAX_PAGES: usize = 64;
const MAX_CONTAINERS: usize = 4096;
const MAX_BLOBS: usize = 4096;
pub const MAX_BLOB: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL: u64 = 1024 * 1024 * 1024;
const MAX_JSON: usize = 4 * 1024 * 1024;
/// The service takes up to 4 MiB. Smaller ones end sooner on a slow line, and
/// the lock can be renewed and a cancel seen between two of them.
const BLOCK: usize = 1024 * 1024;
/// How the body of a block is handed over, to see that it still moves.
const CHUNK: usize = 32 * 1024;
const TRIES: usize = 3;

/// Between the two ends of time in a FILETIME, in 100 ns.
const TICKS: i64 = 10_000_000;
const EPOCH_1601: i64 = 11_644_473_600;

/// What the requests authenticate with. No Debug: the header is a secret.
pub struct Access {
    /// `XBL3.0 x=<uhs>;<token>`.
    pub authorization: String,
    /// The key that the token belongs to.
    pub signer: RequestSigner,
    pub xuid: u64,
}

/// Where that comes from. Tests hand out a made-up one.
#[async_trait]
pub trait AccessProvider: Send {
    async fn access(&mut self) -> Result<Access, Failure>;
}

/// Set when the launcher closed stdin or a signal asked for the end.
#[derive(Clone)]
pub struct Cancel(tokio::sync::watch::Receiver<bool>);

impl Cancel {
    pub fn new() -> (tokio::sync::watch::Sender<bool>, Self) {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        (sender, Self(receiver))
    }

    pub fn is_set(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once it is set. Never, if nobody is left who could set it.
    pub async fn wait(mut self) {
        if self.0.wait_for(|set| *set).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Without a byte in either direction for so long, a request is over.
    pub quiet: Duration,
    /// The same for a block that is sent. The system takes a part of it at once
    /// and sends that after the last byte was handed over.
    pub quiet_upload: Duration,
    /// How long the request under way may still take after a cancel.
    pub grace: Duration,
    /// How long giving back the lock may take. With `grace`, less than the 10 s
    /// that the launcher waits.
    pub release: Duration,
    /// The lock is renewed when it is older than this.
    pub renew: Duration,
    /// Before a blob is tried again.
    pub pause: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            quiet: Duration::from_secs(30),
            quiet_upload: Duration::from_secs(90),
            grace: Duration::from_secs(5),
            release: Duration::from_secs(3),
            renew: Duration::from_secs(45),
            pause: Duration::from_secs(1),
        }
    }
}

/// Which saves, and how to reach them.
pub struct Target {
    /// [`SERVICE`], or the address of the stand-in in a test.
    pub service: String,
    pub scid: Uuid,
    /// The package family name of the game that is synced.
    pub family: String,
    /// 32 random hexadecimal digits that are kept for this profile.
    pub lock_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub display_name: String,
    pub etag: String,
    /// FILETIME, 0 when the service gives none.
    pub time: u64,
    pub size: u64,
}

impl Entry {
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "display_name": self.display_name, "etag": self.etag,
               "time": self.time.to_string(), "size": self.size})
    }
}

/// Sizes come from outside. Too much in all is more than any limit.
pub fn sum(sizes: impl Iterator<Item = u64>) -> u64 {
    sizes.fold(0, u64::saturating_add)
}

#[derive(Debug, Default)]
pub struct Listing {
    /// The service said that this Player never saved in this game.
    pub never_saved: bool,
    pub containers: BTreeMap<String, Entry>,
}

impl Listing {
    pub fn size(&self) -> u64 {
        sum(self.containers.values().map(|c| c.size))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atom {
    pub name: String,
    /// In upper case.
    pub atom: String,
    /// One form of the manifest has none.
    pub size: Option<u64>,
}

struct Held {
    change_id: Option<String>,
    since: Instant,
    /// Somebody else has it, or had it in between. Nothing is written and
    /// nothing given back.
    lost: bool,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    /// Not a page in HTML: that comes from a network that wants a sign-in of its
    /// own, whatever its status says.
    fn is_success(&self) -> bool {
        let is_page = self
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().contains("html"));
        (200..300).contains(&self.status) && !is_page
    }

    fn json(&self, what: &str) -> Result<Value, Failure> {
        serde_json::from_slice(&self.body).map_err(|e| {
            // Position only: serde quotes the text it choked on.
            let (line, column) = (e.line(), e.column());
            Failure::new(
                BAD_RESPONSE,
                format!("{what}: not JSON at line {line} column {column}"),
            )
        })
    }

    fn service_code(&self) -> Option<u64> {
        service_code(&String::from_utf8_lossy(&self.body))
    }
}

/// When something last moved.
#[derive(Clone)]
struct Pulse(Arc<Mutex<Instant>>);

impl Pulse {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    fn beat(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    async fn silent_for(&self, limit: Duration) {
        loop {
            let last = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if last.elapsed() >= limit {
                return;
            }
            tokio::time::sleep_until(last + limit).await;
        }
    }
}

/// One request, apart from what all of them have.
struct Ask<'a> {
    what: &'static str,
    method: Method,
    /// After the SCID, with the query.
    path: String,
    body: Option<Value>,
    headers: Vec<(&'static str, String)>,
    limit: usize,
    /// Without it, the status alone is the answer.
    needs_body: bool,
    progress: Option<&'a mut (dyn FnMut(u64) + Send)>,
}

impl Ask<'_> {
    fn new(what: &'static str, method: Method, path: String) -> Self {
        Self {
            what,
            method,
            path,
            body: None,
            headers: Vec::new(),
            limit: MAX_JSON,
            needs_body: true,
            progress: None,
        }
    }
}

/// What became of a request that changes a container.
enum Sent {
    Accepted,
    /// It may have been done or not. Only looking can tell.
    Unclear(Failure),
}

/// What a push has told the launcher, for the `outcome` of a failure.
#[derive(Default)]
struct Progress {
    reported: usize,
    in_doubt: bool,
}

impl Progress {
    fn outcome(&self) -> &'static str {
        match self {
            Self { in_doubt: true, .. } => UNKNOWN,
            Self { reported: 0, .. } => NOT_DONE,
            _ => PARTIAL,
        }
    }
}

pub struct Service<'a> {
    client: reqwest::Client,
    provider: Box<dyn AccessProvider + 'a>,
    target: Target,
    limits: Limits,
    cancel: Cancel,
    access: Option<Access>,
    /// A 401 earns one new token in the whole command.
    renewed: bool,
    lock: Option<Held>,
}

/// Follows no redirect, sends nothing twice, unpacks nothing by itself.
pub fn client(service: &str) -> Result<reqwest::Client, Failure> {
    let builder = reqwest::Client::builder()
        .user_agent(format!("xodus-cli/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd();
    let builder = if service == SERVICE {
        builder.https_only(true)
    } else {
        // The stand-in, on this computer. It has no certificate, and reading the
        // ones of the system takes longer than most tests.
        builder.no_proxy().tls_certs_only([])
    };
    builder
        .build()
        .map_err(|e| Failure::new(LOCAL, format!("no HTTP client: {}", e.without_url())))
}

fn lost(what: &str, error: reqwest::Error) -> Failure {
    let code = if error.is_timeout() {
        TIMEOUT
    } else if error.is_builder() {
        BAD_RESPONSE
    } else {
        NETWORK
    };
    let sent = !error.is_connect() && !error.is_builder();
    Failure {
        outcome: sent.then_some(UNKNOWN),
        ..Failure::new(code, format!("{what}: {}", error.without_url()))
    }
}

fn cancelled() -> Failure {
    Failure::new(CANCELLED, "asked to stop")
}

impl<'a> Service<'a> {
    pub fn new(
        provider: Box<dyn AccessProvider + 'a>,
        target: Target,
        limits: Limits,
        cancel: Cancel,
    ) -> Result<Self, Failure> {
        Ok(Self {
            client: client(&target.service)?,
            provider,
            target,
            limits,
            cancel,
            access: None,
            renewed: false,
            lock: None,
        })
    }

    /// The Player, as 16 hexadecimal digits. Signs in, asks the service nothing.
    pub async fn owner(&mut self) -> Result<String, Failure> {
        Ok(format!("{:016X}", self.access().await?.xuid))
    }

    async fn access(&mut self) -> Result<&Access, Failure> {
        if self.access.is_none() {
            self.sign_in().await?;
        }
        self.access
            .as_ref()
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no sign-in"))
    }

    async fn sign_in(&mut self) -> Result<(), Failure> {
        let access = tokio::select! {
            biased;
            () = self.cancel.clone().wait() => return Err(cancelled()),
            access = self.provider.access() => access?,
        };
        let before = self.access.as_ref().map(|a| a.xuid);
        if before.is_some_and(|before| before != access.xuid) {
            return Err(Failure::new(WRONG_OWNER, "another account signed in"));
        }
        self.access = Some(access);
        Ok(())
    }

    // ----- one request -------------------------------------------------------

    fn prepare(&self, access: &Access, ask: &Ask) -> Result<reqwest::RequestBuilder, Failure> {
        let url = format!(
            "{}/connectedstorage/users/xuid({})/scids/{}{}",
            self.target.service, access.xuid, self.target.scid, ask.path
        );
        let url = Url::parse(&url).map_err(|_| Failure::new(UNSUPPORTED, "not an address"))?;
        let body = ask.body.as_ref().map(Value::to_string).unwrap_or_default();
        let signature = access.signer.sign(
            SIGNATURE_POLICY,
            ask.method.as_str(),
            &path_and_query(url.as_str()),
            &access.authorization,
            body.as_bytes(),
            SIGNED_BODY,
        );
        let mut authorization = HeaderValue::from_str(&access.authorization)
            .map_err(|_| Failure::new(SIGN_IN_FAILED, "a token that is not text"))?;
        authorization.set_sensitive(true);
        let mut builder = self
            .client
            .request(ask.method.clone(), url)
            .header("Authorization", authorization)
            .header("x-xbl-contract-version", CONTRACT)
            .header("x-xbl-pfn", &self.target.family)
            .header("Signature", signature)
            .header("MS-CV", correlation_vector());
        if self.lock.is_some() {
            let id = format!("{}_{}", self.target.lock_id, access.xuid);
            builder = builder.header("x-xbl-lock-ext", id);
        }
        for (name, value) in &ask.headers {
            builder = builder.header(*name, value);
        }
        if !ask.headers.iter().any(|(name, _)| *name == "Accept") {
            builder = builder.header("Accept", "application/json");
        }
        if ask.body.is_some() {
            builder = builder.header("Content-Type", "application/json");
        }
        Ok(match ask.method {
            Method::GET => builder,
            // Also an empty one, so that it has a length.
            _ => builder.body(body),
        })
    }

    /// Sends one request and reads its answer. After a cancel nothing new is
    /// sent, and what is under way gets a few seconds to end.
    async fn exchange(
        &self,
        ask: &mut Ask<'_>,
        builder: reqwest::RequestBuilder,
        pulse: Pulse,
        quiet: Duration,
    ) -> Result<Answer, Failure> {
        if self.cancel.is_set() {
            return Err(cancelled());
        }
        let what = ask.what;
        let work = async {
            let mut response = builder.send().await.map_err(|e| lost(what, e))?;
            pulse.beat();
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let mut body = Vec::new();
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        pulse.beat();
                        if body.len() + chunk.len() > ask.limit {
                            return Err(Failure::new(
                                BAD_RESPONSE,
                                format!("{what}: a longer answer than allowed"),
                            ));
                        }
                        body.extend_from_slice(&chunk);
                        if let Some(progress) = &mut ask.progress {
                            progress(chunk.len() as u64);
                        }
                    }
                    Ok(None) => break,
                    Err(_) if !ask.needs_body => break,
                    // A body cut short is a dropped connection.
                    Err(e) => {
                        return Err(Failure {
                            code: if e.is_timeout() { TIMEOUT } else { NETWORK },
                            ..lost(what, e)
                        });
                    }
                }
            }
            Ok(Answer {
                status,
                headers,
                body,
            })
        };
        let over = |mut failure: Failure| {
            failure.outcome = Some(UNKNOWN);
            Err(failure)
        };
        let grace = self.limits.grace;
        let hurry = async {
            self.cancel.clone().wait().await;
            tokio::time::sleep(grace).await;
        };
        tokio::select! {
            biased;
            answer = work => answer,
            () = pulse.silent_for(quiet) => {
                over(Failure::new(TIMEOUT, format!("{what}: no answer in time")))
            }
            () = hurry => over(cancelled()),
        }
    }

    /// The answer, whatever it says, except for a 401: that is how a service
    /// says that a token is over, and nothing was done. It earns one new token.
    async fn ask(&mut self, mut ask: Ask<'_>) -> Result<Answer, Failure> {
        loop {
            self.access().await?;
            let access = self.access.as_ref().expect("signed in above");
            let builder = self.prepare(access, &ask)?;
            let quiet = self.limits.quiet;
            let answer = self
                .exchange(&mut ask, builder, Pulse::new(), quiet)
                .await?;
            if answer.status != 401 || self.renewed {
                return Ok(answer);
            }
            self.renewed = true;
            self.sign_in().await?;
        }
    }

    /// The failure for an answer that is not a success.
    fn refusal(&mut self, what: &str, answer: &Answer) -> Failure {
        let number = answer.status;
        let service_code = answer.service_code();
        let code = match number {
            401 => UNAUTHORIZED,
            403 => FORBIDDEN,
            404 => NOT_FOUND,
            408 => TIMEOUT,
            409 if service_code.is_none_or(|code| code == HELD_ELSEWHERE) => match &mut self.lock {
                Some(held) => {
                    held.lost = true;
                    LOCK_LOST
                }
                None => LOCKED,
            },
            412 => CHANGED,
            413 => QUOTA,
            429 => THROTTLED,
            500..=599 => UNAVAILABLE,
            // Also a redirect: it leads to a sign-in page of some network.
            _ => BAD_RESPONSE,
        };
        let wait = retry_after(&answer.headers);
        let mut detail = format!("{what}: HTTP {number}");
        if let Some(service_code) = service_code {
            detail.push_str(&format!(", code {service_code}"));
        }
        Failure {
            http: Some(number),
            retry_after: match number {
                429 => Some(wait.unwrap_or(THROTTLE_FALLBACK)),
                500..=599 => wait,
                _ => None,
            },
            ..Failure::new(code, detail)
        }
    }

    async fn ask_well(&mut self, ask: Ask<'_>) -> Result<Answer, Failure> {
        let what = ask.what;
        let answer = self.ask(ask).await?;
        if answer.is_success() {
            Ok(answer)
        } else {
            Err(self.refusal(what, &answer))
        }
    }

    // ----- reading -----------------------------------------------------------

    /// All containers, or an error. Half a list is never given out.
    pub async fn list(&mut self) -> Result<Listing, Failure> {
        const WHAT: &str = "the list of saves";
        let bad = |why: &str| Failure::new(BAD_RESPONSE, format!("{WHAT}: {why}"));
        let mut containers = BTreeMap::new();
        let mut folded = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        let mut token: Option<String> = None;
        let mut total = None;
        for _ in 0..MAX_PAGES {
            self.renew_if_due().await?;
            let mut path = format!("?maxItems={PAGE}");
            if let Some(token) = &token {
                path.push_str(&format!("&continuationToken={}", encoded(token)));
            }
            let answer = self.ask(Ask::new(WHAT, Method::GET, path)).await?;
            if answer.status == 404 && token.is_none() && answer.service_code() == Some(NEVER_SAVED)
            {
                return Ok(Listing {
                    never_saved: true,
                    ..Listing::default()
                });
            }
            if !answer.is_success() {
                return Err(self.refusal(WHAT, &answer));
            }
            let page = answer.json(WHAT)?;
            let records = page["blobs"].as_array().ok_or_else(|| bad("no records"))?;
            for record in records {
                let entry = entry(record).map_err(|(code, why)| {
                    Failure::new(code, format!("{WHAT}: a record with {why}"))
                })?;
                if containers.contains_key(&entry.name) {
                    return Err(bad("a name came twice"));
                }
                if !folded.insert(entry.name.to_lowercase()) {
                    return Err(Failure::new(
                        UNSUPPORTED,
                        "two saves whose names differ only in case",
                    ));
                }
                containers.insert(entry.name.clone(), entry);
            }
            if containers.len() > MAX_CONTAINERS {
                return Err(Failure::new(UNSUPPORTED, "too many saves"));
            }
            let paging = &page["pagingInfo"];
            let count = paging["totalItems"]
                .as_u64()
                .ok_or_else(|| bad("no number of records"))?;
            if *total.get_or_insert(count) != count {
                return Err(bad("the number of records changed"));
            }
            token = match &paging["continuationToken"] {
                Value::Null => None,
                Value::String(next) if next.is_empty() => None,
                Value::String(next) => Some(next.clone()),
                _ => return Err(bad("an unknown kind of token")),
            };
            match &token {
                None if count == containers.len() as u64 => {
                    return Ok(Listing {
                        never_saved: false,
                        containers,
                    });
                }
                None => return Err(bad("records are missing")),
                Some(next) if !tokens.insert(next.clone()) => {
                    return Err(bad("a token came twice"));
                }
                Some(_) => {}
            }
        }
        Err(Failure::new(UNSUPPORTED, "too many pages of saves"))
    }

    /// The blobs of a container. Both forms are read: a list with sizes, and a
    /// map without.
    pub async fn manifest(&mut self, name: &str) -> Result<Vec<Atom>, Failure> {
        const WHAT: &str = "a save's contents";
        self.renew_if_due().await?;
        let path = format!("/savedgames/{}", encoded_path(name));
        let ask = Ask::new(WHAT, Method::GET, path);
        let answer = self.ask_well(ask).await?.json(WHAT)?;
        manifest(&answer["atoms"])
            .map_err(|(code, why)| Failure::new(code, format!("{WHAT}: {why}")))
    }

    /// The bytes as they come, and whether the answer calls them compressed.
    pub async fn blob(
        &mut self,
        atom: &str,
        progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<(Vec<u8>, bool), Failure> {
        self.renew_if_due().await?;
        let path = format!("/{atom},binary");
        let mut ask = Ask::new("a part of a save", Method::GET, path);
        ask.progress = Some(progress);
        ask.limit = MAX_BLOB as usize;
        ask.headers = vec![
            ("Accept", "*/*".into()),
            ("Accept-Encoding", "identity".into()),
        ];
        let answer = self.ask_well(ask).await?;
        let is_gzip = answer
            .headers
            .get("content-encoding")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
        Ok((answer.body, is_gzip))
    }

    // ----- the lock ----------------------------------------------------------

    async fn ask_lock(&mut self) -> Result<Answer, Failure> {
        // Not the name of this computer: nobody asked for that to be sent.
        let path = "/lock?friendlyName=Ferestre".into();
        let mut ask = Ask::new("the lock", Method::PUT, path);
        ask.headers = vec![("x-xbl-lock-ver", "1".into())];
        self.ask(ask).await
    }

    /// Takes the lock and gives the quota in bytes.
    pub async fn lock(&mut self) -> Result<u64, Failure> {
        const WHAT: &str = "the lock";
        // Set first: the request names its holder, and if the answer is lost,
        // the lock may be ours and has to be given back.
        self.lock = Some(Held {
            change_id: None,
            since: Instant::now(),
            lost: false,
        });
        let answer = match self.ask_lock().await {
            Ok(answer) => answer,
            Err(failure) => {
                if failure.outcome != Some(UNKNOWN) {
                    self.lock = None;
                }
                return Err(failure);
            }
        };
        if !answer.is_success() {
            // Not lost, never had.
            if answer.status < 500 {
                self.lock = None;
            }
            return Err(self.refusal(WHAT, &answer));
        }
        let body = answer.json(WHAT)?;
        if !body.is_object() {
            return Err(Failure::new(BAD_RESPONSE, "the lock: not an object"));
        }
        if let Some(held) = &mut self.lock {
            held.change_id = change_id(&body);
        }
        Ok(body["quotaBytes"].as_u64().unwrap_or(DEFAULT_QUOTA))
    }

    /// Asks again for the lock that is held. Anything but "still yours" means
    /// that another device may have written in between.
    async fn renew(&mut self) -> Result<(), Failure> {
        const WHAT: &str = "the lock";
        let answer = self.ask_lock().await?;
        if !answer.is_success() {
            return Err(self.refusal(WHAT, &answer));
        }
        let id = change_id(&answer.json(WHAT)?);
        let Some(held) = &mut self.lock else {
            return Err(Failure::new(LOCK_LOST, "the lock: never taken"));
        };
        if answer.status != 200 || id != held.change_id {
            held.lost = true;
            return Err(Failure::new(
                LOCK_LOST,
                "the lock: it was not ours any more",
            ));
        }
        held.since = Instant::now();
        Ok(())
    }

    async fn renew_if_due(&mut self) -> Result<(), Failure> {
        match &self.lock {
            Some(held) if held.since.elapsed() >= self.limits.renew => self.renew().await,
            _ => Ok(()),
        }
    }

    /// Gives the lock back, also after a cancel. True if the service said so.
    pub async fn release(&mut self, uploaded: bool) -> bool {
        let Some(held) = &self.lock else {
            return false;
        };
        let (Some(access), false) = (&self.access, held.lost) else {
            return false;
        };
        let path = format!("/lock?newSavesUploaded={uploaded}");
        let ask = Ask::new("the lock", Method::DELETE, path);
        let Ok(request) = self.prepare(access, &ask) else {
            return false;
        };
        let answer = tokio::time::timeout(self.limits.release, request.send()).await;
        self.lock = None;
        matches!(answer, Ok(Ok(response)) if response.status().is_success())
    }

    // ----- writing -----------------------------------------------------------

    /// Uploads one blob under a new GUID. Nothing names it yet, so it is the
    /// one kind of write that is simply tried again.
    async fn upload(
        &mut self,
        content: &[u8],
        progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<String, Failure> {
        let mut tries = 1;
        loop {
            let failure = match self.upload_once(content, progress).await {
                Ok(atom) => return Ok(atom),
                Err(failure) => failure,
            };
            let may_pass = matches!(failure.code, NETWORK | TIMEOUT | UNAVAILABLE)
                && failure.retry_after.is_none();
            if !may_pass || tries == TRIES {
                return Err(failure);
            }
            tries += 1;
            tokio::select! {
                () = self.cancel.clone().wait() => return Err(cancelled()),
                () = tokio::time::sleep(self.limits.pause) => {}
            }
        }
    }

    async fn upload_once(
        &mut self,
        content: &[u8],
        progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<String, Failure> {
        const WHAT: &str = "a new part of a save";
        let atom = guid_text(&Uuid::new_v4());
        let path = format!("/atoms/{atom}");
        self.renew_if_due().await?;
        let mut ask = Ask::new(WHAT, Method::POST, path.clone());
        ask.body = Some(json!({"size": content.len()}));
        let answer = self.ask_well(ask).await?.json(WHAT)?;
        let address = answer["blobUri"].as_str().unwrap_or_default();
        let address = blob_address(address, &self.target.service)
            .ok_or_else(|| Failure::new(BAD_RESPONSE, "an upload address that is not allowed"))?;
        let mut ids = Vec::new();
        for block in content.chunks(BLOCK) {
            self.renew_if_due().await?;
            let id = STANDARD.encode(&Uuid::new_v4().as_bytes()[..12]);
            self.put_block(address, &id, block).await?;
            progress(block.len() as u64);
            ids.push(id);
        }
        self.renew_if_due().await?;
        let path = format!("{path}?commit=true");
        let mut ask = Ask::new(WHAT, Method::POST, path);
        ask.body = Some(json!({"blockIds": ids, "size": content.len()}));
        ask.needs_body = false;
        self.ask_well(ask).await?;
        Ok(atom)
    }

    /// The address carries its own permission. It gets nothing of ours: no
    /// token, no Xbox header.
    async fn put_block(&self, address: &str, id: &str, block: &[u8]) -> Result<(), Failure> {
        const WHAT: &str = "the upload";
        let join = if address.contains('?') { '&' } else { '?' };
        let url = format!("{address}{join}comp=block&blockid={}", encoded(id));
        let pulse = Pulse::new();
        let moving = pulse.clone();
        let chunks: Vec<Vec<u8>> = block.chunks(CHUNK).map(<[u8]>::to_vec).collect();
        let stream = futures_util::stream::iter(chunks.into_iter().map(move |chunk| {
            moving.beat();
            Ok::<_, std::io::Error>(chunk)
        }));
        let request = self
            .client
            .put(url)
            .header("Content-Length", block.len())
            .body(reqwest::Body::wrap_stream(stream));
        let mut ask = Ask::new(WHAT, Method::PUT, String::new());
        ask.needs_body = false;
        let answer = self
            .exchange(&mut ask, request, pulse, self.limits.quiet_upload)
            .await?;
        // What Azure documents for a block that was stored.
        if answer.status == 201 {
            return Ok(());
        }
        // Whatever it is, it is about this address and not about the Player: a
        // 403 here is an address that is over. Another try gets a new one.
        Err(Failure {
            retry_after: retry_after(&answer.headers),
            ..Failure::new(UNAVAILABLE, format!("{WHAT}: HTTP {}", answer.status))
        })
    }

    /// Sends a request that changes a container, once. An error means that
    /// nothing was changed.
    async fn change(&mut self, mut ask: Ask<'_>) -> Result<Sent, Failure> {
        ask.needs_body = false;
        let what = ask.what;
        match self.ask(ask).await {
            Ok(answer) if answer.is_success() => Ok(Sent::Accepted),
            Ok(answer) => {
                let failure = self.refusal(what, &answer);
                Ok(match answer.status {
                    // A clear no.
                    400..=499 if answer.status != 408 => return Err(failure),
                    // Something in between may have answered for the service.
                    _ => Sent::Unclear(failure),
                })
            }
            Err(failure) if failure.outcome == Some(UNKNOWN) => Ok(Sent::Unclear(failure)),
            Err(failure) => Err(failure),
        }
    }

    /// Carries out a plan. `content` gives the bytes for a SHA-256, `tell` gets
    /// the events.
    ///
    /// Containers are changed one after the other. There is no way to change
    /// several at once, so a failure says how far it got.
    pub async fn push(
        &mut self,
        plan: &Plan,
        content: &mut (dyn FnMut(&Blob) -> Result<Vec<u8>, Failure> + Send),
        tell: &mut (dyn FnMut(Value) + Send),
    ) -> Result<(), Failure> {
        let owner = self.owner().await?;
        if owner != plan.owner {
            return Err(Failure::new(
                WRONG_OWNER,
                "the saves belong to another account than the one signed in",
            ));
        }
        let mut progress = Progress::default();
        let result = self
            .push_with_lock(plan, content, tell, &mut progress)
            .await;
        let uploaded = progress.reported > 0 || progress.in_doubt;
        let released = self.release(uploaded).await;
        match result {
            Ok(listing) => {
                let containers: Vec<Value> = listing.values().map(Entry::to_json).collect();
                tell(json!({"event": "done", "released": released, "containers": containers}));
                Ok(())
            }
            Err(failure) => Err(Failure {
                outcome: Some(progress.outcome()),
                ..failure
            }),
        }
    }

    async fn push_with_lock(
        &mut self,
        plan: &Plan,
        content: &mut (dyn FnMut(&Blob) -> Result<Vec<u8>, Failure> + Send),
        tell: &mut (dyn FnMut(Value) + Send),
        progress: &mut Progress,
    ) -> Result<BTreeMap<String, Entry>, Failure> {
        let quota = self.lock().await?;
        let mut there = self.list().await?.containers;
        let expected: BTreeMap<&str, &str> = plan
            .expect
            .iter()
            .map(|e| (e.name.as_str(), e.etag.as_str()))
            .collect();
        if etags(&there) != expected {
            return Err(Failure::new(CHANGED, "the cloud has other saves by now"));
        }
        let untouched = there.values().filter(|entry| {
            !plan.delete.contains(&entry.name) && plan.put.iter().all(|p| p.name != entry.name)
        });
        let after = sum(untouched
            .map(|e| e.size)
            .chain(plan.put.iter().map(|p| p.size())));
        if after > quota {
            return Err(Failure::new(QUOTA, "more than the cloud has room for"));
        }
        let total = plan.upload_size();
        tell(
            json!({"schema": SCHEMA, "event": "started", "owner": plan.owner,
                    "total": total, "quota": quota}),
        );
        let mut done = 0;
        for put in &plan.put {
            self.check_kept(put).await?;
            let mut stored = put.clone();
            for blob in &mut stored.blobs {
                if blob.atom.is_some() {
                    continue;
                }
                let content = content(blob)?;
                // What a failed try sent is not counted twice.
                let mut sent = 0;
                let atom = self
                    .upload(&content, &mut |bytes| {
                        sent = (sent + bytes).min(blob.size);
                        tell(json!({"event": "progress", "done": done + sent, "total": total}));
                    })
                    .await?;
                done += blob.size;
                blob.atom = Some(atom);
            }
            self.renew().await?;
            self.put_container(&stored, &mut there, progress, tell)
                .await?;
        }
        for name in &plan.delete {
            self.renew().await?;
            self.delete_container(name, &mut there, progress, tell)
                .await?;
        }
        let last = self.list().await?.containers;
        if etags(&last) != etags(&there) {
            return Err(Failure::new(CHANGED, "another device wrote meanwhile"));
        }
        Ok(last)
    }

    /// Blobs that keep their atom have to be in the container as it is now. A
    /// mistake here would make a save that names nothing.
    async fn check_kept(&mut self, put: &Put) -> Result<(), Failure> {
        if put.blobs.iter().all(|blob| blob.atom.is_none()) {
            return Ok(());
        }
        let atoms = self.manifest(&put.name).await?;
        let is_there = |blob: &Blob| {
            blob.atom.is_none()
                || atoms.iter().any(|atom| {
                    Some(&atom.atom) == blob.atom.as_ref()
                        && atom.size.is_none_or(|size| size == blob.size)
                })
        };
        if put.blobs.iter().all(is_there) {
            Ok(())
        } else {
            Err(Failure::new(
                CHANGED,
                "a part that should be kept is not in the cloud's save",
            ))
        }
    }

    async fn put_container(
        &mut self,
        put: &Put,
        there: &mut BTreeMap<String, Entry>,
        progress: &mut Progress,
        tell: &mut (dyn FnMut(Value) + Send),
    ) -> Result<(), Failure> {
        const WHAT: &str = "storing a save";
        let time = put
            .filetime()
            .and_then(time_text)
            .ok_or_else(|| Failure::new(LOCAL, "a time that is none"))?;
        let atoms: Vec<Value> = put
            .blobs
            .iter()
            .map(|b| json!({"name": b.name, "atom": b.atom, "size": b.size}))
            .collect();
        let path = format!(
            "/savedgames/{}?clientFileTime={}&displayName={}",
            encoded_path(&put.name),
            encoded(&time),
            encoded(&put.display_name)
        );
        let before = there.get(&put.name).map(|entry| entry.etag.clone());
        let mut ask = Ask::new(WHAT, Method::PUT, path);
        ask.body = Some(json!({"atoms": atoms}));
        // Whether the service looks at it is not known. The list under the lock
        // is what counts.
        if let Some(etag) = &before {
            ask.headers = vec![("If-Match", etag.clone())];
        }
        progress.in_doubt = true;
        let sent = match self.change(ask).await {
            Ok(sent) => sent,
            Err(failure) => {
                progress.in_doubt = false;
                return Err(failure);
            }
        };
        let unclear = match sent {
            Sent::Accepted => None,
            Sent::Unclear(failure) => Some(failure),
        };
        // The answer is not enough, and a lost one is not sent again: see what
        // became of it.
        let seen = self.look(put).await;
        let (listing, is_ours) = match (seen, unclear) {
            (Ok(seen), None) => seen,
            (Ok((listing, true)), Some(_)) => (listing, true),
            // It may still arrive, so the doubt stays.
            (Ok((_, false)), Some(failure)) => return Err(failure),
            (Err(look), unclear) => return Err(first_cause(unclear, look)),
        };
        let Some(entry) = listing.get(&put.name).filter(|_| is_ours) else {
            return Err(match listing.get(&put.name).map(|entry| &entry.etag) {
                now if now == before.as_ref() => {
                    Failure::new(BAD_RESPONSE, "a save was accepted and is not there")
                }
                _ => Failure::new(CHANGED, "another device wrote the same save"),
            });
        };
        let mut container = entry.to_json();
        container["blobs"] = serde_json::to_value(&put.blobs).unwrap_or_default();
        tell(json!({"event": "stored", "container": container}));
        progress.reported += 1;
        progress.in_doubt = false;
        there.insert(put.name.clone(), entry.clone());
        if etags(&listing) != etags(there) {
            return Err(Failure::new(CHANGED, "another device wrote meanwhile"));
        }
        Ok(())
    }

    /// The list, and whether the container is what `put` says.
    async fn look(&mut self, put: &Put) -> Result<(BTreeMap<String, Entry>, bool), Failure> {
        let listing = self.list().await?.containers;
        if !listing.contains_key(&put.name) {
            return Ok((listing, false));
        }
        let atoms = self.manifest(&put.name).await?;
        let is_ours = atoms.len() == put.blobs.len()
            && put.blobs.iter().all(|blob| {
                atoms.iter().any(|atom| {
                    atom.name == blob.name
                        && Some(&atom.atom) == blob.atom.as_ref()
                        && atom.size.is_none_or(|size| size == blob.size)
                })
            });
        Ok((listing, is_ours))
    }

    async fn delete_container(
        &mut self,
        name: &str,
        there: &mut BTreeMap<String, Entry>,
        progress: &mut Progress,
        tell: &mut (dyn FnMut(Value) + Send),
    ) -> Result<(), Failure> {
        const WHAT: &str = "deleting a save";
        let path = format!("/savedgames/{}", encoded_path(name));
        progress.in_doubt = true;
        let ask = Ask::new(WHAT, Method::DELETE, path);
        let unclear = match self.change(ask).await {
            Ok(Sent::Accepted) => None,
            Ok(Sent::Unclear(failure)) => Some(failure),
            Err(mut failure) => {
                progress.in_doubt = false;
                if failure.code == NOT_FOUND {
                    failure.code = CHANGED;
                }
                return Err(failure);
            }
        };
        let listing = match self.list().await {
            Ok(listing) => listing.containers,
            Err(look) => return Err(first_cause(unclear, look)),
        };
        if listing.contains_key(name) {
            return Err(unclear.unwrap_or_else(|| {
                Failure::new(BAD_RESPONSE, "a save was deleted and is still there")
            }));
        }
        tell(json!({"event": "deleted", "name": name}));
        progress.reported += 1;
        progress.in_doubt = false;
        there.remove(name);
        if etags(&listing) != etags(there) {
            return Err(Failure::new(CHANGED, "another device wrote meanwhile"));
        }
        Ok(())
    }
}

/// Why the look was needed says more than why it failed, except that the
/// command was asked to stop or lost the lock.
fn first_cause(unclear: Option<Failure>, look: Failure) -> Failure {
    match unclear {
        Some(unclear) if !matches!(look.code, CANCELLED | LOCK_LOST) => unclear,
        _ => look,
    }
}

fn etags(containers: &BTreeMap<String, Entry>) -> BTreeMap<&str, &str> {
    containers
        .iter()
        .map(|(name, entry)| (name.as_str(), entry.etag.as_str()))
        .collect()
}

fn change_id(body: &Value) -> Option<String> {
    Some(body["ownerChangeId"].as_str()?.to_ascii_lowercase())
}

type Wrong = (&'static str, &'static str);

fn entry(record: &Value) -> Result<Entry, Wrong> {
    const KIND: &str = ",savedgame";
    let file = record["fileName"]
        .as_str()
        .ok_or((BAD_RESPONSE, "no name"))?;
    let name = file
        .len()
        .checked_sub(KIND.len())
        .filter(|at| file.is_char_boundary(*at) && file[*at..].eq_ignore_ascii_case(KIND))
        .map(|at| &file[..at])
        .ok_or((UNSUPPORTED, "another kind of file"))?;
    if !is_container_name(name) {
        return Err((UNSUPPORTED, "a name that cannot be used"));
    }
    let etag = record["etag"]
        .as_str()
        .or_else(|| record["eTag"].as_str())
        .filter(|etag| !etag.is_empty() && HeaderValue::from_str(etag).is_ok())
        .ok_or((BAD_RESPONSE, "no etag"))?;
    let time = match &record["clientFileTime"] {
        Value::Null => 0,
        Value::String(time) => filetime(time).ok_or((BAD_RESPONSE, "a time that is none"))?,
        _ => return Err((BAD_RESPONSE, "a time that is none")),
    };
    Ok(Entry {
        name: name.into(),
        display_name: record["displayName"].as_str().unwrap_or_default().into(),
        etag: etag.into(),
        time,
        size: record["size"].as_u64().ok_or((BAD_RESPONSE, "no size"))?,
    })
}

fn manifest(atoms: &Value) -> Result<Vec<Atom>, Wrong> {
    const NO_GUID: Wrong = (BAD_RESPONSE, "a part without a GUID");
    let mut found = Vec::new();
    match atoms {
        Value::Array(records) => {
            for record in records {
                let name = record["name"]
                    .as_str()
                    .ok_or((BAD_RESPONSE, "a part without a name"))?;
                let size = match &record["size"] {
                    Value::Null => None,
                    size => Some(size.as_u64().ok_or((BAD_RESPONSE, "a size that is none"))?),
                };
                let atom = record["atom"].as_str().and_then(guid).ok_or(NO_GUID)?;
                found.push((name, atom, size));
            }
        }
        Value::Object(map) => {
            for (name, value) in map {
                let value = value.as_str().unwrap_or_default();
                let (atom, kind) = value.split_once(',').ok_or(NO_GUID)?;
                if !kind.eq_ignore_ascii_case("binary") {
                    return Err((UNSUPPORTED, "another kind of part"));
                }
                found.push((name, guid(atom).ok_or(NO_GUID)?, None));
            }
        }
        _ => return Err((BAD_RESPONSE, "no parts")),
    }
    if found.len() > MAX_BLOBS {
        return Err((UNSUPPORTED, "too many parts"));
    }
    let mut names = BTreeSet::new();
    let mut folded = BTreeSet::new();
    let mut result = Vec::new();
    for (name, atom, size) in found {
        if !is_blob_name(name) || size.is_some_and(|size| size > MAX_BLOB) {
            return Err((UNSUPPORTED, "a part that cannot be used"));
        }
        if !names.insert(name) {
            return Err((BAD_RESPONSE, "a part came twice"));
        }
        if !folded.insert(name.to_lowercase()) {
            return Err((UNSUPPORTED, "two parts whose names differ only in case"));
        }
        result.push(Atom {
            name: name.into(),
            atom,
            size,
        });
    }
    Ok(result)
}

/// An address to upload to: HTTPS, and a storage host of Microsoft's.
/// Returned as it came, since its query is signed.
fn blob_address<'t>(address: &'t str, service: &str) -> Option<&'t str> {
    let url = Url::parse(address).ok()?;
    let plain = url.username().is_empty() && url.password().is_none() && url.fragment().is_none();
    let is_storage = url.scheme() == "https"
        && url.port().is_none()
        && url.host_str().is_some_and(|host| {
            [".blob.core.windows.net", ".blob.storage.azure.net"]
                .iter()
                .any(|end| host.len() > end.len() && host.ends_with(end))
        });
    let is_stand_in = service != SERVICE
        && Url::parse(service).is_ok_and(|service| service.origin() == url.origin());
    (plain && (is_storage || is_stand_in)).then_some(address)
}

/// 1 to 256 characters. Parts between slashes are not empty and do not lead
/// anywhere else.
pub fn is_container_name(name: &str) -> bool {
    (1..=256).contains(&name.chars().count())
        && !name.contains(|c: char| c == '\\' || c.is_control())
        && name.split('/').all(|part| !["", ".", ".."].contains(&part))
}

/// What a save folder has room for.
pub fn is_blob_name(name: &str) -> bool {
    (1..=63).contains(&name.encode_utf16().count()) && !name.contains(char::is_control)
}

/// Everything but letters, digits and `-_.~`, percent-encoded.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// A slash in a name stays one. That is a guess; the look after each write
/// shows whether the name arrived.
fn encoded_path(name: &str) -> String {
    name.split('/').map(encoded).collect::<Vec<_>>().join("/")
}

/// Upper case with dashes, from the same with dashes in any case.
pub fn guid(text: &str) -> Option<String> {
    let id = Uuid::parse_str(text).ok().filter(|_| text.len() == 36)?;
    Some(guid_text(&id))
}

pub fn guid_text(id: &Uuid) -> String {
    id.to_string().to_ascii_uppercase()
}

/// FILETIME as the service writes a time: UTC, seven decimals.
pub fn time_text(filetime: u64) -> Option<String> {
    let ticks = i64::try_from(filetime).ok()?;
    let time = chrono::DateTime::from_timestamp(ticks / TICKS - EPOCH_1601, 0)?;
    // The service's form has four digits for the year.
    let text = time.format("%Y-%m-%dT%H:%M:%S").to_string();
    (text.len() == 19).then(|| format!("{text}.{:07}Z", ticks % TICKS))
}

fn filetime(text: &str) -> Option<u64> {
    let time = chrono::DateTime::parse_from_rfc3339(text).ok()?;
    let ticks = (time.timestamp().checked_add(EPOCH_1601)?).checked_mul(TICKS)?;
    u64::try_from(ticks + i64::from(time.timestamp_subsec_nanos()) / 100).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_keep_their_seven_decimals() {
        let text = "2024-07-11T08:45:22.5700001Z";
        let ticks = filetime(text).unwrap();
        assert_eq!(ticks, 133_651_611_225_700_001);
        assert_eq!(time_text(ticks).unwrap(), text);
        assert_eq!(time_text(0).unwrap(), "1601-01-01T00:00:00.0000000Z");
        assert_eq!(
            filetime("2024-07-11T08:45:22Z"),
            Some(133_651_611_220_000_000)
        );
        for wrong in [u64::MAX, i64::MAX as u64] {
            assert_eq!(time_text(wrong), None);
        }
        for wrong in ["", "yesterday", "1500-01-01T00:00:00Z"] {
            assert_eq!(filetime(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn names_are_encoded_part_by_part() {
        assert_eq!(encoded_path("a b/ü&?#%2F"), "a%20b/%C3%BC%26%3F%23%252F");
        for good in ["slot1", "a/b", "a,b", "..a", "ü"] {
            assert!(is_container_name(good), "{good}");
        }
        let long = "x".repeat(257);
        for bad in [
            "", "/", "a/", "/a", "a//b", ".", "a/..", "a\\b", "a\nb", &long,
        ] {
            assert!(!is_container_name(bad), "{bad}");
        }
        assert!(is_blob_name(&"x".repeat(63)) && !is_blob_name(&"x".repeat(64)));
        // Two units each.
        assert!(is_blob_name(&"😀".repeat(31)) && !is_blob_name(&"😀".repeat(32)));
    }

    #[test]
    fn uploads_go_to_storage_hosts_only() {
        let good = "https://x1.blob.core.windows.net/c/a?sv=1&sig=a%2Bb%2F%3D";
        assert_eq!(blob_address(good, SERVICE), Some(good));
        assert!(blob_address("https://x.z1.blob.storage.azure.net/c?s=1", SERVICE).is_some());
        for bad in [
            "http://x1.blob.core.windows.net/c",
            "https://x1.blob.core.windows.net:444/c",
            "https://me@x1.blob.core.windows.net/c",
            "https://x1.blob.core.windows.net/c#d",
            "https://x1.blob.core.windows.net.example.org/c",
            "https://xblob.core.windows.net/c",
            "https://.blob.core.windows.net/c",
            "https://127.0.0.1/c",
            "/c",
            "",
        ] {
            assert_eq!(blob_address(bad, SERVICE), None, "{bad}");
        }
        assert!(blob_address("http://127.0.0.1:5/c", "http://127.0.0.1:5").is_some());
        assert!(blob_address("http://127.0.0.1:6/c", "http://127.0.0.1:5").is_none());
        assert!(blob_address("http://127.0.0.1:5/c", SERVICE).is_none());
    }

    #[test]
    fn a_signed_query_is_sent_as_it_came() {
        let query = "sv=2024-01-01&sig=a%2Bb%2Fc%3D&se=2099-01-01T00%3A00%3A00Z&rscd='x'";
        let address = format!("https://x1.blob.core.windows.net/c/a?{query}");
        let url = Url::parse(&address).unwrap();
        // The apostrophe is the one that changes, and a signature has none.
        assert_eq!(url.query().unwrap(), query.replace('\'', "%27"));
    }
}
