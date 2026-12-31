//! A stand-in for Xbox connected storage, so that `xodus-cli saves` can be
//! tested without an account and without the real service.
//!
//! It is written from the description in `docs/xbox/titlestorage.md` and
//! `docs/saves.md`. That is what other projects report of the service: a test
//! that passes here shows that the client does what is described, not that the
//! real service agrees.
//!
//! It listens on 127.0.0.1 only and is strict. A request that the client should
//! never have sent is refused **and** noted in [`StandIn::faults`]: an unknown
//! route, a missing or wrong `Authorization`, `x-xbl-pfn`, contract, `MS-CV` or
//! `Signature`, an `Authorization` on a blob address, a write without the lock,
//! a container that names an atom that was not committed, a forced lock.
//!
//! What goes wrong on purpose is set with [`Settings`] (as long as it is set) and
//! [`Rule`] (for chosen requests), or over HTTP below `/_test/`, see `main.rs`.

mod http;
mod store;

use std::collections::BTreeSet;
use std::io::BufReader;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use http::{Answer, Request};
pub use store::{Atom, Container, Lock, Space, etag};

/// The key that the client signs with in tests. Not a secret of anybody.
const TEST_KEY: [u8; 32] = [0x17; 32];

/// The key in the form that the client's signer takes.
pub fn test_key_pkcs8() -> Vec<u8> {
    use p256::pkcs8::EncodePrivateKey;
    let key = SigningKey::from_slice(&TEST_KEY).expect("a valid scalar");
    let der = key.to_pkcs8_der().expect("a key that can be exported");
    der.as_bytes().to_vec()
}

/// The `Authorization` of a made-up Player.
pub fn authorization(xuid: u64) -> String {
    format!("XBL3.0 x=1;stand-in-token-{xuid}")
}

/// How atoms are sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gzip {
    #[default]
    No,
    /// With `Content-Encoding: gzip`.
    Said,
    /// Compressed, and the answer does not say so.
    Silent,
    /// With `Content-Encoding: gzip`, and every size is that of the compressed
    /// bytes.
    Counted,
}

/// How the service behaves until it is set otherwise.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// The manifest is `{"<blob>":"<GUID>,binary"}`, without sizes.
    pub manifest_as_map: bool,
    pub gzip: Gzip,
    pub honour_if_match: bool,
    /// `None`: the lock's answer does not say.
    pub quota: Option<u64>,
    /// Records on a page, whatever the client asks for.
    pub page: usize,
    /// So many of the last records are left out, `totalItems` still counts them.
    pub leave_out: usize,
    /// Every page but the first gives the token that led to it again.
    pub repeat_token: bool,
    /// The first record of a page is the last of the one before.
    pub repeat_record: bool,
    /// Blob addresses on another host, which the client has to refuse.
    pub blob_host: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            manifest_as_map: false,
            gzip: Gzip::No,
            honour_if_match: true,
            quota: Some(256 * 1024 * 1024),
            page: 100,
            leave_out: 0,
            repeat_token: false,
            repeat_record: false,
            blob_host: None,
        }
    }
}

/// What happens to a request that a [`Rule`] picks.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// This answer, and nothing is done.
    Answer {
        status: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: String,
    },
    /// A page in HTML with status 200, as from a hotel's network.
    Html,
    /// The connection ends before anything is done.
    Drop,
    /// It is done, and the connection ends without an answer.
    LoseAnswer,
    /// It is done, and only so many bytes of the answer are sent.
    Cut { after: usize },
    /// The answer comes later.
    Wait { ms: u64 },
    /// First the lock is lost.
    LoseLock,
    /// First another device gets the lock.
    GiveLockAway,
    /// First another device writes this container.
    Change { name: String },
    /// First this runs. Only for tests in the same process.
    #[serde(skip)]
    Call(Box<dyn FnOnce() + Send>),
}

/// Which request, and what happens to it. A rule is used once.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Empty: any.
    #[serde(default)]
    pub method: String,
    /// A part of the path and query. Empty: any.
    #[serde(default)]
    pub target: String,
    /// So many that fit are let through first.
    #[serde(default)]
    pub skip: usize,
    pub action: Action,
}

impl Rule {
    /// For the request with this number, counted from now and from 0.
    pub fn nth(skip: usize, action: Action) -> Self {
        Self::on("", "", action).after(skip)
    }

    pub fn on(method: &str, target: &str, action: Action) -> Self {
        Self {
            method: method.into(),
            target: target.into(),
            skip: 0,
            action,
        }
    }

    pub fn after(self, skip: usize) -> Self {
        Self { skip, ..self }
    }

    fn fits(&self, request: &Request) -> bool {
        (self.method.is_empty() || self.method == request.method)
            && request.target().contains(&self.target)
    }
}

pub(crate) struct State {
    pub settings: Settings,
    pub store: store::Store,
    rules: Vec<Rule>,
    requests: Vec<Request>,
    faults: Vec<String>,
    vectors: BTreeSet<String>,
    address: SocketAddr,
}

/// A running server. It ends when this is dropped.
pub struct StandIn {
    state: Arc<Mutex<State>>,
    address: SocketAddr,
    over: Arc<AtomicBool>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl StandIn {
    pub fn start() -> std::io::Result<Self> {
        Self::on_port(0)
    }

    pub fn on_port(port: u16) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let address = listener.local_addr()?;
        let state = Arc::new(Mutex::new(State {
            settings: Settings::default(),
            store: store::Store::default(),
            rules: Vec::new(),
            requests: Vec::new(),
            faults: Vec::new(),
            vectors: BTreeSet::new(),
            address,
        }));
        let over = Arc::new(AtomicBool::new(false));
        let (shared, ended) = (state.clone(), over.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if ended.load(Ordering::SeqCst) {
                    break;
                }
                let shared = shared.clone();
                std::thread::spawn(move || serve(stream, &shared));
            }
        });
        Ok(Self {
            state,
            address,
            over,
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn set(&self, change: impl FnOnce(&mut Settings)) {
        change(&mut locked(&self.state).settings);
    }

    pub fn rule(&self, rule: Rule) {
        locked(&self.state).rules.push(rule);
    }

    /// Reads or changes what is stored for a Player and a game.
    pub fn space<T>(&self, xuid: u64, scid: &str, work: impl FnOnce(&mut Space) -> T) -> T {
        work(locked(&self.state).store.space(xuid, scid))
    }

    /// The requests to the service and to blob addresses so far.
    pub fn requests(&self) -> Vec<Request> {
        locked(&self.state).requests.clone()
    }

    /// What the client did that it never should.
    pub fn faults(&self) -> Vec<String> {
        locked(&self.state).faults.clone()
    }

    /// Forgets requests, faults and rules. What is stored stays.
    pub fn forget(&self) {
        let mut state = locked(&self.state);
        state.requests.clear();
        state.faults.clear();
        state.rules.clear();
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
        // Wakes the thread that waits for a connection.
        let _ = TcpStream::connect(self.address);
    }
}

fn serve(stream: TcpStream, state: &Mutex<State>) {
    let Ok(mut out) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    while let Some(request) = http::read(&mut reader) {
        if let Some(what) = request.path.strip_prefix("/_test/") {
            let answer = locked(state).control(&request, what);
            if !http::write(&mut out, &answer.to_bytes(), None) {
                return;
            }
            continue;
        }
        let action = {
            let mut state = locked(state);
            state.requests.push(request.clone());
            state.next_action(&request)
        };
        let mut only = None;
        match action {
            None => {}
            Some(Action::Drop) => return,
            Some(Action::Answer {
                status,
                headers,
                body,
            }) => {
                // A request can be refused and still be one that should never
                // have been sent.
                locked(state).check(&request);
                let answer = Answer {
                    status,
                    headers,
                    body: body.into_bytes(),
                };
                if !http::write(&mut out, &answer.to_bytes(), None) {
                    return;
                }
                continue;
            }
            Some(Action::Html) => {
                let page = Answer {
                    body: b"<html><body>Welcome. Please sign in.</body></html>".to_vec(),
                    ..Answer::new(200)
                }
                .with("Content-Type", "text/html");
                if !http::write(&mut out, &page.to_bytes(), None) {
                    return;
                }
                continue;
            }
            Some(Action::LoseAnswer) => only = Some(0),
            Some(Action::Cut { after }) => only = Some(after),
            Some(Action::Wait { ms }) => std::thread::sleep(Duration::from_millis(ms)),
            Some(Action::Call(work)) => work(),
            Some(Action::LoseLock) => locked(state).other_device(&request, |space| {
                space.lose_lock(false);
            }),
            Some(Action::GiveLockAway) => locked(state).other_device(&request, |space| {
                space.lose_lock(true);
            }),
            Some(Action::Change { name }) => locked(state).other_device(&request, |space| {
                space.put(&name, "Changed", &[("data", b"from the other device")]);
            }),
        }
        let answer = locked(state).answer(&request);
        if !http::write(&mut out, &answer.to_bytes(), only) {
            return;
        }
    }
}

impl State {
    fn next_action(&mut self, request: &Request) -> Option<Action> {
        let mut at = None;
        for (index, rule) in self.rules.iter_mut().enumerate() {
            if !rule.fits(request) {
                continue;
            }
            if rule.skip == 0 {
                at.get_or_insert(index);
            } else {
                rule.skip -= 1;
            }
        }
        at.map(|index| self.rules.remove(index).action)
    }

    fn other_device(&mut self, request: &Request, mut work: impl FnMut(&mut Space)) {
        // A blob address does not name the game. There is one in every test.
        match store::place(&request.path) {
            Some((xuid, scid, _)) => work(self.store.space(xuid, &scid)),
            None => self.store.each(work),
        }
    }

    pub(crate) fn fault(&mut self, request: &Request, what: &str) {
        self.faults
            .push(format!("{} {}: {what}", request.method, request.path));
    }

    fn answer(&mut self, request: &Request) -> Answer {
        match self.check(request) {
            Some(refusal) => refusal,
            None if request.path.starts_with(store::BLOBS) => self.put_block(request),
            None => self.storage(request),
        }
    }

    /// What every request has to have.
    fn check(&mut self, request: &Request) -> Option<Answer> {
        if request.headers.contains_key("transfer-encoding") {
            self.fault(request, "a body without a length");
            return Some(Answer::new(411));
        }
        if request.target().to_ascii_lowercase().contains("breaklock") {
            self.fault(request, "the lock taken by force");
            return Some(Answer::new(400));
        }
        if request.path.starts_with(store::BLOBS) {
            let ours = |name: &str| {
                name.starts_with("x-xbl") || ["authorization", "signature", "ms-cv"].contains(&name)
            };
            if let Some(name) = request.headers.keys().find(|name| ours(name)).cloned() {
                self.fault(request, &format!("{name} sent to a blob address"));
                return Some(Answer::new(400));
            }
            return None;
        }
        let Some((xuid, scid, _)) = store::place(&request.path) else {
            self.fault(request, "an unknown route");
            return Some(Answer::new(404));
        };
        if request.header("authorization") != authorization(xuid) {
            self.fault(request, "a missing or wrong Authorization");
            return Some(Answer::new(401));
        }
        if !signed(request) {
            self.fault(request, "a missing or wrong Signature");
            return Some(Answer::new(401));
        }
        if request.header("x-xbl-contract-version") != "107" {
            self.fault(request, "a missing or wrong contract version");
            return Some(Answer::new(400));
        }
        let family = request.header("x-xbl-pfn").to_string();
        let space = self.store.space(xuid, &scid);
        if family.is_empty() || *space.family.get_or_insert_with(|| family.clone()) != family {
            self.fault(request, "a missing or wrong x-xbl-pfn");
            return Some(Answer::new(403));
        }
        let vector = request.header("ms-cv").to_string();
        if vector.is_empty() || !self.vectors.insert(vector) {
            self.fault(request, "a missing or repeated MS-CV");
            return Some(Answer::new(400));
        }
        None
    }

    /// `/_test/...`, for a test in another process.
    fn control(&mut self, request: &Request, what: &str) -> Answer {
        let good = Answer::json(200, &json!({"ok": true}));
        let bad = |why: String| Answer::json(400, &json!({"error": why}));
        match (request.method.as_str(), what) {
            ("GET", "state") => Answer::json(200, &self.report()),
            ("POST", "forget") => {
                self.requests.clear();
                self.faults.clear();
                self.rules.clear();
                good
            }
            ("POST", "settings") => match serde_json::from_slice(&request.body) {
                Ok(settings) => {
                    self.settings = settings;
                    good
                }
                Err(e) => bad(e.to_string()),
            },
            ("POST", "rule") => match serde_json::from_slice(&request.body) {
                Ok(rule) => {
                    self.rules.push(rule);
                    good
                }
                Err(e) => bad(e.to_string()),
            },
            ("POST", "container") => match serde_json::from_slice(&request.body) {
                Ok(made) => match self.store.make(made) {
                    Ok(()) => good,
                    Err(e) => bad(e),
                },
                Err(e) => bad(e.to_string()),
            },
            ("POST", "give-lock-away") => {
                self.store.each(|space| space.lose_lock(true));
                good
            }
            ("POST", "free-lock") => {
                self.store.each(|space| space.lose_lock(false));
                good
            }
            _ => bad("unknown".into()),
        }
    }

    fn report(&self) -> Value {
        let requests: Vec<Value> = self
            .requests
            .iter()
            .map(|r| json!({"method": r.method, "path": r.path, "query": r.query}))
            .collect();
        json!({"requests": requests, "faults": self.faults, "spaces": self.store.report()})
    }

    pub(crate) fn blob_root(&self) -> String {
        match &self.settings.blob_host {
            Some(host) => host.clone(),
            None => format!("http://{}", self.address),
        }
    }
}

/// Checks the header against the key, over the message the client's
/// `signing.rs` describes.
fn signed(request: &Request) -> bool {
    let Ok(header) = STANDARD.decode(request.header("signature")) else {
        return false;
    };
    if header.len() != 76 || header[..4] != 1u32.to_be_bytes() {
        return false;
    }
    let mut message = Vec::new();
    for part in [
        &header[..4],
        &header[4..12],
        request.method.as_bytes(),
        request.target().as_bytes(),
        request.header("authorization").as_bytes(),
        &request.body[..request.body.len().min(8192)],
    ] {
        message.extend_from_slice(part);
        message.push(0);
    }
    let key = SigningKey::from_slice(&TEST_KEY).expect("a valid scalar");
    Signature::from_slice(&header[12..]).is_ok_and(|signature| {
        VerifyingKey::from(&key)
            .verify(&message, &signature)
            .is_ok()
    })
}

#[cfg(test)]
mod tests;
