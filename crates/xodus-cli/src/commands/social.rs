//! What `achievements` and `social` share: the signed-in Player's token, one
//! way of calling an Xbox service, and one set of outcomes.
//!
//! They use a plain user token, as `presence get` does, for the Player
//! `--profile` selects. Only `social` can change something, and it has more
//! codes of its own: see `social_v2.rs`.
//!
//! With `--json`, a command that ends writes one JSON object. A good one has
//! `"status":"ok"`. A failed one is
//!
//!   {"schema":1,"command":"<which>","status":"error","code":"<code>","retry_after":N}
//!
//! and its exit status is 1. The codes:
//!
//!   signed-out       no signed-in account for this Player
//!   sign-in-expired  the stored sign-in was rejected: the account has to sign
//!                    in again
//!   sign-in-failed   no Xbox token could be made, for a reason that does not
//!                    say the sign-in is bad; also a locked credential store
//!   unauthorized     the service refused a token made a moment earlier (a
//!                    second 401). The sign-in itself works, so signing in
//!                    again does not help
//!   forbidden        the account may not do this (child account, no Xbox
//!                    profile, a 403 from the service)
//!   network          no connection: offline, DNS, TLS or a dropped answer
//!   timeout          a connection, but no answer in time
//!   throttled        429; wait `retry_after` seconds before asking again
//!   unavailable      the service failed (5xx); `retry_after` when it says
//!   refused          any other status: the request itself was not accepted
//!   bad-response     an answer that is not what the documentation describes
//!
//! `retry_after` is always there for `throttled`. A one-shot command never
//! waits and asks again by itself; that is up to the caller.
//!
//! The order of the keys in an object is not part of any of this.
//!
//! No token and no XUID is ever written, on stdout or on stderr, except that
//! the JSON of `social` names other people by theirs. Errors from the HTTP
//! client lose their URL first, because some routes have an XUID in them.

use std::process::ExitCode;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use xodus::api::live::RSTError;
use xodus::api::xbox::{RequestSigner, UserAuthError};
use xodus::models::secrets::Token;
use xodus::models::xbox::XstsResponse;
use xodus::tokens::{TokenManager, store::TokenStoreError};
use xodus::xal;

use super::presence::{XBOXLIVE_RELYING_PARTY, correlation_vector, retry_after_value, scrub};

pub const SCHEMA: u32 = 1;

pub const SIGNED_OUT: &str = "signed-out";
pub const SIGN_IN_EXPIRED: &str = "sign-in-expired";
pub const SIGN_IN_FAILED: &str = "sign-in-failed";
pub const UNAUTHORIZED: &str = "unauthorized";
pub const FORBIDDEN: &str = "forbidden";
pub const NETWORK: &str = "network";
pub const TIMEOUT: &str = "timeout";
pub const THROTTLED: &str = "throttled";
pub const UNAVAILABLE: &str = "unavailable";
pub const REFUSED: &str = "refused";
pub const BAD_RESPONSE: &str = "bad-response";

/// What a failed write says in `outcome`.
pub const NOT_DONE: &str = "not-done";
pub const UNKNOWN: &str = "unknown";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A one-shot command, sign-in and every page included, ends within this.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// The long period of the services' rate limits, for a 429 that names none.
pub(super) const THROTTLE_FALLBACK: u64 = 300;
/// A sign-in that is kept is not used in its last minutes, in seconds.
const RENEW_BEFORE: i64 = 5 * 60;
/// A connection that was idle for longer is not worth a try.
const IDLE_CONNECTION: Duration = Duration::from_secs(30);
/// How long a kept connection has to answer. After standby or in another network
/// it can be gone without a word.
const PROOF: Duration = Duration::from_secs(3);
/// What MSA answers when it is the device, not the user, that it rejects.
const DEVICE_REJECTED: u32 = 0x800488e5;

/// Why a command could not finish. `detail` is for stderr only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub retry_after: Option<u64>,
    /// The status of the answer, when a service gave one.
    pub http: Option<u16>,
    /// For a command that changes something: whether it did.
    pub outcome: Option<&'static str>,
    pub detail: String,
}

impl Failure {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            retry_after: None,
            http: None,
            outcome: None,
            detail: detail.into(),
        }
    }

    /// Asking again by itself cannot fix these, so a watch ends on them.
    pub fn is_final(&self) -> bool {
        matches!(
            self.code,
            SIGNED_OUT | SIGN_IN_EXPIRED | UNAUTHORIZED | FORBIDDEN
        )
    }

    fn transport(what: &str, error: reqwest::Error) -> Self {
        let code = transport_code(error.is_timeout(), error.is_decode());
        Self::new(code, format!("{what}: {}", error.without_url()))
    }

    /// A failed step of the sign-in chain. `client_error` is what a 4xx means
    /// at that step.
    pub(super) fn sign_in_step(
        what: &str,
        error: reqwest::Error,
        client_error: &'static str,
    ) -> Self {
        let Some(status) = error.status() else {
            return Self::transport(what, error);
        };
        Self::sign_in_status(what, status.as_u16(), None, client_error)
    }

    fn sign_in_status(
        what: &str,
        status: u16,
        retry_after: Option<u64>,
        client_error: &'static str,
    ) -> Self {
        let detail = format!("{what}: HTTP {status}");
        match status {
            429 => Self {
                retry_after: Some(retry_after.unwrap_or(THROTTLE_FALLBACK)),
                ..Self::new(THROTTLED, detail)
            },
            500..=599 => Self {
                retry_after,
                ..Self::new(UNAVAILABLE, detail)
            },
            401 | 403 => Self::new(client_error, detail),
            _ => Self::new(SIGN_IN_FAILED, detail),
        }
    }
}

fn transport_code(is_timeout: bool, is_decode: bool) -> &'static str {
    if is_timeout {
        TIMEOUT
    } else if is_decode {
        BAD_RESPONSE
    } else {
        NETWORK
    }
}

impl From<UserAuthError> for Failure {
    fn from(error: UserAuthError) -> Self {
        match error {
            UserAuthError::Store(TokenStoreError::NotFound) => {
                Self::new(SIGNED_OUT, "no account is signed in")
            }
            UserAuthError::Exchange(RSTError::Request(e)) => {
                Self::sign_in_step("the Microsoft account service", e, SIGN_IN_FAILED)
            }
            UserAuthError::Exchange(RSTError::Status {
                status,
                retry_after,
            }) => Self::sign_in_status(
                "the Microsoft account service",
                status,
                retry_after.as_deref().and_then(retry_after_value),
                SIGN_IN_FAILED,
            ),
            UserAuthError::Fault {
                status: Some(DEVICE_REJECTED),
            } => Self::new(SIGN_IN_FAILED, "Microsoft rejected the device credential"),
            UserAuthError::Fault { status } => Self::new(
                SIGN_IN_EXPIRED,
                match status {
                    Some(status) => format!("Microsoft rejected the sign-in ({status:#010x})"),
                    None => "Microsoft rejected the sign-in".to_string(),
                },
            ),
            UserAuthError::User(e) => {
                Self::sign_in_step("Xbox user authentication", e, SIGN_IN_EXPIRED)
            }
            UserAuthError::Device(e) => {
                Self::sign_in_step("Xbox device authentication", e, SIGN_IN_FAILED)
            }
            // The user token was accepted a moment ago, so this is about the
            // account: no Xbox profile, a child account, a missing consent.
            UserAuthError::Xsts { error, .. } => {
                Self::sign_in_step("Xbox authorization", error, FORBIDDEN)
            }
            // Another version of reqwest than ours.
            UserAuthError::Sisu(xal::Error::ReqwestError(e)) => Self::new(
                transport_code(e.is_timeout(), e.is_decode()),
                format!("Xbox sign-in: {}", e.without_url()),
            ),
            UserAuthError::Sisu(xal::Error::JsonHttpResponseError {
                status, headers, ..
            }) => {
                let retry_after = headers.get("retry-after").and_then(|v| v.to_str().ok());
                Self::sign_in_status(
                    "Xbox sign-in",
                    status.as_u16(),
                    retry_after.and_then(retry_after_value),
                    SIGN_IN_FAILED,
                )
            }
            error @ (UserAuthError::Store(_)
            | UserAuthError::Exchange(_)
            | UserAuthError::UnexpectedMsa(_)
            | UserAuthError::Title(_)
            | UserAuthError::Sisu(_)) => Self::new(SIGN_IN_FAILED, error.to_string()),
        }
    }
}

/// How a command reports, known before it starts.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    command: &'static str,
    json: bool,
    /// One JSON object per line with an `event`, instead of one document.
    events: bool,
    /// The command changes something, so a failure has an `outcome`.
    writes: bool,
}

impl Shape {
    pub fn document(command: &'static str, json: bool) -> Self {
        Self {
            command,
            json,
            events: false,
            writes: false,
        }
    }

    pub fn write(command: &'static str) -> Self {
        Self {
            writes: true,
            ..Self::document(command, true)
        }
    }

    pub fn events(command: &'static str, json: bool) -> Self {
        Self {
            command,
            json,
            events: true,
            writes: false,
        }
    }

    pub fn failure_json(&self, failure: &Failure) -> Value {
        if self.events {
            return json!({"schema": SCHEMA, "event": "error", "fatal": true, "code": failure.code});
        }
        let mut value = json!({
            "schema": SCHEMA,
            "command": self.command,
            "status": "error",
            "code": failure.code,
        });
        if let Some(seconds) = failure.retry_after {
            value["retry_after"] = seconds.into();
        }
        if self.writes {
            value["outcome"] = failure.outcome.unwrap_or(NOT_DONE).into();
        }
        value
    }

    pub fn fail(&self, failure: &Failure) -> ExitCode {
        diag(self.command, failure);
        if self.json {
            println!("{}", self.failure_json(failure));
        }
        ExitCode::FAILURE
    }

    /// The sign-in cannot even be looked up.
    pub fn no_sign_in(&self, detail: &str) -> ExitCode {
        self.fail(&Failure::new(SIGN_IN_FAILED, detail))
    }
}

pub fn diag(command: &str, failure: &Failure) {
    eprintln!("{command}: {}: {}", failure.code, scrub(&failure.detail));
}

/// What one Player's calls authenticate with. No Debug: both fields are
/// secret here.
pub struct Session {
    /// `XBL3.0 x=<uhs>;<token>`.
    pub authorization: String,
    pub xuid: String,
    /// Until when to use it, in seconds since 1970.
    pub until: i64,
}

impl Session {
    fn is_valid(&self) -> bool {
        chrono::Utc::now().timestamp() < self.until
    }
}

/// Until when to use a token: for as long as it was given, whatever the clock
/// of this computer says about its end.
fn usable_until(token: &XstsResponse) -> i64 {
    let now = jiff::Timestamp::now();
    let lasts = token
        .not_after
        .duration_since(token.issue_instant.unwrap_or(now));
    now.as_second() + lasts.as_secs() - RENEW_BEFORE
}

/// Where sessions come from. Tests hand out fixed ones.
#[async_trait]
pub trait SessionProvider: Send {
    async fn mint(&mut self) -> Result<Session, Failure>;
    async fn chat(&mut self) -> Result<(Session, RequestSigner), Failure>;
    /// Whether the Player of the last sign-in is still signed in.
    fn unchanged(&self) -> bool;
    /// False only when the sign-in is gone. A store that cannot be read right
    /// now does not end a watch.
    fn signed_in(&mut self) -> bool;
}

/// Sign in, and if Microsoft rejects the shared device token, renew that and
/// try once more. It can be rejected before its recorded expiry, and nothing
/// else on this path would renew it.
pub(super) async fn with_device_renewal<T, A, AF, R, RF>(
    authenticate: A,
    renew: R,
) -> Result<T, Failure>
where
    A: Fn() -> AF,
    AF: Future<Output = Result<T, UserAuthError>>,
    R: FnOnce() -> RF,
    RF: Future<Output = Result<(), String>>,
{
    match authenticate().await {
        Err(UserAuthError::Fault {
            status: Some(DEVICE_REJECTED),
        }) => {}
        result => return Ok(result?),
    }
    renew().await.map_err(|error| {
        Failure::new(
            SIGN_IN_FAILED,
            format!("the device credential could not be renewed: {error}"),
        )
    })?;
    Ok(authenticate().await?)
}

/// The Player's own user token, minted the way `presence get` does it.
pub struct PlayerSession<'a> {
    client: reqwest::Client,
    tokens: &'a TokenManager,
    /// Whose sign-in [`SessionProvider::chat`] used.
    chat_tokens: Option<TokenManager>,
}

#[async_trait]
impl SessionProvider for PlayerSession<'_> {
    fn unchanged(&self) -> bool {
        let tokens = self.chat_tokens.as_ref().unwrap_or(self.tokens);
        tokens.get_user().is_ok()
    }

    async fn chat(&mut self) -> Result<(Session, RequestSigner), Failure> {
        // This sign-in stores a renewed token. Pinned, it cannot do that for an
        // account that signed out meanwhile.
        let tokens = self.tokens.clone().pin_user();
        let tokens = tokens.map_err(UserAuthError::from)?;
        let tokens = self.chat_tokens.insert(tokens);
        // Use the launcher's own sign-in application. No game's title ID.
        let identity =
            xodus::auth::authenticate_sisu(&self.client, tokens, super::login::CLIENT_ID, None)
                .await?;
        let signer = RequestSigner::from_pkcs8(&identity.key_pkcs8)
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no chat signer"))?;
        let token = xodus::api::xbox::request_xsts_token(
            &self.client,
            identity.user_token,
            Some(identity.device_token),
            Some(identity.title_token),
            XBOXLIVE_RELYING_PARTY,
            Some(&signer),
        )
        .await
        .map_err(|error| Failure::sign_in_step("Xbox authorization", error, FORBIDDEN))?;
        if !token.can_send_text() {
            return Err(Failure::new(FORBIDDEN, "text communication is disabled"));
        }
        let xuid = token
            .xuid()
            .filter(|v| is_xuid(v) && token.user_hash().is_some())
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "missing Player"))?
            .to_owned();
        Ok((
            Session {
                until: usable_until(&token),
                xuid,
                authorization: xodus::api::xbox::get_xsts_auth_header(token),
            },
            signer,
        ))
    }

    async fn mint(&mut self) -> Result<Session, Failure> {
        // The user first: with nobody signed in there is nothing to ask the
        // network, and no device to register.
        let user = self.tokens.get_user_sts_token();
        let Token::Legacy(user) = user.map_err(UserAuthError::from)? else {
            return Err(Failure::new(SIGN_IN_FAILED, "unsupported user token form"));
        };
        xodus::tokens::device::ensure_device_credentials(&self.client, self.tokens)
            .await
            .map_err(|error| Failure::new(SIGN_IN_FAILED, error))?;
        let (client, tokens) = (&self.client, self.tokens);
        let xsts = with_device_renewal(
            || async {
                let Ok(Token::Legacy(device)) = tokens.get_device_sts_token() else {
                    return Err(UserAuthError::UnexpectedMsa("no usable device token"));
                };
                xodus::api::xbox::authenticate_user(
                    client,
                    device,
                    user.clone(),
                    XBOXLIVE_RELYING_PARTY,
                    None,
                )
                .await
            },
            || xodus::tokens::device::refresh_device_credentials(client, tokens),
        )
        .await?;
        let xuid = xsts
            .xuid()
            .filter(|xuid| is_xuid(xuid))
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "the token carries no user ID"))?
            .to_string();
        if xsts.user_hash().is_none() {
            return Err(Failure::new(
                SIGN_IN_FAILED,
                "the token carries no user hash",
            ));
        }
        Ok(Session {
            until: usable_until(&xsts),
            authorization: xodus::api::xbox::get_xsts_auth_header(xsts),
            xuid,
        })
    }

    fn signed_in(&mut self) -> bool {
        !matches!(
            self.tokens.get_user_sts_token(),
            Err(TokenStoreError::NotFound)
        )
    }
}

pub fn is_xuid(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// The services these commands call. Fixed outside tests: there is no setting
/// that sends the Player's token elsewhere.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub social: String,
    pub achievements: String,
    pub people: String,
    pub privacy: String,
    pub messages: String,
    pub party: String,
    pub titles: String,
    pub notifications: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            social: "https://social.xboxlive.com".into(),
            achievements: "https://achievements.xboxlive.com".into(),
            people: "https://peoplehub.xboxlive.com".into(),
            privacy: "https://privacy.xboxlive.com".into(),
            messages: "https://xblmessaging.xboxlive.com/network/xbox/users/me".into(),
            party: "https://party.xboxlive.com".into(),
            titles: "https://titlehub.xboxlive.com".into(),
            notifications: "https://notificationinbox.xboxlive.com".into(),
        }
    }
}

/// One request. `{xuid}` in the URL stands for the Player's own, which is only
/// known once the token is there.
#[derive(Default)]
pub struct Request {
    pub what: &'static str,
    pub url: String,
    /// Empty for a service that has none.
    pub contract: &'static str,
    /// Without a method, a POST with this body, or a GET.
    pub body: Option<Value>,
    pub method: Option<Method>,
    pub header: Option<(&'static str, &'static str)>,
    /// What the service's own numbers in a 400 or 403 to a write mean.
    pub refusals: &'static [(u64, &'static str)],
}

pub struct Api<P> {
    pub client: reqwest::Client,
    /// For writes. It must not follow redirects, which would send one twice.
    pub write_client: reqwest::Client,
    pub provider: P,
    pub endpoints: Endpoints,
    pub language: String,
    pub timeout: Duration,
    session: Option<Session>,
    /// Belongs to `session` when that is one for messages.
    signer: Option<RequestSigner>,
    /// The first session's Player. A sign-in replaced by another account's
    /// must not continue the first one's list.
    player: Option<String>,
    /// A write may have reached its service.
    write_sent: bool,
    /// The connections of one command serve the next.
    keeps: bool,
}

/// What came back, whatever it says.
type Answer = (StatusCode, reqwest::header::HeaderMap, String);

impl<P: SessionProvider> Api<P> {
    pub fn new(
        client: reqwest::Client,
        write_client: reqwest::Client,
        provider: P,
        language: String,
    ) -> Self {
        Self {
            client,
            write_client,
            provider,
            endpoints: Endpoints::default(),
            language,
            timeout: REQUEST_TIMEOUT,
            session: None,
            signer: None,
            player: None,
            write_sent: false,
            keeps: false,
        }
    }

    /// For many commands over a long time. From now on a read that gets no
    /// answer soon is tried once more on new connections, and before a message
    /// the connection for it has to prove that it still works.
    pub fn keep_connections(&mut self) {
        self.keeps = true;
    }

    /// The next command begins, for one that goes on with the same sign-in.
    pub fn begin(&mut self) {
        self.write_sent = false;
    }

    /// The Player's own XUID, known once a call was answered.
    pub fn player(&self) -> Option<&str> {
        self.player.as_deref()
    }

    /// Whether the command that ended in `failure` changed anything. Only a
    /// clear refusal is a no. A 401 is not counted as one: the caller should
    /// look before it lets anybody press the button again.
    pub fn outcome(&self, failure: &Failure) -> &'static str {
        match failure.http {
            _ if !self.write_sent => NOT_DONE,
            Some(401 | 408) => UNKNOWN,
            Some(300..=499) => NOT_DONE,
            _ => UNKNOWN,
        }
    }

    async fn session(&mut self) -> Result<&Session, Failure> {
        // One for messages is renewed by `may_write`, never by another kind.
        let is_over = |session: &Session| self.signer.is_none() && !session.is_valid();
        if self.session.as_ref().is_none_or(is_over) {
            let session = self.provider.mint().await?;
            self.keep(session, None)?;
        }
        self.session
            .as_ref()
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no session"))
    }

    fn keep(&mut self, session: Session, signer: Option<RequestSigner>) -> Result<(), Failure> {
        let player = self.player.get_or_insert_with(|| session.xuid.clone());
        if *player != session.xuid {
            return Err(Failure::new(SIGNED_OUT, "another account signed in"));
        }
        (self.session, self.signer) = (Some(session), signer);
        Ok(())
    }

    fn drop_session(&mut self) {
        (self.session, self.signer) = (None, None);
    }

    /// Before a sign-in from an earlier command is used again: that Player may
    /// have signed out since.
    pub fn check_player(&mut self) -> Result<(), Failure> {
        if self.session.is_none() || self.provider.unchanged() {
            return Ok(());
        }
        self.drop_session();
        Err(if self.provider.signed_in() {
            Failure::new(SIGN_IN_FAILED, "the stored sign-in cannot be read")
        } else {
            Failure::new(SIGNED_OUT, "Player signed out")
        })
    }

    /// The parsed answer, `Null` for an empty one. A 401 earns one new token,
    /// since that is how the services say a token expired. Nothing else is
    /// retried here.
    pub async fn call(&mut self, request: &Request) -> Result<Value, Failure> {
        Ok(self.call_marked(request).await?.0)
    }

    /// [`Self::call`], and whether the service says that it filled some fields
    /// with defaults because something behind it failed.
    pub async fn call_marked(&mut self, request: &Request) -> Result<(Value, bool), Failure> {
        let mut reminted = false;
        loop {
            let (status, headers, text) = self.exchange(request, false).await?;
            let what = request.what;
            if status.is_success() {
                let defaults = headers
                    .get("x-xbl-servicedefault")
                    .is_some_and(|value| !value.is_empty());
                if text.trim().is_empty() {
                    return Ok((Value::Null, defaults));
                }
                let answer = serde_json::from_str(&text).map_err(|e| {
                    // Position only: serde quotes the text it choked on.
                    Failure::new(
                        BAD_RESPONSE,
                        format!(
                            "{what}: not JSON at line {} column {}",
                            e.line(),
                            e.column()
                        ),
                    )
                });
                return Ok((answer?, defaults));
            }
            if status == StatusCode::UNAUTHORIZED && !reminted {
                reminted = true;
                self.session = None;
                continue;
            }
            return Err(refusal(what, status, &headers, &text));
        }
    }

    /// Send a request that changes something, once. Whatever happens it is not
    /// sent again, not even after a 401. Any 2xx is success: what the answer
    /// says is not needed.
    pub async fn write(&mut self, request: &Request) -> Result<(), Failure> {
        let (status, headers, text) = self.exchange(request, true).await?;
        if status.is_success() {
            return Ok(());
        }
        let mut failure = refusal(request.what, status, &headers, &text);
        if matches!(status.as_u16(), 400 | 403)
            && let Some(number) = service_code(&text)
        {
            failure.detail.push_str(&format!(", code {number}"));
            if let Some((_, code)) = request.refusals.iter().find(|(n, _)| *n == number) {
                failure.code = code;
            }
        }
        Err(failure)
    }

    /// Asks whether the Player may write to `peer`. The one sign-in for this
    /// and for [`Self::post_text`] is made here, or is the one from the last
    /// time. A service can refuse that one before its time, so a 401 earns it
    /// one new sign-in; one that was just made does not get another.
    pub async fn may_write(&mut self, peer: &str) -> Result<(), Failure> {
        self.check_player()?;
        let is_valid = self.session.as_ref().is_some_and(Session::is_valid);
        let mut is_kept = self.signer.is_some() && is_valid;
        let check = Request {
            what: "chat permission",
            url: format!(
                "{}/users/me/permission/validate?setting=CommunicateUsingText&target=xuid%28{peer}%29",
                self.endpoints.privacy
            ),
            contract: "1",
            header: Some(("X-RequestedServiceVersion", "1")),
            ..Request::default()
        };
        loop {
            if !is_kept {
                self.drop_session();
                let (session, signer) = self.provider.chat().await?;
                self.keep(session, Some(signer))?;
            }
            if self.player() == Some(peer) {
                return Err(Failure::new(
                    super::social_v2::INVALID_INPUT,
                    "a message to the Player themself",
                ));
            }
            let signer = self.signer.clone();
            let (status, headers, body) = if self.keeps {
                // At the same time, so it takes no longer. Any answer will do.
                let proof = Request {
                    what: "chat connection",
                    url: format!(
                        "{}/conversations/users/xuid({peer})?maxItems=1",
                        self.endpoints.messages
                    ),
                    contract: "1",
                    ..Request::default()
                };
                self.read_kept(&check, Some(&proof), signer.as_ref())
                    .await?
            } else {
                self.exchange_signed(&check, false, signer.as_ref()).await?
            };
            if status == StatusCode::UNAUTHORIZED && std::mem::take(&mut is_kept) {
                continue;
            }
            if !status.is_success() {
                return Err(refusal(check.what, status, &headers, &body));
            }
            let answer: Value = serde_json::from_str(&body).unwrap_or_default();
            if answer["isAllowed"] != true {
                return Err(Failure::new(FORBIDDEN, "text communication is not allowed"));
            }
            return Ok(());
        }
    }

    /// Sends one text, after [`Self::may_write`] said yes, and gives its message
    /// ID. A 2xx without one is ambiguous, so never retry the POST.
    pub async fn post_text(&mut self, peer: &str, text: &str) -> Result<String, Failure> {
        if !self.provider.unchanged() {
            return Err(Failure::new(SIGNED_OUT, "Player changed"));
        }
        let post = Request {
            what: "send message",
            url: format!(
                "{}/conversations/users/xuid({peer})",
                self.endpoints.messages
            ),
            contract: "1",
            body: Some(json!({"parts":[{"contentType":"text","version":0,"text":text}]})),
            ..Request::default()
        };
        let signer = self.signer.clone();
        let (status, headers, body) = self.exchange_signed(&post, true, signer.as_ref()).await?;
        if status == StatusCode::UNAUTHORIZED {
            self.drop_session();
        }
        if !status.is_success() {
            return Err(refusal(post.what, status, &headers, &body));
        }
        let answer: Value = serde_json::from_str(&body).unwrap_or_default();
        let id = answer["messageId"]
            .as_str()
            .map(str::trim)
            .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control));
        match id {
            Some(id) if self.provider.unchanged() && answer["error"].is_null() => Ok(id.into()),
            _ => Err(Failure::new(BAD_RESPONSE, "no confirmed message ID")),
        }
    }

    async fn exchange(&mut self, request: &Request, write: bool) -> Result<Answer, Failure> {
        self.exchange_signed(request, write, None).await
    }

    /// A read, and `beside` it another one that has to be answered too. If one
    /// is not, both are tried once more on new connections. HTTP/2 would go on
    /// using the dead one.
    async fn read_kept(
        &mut self,
        request: &Request,
        beside: Option<&Request>,
        signer: Option<&RequestSigner>,
    ) -> Result<Answer, Failure> {
        self.session().await?;
        let mut limit = PROOF.min(self.timeout);
        loop {
            let ask = async |request: &Request| {
                let sending = self.prepare(request, false, signer, limit)?.send();
                let response = sending
                    .await
                    .map_err(|e| Failure::transport(request.what, e))?;
                read_answer(request.what, response, false).await
            };
            let answers = tokio::try_join!(ask(request), async {
                match beside {
                    Some(beside) => ask(beside).await.map(drop),
                    None => Ok(()),
                }
            });
            let failure = match answers {
                Ok((answer, ())) => return Ok(answer),
                Err(failure) => failure,
            };
            self.renew_connections()?;
            if limit == self.timeout {
                return Err(failure);
            }
            limit = self.timeout;
        }
    }

    fn renew_connections(&mut self) -> Result<(), Failure> {
        self.write_client = write_client()?;
        self.client = self.write_client.clone();
        Ok(())
    }

    async fn exchange_signed(
        &mut self,
        request: &Request,
        write: bool,
        signer: Option<&RequestSigner>,
    ) -> Result<Answer, Failure> {
        if self.keeps && !write {
            return self.read_kept(request, None, signer).await;
        }
        self.session().await?;
        let sending = self.prepare(request, write, signer, self.timeout)?.send();
        // Before the await: the command's own time limit can end it there.
        self.write_sent |= write;
        let response = match sending.await {
            Ok(response) => response,
            Err(e) => {
                if write && e.is_connect() {
                    self.write_sent = false;
                }
                if self.keeps {
                    self.renew_connections()?;
                }
                return Err(Failure::transport(request.what, e));
            }
        };
        read_answer(request.what, response, write).await
    }

    /// With the sign-in that is there.
    fn prepare(
        &self,
        request: &Request,
        write: bool,
        signer: Option<&RequestSigner>,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, Failure> {
        let client = if write || signer.is_some() {
            &self.write_client
        } else {
            &self.client
        };
        let session = self.session.as_ref();
        let session = session.ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no session"))?;
        let url = request.url.replace("{xuid}", &session.xuid);
        let method = request.method.clone().unwrap_or(match request.body {
            Some(_) => Method::POST,
            None => Method::GET,
        });
        let mut builder = client.request(method.clone(), &url);
        if let Some(signer) = signer {
            let body = request
                .body
                .as_ref()
                .map(Value::to_string)
                .unwrap_or_default();
            builder = builder.header(
                "Signature",
                signer.sign(
                    1,
                    method.as_str(),
                    &xodus::api::xbox::path_and_query(&url),
                    &session.authorization,
                    body.as_bytes(),
                    8192,
                ),
            );
            if write {
                builder =
                    builder.header("X-Xbl-ClientSeqNum", chrono::Utc::now().timestamp_millis());
            }
        }
        if let Some(body) = &request.body {
            builder = builder
                .header("Content-Type", "application/json")
                .body(body.to_string());
        } else if write {
            // Some servers insist on it, and the HTTP client leaves it out.
            builder = builder.header("Content-Length", "0");
        }
        if !request.contract.is_empty() {
            builder = builder.header("x-xbl-contract-version", request.contract);
        }
        if let Some((name, value)) = request.header {
            builder = builder.header(name, value);
        }
        Ok(builder
            .timeout(timeout)
            .header("Authorization", &session.authorization)
            .header("Accept", "application/json")
            .header("Accept-Language", &self.language)
            .header("MS-CV", correlation_vector()))
    }
}

async fn read_answer(
    what: &str,
    response: reqwest::Response,
    write: bool,
) -> Result<Answer, Failure> {
    let status = response.status();
    let headers = response.headers().clone();
    // A body cut short is a dropped connection, not a bad answer.
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        // The status has already said what became of the write.
        Err(_) if write => Default::default(),
        Err(e) => {
            let mut failure = Failure::transport(what, e);
            if failure.code == BAD_RESPONSE {
                failure.code = NETWORK;
            }
            return Err(failure);
        }
    };
    Ok((
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

/// The failure for an answer that is not a success.
fn refusal(
    what: &str,
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    text: &str,
) -> Failure {
    let number = status.as_u16();
    let code = match number {
        401 => UNAUTHORIZED,
        403 => FORBIDDEN,
        408 => TIMEOUT,
        429 => THROTTLED,
        500..=599 => UNAVAILABLE,
        _ => REFUSED,
    };
    let retry_after = match number {
        429 => Some(
            super::presence::retry_after(headers)
                .or_else(|| throttle_period(text))
                .unwrap_or(THROTTLE_FALLBACK),
        ),
        500..=599 => super::presence::retry_after(headers),
        _ => None,
    };
    Failure {
        retry_after,
        http: Some(number),
        // Not the body: it can name the account.
        ..Failure::new(code, format!("{what}: HTTP {number}"))
    }
}

/// The number a service gives its reason in: `code`, as a number or as text.
pub(super) fn service_code(body: &str) -> Option<u64> {
    let answer: Value = serde_json::from_str(body).ok()?;
    match &answer["code"] {
        Value::String(code) => code.parse().ok(),
        code => code.as_u64(),
    }
}

/// `periodInSeconds` from the body of a 429, the window that has to pass.
fn throttle_period(body: &str) -> Option<u64> {
    serde_json::from_str::<Value>(body).ok()?["periodInSeconds"]
        .as_u64()
        .map(|seconds| seconds.clamp(1, 3600))
}

impl<'a> Api<PlayerSession<'a>> {
    /// Another one for the same Player, with a sign-in and connections of its
    /// own: a message takes the connection that has just proved itself, and no
    /// read may be faster.
    pub fn beside(&self) -> Result<Self, Failure> {
        let provider = PlayerSession {
            chat_tokens: None,
            client: self.provider.client.clone(),
            tokens: self.provider.tokens,
        };
        let client = write_client()?;
        let language = self.language.clone();
        Ok(Self::new(client.clone(), client, provider, language))
    }
}

/// An [`Api`] for the Player `tokens` belongs to.
pub fn player_api(
    tokens: &TokenManager,
    language: Option<String>,
) -> Result<Api<PlayerSession<'_>>, Failure> {
    // Its own client, so that the sign-in calls have a timeout too.
    let client = built(client_builder())?;
    let write_client = write_client()?;
    let provider = PlayerSession {
        chat_tokens: None,
        client: client.clone(),
        tokens,
    };
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty());
    let language = language_tag(language.as_deref().or(locale.as_deref()));
    Ok(Api::new(client, write_client, provider, language))
}

fn client_builder() -> reqwest::ClientBuilder {
    reqwest::ClientBuilder::new()
        .user_agent(format!("xodus-cli/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
}

fn built(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, Failure> {
    builder
        .build()
        .map_err(|e| Failure::new(NETWORK, format!("no HTTP client: {e}")))
}

fn write_client() -> Result<reqwest::Client, Failure> {
    built(no_redirects(client_builder()))
}

/// For writes: nothing that goes out on it is sent twice.
fn no_redirects(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_idle_timeout(IDLE_CONNECTION)
}

/// `ro_RO.UTF-8` as `ro-RO`. Anything that is not a language is `en-US`.
pub fn language_tag(setting: Option<&str>) -> String {
    let tag = setting
        .unwrap_or_default()
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .replace('_', "-");
    let mut parts = tag.split('-');
    let language = parts
        .next()
        .is_some_and(|p| (2..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphabetic()));
    let rest =
        parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()));
    if language && rest {
        tag
    } else {
        "en-US".into()
    }
}

/// Run a one-shot command to its end or to [`COMMAND_TIMEOUT`].
pub async fn within<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(Failure::new(TIMEOUT, "the command took too long")))
}

/// A non-empty string field.
pub fn text(value: &Value) -> Option<&str> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty())
}

/// A picture the caller may fetch: a web address, and nothing else.
pub fn picture(value: &Value) -> Option<&str> {
    text(value).filter(|url| {
        reqwest::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "https" | "http"))
    })
}

pub fn query_escape(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
