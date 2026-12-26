//! The outcomes, against the presence tests' local server. Nothing here signs
//! in or reaches the network, and every token and XUID is made up.

use super::*;
use crate::commands::presence::tests::{Reply, Seen, Server};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(crate) const SECRET: &str = "eyJTESTSECRETTOKENaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The Player's own, and so never to be written.
pub(crate) const XUID: &str = "2535400000000001";

#[derive(Clone)]
pub(crate) struct Fake {
    /// The Player signs out while [`SessionProvider::chat`] signs in.
    pub(crate) leaves: bool,
    pub(crate) mints: Arc<AtomicUsize>,
    pub(crate) signed_out: Arc<AtomicBool>,
    /// The XUID of mint n, the last one repeating.
    pub(crate) xuids: Vec<&'static str>,
    /// Until when each session is good.
    pub(crate) until: i64,
}

impl Fake {
    pub(crate) fn new() -> Self {
        Self {
            leaves: false,
            mints: Arc::default(),
            signed_out: Arc::default(),
            xuids: vec![XUID],
            until: i64::MAX,
        }
    }
}

#[async_trait]
impl SessionProvider for Fake {
    async fn mint(&mut self) -> Result<Session, Failure> {
        if self.signed_out.load(Ordering::SeqCst) {
            return Err(Failure::new(SIGNED_OUT, "fixture"));
        }
        let n = self.mints.fetch_add(1, Ordering::SeqCst);
        Ok(Session {
            authorization: format!("XBL3.0 x=1234;{SECRET}-{}", n + 1),
            xuid: self.xuids[n.min(self.xuids.len() - 1)].to_string(),
            until: self.until,
        })
    }

    async fn chat(&mut self) -> Result<(Session, RequestSigner), Failure> {
        let session = self.mint().await?;
        self.signed_out.fetch_or(self.leaves, Ordering::SeqCst);
        Ok((session, RequestSigner::generate()))
    }
    fn unchanged(&self) -> bool {
        !self.signed_out.load(Ordering::SeqCst)
    }

    fn signed_in(&mut self) -> bool {
        !self.signed_out.load(Ordering::SeqCst)
    }
}

pub(crate) fn ok(body: Value) -> Reply {
    Reply::Status(200, Vec::new(), body.to_string())
}

pub(crate) fn status(code: u16) -> Reply {
    Reply::Status(code, Vec::new(), String::new())
}

pub(crate) async fn server(answer: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Server {
    Server::with_script(Arc::new(move |seen: &Seen, _| answer(seen))).await
}

/// Every service on the one server, told apart by path.
pub(crate) fn api(base: &str, provider: Fake) -> Api<Fake> {
    let builder = || reqwest::Client::builder().no_proxy();
    let mut api = Api::new(
        builder().build().unwrap(),
        no_redirects(builder()).build().unwrap(),
        provider,
        "en-US".into(),
    );
    api.endpoints = Endpoints {
        social: format!("{base}/social"),
        achievements: format!("{base}/achievements"),
        people: format!("{base}/people"),
        privacy: format!("{base}/privacy"),
        messages: format!("{base}/messages"),
        party: format!("{base}/party"),
        titles: format!("{base}/titles"),
        notifications: format!("{base}/notifications"),
    };
    api
}

fn request(base: &str) -> Request {
    Request {
        what: "fixture",
        url: format!("{base}/users/xuid({{xuid}})/thing"),
        contract: "2",
        ..Request::default()
    }
}

async fn outcome(reply: Reply) -> (Failure, usize) {
    let server = server(move |_| reply.clone()).await;
    let mut api = api(&server.base, Fake::new());
    api.timeout = Duration::from_millis(300);
    let failure = api.call(&request(&server.base)).await.unwrap_err();
    (failure, server.seen().len())
}

#[tokio::test]
async fn each_kind_of_failure_has_its_own_code() {
    let throttled = |headers, body: &str| Reply::Status(429, headers, body.to_string());
    let after = |n: &str| vec![("Retry-After", n.to_string())];
    let cases = [
        (status(400), REFUSED, None, 1),
        (status(404), REFUSED, None, 1),
        (status(403), FORBIDDEN, None, 1),
        // One new token, and no advice to sign in again: that one was fresh.
        (status(401), UNAUTHORIZED, None, 2),
        (status(500), UNAVAILABLE, None, 1),
        (
            Reply::Status(503, after("9"), String::new()),
            UNAVAILABLE,
            Some(9),
            1,
        ),
        (throttled(after("7"), ""), THROTTLED, Some(7), 1),
        (
            throttled(vec![], r#"{"periodInSeconds":15}"#),
            THROTTLED,
            Some(15),
            1,
        ),
        (throttled(vec![], "busy"), THROTTLED, Some(300), 1),
        (Reply::Stall, TIMEOUT, None, 1),
        (Reply::HangUp, NETWORK, None, 1),
        (
            Reply::Status(200, vec![], "<html>portal</html>".into()),
            BAD_RESPONSE,
            None,
            1,
        ),
    ];
    for (n, (reply, code, retry_after, requests)) in cases.into_iter().enumerate() {
        let (failure, seen) = outcome(reply).await;
        assert_eq!(
            (failure.code, failure.retry_after, seen),
            (code, retry_after, requests),
            "case {n}: {failure:?}"
        );
        assert!(!failure.detail.contains(XUID), "case {n}: {failure:?}");
        assert!(!failure.detail.contains("portal"), "case {n}: {failure:?}");
    }
}

#[tokio::test]
async fn offline_is_network_and_the_message_has_no_xuid() {
    // A port that was free a moment ago and has no listener.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base = format!("http://127.0.0.1:{port}");
    let failure = api(&base, Fake::new())
        .call(&request(&base))
        .await
        .unwrap_err();
    assert_eq!(failure.code, NETWORK);
    assert!(!failure.detail.contains(XUID), "{failure:?}");
}

#[tokio::test]
async fn an_answer_cut_short_is_network_not_a_bad_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"people\":")
            .await;
    });
    let failure = api(&base, Fake::new())
        .call(&request(&base))
        .await
        .unwrap_err();
    assert_eq!(failure.code, NETWORK, "{failure:?}");
}

#[tokio::test]
async fn an_expired_token_is_replaced_once_and_the_headers_are_right() {
    let server = server(|seen| {
        if seen.headers["authorization"].ends_with("-1") {
            status(401)
        } else {
            ok(json!({"fine": true}))
        }
    })
    .await;
    let mut api = api(&server.base, Fake::new());
    let answer = api.call(&request(&server.base)).await.unwrap();
    assert_eq!(answer["fine"], true);
    // The new token stays for the next call.
    api.call(&request(&server.base)).await.unwrap();
    let seen = server.seen();
    assert_eq!(seen.len(), 3);
    assert_eq!(api.provider.mints.load(Ordering::SeqCst), 2);
    assert_eq!(seen[0].path, format!("/users/xuid({XUID})/thing"));
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "2");
    assert_eq!(seen[0].headers["accept-language"], "en-US");
    assert_eq!(seen[0].headers["accept"], "application/json");
}

#[tokio::test]
async fn another_account_does_not_take_over_a_running_command() {
    let server = server(|_| status(401)).await;
    let mut fake = Fake::new();
    fake.xuids = vec![XUID, "2535400000000099"];
    let failure = api(&server.base, fake)
        .call(&request(&server.base))
        .await
        .unwrap_err();
    assert_eq!(failure.code, SIGNED_OUT);
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_command_that_takes_too_long_is_a_timeout() {
    let failure = within(
        Duration::from_millis(10),
        std::future::pending::<Result<(), Failure>>(),
    )
    .await
    .unwrap_err();
    assert_eq!(failure.code, TIMEOUT);
}

#[tokio::test]
async fn nobody_signed_in_is_signed_out_without_asking_the_network() {
    let tokens = TokenManager::with_memory();
    let mut api = player_api(&tokens, None).unwrap();
    assert!(!api.provider.signed_in());
    let started = std::time::Instant::now();
    let failure = api.provider.mint().await.err().unwrap();
    assert_eq!(failure.code, SIGNED_OUT);
    assert!(started.elapsed() < Duration::from_secs(1));
    // And no device was registered for it.
    assert!(tokens.get_device_license().is_err());
}

#[test]
fn a_rejected_sign_in_is_told_apart_from_a_rejected_device() {
    let code = |status| Failure::from(UserAuthError::Fault { status }).code;
    assert_eq!(code(Some(0x80048821)), SIGN_IN_EXPIRED);
    assert_eq!(code(None), SIGN_IN_EXPIRED);
    assert_eq!(code(Some(DEVICE_REJECTED)), SIGN_IN_FAILED);
    assert_eq!(
        Failure::from(UserAuthError::UnexpectedMsa("x")).code,
        SIGN_IN_FAILED
    );
}

#[tokio::test]
async fn a_failed_sign_in_step_says_what_kind_it_was() {
    async fn at(code: u16) -> reqwest::Error {
        let server = server(move |_| status(code)).await;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(&server.base)
            .send()
            .await
            .unwrap();
        response.error_for_status().unwrap_err()
    }
    let xsts = |error| UserAuthError::Xsts {
        relying_party: "fixture".into(),
        error,
    };
    let code = |error| Failure::from(error).code;
    assert_eq!(code(UserAuthError::User(at(401).await)), SIGN_IN_EXPIRED);
    assert_eq!(code(UserAuthError::User(at(503).await)), UNAVAILABLE);
    assert_eq!(code(xsts(at(401).await)), FORBIDDEN);
    assert_eq!(code(xsts(at(500).await)), UNAVAILABLE);
    let throttled = Failure::from(xsts(at(429).await));
    assert_eq!(
        (throttled.code, throttled.retry_after),
        (THROTTLED, Some(THROTTLE_FALLBACK))
    );
}

#[test]
fn an_account_service_outage_is_not_a_failed_sign_in() {
    let outcome = |status, retry_after: Option<&str>| {
        let failure = Failure::from(UserAuthError::Exchange(RSTError::Status {
            status,
            retry_after: retry_after.map(str::to_string),
        }));
        (failure.code, failure.retry_after)
    };
    assert_eq!(outcome(429, Some("40")), (THROTTLED, Some(40)));
    assert_eq!(outcome(429, None), (THROTTLED, Some(THROTTLE_FALLBACK)));
    assert_eq!(outcome(503, Some("9")), (UNAVAILABLE, Some(9)));
    assert_eq!(outcome(500, None), (UNAVAILABLE, None));
    assert_eq!(outcome(400, None), (SIGN_IN_FAILED, None));
}

#[test]
fn a_failed_xbox_sign_in_says_what_kind_it_was() {
    let outcome = |status: u16, retry_after: Option<&str>| {
        let mut error = xal::Error::JsonHttpResponseError {
            status: status.try_into().unwrap(),
            url: String::new(),
            headers: Box::default(),
            body: SECRET.into(),
            inner: serde_json::from_str::<Value>("").unwrap_err(),
        };
        if let (xal::Error::JsonHttpResponseError { headers, .. }, Some(seconds)) =
            (&mut error, retry_after)
        {
            headers.insert("retry-after", seconds.parse().unwrap());
        }
        let failure = Failure::from(UserAuthError::Sisu(error));
        assert!(!failure.detail.contains(SECRET));
        (failure.code, failure.retry_after)
    };
    assert_eq!(outcome(429, Some("40")), (THROTTLED, Some(40)));
    assert_eq!(outcome(503, None), (UNAVAILABLE, None));
    assert_eq!(outcome(401, None), (SIGN_IN_FAILED, None));
    // No token in a good answer.
    assert_eq!(outcome(200, None), (SIGN_IN_FAILED, None));
    assert_eq!(transport_code(true, false), TIMEOUT);
    assert_eq!(transport_code(false, true), BAD_RESPONSE);
    assert_eq!(transport_code(false, false), NETWORK);
}

#[tokio::test]
async fn sending_with_nobody_signed_in_is_signed_out_and_a_bad_store_is_not() {
    let tokens = TokenManager::with_memory();
    let mut session = PlayerSession {
        client: reqwest::Client::new(),
        tokens: &tokens,
        chat_tokens: None,
    };
    let failure = session.chat().await.err().unwrap();
    assert_eq!(failure.code, SIGNED_OUT);
    assert!(!session.unchanged());
    let locked = TokenStoreError::Io(std::io::Error::other("locked"));
    let failure = Failure::from(UserAuthError::Store(locked));
    assert_eq!(failure.code, SIGN_IN_FAILED);
}

/// Sign in with these faults in turn, then well. The result, the attempts and
/// the renewals.
async fn renewing(
    faults: &[Option<u32>],
    renewed: Result<(), String>,
) -> (Result<(), &'static str>, usize, usize) {
    let (attempts, renewals) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let result = with_device_renewal(
        || async {
            match faults.get(attempts.fetch_add(1, Ordering::SeqCst)) {
                Some(status) => Err(UserAuthError::Fault { status: *status }),
                None => Ok(()),
            }
        },
        || async {
            renewals.fetch_add(1, Ordering::SeqCst);
            renewed
        },
    )
    .await;
    (
        result.map_err(|failure| failure.code),
        attempts.into_inner(),
        renewals.into_inner(),
    )
}

#[tokio::test]
async fn a_rejected_device_is_renewed_once_and_only_then() {
    let rejected = Some(DEVICE_REJECTED);
    assert_eq!(renewing(&[], Ok(())).await, (Ok(()), 1, 0));
    assert_eq!(renewing(&[rejected], Ok(())).await, (Ok(()), 2, 1));
    assert_eq!(
        renewing(&[rejected; 5], Ok(())).await,
        (Err(SIGN_IN_FAILED), 2, 1)
    );
    assert_eq!(
        renewing(&[rejected], Err("fixture".into())).await,
        (Err(SIGN_IN_FAILED), 1, 1)
    );
    // A rejected user is not a matter of the device.
    assert_eq!(
        renewing(&[Some(0x80048821)], Ok(())).await,
        (Err(SIGN_IN_EXPIRED), 1, 0)
    );
}

#[test]
fn a_failure_is_one_documented_object() {
    let mut failure = Failure::new(THROTTLED, SECRET);
    failure.retry_after = Some(7);
    assert_eq!(
        Shape::document("achievements", true).failure_json(&failure),
        json!({"schema":1,"command":"achievements","status":"error","code":"throttled","retry_after":7})
    );
    let failure = Failure::new(FORBIDDEN, SECRET);
    assert_eq!(
        Shape::document("achievements", true).failure_json(&failure),
        json!({"schema":1,"command":"achievements","status":"error","code":"forbidden"})
    );
    assert_eq!(
        Shape::events("achievements", true).failure_json(&failure),
        json!({"schema":1,"event":"error","fatal":true,"code":"forbidden"})
    );
}

#[test]
fn the_locale_becomes_a_language_tag() {
    for (setting, tag) in [
        (Some("ro_RO.UTF-8"), "ro-RO"),
        (Some("de_DE@euro"), "de-DE"),
        (Some("fr"), "fr"),
        (Some("zh-Hans-CN"), "zh-Hans-CN"),
        (Some("C.UTF-8"), "en-US"),
        (Some("POSIX"), "en-US"),
        (Some("en\r\nX: y"), "en-US"),
        (None, "en-US"),
    ] {
        assert_eq!(language_tag(setting), tag, "{setting:?}");
    }
}

#[test]
fn only_web_addresses_are_pictures() {
    assert_eq!(
        picture(&json!("https://a.example/x")),
        Some("https://a.example/x")
    );
    assert_eq!(
        picture(&json!("http://a.example/x")),
        Some("http://a.example/x")
    );
    for bad in ["file:///etc/passwd", "/x", "javascript:alert(1)", ""] {
        assert_eq!(picture(&json!(bad)), None, "{bad}");
    }
}

#[test]
fn the_capabilities_are_advertised() {
    let capabilities = crate::commands::profiles::CAPABILITIES;
    assert!(capabilities.contains(&"achievements-v1"));
    assert!(capabilities.contains(&"social-v2"));
    assert!(capabilities.contains(&"social-search-v1"));
    assert!(capabilities.contains(&"add-friend-v1"));
    assert!(capabilities.contains(&"chat-session-v1"));
}

#[test]
fn a_token_is_used_as_long_as_it_was_given_whatever_this_clock_says() {
    let token = |issued: Value| -> XstsResponse {
        serde_json::from_value(json!({"IssueInstant": issued, "Token": "synthetic",
            "NotAfter": "2020-01-01T16:00:00Z", "DisplayClaims": {}}))
        .unwrap()
    };
    let left = |token| usable_until(&token) - chrono::Utc::now().timestamp();
    let hours = left(token(json!("2020-01-01T00:00:00Z")));
    assert!((16 * 3600 - RENEW_BEFORE - 5..=16 * 3600 - RENEW_BEFORE).contains(&hours));
    // Without its beginning there is only this clock.
    assert!(left(token(Value::Null)) < 0);
}
