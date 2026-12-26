//! The protocol, against the presence tests' local server. Every person,
//! name, token and text is made up.

use super::*;
use crate::commands::presence::tests::{Reply, Seen, Server};
use crate::commands::social::tests::{Fake, SECRET, XUID, api, ok, server, status};
use crate::commands::social::{self as s, Failure};
use serde_json::json;
use std::io::Cursor;
use std::sync::atomic::Ordering;
use std::time::Instant;

pub(crate) const FRIEND: &str = "2500000000000002";
pub(crate) const CHAT: &str = "c0000000-0000-0000-0000-000000000001";
const LONG: Duration = Duration::from_secs(20);

const WRITES: [Action; 9] = [
    Action::AddFriend,
    Action::Accept,
    Action::Decline,
    Action::RemoveFriend,
    Action::Favorite,
    Action::Unfavorite,
    Action::Block,
    Action::Unblock,
    Action::MarkRead,
];
const READS: [Action; 8] = [
    Action::Friends,
    Action::Search,
    Action::Requests,
    Action::Person,
    Action::Parties,
    Action::PartyInvites,
    Action::Conversations,
    Action::Conversation,
];

/// Good input for any command.
pub(crate) fn stdin() -> Value {
    json!({"xuid": FRIEND, "query": "private query", "text":"private text", "conversation_id": CHAT, "message_id": "1200000000000000002"})
}

pub(crate) async fn run(server: &Server, action: Action, input: Value) -> Result<Value, Failure> {
    run_for(server, action, input, LONG).await
}

async fn run_for(
    server: &Server,
    action: Action,
    input: Value,
    timeout: Duration,
) -> Result<Value, Failure> {
    let mut api = api(&server.base, Fake::new());
    api.timeout = timeout;
    perform(&mut api, action, Cursor::new(format!("{input}\n")), LONG).await
}

/// The person as `action` needs them to be.
pub(crate) fn fitting(action: Action) -> Value {
    json!({"people": [{"xuid": FRIEND, "isFriend": action == Action::RemoveFriend,
        "isFriendRequestReceived": !matches!(action, Action::RemoveFriend | Action::AddFriend),
        "isFriendRequestSent": false, "detail": {"blocked": false}}]})
}

pub(crate) fn is_look_up(seen: &Seen) -> bool {
    seen.method == "GET" && seen.path.starts_with("/people/")
}

/// The answer `reply` to the write, and before it a fitting person who takes
/// messages.
async fn writing(action: Action, reply: Reply) -> Server {
    server(move |seen| {
        if is_look_up(seen) {
            ok(fitting(action))
        } else if seen.method == "GET" {
            ok(json!({"isAllowed": true}))
        } else {
            reply.clone()
        }
    })
    .await
}

fn writes(server: &Server) -> usize {
    server.seen().iter().filter(|s| s.method != "GET").count()
}

fn is_clean(text: &str) -> bool {
    ![
        FRIEND,
        XUID,
        CHAT,
        SECRET,
        "private text",
        "private query",
        "private%20query",
        "1200000000000000002",
    ]
    .iter()
    .any(|secret| text.contains(secret))
}

#[tokio::test]
async fn a_write_is_sent_once_and_says_what_is_known() {
    let refused = |code| Reply::Status(code, vec![], r#"{"code":1}"#.into());
    let cases = [
        (Reply::Stall, s::TIMEOUT, "unknown"),
        (Reply::HangUp, s::NETWORK, "unknown"),
        (refused(401), s::UNAUTHORIZED, "unknown"),
        (refused(408), s::TIMEOUT, "unknown"),
        (refused(500), s::UNAVAILABLE, "unknown"),
        (refused(503), s::UNAVAILABLE, "unknown"),
        (refused(400), s::REFUSED, "not-done"),
        (refused(403), s::FORBIDDEN, "not-done"),
        (refused(409), s::REFUSED, "not-done"),
        (
            Reply::Status(429, vec![("Retry-After", "17".into())], String::new()),
            s::THROTTLED,
            "not-done",
        ),
        // Followed, a 307 would send the write a second time.
        (
            Reply::Status(307, vec![("Location", "/elsewhere".into())], String::new()),
            s::REFUSED,
            "not-done",
        ),
    ];
    for action in WRITES.into_iter().chain([Action::SendMessage]) {
        for (reply, code, outcome) in &cases {
            let server = writing(action, reply.clone()).await;
            let timeout = match reply {
                Reply::Stall => Duration::from_millis(600),
                _ => LONG,
            };
            let failure = run_for(&server, action, stdin(), timeout)
                .await
                .unwrap_err();
            assert_eq!(failure.code, *code, "{action:?} {failure:?}");
            assert_eq!(writes(&server), 1, "{action:?} {code}");
            assert!(is_clean(&failure.detail), "{failure:?}");
            let mut expected = json!({"schema": 1, "command": action.name(),
                "status": "error", "code": code, "outcome": outcome});
            if *code == s::THROTTLED {
                expected["retry_after"] = 17.into();
            }
            assert_eq!(action.shape().failure_json(&failure), expected);
        }
    }
}

#[tokio::test]
async fn every_write_that_is_taken_is_ok_whatever_the_answer_says() {
    for action in WRITES {
        for reply in [
            status(204),
            ok(json!({"any": "thing"})),
            Reply::Status(201, vec![], "not json".into()),
        ] {
            let server = writing(action, reply).await;
            assert_eq!(
                run(&server, action, stdin()).await.unwrap(),
                json!({"schema": 1, "command": action.name(), "status": "ok"})
            );
            assert_eq!(writes(&server), 1);
        }
    }
}

#[tokio::test]
async fn a_write_cut_off_by_the_command_limit_is_unknown_and_one_never_sent_is_not_done() {
    let limit = Duration::from_millis(500);
    let input = || Cursor::new(stdin().to_string());
    let stalled = writing(Action::Block, Reply::Stall).await;
    let mut late = api(&stalled.base, Fake::new());
    let failure = perform(&mut late, Action::Block, input(), limit)
        .await
        .unwrap_err();
    assert_eq!(
        (failure.code, failure.outcome),
        (s::TIMEOUT, Some("unknown"))
    );

    // The look before the write is what hangs here.
    let stalled = server(|_| Reply::Stall).await;
    let mut late = api(&stalled.base, Fake::new());
    let failure = perform(&mut late, Action::Accept, input(), limit)
        .await
        .unwrap_err();
    assert_eq!(
        (failure.code, failure.outcome),
        (s::TIMEOUT, Some("not-done"))
    );

    // Nobody listens there, so nothing can have arrived.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut offline = api(&format!("http://127.0.0.1:{port}"), Fake::new());
    let failure = perform(&mut offline, Action::Block, input(), LONG)
        .await
        .unwrap_err();
    assert_eq!(
        (failure.code, failure.outcome),
        (s::NETWORK, Some("not-done"))
    );
}

#[tokio::test]
async fn nobody_signed_in_is_said_and_nothing_is_sent() {
    let server = server(|_| status(200)).await;
    for action in READS.into_iter().chain(WRITES).chain([Action::SendMessage]) {
        let fake = Fake::new();
        fake.signed_out.store(true, Ordering::SeqCst);
        let mut api = api(&server.base, fake);
        let failure = perform(&mut api, action, Cursor::new(stdin().to_string()), LONG)
            .await
            .unwrap_err();
        assert_eq!(failure.code, s::SIGNED_OUT);
        assert_eq!(failure.outcome, action.writes().then_some("not-done"));
    }
    assert!(server.seen().is_empty());
}

#[tokio::test]
async fn a_read_that_fails_says_so_without_naming_anybody() {
    let named = format!(r#"{{"error":"{FRIEND} {XUID} {SECRET}"}}"#);
    for action in READS {
        for (code, name) in [
            (403, s::FORBIDDEN),
            (429, s::THROTTLED),
            (503, s::UNAVAILABLE),
            (200, s::BAD_RESPONSE),
        ] {
            // An object without a list is a party answer of unknown shape.
            if action == Action::Parties && code == 200 {
                continue;
            }
            let headers = vec![("Retry-After", "9".to_string())];
            let reply = Reply::Status(code, headers, named.clone());
            let server = server(move |_| reply.clone()).await;
            let failure = run(&server, action, stdin()).await.unwrap_err();
            assert_eq!(failure.code, name, "{action:?}");
            assert_eq!(server.seen().len(), 1, "{action:?}");
            assert_eq!(
                failure.retry_after,
                (code != 403 && code != 200).then_some(9)
            );
            assert!(is_clean(&failure.detail), "{failure:?}");
            let answer = action.shape().failure_json(&failure);
            assert!(is_clean(&answer.to_string()));
            assert!(answer.get("outcome").is_none());
        }
    }
}

#[tokio::test]
async fn bad_input_reaches_no_service_and_is_not_repeated() {
    let server = server(|_| status(200)).await;
    let bad_person = [
        json!({}),
        json!([]),
        json!({"xuid": ""}),
        json!({"xuid": 2500000000000002u64}),
        json!({"xuid": "2500000000000002)/x"}),
        json!({"xuid": "{xuid}"}),
        json!({"xuid": "٢٥"}),
        json!({"xuid": "123456789012345678901"}),
    ];
    let bad_message = [
        json!({"conversation_id": CHAT}),
        json!({"conversation_id": "a/b", "message_id": "1"}),
        json!({"conversation_id": "", "message_id": "1"}),
        json!({"conversation_id": CHAT, "message_id": "12x"}),
    ];
    for action in READS.into_iter().chain(WRITES).chain([Action::SendMessage]) {
        let inputs = match action {
            Action::MarkRead => &bad_message[..],
            action if action.reads_stdin() => &bad_person[..],
            _ => continue,
        };
        for input in inputs {
            let failure = run(&server, action, input.clone()).await.unwrap_err();
            assert_eq!(failure.code, INVALID_INPUT, "{action:?} {input}");
            assert!(is_clean(&failure.detail));
        }
    }
    let next = json!({"xuid": FRIEND, "next": 3});
    let failure = run(&server, Action::Conversation, next).await.unwrap_err();
    assert_eq!(failure.code, INVALID_INPUT);

    let long = "ü".repeat(65);
    let bad_queries = [
        json!(null),
        json!(7),
        json!(["private query"]),
        json!(""),
        json!(" \t\n "),
        json!("private\nquery"),
        json!("private query\u{0}"),
        json!("private query\u{85}x"),
        json!(long),
    ];
    for query in bad_queries {
        let input = json!({"query": query});
        let failure = run(&server, Action::Search, input).await.unwrap_err();
        assert_eq!(failure.code, INVALID_INPUT, "{query}");
        assert_eq!(failure.outcome, None);
        assert!(is_clean(&failure.detail) && !failure.detail.contains('ü'));
    }

    for text in ["", "\n", FRIEND, "{\"xuid\":\n\"2500000000000002\"}"] {
        let mut api = api(&server.base, Fake::new());
        let failure = perform(&mut api, Action::Block, Cursor::new(text), LONG)
            .await
            .unwrap_err();
        assert_eq!(failure.code, INVALID_INPUT, "{text:?}");
        assert_eq!(failure.outcome, Some("not-done"));
        assert!(is_clean(&failure.detail), "{failure:?}");
    }
    assert!(server.seen().is_empty());
}

/// Gives a line, then stays open as a launcher's pipe may.
struct OpenPipe(Cursor<String>);

impl Read for OpenPipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buffer)? {
            0 => {
                std::thread::sleep(Duration::from_secs(5));
                Ok(0)
            }
            n => Ok(n),
        }
    }
}

#[tokio::test]
async fn one_line_is_enough_and_stdin_may_stay_open() {
    let server = writing(Action::Block, status(200)).await;
    let mut api = api(&server.base, Fake::new());
    let pipe = OpenPipe(Cursor::new(format!("{}\n", stdin())));
    let started = Instant::now();
    perform(&mut api, Action::Block, pipe, LONG).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn targets_and_text_are_never_arguments() {
    use clap::{Command, Subcommand};
    let command = Action::augment_subcommands(Command::new("social"));
    for sub in command.get_subcommands() {
        assert_eq!(sub.get_arguments().count(), 0, "{}", sub.get_name());
    }
    // The name in the answer is the one that was typed.
    for action in READS.into_iter().chain(WRITES).chain([Action::SendMessage]) {
        let typed = action.name().strip_prefix("social ").unwrap();
        assert!(command.find_subcommand(typed).is_some(), "{typed}");
    }
    assert_eq!(
        command.get_subcommands().count(),
        READS.len() + WRITES.len() + 2
    );
}

/// Everything the HTTP client logs at the most talkative level.
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_trace_log_names_nobody() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    // For the whole process: one for this thread alone is switched off at
    // random by the other tests, which have none.
    tracing::subscriber::set_global_default(subscriber).unwrap();
    for action in READS.into_iter().chain(WRITES).chain([Action::SendMessage]) {
        let server = writing(action, ok(json!({"isAllowed":true,"messageId":"123"}))).await;
        let _ = run(&server, action, stdin()).await;
        assert!(!server.seen().is_empty());
    }
    crate::commands::chat_session::tests::one_of_each().await;
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(text.contains("TRACE"), "nothing was logged");
    let line = text.lines().find(|line| !is_clean(line));
    assert!(line.is_none(), "{line:?}");
}

/// Not a test: `social` as a launcher starts it, for a launcher's own tests.
/// Everything is the program's but the sign-in, which is made up, and the
/// addresses, which are those of a stand-in for the services on this computer.
/// Only a test program has this. The program itself has no setting that names
/// another address for a request with a token, neither for these commands nor
/// for those of `presence`.
///
/// XODUS_STAND_IN is `{"port":N,"xuid":"...","seconds":N,"arguments":[...]}`,
/// with `null` for the XUID of somebody who is signed out. The answer is the
/// line that begins with a brace.
#[tokio::test]
#[ignore = "started by a launcher's tests"]
async fn stand_in() {
    use clap::Parser;
    let given = std::env::var("XODUS_STAND_IN").expect("XODUS_STAND_IN");
    let given: Value = serde_json::from_str(&given).unwrap();
    let arguments = given["arguments"].as_array().unwrap();
    let arguments = arguments.iter().map(|word| word.as_str().unwrap());
    let arguments = crate::CliArgs::parse_from(["xodus-cli"].into_iter().chain(arguments));
    let crate::SubCommand::Social { action, language } = arguments.command else {
        panic!("not a social command");
    };
    let mut provider = Fake::new();
    match given["xuid"].as_str() {
        Some(xuid) => provider.xuids = vec![xuid.to_string().leak()],
        None => provider.signed_out.store(true, Ordering::SeqCst),
    }
    let base = format!("http://127.0.0.1:{}", given["port"].as_u64().unwrap());
    let api = |provider| {
        let mut api = api(&base, provider);
        api.timeout = Duration::from_secs_f64(given["seconds"].as_f64().unwrap());
        if let Some(language) = &language {
            api.language.clone_from(language);
        }
        api
    };
    if action == Action::ChatSession {
        let (reads, sends) = (api(provider.clone()), api(provider));
        let (stdin, stop) = (
            std::io::stdin(),
            crate::commands::presence::termination().unwrap(),
        );
        let result = chat_session::serve(reads, sends, stdin, chat_session::say, stop).await;
        std::process::exit(result.is_err().into());
    }
    let api = api(provider);
    let code = report(Ok(api), action).await;
    std::process::exit((code != ExitCode::SUCCESS).into());
}
