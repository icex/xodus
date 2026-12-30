//! The session, against the presence tests' local server and with made-up
//! sign-ins.

use super::*;
use crate::commands::presence::tests::{Reply, Seen, Server};
use crate::commands::social::tests::{Fake, XUID, api, ok, server, status};
use crate::commands::social_v2::tests::{CHAT, FRIEND};
use serde_json::json;
use std::io::PipeWriter;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const PATIENCE: Duration = Duration::from_secs(20);

struct Chat {
    stdin: Option<PipeWriter>,
    answers: UnboundedReceiver<Value>,
    ended: JoinHandle<Result<(), Failure>>,
    stop: Option<oneshot::Sender<()>>,
    /// Sign-ins for messages.
    mints: Arc<AtomicUsize>,
    provider: Fake,
}

impl Chat {
    /// With somebody, and as [`Fake`] says.
    fn open(server: &Server, provider: Fake) -> Chat {
        let (stdin, writer) = std::io::pipe().unwrap();
        let (sender, answers) = unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let reads = Fake {
            mints: Arc::default(),
            ..provider.clone()
        };
        let mut reads = api(&server.base, reads);
        let sends = api(&server.base, provider.clone());
        // As `beside` does it.
        reads.client = reads.write_client.clone();
        let say = move |answer| {
            let _ = sender.send(answer);
        };
        let stop_ = async {
            let _ = stopped.await;
        };
        let mut chat = Chat {
            stdin: Some(writer),
            answers,
            ended: tokio::spawn(serve(reads, sends, stdin, say, stop_)),
            stop: Some(stop),
            mints: provider.mints.clone(),
            provider,
        };
        chat.line(json!({"xuid": FRIEND}));
        chat
    }

    fn line(&mut self, line: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    fn write(&mut self, request: u64, text: &str) {
        self.line(json!({"request": request, "do": "send-message", "xuid": FRIEND, "text": text}));
    }

    /// Only if the one of request `behind` went out.
    fn write_behind(&mut self, behind: u64, request: u64, text: &str) {
        self.line(
            json!({"request": request, "do": "send-message", "xuid": FRIEND, "text": text,
            "behind": behind}),
        );
    }

    fn read(&mut self, request: u64) {
        self.line(json!({"request": request, "do": "conversation", "xuid": FRIEND}));
    }

    async fn answer(&mut self) -> Value {
        let answer = tokio::time::timeout(PATIENCE, self.answers.recv()).await;
        answer.expect("no answer").expect("it ended")
    }

    /// Closes stdin and gives what is still said, and how it ended.
    async fn close(mut self) -> (Vec<Value>, Result<(), Failure>) {
        self.stdin = None;
        let ended = tokio::time::timeout(PATIENCE, self.ended).await;
        let mut rest = Vec::new();
        while let Some(answer) = self.answers.recv().await {
            rest.push(answer);
        }
        (rest, ended.expect("it does not end").unwrap())
    }
}

/// Lets everybody write, and numbers the messages.
async fn service(answer: impl Fn(&Seen, usize) -> Option<Reply> + Send + Sync + 'static) -> Server {
    Server::with_script(Arc::new(move |seen, n| {
        answer(seen, n).unwrap_or_else(|| match seen.method.as_str() {
            "POST" => ok(json!({"messageId": (1000 + n).to_string()})),
            "GET" if is_check(seen) => ok(json!({"isAllowed": true})),
            _ => ok(json!({"conversationId": CHAT, "messages": []})),
        })
    }))
    .await
}

fn is_check(seen: &Seen) -> bool {
    seen.path.contains("/permission/validate")
}

/// The read that a connection for messages has to answer.
fn is_proof(seen: &Seen) -> bool {
    seen.method == "GET" && seen.path.ends_with("?maxItems=1")
}

fn posts(server: &Server) -> Vec<String> {
    let seen = server.seen().into_iter().filter(|s| s.method == "POST");
    seen.map(|s| {
        let body: Value = serde_json::from_str(&s.body).unwrap();
        body["parts"][0]["text"].as_str().unwrap().to_string()
    })
    .collect()
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    let since = Instant::now();
    while !done() {
        assert!(since.elapsed() < PATIENCE, "never came: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// For the test that looks at the log.
pub(crate) async fn one_of_each() {
    let server = service(|_, _| None).await;
    let mut chat = Chat::open(&server, Fake::new());
    chat.read(1);
    chat.answer().await;
    chat.write(2, "private text");
    chat.answer().await;
    chat.line(
        json!({"request": 3, "do": "mark-read", "conversation_id": CHAT,
        "message_id": "1200000000000000002"}),
    );
    assert_eq!(chat.answer().await["status"], "ok");
    chat.close().await.1.unwrap();
}

#[tokio::test]
async fn one_sign_in_and_its_connections_serve_the_whole_chat() {
    let server = service(|_, _| None).await;
    let mut chat = Chat::open(&server, Fake::new());
    // Ready before there is a message, and nothing is sent for that.
    wait_for("the preparation", || server.seen().iter().any(is_check)).await;
    assert_eq!(chat.mints.load(Ordering::SeqCst), 1);
    assert!(posts(&server).is_empty());
    for n in 0..5 {
        chat.read(100 + n);
        let read = chat.answer().await;
        assert_eq!(
            (&read["request"], &read["command"]),
            (&json!(100 + n), &json!("social conversation"))
        );
        // The chat's own name stays.
        assert_eq!(read["id"], CHAT);
        chat.write(n, &format!("text {n}"));
        assert_eq!(
            chat.answer().await,
            json!({"request": n, "schema": 1, "command": "social send-message",
                "status": "ok", "message_id": (1000 + n).to_string()})
        );
    }
    assert_eq!(chat.mints.load(Ordering::SeqCst), 1);
    assert_eq!(chat.close().await, (vec![], Ok(())));
    // Asked before each message, and once to get ready.
    let seen = server.seen();
    assert_eq!(seen.iter().filter(|s| is_check(s)).count(), 6);
    assert_eq!(seen.iter().filter(|s| is_proof(s)).count(), 6);
    assert_eq!(posts(&server).len(), 5);
    // Two for messages, as with the two services, and one for the readings.
    let connections = server.connections.load(Ordering::SeqCst);
    assert!(connections <= 3, "{connections} connections");
}

#[tokio::test]
async fn messages_keep_their_order_and_do_not_wait_for_a_reading() {
    let server = service(|seen, _| {
        let is_read =
            seen.path.starts_with("/messages/") && seen.method == "GET" && !is_proof(seen);
        is_read.then(|| Reply::Late(Duration::from_secs(1), r#"{"messages":[]}"#.into()))
    })
    .await;
    let mut chat = Chat::open(&server, Fake::new());
    chat.read(1);
    for n in 2..6 {
        chat.write(n, &format!("text {n}"));
    }
    let mut order = Vec::new();
    for _ in 0..5 {
        order.push(chat.answer().await["request"].as_u64().unwrap());
    }
    assert_eq!(order, [2, 3, 4, 5, 1]);
    assert_eq!(posts(&server), ["text 2", "text 3", "text 4", "text 5"]);
}

#[tokio::test]
async fn every_message_needs_a_yes_of_its_own() {
    // The other one blocks the Player after the first message.
    let checks = AtomicUsize::new(0);
    let server = service(move |seen, _| {
        let is_blocked = is_check(seen) && checks.fetch_add(1, Ordering::SeqCst) >= 2;
        is_blocked.then(|| ok(json!({"isAllowed": false})))
    })
    .await;
    let mut chat = Chat::open(&server, Fake::new());
    wait_for("the preparation", || !server.seen().is_empty()).await;
    chat.write(1, "first");
    assert_eq!(chat.answer().await["status"], "ok");
    chat.write(2, "second");
    assert_eq!(
        chat.answer().await,
        json!({"request": 2, "schema": 1, "command": "social send-message", "status": "error",
            "code": "forbidden", "outcome": "not-done"})
    );
    assert_eq!(posts(&server), ["first"]);
}

#[tokio::test]
async fn a_message_is_posted_once_whatever_comes_back() {
    for (reply, code, outcome) in [
        (Reply::HangUp, "network", "unknown"),
        (status(401), "unauthorized", "unknown"),
        (status(500), "unavailable", "unknown"),
        (status(400), "refused", "not-done"),
        (
            Reply::Status(307, vec![("Location", "/messages/x".into())], String::new()),
            "refused",
            "not-done",
        ),
    ] {
        let first = reply.clone();
        let server = service(move |seen, n| {
            let is_first = seen.method == "POST" && n == 0;
            is_first.then(|| first.clone())
        })
        .await;
        let mut chat = Chat::open(&server, Fake::new());
        chat.write(1, "first");
        let answer = chat.answer().await;
        assert_eq!(
            (&answer["code"], &answer["outcome"]),
            (&json!(code), &json!(outcome))
        );
        assert_eq!(posts(&server), ["first"]);
        // The next one does not suffer from it, and only a refused sign-in is
        // made again.
        chat.write(2, "second");
        assert_eq!(chat.answer().await["status"], "ok", "after {code}");
        let mints = if code == "unauthorized" { 2 } else { 1 };
        assert_eq!(chat.mints.load(Ordering::SeqCst), mints, "after {code}");
        assert_eq!(posts(&server), ["first", "second"]);
    }
}

#[tokio::test]
async fn a_connection_that_the_service_closed_doubles_no_message() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = posts.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let posts = counted.clone();
            tokio::spawn(async move {
                let mut request = vec![0u8; 8192];
                let n = socket.read(&mut request).await.unwrap_or(0);
                let is_post = request[..n].starts_with(b"POST");
                posts.fetch_add(is_post.into(), Ordering::SeqCst);
                let body = r#"{"isAllowed":true,"messageId":"7"}"#;
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 34\r\n\r\n{body}");
                let _ = socket.write_all(answer.as_bytes()).await;
                // Gone without having said so, at any moment around the next one.
                tokio::time::sleep(Duration::from_micros(200 * (n as u64 % 7))).await;
            });
        }
    });
    let mut sends = api(&base, Fake::new());
    sends.keep_connections();
    for n in 0..200 {
        sends.begin();
        let sent = async {
            sends.may_write(FRIEND).await?;
            sends.post_text(FRIEND, &"x".repeat(n % 9)).await
        }
        .await;
        let done = posts.load(Ordering::SeqCst);
        assert!(done <= n + 1, "a message went out twice");
        if let Err(failure) = sent {
            // It says that it does not know, unless it is sure.
            let is_sure = sends.outcome(&failure) == "not-done";
            assert!(!is_sure || done <= n, "{failure:?}");
            posts.store(n + 1, Ordering::SeqCst);
        } else {
            assert_eq!(done, n + 1);
        }
    }
}

#[tokio::test]
async fn a_kept_sign_in_that_is_refused_early_is_renewed_before_the_message() {
    let server = service(|seen, _| {
        let is_old = seen.headers["authorization"].ends_with("-1");
        let is_spent = is_check(seen) && is_old && seen.path.contains("again");
        is_spent.then(|| status(401))
    })
    .await;
    let mut sends = api(&server.base, Fake::new());
    sends.may_write(FRIEND).await.unwrap();
    // From now on the first sign-in is refused.
    sends.endpoints.privacy.push_str("/again");
    sends.may_write(FRIEND).await.unwrap();
    sends.post_text(FRIEND, "text").await.unwrap();
    assert_eq!(sends.provider.mints.load(Ordering::SeqCst), 2);
    let seen = server.seen();
    let used: Vec<bool> = seen
        .iter()
        .map(|s| s.headers["authorization"].ends_with("-1"))
        .collect();
    assert_eq!(used, [true, true, false, false]);
    assert_eq!(posts(&server), ["text"]);
}

#[tokio::test]
async fn a_sign_in_is_renewed_when_its_time_is_over() {
    let server = service(|_, _| None).await;
    let provider = Fake {
        until: 0,
        ..Fake::new()
    };
    let mut chat = Chat::open(&server, provider);
    chat.write(1, "text");
    assert_eq!(chat.answer().await["status"], "ok");
    // For the preparation, and for the message with its check.
    assert_eq!(chat.mints.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn nothing_goes_out_or_comes_in_after_the_player_signed_out() {
    let server = service(|_, _| None).await;
    let mut chat = Chat::open(&server, Fake::new());
    chat.read(1);
    chat.answer().await;
    chat.write(2, "before");
    chat.answer().await;
    let before = server.seen().len();
    chat.provider.signed_out.store(true, Ordering::SeqCst);
    chat.write(3, "after");
    let answer = chat.answer().await;
    assert_eq!(
        (&answer["code"], &answer["outcome"]),
        (&json!("signed-out"), &json!("not-done"))
    );
    chat.read(4);
    assert_eq!(chat.answer().await["code"], "signed-out");
    assert_eq!(server.seen().len(), before);
}

#[tokio::test]
async fn what_was_entered_before_the_launcher_went_still_goes_out() {
    // At any moment: before it is ready, during the question, during the POST.
    for (wait, slow) in [(0, "none"), (150, "/permission/"), (150, "POST")] {
        let server = service(move |seen, _| {
            let is_slow = seen.path.contains(slow) || seen.method == slow;
            let answer = r#"{"isAllowed":true,"messageId":"7"}"#;
            is_slow.then(|| Reply::Late(Duration::from_millis(400), answer.into()))
        })
        .await;
        let mut chat = Chat::open(&server, Fake::new());
        chat.write(1, "one");
        chat.write_behind(1, 2, "two");
        chat.write_behind(2, 3, "three");
        tokio::time::sleep(Duration::from_millis(wait)).await;
        let (rest, ended) = chat.close().await;
        ended.unwrap();
        assert_eq!(posts(&server), ["one", "two", "three"], "slow: {slow}");
        let said: Vec<_> = rest.iter().map(|answer| &answer["status"]).collect();
        assert_eq!(said, ["ok", "ok", "ok"]);
    }
}

#[tokio::test]
async fn a_message_does_not_go_out_without_the_one_before_it() {
    let server = service(|seen, _| seen.body.contains("one").then(|| status(400))).await;
    let mut chat = Chat::open(&server, Fake::new());
    chat.write(1, "one");
    chat.write_behind(1, 2, "two");
    chat.write_behind(2, 3, "three");
    // Not behind anything: somebody has said so.
    chat.write(4, "four");
    chat.write_behind(4, 5, "five");
    // Nor behind one that was not the last.
    chat.write_behind(4, 6, "six");
    let (answers, ended) = chat.close().await;
    ended.unwrap();
    assert_eq!(posts(&server), ["one", "four", "five"]);
    let outcomes: Vec<_> = answers.iter().map(|a| a["outcome"].as_str()).collect();
    let no = Some("not-done");
    assert_eq!(outcomes, [no, no, no, None, None, no]);
}

#[tokio::test]
async fn sigterm_ends_all_but_the_message_on_its_way() {
    let server = service(|seen, _| {
        let is_post = seen.method == "POST";
        is_post.then(|| Reply::Late(Duration::from_millis(400), r#"{"messageId":"7"}"#.into()))
    })
    .await;
    for is_closed in [false, true] {
        let before = posts(&server).len();
        let mut chat = Chat::open(&server, Fake::new());
        chat.write(1, "on its way");
        chat.write_behind(1, 2, "waiting");
        if is_closed {
            chat.stdin = None;
        }
        wait_for("the message", || posts(&server).len() > before).await;
        chat.stop.take().unwrap().send(()).unwrap();
        let (answers, ended) = chat.close().await;
        ended.unwrap();
        let said = |n: usize| (&answers[n]["request"], &answers[n]["outcome"]);
        assert_eq!(answers.len(), 2);
        assert_eq!(said(0), (&json!(1), &Value::Null));
        assert_eq!(said(1), (&json!(2), &json!("not-done")));
        assert_eq!(posts(&server)[before..], ["on its way"]);
    }
}

#[tokio::test]
async fn it_ends_at_once_when_nothing_is_to_be_sent() {
    for has_message in [false, true] {
        let server = server(|_| Reply::Stall).await;
        let mut chat = Chat::open(&server, Fake::new());
        chat.read(1);
        wait_for("the reading", || server.seen().len() == 3).await;
        if has_message {
            chat.write(2, "not begun");
            chat.stop.take().unwrap().send(()).unwrap();
        }
        let since = Instant::now();
        let (rest, ended) = chat.close().await;
        ended.unwrap();
        assert!(since.elapsed() < Duration::from_secs(2));
        assert!(posts(&server).is_empty());
        // The end can come before the line is read. Then it has no answer.
        assert!(rest.len() <= usize::from(has_message));
        assert!(rest.iter().all(|answer| answer["outcome"] == "not-done"));
    }
}

#[tokio::test]
async fn a_message_goes_out_on_connections_that_still_work() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Those from before `cut` stay open and say nothing any more, as after
    // standby. Later ones work.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let cut = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (is_cut, noted) = (cut.clone(), seen.clone());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (cut, seen) = (is_cut.clone(), noted.clone());
            let age = cut.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = vec![0u8; 8192];
                while let Ok(n @ 1..) = socket.read(&mut request).await {
                    let is_dead = cut.load(Ordering::SeqCst) != age;
                    seen.lock()
                        .unwrap()
                        .push((request[..4] == *b"POST", is_dead));
                    if is_dead {
                        continue;
                    }
                    assert!(n < request.len());
                    let body = r#"{"isAllowed":true,"messageId":"7","messages":[]}"#;
                    let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 48\r\n\r\n{body}");
                    socket.write_all(answer.as_bytes()).await.unwrap();
                }
            });
        }
    });
    let (mut reads, mut sends) = (api(&base, Fake::new()), api(&base, Fake::new()));
    reads.keep_connections();
    sends.keep_connections();
    let read = json!({"xuid": FRIEND});
    for round in 0..2 {
        cut.store(round, Ordering::SeqCst);
        let since = Instant::now();
        sends.begin();
        sends.may_write(FRIEND).await.unwrap();
        sends.post_text(FRIEND, "text").await.unwrap();
        messages::conversation(&mut reads, &read).await.unwrap();
        assert!(since.elapsed() < Duration::from_secs(10));
    }
    let posts: Vec<bool> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.0)
        .map(|s| s.1)
        .collect();
    assert_eq!(posts, [false, false], "none on a dead one, and none twice");
    // Nothing answers any more: then it is certain that nothing went out.
    cut.store(9, Ordering::SeqCst);
    sends.timeout = Duration::from_secs(4);
    sends.begin();
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let nowhere = format!("http://{}", dead.local_addr().unwrap());
    sends.endpoints.messages = format!("{nowhere}/messages");
    let failure = sends.may_write(FRIEND).await.unwrap_err();
    assert_eq!(
        (failure.code, sends.outcome(&failure)),
        (TIMEOUT, "not-done")
    );
}

#[tokio::test]
async fn it_serves_one_person_and_stops_at_nonsense() {
    let send = |xuid: &str| json!({"request": 1, "do": "send-message", "xuid": xuid, "text": "x"});
    for line in [
        send("2500000000000003"),
        send(XUID),
        json!({"request": 1, "do": "accept", "xuid": FRIEND}),
        json!({"do": "conversation", "xuid": FRIEND}),
        json!(null),
    ] {
        let server = service(|_, _| None).await;
        let mut chat = Chat::open(&server, Fake::new());
        chat.line(line);
        let (rest, ended) = chat.close().await;
        assert_eq!(ended.unwrap_err().code, "invalid-input");
        assert!(rest.is_empty() && posts(&server).is_empty());
    }
    // A line that was cut off says nothing, and neither does no line at all.
    for start in ["", "{\"xuid\""] {
        let server = service(|_, _| None).await;
        let (mut reads, sends) = (
            api(&server.base, Fake::new()),
            api(&server.base, Fake::new()),
        );
        reads.begin();
        let stdin = std::io::Cursor::new(start.to_string());
        serve(
            reads,
            sends,
            stdin,
            |_| panic!("an answer"),
            std::future::pending(),
        )
        .await
        .unwrap();
        assert!(server.seen().is_empty());
    }
}
