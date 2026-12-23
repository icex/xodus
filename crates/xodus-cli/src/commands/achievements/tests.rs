use super::*;
use crate::commands::presence::tests::{Reply, Seen, Server};
use crate::commands::social::tests::{Fake, SECRET, XUID, api, ok, server, status};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TITLE: u32 = 3051199919;
const NEVER: &str = "0001-01-01T00:00:00.0000000Z";

fn raw(id: &str, state: &str, unlocked: &str, secret: bool) -> Value {
    json!({
        "id": id,
        "serviceConfigId": "00000000-0000-0000-0000-000000000000",
        "name": format!("Name {id}"),
        "progressState": state,
        "progression": {"requirements": [
            {"id": "00000000-0000-0000-0000-000000000000", "current": "2", "target": "5"}],
            "timeUnlocked": unlocked},
        "mediaAssets": [{"name": "Icon", "type": "Icon", "url": format!("https://pic.example/{id}")}],
        "isSecret": secret,
        "description": format!("Done {id}"),
        "lockedDescription": format!("Do {id}"),
        "rewards": [
            {"value": "10", "type": "Gamerscore", "valueType": "Int"},
            {"value": "99", "type": "InApp", "valueType": "String"}],
    })
}

fn achieved(id: &str) -> Value {
    raw(id, "Achieved", "2026-01-02T03:04:05.1234567Z", false)
}

fn locked(id: &str) -> Value {
    raw(id, "InProgress", NEVER, false)
}

fn page(achievements: Vec<Value>, token: Option<&str>) -> Value {
    json!({"achievements": achievements,
           "pagingInfo": {"continuationToken": token, "totalRecords": 3}})
}

#[tokio::test]
async fn the_list_has_progress_and_does_not_spoil_secrets() {
    let server = server(|_| {
        ok(page(
            vec![
                achieved("1"),
                locked("2"),
                raw("3", "NotStarted", NEVER, true),
                raw("4", "Achieved", "2026-01-02T03:04:05Z", true),
            ],
            None,
        ))
    })
    .await;
    let list = read(&mut api(&server.base, Fake::new()), TITLE)
        .await
        .unwrap();
    assert_eq!(
        list,
        json!({"schema": 1, "command": "achievements", "status": "ok", "title_id": TITLE,
            "total": 4, "unlocked": 2, "gamerscore": {"earned": 20, "possible": 40},
            "truncated": false, "achievements": [
            {"id": "1", "name": "Name 1", "description": "Done 1",
             "icon": "https://pic.example/1", "gamerscore": 10, "secret": false,
             "unlocked": true, "unlocked_at": "2026-01-02T03:04:05Z"},
            {"id": "2", "name": "Name 2", "description": "Do 2",
             "icon": "https://pic.example/2", "gamerscore": 10, "secret": false,
             "unlocked": false, "progress": {"percent": 40, "current": "2", "target": "5"}},
            {"id": "3", "gamerscore": 10, "secret": true, "unlocked": false},
            {"id": "4", "name": "Name 4", "description": "Done 4",
             "icon": "https://pic.example/4", "gamerscore": 10, "secret": true,
             "unlocked": true, "unlocked_at": "2026-01-02T03:04:05Z"},
        ]})
    );
    let seen = &server.seen()[0];
    assert_eq!(
        seen.path,
        format!("/achievements/users/xuid({XUID})/achievements?titleId={TITLE}&maxItems=200")
    );
    assert_eq!(seen.headers["x-xbl-contract-version"], "2");
    assert!(!list.to_string().contains(XUID));
}

#[test]
fn what_the_service_leaves_out_is_not_made_up() {
    let entry = |raw: Value| Achievement::new(&raw).unwrap().to_json();
    // No secret flag: hidden, in case it is one.
    let mut unknown = locked("1");
    unknown.as_object_mut().unwrap().remove("isSecret");
    let shown = entry(unknown);
    assert_eq!(shown["secret"], true);
    assert!(!shown.to_string().contains("Name 1"));
    // Two requirements have no common percentage; a null one has none at all.
    let mut two = locked("1");
    two["progression"]["requirements"] =
        json!([{"current": "1", "target": "2"}, {"current": "0", "target": "9"}]);
    assert!(entry(two).get("progress").is_none());
    let mut null = locked("1");
    null["progression"]["requirements"] = json!([{"current": null, "target": "100"}]);
    assert!(entry(null).get("progress").is_none());
    // Almost done is not 100.
    let mut nearly = locked("1");
    nearly["progression"]["requirements"] = json!([{"current": "999", "target": "1000"}]);
    assert_eq!(entry(nearly)["progress"]["percent"], 99);
}

#[tokio::test]
async fn pages_are_followed_by_their_token_alone() {
    let first = server(|seen| {
        if seen.path.ends_with("continuationToken=a%2Fb%3D%26c") {
            ok(page(vec![locked("2")], None))
        } else {
            ok(page(vec![achieved("1")], Some("a/b=&c")))
        }
    })
    .await;
    let list = read(&mut api(&first.base, Fake::new()), TITLE)
        .await
        .unwrap();
    assert_eq!(list["total"], 2);
    assert_eq!(first.seen().len(), 2);

    let looping = server(|_| ok(page(vec![locked("1")], Some("same")))).await;
    let failure = read(&mut api(&looping.base, Fake::new()), TITLE)
        .await
        .unwrap_err();
    assert_eq!(failure.code, BAD_RESPONSE);
    assert_eq!(looping.seen().len(), 2);
}

#[tokio::test]
async fn a_title_without_achievements_is_an_empty_list() {
    let none = server(|_| ok(page(vec![], None))).await;
    let list = read(&mut api(&none.base, Fake::new()), TITLE)
        .await
        .unwrap();
    assert_eq!((&list["status"], &list["total"]), (&json!("ok"), &json!(0)));
    let empty = server(|_| status(200)).await;
    let failure = read(&mut api(&empty.base, Fake::new()), TITLE)
        .await
        .unwrap_err();
    assert_eq!(failure.code, BAD_RESPONSE);
}

/// Answers the reads in order, the last one repeating.
async fn script(replies: Vec<Reply>) -> Server {
    let next = AtomicUsize::new(0);
    server(move |_: &Seen| {
        let n = next.fetch_add(1, Ordering::SeqCst);
        replies[n.min(replies.len() - 1)].clone()
    })
    .await
}

/// Run a watch, a second lasting a millisecond, until the server has seen
/// `reads` requests. The answer to read n is acted on before read n + 1.
async fn drive(server: &Server, fake: Fake, reads: usize) -> (u8, Vec<Value>) {
    let watch = Watch {
        api: api(&server.base, fake),
        title_id: TITLE,
        interval: 60,
        timing: Timing {
            second: Duration::from_millis(1),
        },
        last_read: Duration::from_secs(10),
        json: true,
    };
    let stop = async {
        while server.seen().len() < reads {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let mut out = Vec::new();
    let code = tokio::time::timeout(Duration::from_secs(20), watch.run(&mut out, stop))
        .await
        .expect("the watch ended");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains(XUID) && !text.contains(SECRET), "{text}");
    let events = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is JSON"))
        .collect();
    (code, events)
}

fn unlocks(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .filter(|e| e["event"] == "unlocked")
        .map(|e| e["achievement"]["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn a_watch_reports_each_new_unlock_once_and_no_old_one() {
    let server = script(vec![
        ok(page(vec![achieved("1"), locked("2"), locked("3")], None)),
        ok(page(vec![achieved("1"), achieved("2"), locked("3")], None)),
        // An answer that lost entries, and one that takes an unlock back.
        ok(page(vec![], None)),
        ok(page(vec![achieved("1"), locked("2"), locked("3")], None)),
        ok(page(
            vec![achieved("1"), achieved("2"), achieved("3")],
            None,
        )),
    ])
    .await;
    let (code, events) = drive(&server, Fake::new(), 7).await;
    assert_eq!(code, 0);
    assert_eq!(
        events[0],
        json!({"schema":1,"event":"baseline","title_id":TITLE,"total":3,"unlocked":1})
    );
    assert_eq!(unlocks(&events), ["2", "3"]);
    assert_eq!(events[1]["achievement"]["name"], "Name 2");
    assert_eq!(events.last().unwrap(), &json!({"event": "stopped"}));
    assert_eq!(events.len(), 4);
}

#[tokio::test]
async fn an_unlock_missing_from_the_baseline_counts_only_if_it_is_recent() {
    let future = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let server = script(vec![
        ok(page(vec![], None)),
        ok(page(
            vec![achieved("old"), raw("new", "Achieved", &future, false)],
            None,
        )),
    ])
    .await;
    let (_, events) = drive(&server, Fake::new(), 4).await;
    assert_eq!(unlocks(&events), ["new"]);
}

#[tokio::test]
async fn trouble_is_reported_waited_out_and_loses_no_unlock() {
    let throttled = Reply::Status(429, vec![("Retry-After", "400".into())], String::new());
    let eager = Reply::Status(429, vec![("Retry-After", "1".into())], String::new());
    let server = script(vec![
        status(503),
        ok(page(vec![locked("1")], None)),
        throttled,
        eager,
        ok(page(vec![achieved("1")], None)),
    ])
    .await;
    let (code, events) = drive(&server, Fake::new(), 6).await;
    assert_eq!(code, 0);
    let mut events = events;
    let unlocked = events.remove(5);
    assert_eq!(unlocked["achievement"]["id"], "1");
    assert_eq!(
        events,
        [
            json!({"event":"retrying","reason":"unavailable","in":15}),
            json!({"schema":1,"event":"baseline","title_id":TITLE,"total":1,"unlocked":0}),
            json!({"event":"retrying","reason":"throttled","in":400}),
            // One second is what it said, but not what a second refusal gets.
            json!({"event":"retrying","reason":"throttled","in":30}),
            json!({"event":"resumed"}),
            json!({"event":"stopped"}),
        ]
    );
    let seen = server.seen();
    let gap = |n: usize| seen[n].at - seen[n - 1].at;
    assert!(gap(2) >= Duration::from_millis(60), "{:?}", gap(2));
    assert!(gap(3) >= Duration::from_millis(400), "{:?}", gap(3));
    assert!(gap(4) >= Duration::from_millis(30), "{:?}", gap(4));
}

#[tokio::test]
async fn what_asking_again_cannot_fix_ends_the_watch() {
    for (reply, code) in [(status(403), "forbidden"), (status(401), "unauthorized")] {
        let server = script(vec![ok(page(vec![], None)), reply]).await;
        let (exit, events) = drive(&server, Fake::new(), usize::MAX).await;
        assert_eq!(exit, 1);
        assert_eq!(
            events[1..],
            [json!({"schema":1,"event":"error","fatal":true,"code":code})]
        );
    }
}

#[tokio::test]
async fn a_sign_out_ends_the_watch_and_no_more_is_read() {
    let fake = Fake::new();
    let signed_out = fake.signed_out.clone();
    let server = server(move |_| {
        signed_out.store(true, Ordering::SeqCst);
        ok(page(vec![], None))
    })
    .await;
    let (exit, events) = drive(&server, fake, usize::MAX).await;
    assert_eq!(exit, 1);
    assert_eq!(events[1]["code"], "signed-out");
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_stop_does_not_wait_for_a_stalled_answer() {
    let server = script(vec![Reply::Stall]).await;
    let started = std::time::Instant::now();
    let (exit, events) = drive(&server, Fake::new(), 1).await;
    assert_eq!((exit, events), (0, vec![json!({"event": "stopped"})]));
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Run a watch with real seconds and stop it as soon as it has written
/// `until`, so while it waits for its next read.
async fn stopped_after(server: &Server, interval: u64, until: &str) -> Vec<Value> {
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }
    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let written = Shared::default();
    let watch = Watch {
        api: api(&server.base, Fake::new()),
        title_id: TITLE,
        interval,
        timing: Timing::default(),
        last_read: Duration::from_secs(10),
        json: true,
    };
    let stop = async {
        while !written.text().contains(until) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let run = watch.run(&mut written.clone(), stop).await;
    assert_eq!(run, 0);
    written
        .text()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn an_unlock_at_the_end_of_the_game_is_reported_before_the_stop() {
    let server = script(vec![
        ok(page(vec![achieved("1"), locked("2")], None)),
        ok(page(vec![achieved("1"), achieved("2")], None)),
    ])
    .await;
    let events = stopped_after(&server, 3600, "baseline").await;
    assert_eq!(unlocks(&events), ["2"]);
    assert_eq!(events[2..], [json!({"event": "stopped"})]);
    assert_eq!(server.seen().len(), 2);
}

#[tokio::test]
async fn a_stop_during_a_wait_the_service_asked_for_reads_no_more() {
    let throttled = Reply::Status(429, vec![("Retry-After", "400".into())], String::new());
    let replies = vec![
        ok(page(vec![locked("1")], None)),
        throttled,
        ok(page(vec![achieved("1")], None)),
    ];
    let server = script(replies.clone()).await;
    // Here the second read is the last one: it is refused and only noted.
    let events = stopped_after(&server, 3600, "baseline").await;
    assert_eq!(events[1..], [json!({"event": "stopped"})]);
    assert_eq!(server.seen().len(), 2);

    // Here it is an ordinary one, and the stop comes during the wait.
    let server = script(replies).await;
    let events = stopped_after(&server, 0, "retrying").await;
    assert_eq!(events[1]["in"], 400);
    assert_eq!(events[2..], [json!({"event": "stopped"})]);
    assert_eq!(server.seen().len(), 2);
}

#[tokio::test]
async fn a_stop_after_a_sign_out_reads_no_more() {
    let fake = Fake::new();
    let signed_out = fake.signed_out.clone();
    let server = server(|_| ok(page(vec![locked("1")], None))).await;
    let mut watch = Watch {
        api: api(&server.base, fake),
        title_id: TITLE,
        interval: 60,
        timing: Timing::default(),
        last_read: LAST_READ,
        json: true,
    };
    // The token from this read would still work.
    let (found, _) = fetch(&mut watch.api, TITLE).await.unwrap();
    let known = Known::baseline(&found, Utc::now());
    signed_out.store(true, Ordering::SeqCst);
    let mut out = Vec::new();
    assert_eq!(watch.finish(&mut out, Some(known), 0).await, 0);
    assert_eq!(out, b"{\"event\":\"stopped\"}\n");
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_read_cut_off_by_the_stop_is_made_again_within_its_limit() {
    let server = script(vec![
        ok(page(vec![locked("1")], None)),
        Reply::Stall,
        ok(page(vec![achieved("1")], None)),
    ])
    .await;
    let (code, events) = drive(&server, Fake::new(), 2).await;
    assert_eq!(code, 0);
    assert_eq!(unlocks(&events), ["1"]);

    // And a service that stays silent does not hold up the stop.
    let server = script(vec![ok(page(vec![locked("1")], None)), Reply::Stall]).await;
    let watch = Watch {
        api: api(&server.base, Fake::new()),
        title_id: TITLE,
        interval: 60,
        timing: Timing {
            second: Duration::from_millis(1),
        },
        last_read: Duration::from_millis(50),
        json: true,
    };
    let stop = async {
        while server.seen().len() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    assert_eq!(watch.run(&mut out, stop).await, 0);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(out.ends_with(b"{\"event\":\"stopped\"}\n"));
}

#[tokio::test]
async fn a_closed_pipe_does_not_panic_the_watch() {
    struct Closed(Arc<Mutex<usize>>);
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            *self.0.lock().unwrap() += 1;
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    let server = script(vec![status(403)]).await;
    let writes = Arc::new(Mutex::new(0));
    let watch = Watch {
        api: api(&server.base, Fake::new()),
        title_id: TITLE,
        interval: 60,
        timing: Timing::default(),
        last_read: LAST_READ,
        json: true,
    };
    let code = watch
        .run(&mut Closed(writes.clone()), std::future::pending())
        .await;
    assert_eq!(code, 1);
    assert!(*writes.lock().unwrap() > 0);
}
