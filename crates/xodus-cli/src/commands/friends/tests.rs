use super::*;
use crate::commands::presence::tests::{Reply, Seen, Server};
use crate::commands::social::tests::{Fake, SECRET, XUID, api, ok, server, status};

fn xuid(n: usize) -> String {
    format!("25354000001{n:05}")
}

fn person(n: usize) -> Value {
    json!({"xuid": xuid(n), "isFavorite": n == 2, "isFollowingCaller": n != 4,
           "socialNetworks": ["LegacyXboxLive"]})
}

fn number(path: &str, name: &str) -> usize {
    let query = path.split_once('?').unwrap().1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
        .parse()
        .unwrap()
}

/// `total` people in pages of `page`, all of them named, with `presence` as
/// the presence answer.
async fn service(total: usize, page: usize, presence: Reply) -> Server {
    server(move |seen: &Seen| {
        if seen.path.starts_with("/social/") {
            let start = number(&seen.path, "startIndex");
            let people: Vec<Value> = (start..total.min(start + page)).map(person).collect();
            ok(json!({"people": people, "totalCount": total}))
        } else if seen.path == "/presence/users/batch" {
            presence.clone()
        } else {
            let body: Value = serde_json::from_str(&seen.body).unwrap();
            let users: Vec<Value> = body["userIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| {
                    let id = id.as_str().unwrap();
                    json!({"id": id, "settings": [
                        {"id": "Gamertag", "value": format!("Tester {}", &id[11..])},
                        {"id": "GameDisplayPicRaw", "value": "https://pic.example/a?b=c"},
                    ]})
                })
                .collect();
            ok(json!({"profileUsers": users}))
        }
    })
    .await
}

async fn code(server: &Server) -> &'static str {
    read(&mut api(&server.base, Fake::new()))
        .await
        .unwrap_err()
        .code
}

#[tokio::test]
async fn the_list_joins_people_presence_and_profiles() {
    let presence = ok(json!([
        {"xuid": xuid(0), "state": "Offline",
         "lastSeen": {"deviceType": "D", "titleName": "Old Game"}},
        {"xuid": xuid(1), "state": "Online", "devices": [
            {"type": "Scarlett", "titles": [
                {"id": "111", "name": "Home", "placement": "Background", "state": "Active"},
                {"id": "222", "name": "Fixture Game", "placement": "Full", "state": "Active",
                 "activity": {"richPresence": "In the menus"}},
                {"id": "333", "name": "Idle Game", "placement": "Full", "state": "Inactive"},
                {"id": "444", "name": "Unsaid Game", "placement": "Full"}]}]},
        // 2 is a favourite whose title is not shared, 3 is missing.
        {"xuid": xuid(2), "state": "Away"},
        {"xuid": xuid(4), "state": "Cloaked"},
    ]));
    let server = service(5, 100, presence).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    let picture = "https://pic.example/a?b=c";
    assert_eq!(
        list,
        json!({"schema": 1, "command": "friends", "status": "ok",
            "total": 5, "online": 2, "truncated": false, "refresh_after": 30, "friends": [
            {"gamertag": "Tester 00002", "picture": picture, "favorite": true,
             "follows_you": true, "state": "Away"},
            {"gamertag": "Tester 00001", "picture": picture, "favorite": false,
             "follows_you": true, "state": "Online", "playing": [
                {"title_id": "222", "name": "Fixture Game", "device": "Scarlett",
                 "rich_presence": "In the menus"}]},
            {"gamertag": "Tester 00000", "picture": picture, "favorite": false,
             "follows_you": true, "state": "Offline"},
            {"gamertag": "Tester 00003", "picture": picture, "favorite": false,
             "follows_you": true},
            {"gamertag": "Tester 00004", "picture": picture, "favorite": false,
             "follows_you": false},
        ]})
    );
    let text = list.to_string();
    assert!(!text.contains("25354"), "an XUID was written: {text}");
    assert!(!text.contains(SECRET));
    assert!(!text.contains(XUID));

    let seen = server.seen();
    let calls: Vec<(&str, &str)> = seen
        .iter()
        .map(|s| {
            (
                s.method.as_str(),
                s.headers["x-xbl-contract-version"].as_str(),
            )
        })
        .collect();
    assert_eq!(calls, [("GET", "1"), ("POST", "3"), ("POST", "2")]);
    assert!(
        seen[0]
            .path
            .starts_with("/social/users/me/people?view=All&")
    );
    let asked: Value = serde_json::from_str(&seen[1].body).unwrap();
    assert_eq!(asked["level"], "all");
    assert_eq!(asked["users"].as_array().unwrap().len(), 5);
    assert_eq!(seen[2].path, "/profile/users/batch/profile/settings");
}

#[tokio::test]
async fn short_pages_are_followed_to_the_end() {
    let server = service(250, 100, ok(json!([]))).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["total"], 250);
    assert_eq!(list["truncated"], false);
    let seen = server.seen();
    let starts: Vec<usize> = seen
        .iter()
        .filter(|s| s.path.starts_with("/social/"))
        .map(|s| number(&s.path, "startIndex"))
        .collect();
    assert_eq!(starts, [0, 100, 200]);
    let profiles = seen
        .iter()
        .filter(|s| s.path.starts_with("/profile/"))
        .count();
    assert_eq!(profiles, 3);
}

#[tokio::test]
async fn many_short_pages_ask_for_a_longer_wait_too() {
    let server = service(100, 10, ok(json!([]))).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["total"], 100);
    // One profile request, but ten for the list itself.
    assert_eq!(list["refresh_after"], 100);
}

#[test]
fn reading_at_the_advised_pace_stays_within_the_limit() {
    for requests in 1..=MAX_PAGES {
        let reads = LIMIT_PERIOD.div_ceil(refresh_after(requests));
        assert!(
            reads * requests as u64 <= LIMIT_REQUESTS,
            "{requests} requests"
        );
    }
}

#[tokio::test]
async fn a_huge_list_is_cut_and_says_so() {
    let server = service(1500, 1000, ok(json!([]))).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["total"], 1000);
    assert_eq!(list["truncated"], true);
    // Within the documented burst limit of every service.
    assert!(server.seen().len() <= 12);
    // Ten profile requests, of the 30 allowed in 300 seconds.
    assert_eq!(list["refresh_after"], 100);
}

#[tokio::test]
async fn a_service_that_ignores_paging_does_not_loop() {
    let server = server(|seen| {
        if seen.path.starts_with("/social/") {
            ok(json!({"people": [person(0), person(1)], "totalCount": 900}))
        } else if seen.path.starts_with("/presence/") {
            ok(json!([]))
        } else {
            ok(json!({"profileUsers": []}))
        }
    })
    .await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["total"], 2);
    assert_eq!(list["truncated"], true);
    assert_eq!(server.seen().len(), 4);
}

#[tokio::test]
async fn nobody_on_the_list_is_an_empty_list_and_one_request() {
    let server = service(0, 100, status(500)).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["friends"], json!([]));
    assert_eq!(list["status"], "ok");
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn an_empty_presence_answer_leaves_every_state_out() {
    let server = service(2, 100, status(200)).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["online"], 0);
    for friend in list["friends"].as_array().unwrap() {
        assert!(friend.get("state").is_none(), "{friend}");
        assert!(friend["gamertag"].is_string());
    }
}

#[tokio::test]
async fn a_bare_presence_record_is_read_too() {
    let server = service(1, 100, ok(json!({"xuid": xuid(0), "state": "online"}))).await;
    let list = read(&mut api(&server.base, Fake::new())).await.unwrap();
    assert_eq!(list["friends"][0]["state"], "Online");
}

#[tokio::test]
async fn a_refusal_or_a_strange_answer_from_any_service_is_a_failure() {
    let throttled = Reply::Status(429, vec![("Retry-After", "12".into())], String::new());
    let server = service(1, 100, throttled).await;
    let failure = read(&mut api(&server.base, Fake::new())).await.unwrap_err();
    assert_eq!((failure.code, failure.retry_after), ("throttled", Some(12)));
    // Not asked again, and the next service not asked at all.
    assert_eq!(server.seen().len(), 2);

    let strange = service(1, 100, ok(json!({"message": "hello"}))).await;
    assert_eq!(code(&strange).await, "bad-response");
    let strange = crate::commands::social::tests::server(|_| ok(json!({"people": 3}))).await;
    assert_eq!(code(&strange).await, "bad-response");
}
