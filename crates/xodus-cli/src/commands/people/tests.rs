use super::*;
use crate::commands::presence::tests::{Reply, Server};
use crate::commands::social::tests::{XUID, ok, server, status};
use crate::commands::social_v2::tests::{FRIEND, fitting, is_look_up, run, stdin};

/// A friend with everything, in the shape the service was seen to use.
fn full() -> Value {
    json!({"xuid": FRIEND, "isFavorite": true, "isFriend": true,
        "isFriendRequestReceived": false, "isFriendRequestSent": false,
        "displayName": "x", "realName": "Ann Example",
        "displayPicRaw": "https://pic.example/a?b=c", "gamertag": "QuietMaple204",
        "modernGamertag": "QuietMaple", "modernGamertagSuffix": "204",
        "uniqueModernGamertag": "QuietMaple#204", "gamerScore": "12345",
        "presenceState": "Online", "presenceText": "Example Quest: In the lobby",
        "presenceDetails": [
            {"State": "Active", "TitleId": "111", "IsPrimary": false, "IsGame": false},
            {"State": "Active", "TitleId": "123456789", "IsPrimary": true, "IsGame": true},
        ],
        "detail": {"accountTier": "Gold", "blocked": false, "bio": "Evenings only",
            "location": "Lakeside", "friendCount": 31, "followerCount": 10,
            "followingCount": 12},
        "multiplayerSummary": {"inParty": 1, "partyDetails": [
            {"accepted": 2, "joinRestriction": "followed", "status": "active",
             "sessionRef": {"scid": "s", "templateName": "t", "name": "p-1"}}]}})
}

fn full_answer() -> Value {
    json!({"xuid": FRIEND, "gamertag": "QuietMaple#204", "plain_gamertag": "QuietMaple204",
        "real_name": "Ann Example", "picture": "https://pic.example/a?b=c",
        "state": "Online", "presence": "Example Quest: In the lobby",
        "title": {"id": "123456789", "is_game": true},
        "favorite": true, "friend": true, "request_received": false, "request_sent": false,
        "blocked": false, "in_party": true,
        "party": {"id": "p-1", "join": "followed", "count": 2},
        "tier": "Gold", "gamerscore": 12345})
}

async fn answering(body: Value) -> Server {
    server(move |_| ok(body.clone())).await
}

#[tokio::test]
async fn the_friends_list_is_one_call_and_gives_everything() {
    let server = answering(json!({"people": [
        {"xuid": "2500000000000009", "gamertag": "Zed", "presenceState": "Offline",
         "isFavorite": true, "presenceDetails": [{"TitleId": "5", "IsGame": true}]},
        full(),
    ], "friendRequestSummary": {"friendRequestsReceivedCount": 3}}))
    .await;
    let answer = run(&server, Action::Friends, Value::Null).await.unwrap();
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social friends", "status": "ok", "total": 2,
            "online": 1, "requests_received": 3, "partial": false, "refresh_after": 60,
            "friends": [full_answer(),
                {"xuid": "2500000000000009", "gamertag": "Zed", "plain_gamertag": "Zed",
                 "state": "Offline", "favorite": true}]})
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].path,
        "/people/users/me/people/friends/decoration/detail,preferredColor,presenceDetail,multiplayerSummary"
    );
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "7");
}

#[tokio::test]
async fn odd_and_missing_fields_are_left_out() {
    let server = answering(json!({"people": [
        {"xuid": FRIEND, "gamertag": "", "realName": null, "displayPicRaw": "file:///x",
         "gamerScore": "many", "presenceState": "Cloaked", "presenceDetails": null,
         "detail": null, "multiplayerSummary": {"inParty": 0, "partyDetails": []},
         "isFriend": "yes", "preferredColor": 4},
        {"xuid": 2533274800000001u64, "modernGamertag": "Pine", "modernGamertagSuffix": "",
         "presenceState": "away", "presenceDetails": [
            {"TitleId": 77, "State": "Inactive", "IsGame": true},
            {"TitleId": null, "IsGame": true}, {"TitleId": 78}, "odd"]},
        {"gamertag": "No ID"}, {"xuid": "12/3"}, null, 7,
    ]}))
    .await;
    let answer = run(&server, Action::Friends, Value::Null).await.unwrap();
    assert_eq!(
        answer["friends"],
        json!([
            {"xuid": "2533274800000001", "gamertag": "Pine", "state": "Away",
             "title": {"id": "78"}},
            {"xuid": FRIEND, "in_party": false},
        ])
    );
    assert!(answer.get("requests_received").is_none());
}

#[test]
fn online_people_come_first_then_favourites_then_names() {
    let person = |name: &str, state: &str, favorite: bool| json!({"gamertag": name, "state": state, "favorite": favorite});
    let sorted = [
        person("Wren", "Away", true),
        person("ash", "Online", false),
        person("Birch", "Online", false),
        person("Yew", "Offline", true),
        person("Alder", "Offline", false),
        json!({"favorite": false}),
    ];
    let mut friends = sorted.to_vec();
    friends.reverse();
    sort(&mut friends);
    assert_eq!(friends, sorted);
}

#[tokio::test]
async fn a_list_with_defaults_in_it_is_partial() {
    let body = json!({"people": []}).to_string();
    let headers = vec![("x-xbl-servicedefault", "presence".to_string())];
    let reply = Reply::Status(200, headers, body);
    let server = server(move |_| reply.clone()).await;
    let answer = run(&server, Action::Friends, Value::Null).await.unwrap();
    assert_eq!(answer["partial"], true);
    assert_eq!(answer["friends"], json!([]));
}

#[tokio::test]
async fn a_full_friends_list_is_given_whole() {
    let people: Vec<Value> = (0..1000)
        .map(|n| json!({"xuid": format!("250000000000{n:04}"), "gamertag": format!("P{n:04}")}))
        .collect();
    let server = answering(json!({"people": people})).await;
    let answer = run(&server, Action::Friends, Value::Null).await.unwrap();
    assert_eq!(answer["total"], 1000);
    assert_eq!(answer["friends"].as_array().unwrap().len(), 1000);
    assert_eq!(answer["friends"][999]["gamertag"], "P0999");
}

#[tokio::test]
async fn a_search_keeps_the_order_and_leaves_out_the_player() {
    let mut found = full();
    // What a search does not ask for.
    for name in ["presenceState", "presenceText", "presenceDetails"] {
        found[name] = Value::Null;
    }
    found.as_object_mut().unwrap().remove("multiplayerSummary");
    let server = answering(json!({"people": [
        {"xuid": "2500000000000009", "gamertag": "Zed", "isFriend": false},
        {"xuid": XUID, "gamertag": "Me"},
        {"gamertag": "No ID"},
        found,
        {"xuid": "2500000000000003", "gamertag": "Alder"},
    ], "recommendationSummary": null}))
    .await;
    let input = json!({"query": "Quiet Maple"});
    let answer = run(&server, Action::Search, input).await.unwrap();
    let mut expected = full_answer();
    for name in ["state", "presence", "title", "in_party", "party"] {
        expected.as_object_mut().unwrap().remove(name);
    }
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social search", "status": "ok", "partial": false,
            "people": [
                {"xuid": "2500000000000009", "gamertag": "Zed", "plain_gamertag": "Zed",
                 "friend": false},
                expected,
                {"xuid": "2500000000000003", "gamertag": "Alder", "plain_gamertag": "Alder"}]})
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert_eq!(
        seen[0].path,
        "/people/users/me/people/search/decoration/detail,preferredColor?q=Quiet%20Maple&maxItems=20"
    );
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "7");
}

#[tokio::test]
async fn any_text_is_only_the_value_of_the_query() {
    let longest = "ü".repeat(64);
    for (query, sent) in [
        ("a&maxItems=99", "a&maxItems=99"),
        ("QuietMaple#204", "QuietMaple#204"),
        ("../a/b?c=d;e", "../a/b?c=d;e"),
        ("100%25+1", "100%25+1"),
        ("{xuid}", "{xuid}"),
        ("Jörg Müßig 木", "Jörg Müßig 木"),
        ("\"\\ '<>", "\"\\ '<>"),
        ("\t  Quiet Maple \n", "Quiet Maple"),
        (&longest, &longest),
    ] {
        let server = answering(json!({"people": []})).await;
        let input = json!({"query": query});
        let answer = run(&server, Action::Search, input).await.unwrap();
        assert_eq!(answer["people"], json!([]));
        let seen = server.seen();
        assert_eq!(seen.len(), 1);
        let url = reqwest::Url::parse(&format!("http://service{}", seen[0].path)).unwrap();
        assert_eq!(
            url.path(),
            "/people/users/me/people/search/decoration/detail,preferredColor"
        );
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs,
            [
                ("q".to_string(), sent.to_string()),
                ("maxItems".into(), "20".into())
            ]
        );
    }
}

#[tokio::test]
async fn a_search_gives_twenty_people_at_most_and_can_be_partial() {
    let mut people = vec![json!({"xuid": XUID})];
    people.extend((0..30).map(|n| json!({"xuid": format!("25000000000000{n:02}")})));
    let headers = vec![("x-xbl-servicedefault", "people".to_string())];
    let reply = Reply::Status(200, headers, json!({"people": people}).to_string());
    let server = server(move |_| reply.clone()).await;
    let answer = run(&server, Action::Search, stdin()).await.unwrap();
    assert_eq!(answer["partial"], true);
    let people = answer["people"].as_array().unwrap();
    assert_eq!(people.len(), 20);
    assert_eq!(people[19]["xuid"], "2500000000000019");
}

#[tokio::test]
async fn requests_have_the_same_people() {
    let server = answering(json!({"people": [
        {"xuid": FRIEND, "uniqueModernGamertag": "RedKite#77", "isFriend": false,
         "isFriendRequestReceived": true, "presenceDetails": null,
         "multiplayerSummary": null}],
        "friendRequestSummary": null}))
    .await;
    let answer = run(&server, Action::Requests, Value::Null).await.unwrap();
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social requests", "status": "ok", "total": 1,
            "partial": false, "refresh_after": 60, "requests": [
                {"xuid": FRIEND, "gamertag": "RedKite#77", "friend": false,
                 "request_received": true}]})
    );
    assert_eq!(
        server.seen()[0].path,
        "/people/users/me/people/friendrequests(received)/decoration/detail"
    );
}

async fn card_with(games: Reply) -> (Value, Server) {
    let server = server(move |seen| {
        if is_look_up(seen) {
            // Somebody else first: the answer is not taken by position.
            ok(json!({"people": [{"xuid": "2500000000000009"}, full()]}))
        } else {
            games.clone()
        }
    })
    .await;
    let answer = run(&server, Action::Person, stdin()).await.unwrap();
    (answer, server)
}

#[tokio::test]
async fn a_card_has_the_person_and_recent_games() {
    let games = json!({"titles": [
        {"titleId": "123456789", "name": "Example Quest", "displayImage": "https://i.example/b",
         "achievement": {"currentAchievements": 12, "totalAchievements": 40,
            "currentGamerscore": 250, "totalGamerscore": 1000, "progressPercentage": 25.0},
         "titleHistory": {"lastTimePlayed": "2026-12-23T20:11:00Z"}},
        {"titleId": 5, "achievement": null}, {"name": "No ID"}]});
    let (answer, server) = card_with(ok(games)).await;
    let mut person = full_answer();
    for (name, value) in [
        ("bio", json!("Evenings only")),
        ("location", json!("Lakeside")),
        ("friends", json!(31)),
        ("followers", json!(10)),
        ("following", json!(12)),
    ] {
        person[name] = value;
    }
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social person", "status": "ok", "partial": false,
            "person": person, "recent_games": [
                {"id": "123456789", "name": "Example Quest", "picture": "https://i.example/b",
                 "last_played": "2026-12-23T20:11:00Z", "achievements": {"unlocked": 12,
                    "total": 40, "gamerscore": 250, "possible_gamerscore": 1000,
                    "percent": 25}},
                {"id": "5"}]})
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].path.contains(&format!("/people/xuids({FRIEND})/")));
    assert!(seen[1].path.starts_with(&format!(
        "/titles/users/xuid({FRIEND})/titles/titleHistory/"
    )));
    assert_eq!(seen[1].headers["x-xbl-contract-version"], "3");
}

#[tokio::test]
async fn a_card_survives_hidden_games() {
    let (answer, _) = card_with(status(403)).await;
    assert_eq!(answer["person"]["xuid"], FRIEND);
    assert_eq!(answer["recent_games_error"], json!({"code": "forbidden"}));
    assert!(answer.get("recent_games").is_none());
    let throttled = Reply::Status(429, vec![("Retry-After", "8".into())], String::new());
    let (answer, _) = card_with(throttled).await;
    assert_eq!(
        answer["recent_games_error"],
        json!({"code": "throttled", "retry_after": 8})
    );
}

#[tokio::test]
async fn a_card_of_nobody_is_not_found() {
    for reply in [ok(json!({"people": []})), status(404)] {
        let server = server(move |_| reply.clone()).await;
        let failure = run(&server, Action::Person, stdin()).await.unwrap_err();
        assert_eq!(failure.code, NOT_FOUND);
    }
}

async fn party_answer(list: Value, party: Reply) -> (Value, Server) {
    let server = server(move |seen| {
        if seen.path.starts_with("/party/parties/") {
            party.clone()
        } else {
            ok(list.clone())
        }
    })
    .await;
    let answer = run(&server, Action::Parties, Value::Null).await.unwrap();
    (answer, server)
}

#[tokio::test]
async fn a_party_gives_its_members_with_exact_ids() {
    // Above 2^53, where a double would change the last digits.
    let other = 10_133_099_200_000_005_u64;
    let own: u64 = XUID.parse().unwrap();
    let id = "6f0d3c1e-0000-4000-8000-000000000001";
    let (answer, server) = party_answer(
        json!([{"id": id, "owner": other, "joinability": "followedByMembers", "clubId": 1,
            "createdAt": "2026-12-24T14:00:00Z", "memberCount": 2}]),
        ok(json!({"id": id, "owner": other, "members": [
            {"userId": other, "role": "owner"}, {"userId": own, "role": "member"},
            {"role": "ghost"}]})),
    )
    .await;
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social parties", "status": "ok",
            "state": "in-party", "refresh_after": 60, "parties": [
                {"id": id, "mine": false, "owner": other.to_string(),
                 "joinability": "followedByMembers", "count": 2, "members": [
                    {"mine": false, "xuid": other.to_string(), "role": "owner"},
                    {"mine": true, "role": "member"}]}]})
    );
    let seen = server.seen();
    let paths: Vec<&str> = seen.iter().map(|s| s.path.as_str()).collect();
    let own = format!("/party/users/xuid({XUID})/parties");
    assert_eq!(paths, [own, format!("/party/parties/{id}")]);
    for call in &seen {
        // The live service answers 400 to a contract version.
        assert!(!call.headers.contains_key("x-xbl-contract-version"));
        assert_eq!(call.headers["x-webrtcrelay-alias"], "PartyWebRTC");
    }
}

#[tokio::test]
async fn an_odd_party_answer_is_unknown_and_not_an_error() {
    let own: u64 = XUID.parse().unwrap();
    for (list, state) in [
        (json!([]), "none"),
        (json!({"parties": []}), "unknown"),
        (json!([7, {"id": 3}, {"id": "a/../b"}]), "unknown"),
        (Value::Null, "unknown"),
    ] {
        let (answer, server) = party_answer(list.clone(), status(500)).await;
        assert_eq!(answer["state"], state, "{list}");
        assert_eq!(answer["parties"], json!([]));
        assert_eq!(server.seen().len(), 1);
    }
    let list = json!([{"id": "p-1", "owner": own, "joinability": "new"}]);
    let (answer, _) = party_answer(list.clone(), status(403)).await;
    assert_eq!(
        answer["parties"],
        json!([{"id": "p-1", "mine": true, "joinability": "unknown",
            "members_error": {"code": "forbidden"}}])
    );
    let (answer, _) = party_answer(list, ok(json!({"members": "odd"}))).await;
    assert_eq!(answer["state"], "in-party");
    assert!(answer["parties"][0].get("members").is_none());
}

#[tokio::test]
async fn waiting_invites_say_who_and_leave_out_expired_ones() {
    let invite = |id: &str, at: &str, expires: &str| {
        json!({"Actions": [{"ActionTime": at, "ActionId": "a",
            "Actor": {"Id": FRIEND, "ModernGamertag": "QuietMaple",
                "ModernGamertagSuffix": "204", "ClassicGamertag": "QuietMaple204"},
            "LaunchInfo": {"mpsdHandleId": id, "expirationTime": expires}}],
            "OtherActionCount": 0, "MarkedRead": false, "Seen": true})
    };
    let server = answering(json!({"items": [
        invite("old", "2020-01-01T00:00:00Z", "2020-01-01T01:00:00Z"),
        invite("old-too", "2020-01-01T00:00:00Z", "1/1/2020 1:00:00 AM"),
        invite("first", "2098-12-24T20:30:00.1234567Z", "2099-12-24T21:30:00Z"),
        invite("second", "2098-12-24T20:31:00Z", "12/24/2099 9:30:00 PM"),
        {"Actions": [{"Actor": {"Id": "2500000000000009"}}, {"Actor": null}]},
        {"Actions": null}, 5]}))
    .await;
    let answer = run(&server, Action::PartyInvites, Value::Null)
        .await
        .unwrap();
    let entry = |id: &str, at: &str| {
        json!({"id": id, "xuid": FRIEND, "gamertag": "QuietMaple#204", "at": at,
            "expires": "2099-12-24T21:30:00Z", "seen": true})
    };
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social party-invites", "status": "ok", "total": 3,
            "refresh_after": 60, "invites": [
                entry("second", "2098-12-24T20:31:00Z"),
                entry("first", "2098-12-24T20:30:00Z"),
                {"xuid": "2500000000000009"}]})
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].path,
        format!(
            "/notifications/users/{XUID}/inbox?subscriptionCategory=Microsoft.Xbox.Multiplayer&subscriptionType=PartyInvites&maxItems=100"
        )
    );
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "1");
}

#[tokio::test]
async fn each_write_is_the_right_request() {
    let friendship = format!("/social/users/me/people/friends/v2/xuid({FRIEND})");
    let end = format!("{friendship}?deleteRelationships=friends");
    let favorite =
        |method| format!("/social/users/xuid({XUID})/people/favorites/xuids?method={method}");
    let never = "/privacy/users/me/people/never".to_string();
    let one = json!({"xuid": FRIEND}).to_string();
    let list = json!({"xuids": [FRIEND]}).to_string();
    for (action, method, path, contract, body) in [
        (
            Action::Accept,
            "PUT",
            friendship.clone(),
            "3",
            String::new(),
        ),
        (Action::AddFriend, "PUT", friendship, "3", String::new()),
        (Action::Decline, "DELETE", end.clone(), "3", String::new()),
        (Action::RemoveFriend, "DELETE", end, "3", String::new()),
        (Action::Favorite, "POST", favorite("add"), "3", list.clone()),
        (Action::Unfavorite, "POST", favorite("remove"), "3", list),
        (Action::Block, "PUT", never.clone(), "2", one.clone()),
        (Action::Unblock, "DELETE", never, "4", one),
    ] {
        let server = server(move |seen| {
            if is_look_up(seen) {
                ok(fitting(action))
            } else {
                status(204)
            }
        })
        .await;
        run(&server, action, stdin()).await.unwrap();
        let seen = server.seen();
        let sent = seen.last().unwrap();
        assert_eq!((sent.method.as_str(), &sent.path), (method, &path));
        assert_eq!(sent.headers["x-xbl-contract-version"], contract);
        assert_eq!(sent.body, body);
        assert_eq!(sent.headers["content-length"], body.len().to_string());
        // Never offer the Player's real name.
        assert!(!sent.headers.contains_key("x-xbl-knows"));
    }
}

#[tokio::test]
async fn a_changed_state_stops_accept_decline_and_remove() {
    let someone = |friend: bool, asked: bool| {
        json!({"people": [{"xuid": FRIEND, "isFriend": friend,
            "isFriendRequestReceived": asked}]})
    };
    let mut cases = vec![];
    for action in [Action::Accept, Action::Decline] {
        // Taken back, or a friend by now.
        for (friend, asked) in [(false, false), (true, false), (true, true)] {
            cases.push((action, friend, asked));
        }
    }
    cases.push((Action::RemoveFriend, false, false));
    cases.push((Action::RemoveFriend, false, true));
    for (action, friend, asked) in cases {
        let server = answering(someone(friend, asked)).await;
        let answer = run(&server, action, stdin()).await.unwrap();
        assert_eq!(answer["status"], "changed", "{action:?} {friend} {asked}");
        assert_eq!(
            answer["person"],
            json!({"xuid": FRIEND, "friend": friend, "request_received": asked})
        );
        assert!(server.seen().iter().all(is_look_up));
    }
    // Not even known any more.
    let server = answering(json!({"people": []})).await;
    let answer = run(&server, Action::Decline, stdin()).await.unwrap();
    assert_eq!(answer["status"], "changed");
    assert!(answer.get("person").is_none());
    assert_eq!(server.seen().len(), 1);
}

/// `fitting` for a new friend, with one field changed.
fn stranger(change: impl Fn(&mut Value)) -> Value {
    let mut answer = fitting(Action::AddFriend);
    change(&mut answer["people"][0]);
    answer
}

#[tokio::test]
async fn nobody_is_asked_who_is_a_friend_has_a_request_or_is_blocked() {
    for (body, name) in [
        (stranger(|p| p["isFriend"] = true.into()), "friend"),
        (
            stranger(|p| p["isFriendRequestReceived"] = true.into()),
            "request_received",
        ),
        (
            stranger(|p| p["isFriendRequestSent"] = true.into()),
            "request_sent",
        ),
        (
            stranger(|p| p["detail"]["blocked"] = true.into()),
            "blocked",
        ),
    ] {
        let server = answering(body).await;
        let answer = run(&server, Action::AddFriend, stdin()).await.unwrap();
        let mut person = json!({"xuid": FRIEND, "friend": false, "request_received": false,
            "request_sent": false, "blocked": false});
        person[name] = true.into();
        assert_eq!(
            answer,
            json!({"schema": 1, "command": "social add-friend", "status": "changed",
                "person": person})
        );
        assert_eq!(server.seen().len(), 1);
        assert!(server.seen().iter().all(is_look_up));
    }
    let server = answering(json!({"people": []})).await;
    let answer = run(&server, Action::AddFriend, stdin()).await.unwrap();
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social add-friend", "status": "changed"})
    );
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn nobody_is_asked_while_one_of_the_four_is_not_known() {
    for body in [
        stranger(|p| p["isFriend"] = Value::Null),
        stranger(|p| p["isFriendRequestReceived"] = Value::Null),
        stranger(|p| p["isFriendRequestSent"] = Value::Null),
        stranger(|p| p["detail"] = Value::Null),
    ] {
        let server = answering(body).await;
        let failure = run(&server, Action::AddFriend, stdin()).await.unwrap_err();
        assert_eq!(
            (failure.code, failure.outcome),
            ("bad-response", Some("not-done"))
        );
        assert!(!failure.detail.contains(FRIEND));
        assert_eq!(server.seen().len(), 1);
    }
}

#[tokio::test]
async fn the_player_is_never_asked() {
    // Whatever the service says about them, and also when it says nothing.
    let mut own = fitting(Action::AddFriend);
    own["people"][0]["xuid"] = XUID.into();
    for body in [own, json!({"people": []})] {
        let server = answering(body).await;
        let input = json!({"xuid": XUID});
        let failure = run(&server, Action::AddFriend, input).await.unwrap_err();
        assert_eq!(
            (failure.code, failure.outcome),
            ("invalid-input", Some("not-done"))
        );
        assert!(!failure.detail.contains(XUID));
        assert!(server.seen().iter().all(is_look_up));
    }
}

#[tokio::test]
async fn a_state_that_is_not_certain_stops_them_too() {
    let lacking = json!({"people": [{"xuid": FRIEND, "isFriendRequestReceived": true}]});
    let headers = vec![("x-xbl-servicedefault", "people".to_string())];
    let fits = fitting(Action::Decline).to_string();
    let nobody = Reply::Status(200, headers.clone(), json!({"people": []}).to_string());
    let defaults = Reply::Status(200, headers, fits);
    for (reply, code) in [
        (ok(lacking), "bad-response"),
        (defaults, "unavailable"),
        (nobody, "unavailable"),
        (status(500), "unavailable"),
    ] {
        let server = server(move |_| reply.clone()).await;
        let failure = run(&server, Action::Decline, stdin()).await.unwrap_err();
        assert_eq!((failure.code, failure.outcome), (code, Some("not-done")));
        assert!(server.seen().iter().all(is_look_up));
    }
}

#[tokio::test]
async fn known_refusals_have_names_and_others_stay_general() {
    async fn refused(action: Action, http: u16, body: String) -> &'static str {
        let server = server(move |seen| {
            if is_look_up(seen) {
                ok(fitting(action))
            } else {
                Reply::Status(http, vec![], body.clone())
            }
        })
        .await;
        let failure = run(&server, action, stdin()).await.unwrap_err();
        assert_eq!(failure.outcome, Some("not-done"));
        failure.code
    }
    for (number, name) in [
        (1012, "friends-full"),
        (1028, "people-full"),
        (1032, "needs-parent"),
        (1040, "other-list-full"),
        (1049, "not-accepting"),
    ] {
        let body = json!({"code": number, "description": "x", "source": "y"}).to_string();
        assert_eq!(refused(Action::Accept, 400, body.clone()).await, name);
        assert_eq!(refused(Action::AddFriend, 400, body.clone()).await, name);
        assert_eq!(refused(Action::Favorite, 403, body.clone()).await, name);
        // Another service's numbers mean something else.
        assert_eq!(refused(Action::Block, 403, body.clone()).await, "forbidden");
        assert_eq!(refused(Action::Accept, 409, body).await, "refused");
        let text = json!({"code": number.to_string()}).to_string();
        assert_eq!(refused(Action::Accept, 403, text).await, name);
    }
    for body in [r#"{"code":1011}"#, r#"{"code":null}"#, "[]", "busy", ""] {
        assert_eq!(refused(Action::Accept, 403, body.into()).await, "forbidden");
    }
}
