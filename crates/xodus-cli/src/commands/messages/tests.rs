use super::*;
use crate::commands::presence::tests::{Reply, Seen};
use crate::commands::social::tests::{Fake, XUID, api, ok, server, status};
use crate::commands::social_v2::Action;
use crate::commands::social_v2::tests::{CHAT, FRIEND, run, stdin};

fn text_message(id: &str, sender: &str, text: &str) -> Value {
    json!({"messageId": id, "timestamp": "2026-12-24T10:15:02.1234567Z", "sender": sender,
        "type": "ContentMessage", "isDeleted": false, "contentPayload": {"content": {
            "parts": [{"contentType": "text", "version": 0, "text": text}]}}})
}

fn chat(id: &str, time: &str) -> Value {
    json!({"conversationId": id, "type": "OneToOne", "timestamp": time, "isRead": false,
        "participants": [XUID, FRIEND], "muted": false, "deleteHorizon": "0"})
}

fn size(seen: &Seen) -> usize {
    let query = seen.path.split_once("maxItems=").unwrap().1;
    query.split('&').next().unwrap().parse().unwrap()
}

#[tokio::test]
async fn both_folders_are_listed_newest_first() {
    let server = server(|seen| {
        if seen.path.starts_with("/messages/inbox/Secondary") {
            return ok(json!({"folder": "Secondary", "conversations": [
                {"conversationId": "s-1", "isRead": true, "participants": null}]}));
        }
        let mut last = chat(CHAT, "2026-12-24T10:15:02.1234567Z");
        last["lastMessage"] = text_message("1200000000000000002", FRIEND, "Ready in five?");
        ok(
            json!({"primary": {"folder": "Primary", "totalCount": 9, "unreadCount": 1,
                "conversations": [chat("older", "2026-12-20T10:00:00Z"), last]},
            "folders": [{"folder": "Secondary", "totalCount": 1, "unreadCount": 0}],
            "safetySettings": {}}),
        )
    })
    .await;
    let answer = run(&server, Action::Conversations, Value::Null)
        .await
        .unwrap();
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social conversations", "status": "ok",
            "refresh_after": 60,
            "primary": {"total": 9, "unread": 1, "truncated": true, "conversations": [
                {"id": CHAT, "type": "OneToOne", "people": [FRIEND], "unread": true,
                 "muted": false, "last": {"id": "1200000000000000002",
                    "at": "2026-12-24T10:15:02.1234567Z", "sender": FRIEND, "mine": false,
                    "deleted": false, "parts": [{"kind": "text", "text": "Ready in five?"}]}},
                {"id": "older", "type": "OneToOne", "people": [FRIEND], "unread": true,
                 "muted": false}]},
            "secondary": {"total": 1, "unread": 0, "truncated": false, "conversations": [
                {"id": "s-1", "people": [], "unread": false}]}})
    );
    let seen = server.seen();
    assert_eq!(seen[0].path, "/messages/inbox?maxItems=100");
    assert_eq!(seen[1].path, "/messages/inbox/Secondary?maxItems=100");
    assert!(
        seen.iter()
            .all(|s| s.headers["x-xbl-contract-version"] == "1")
    );
}

#[tokio::test]
async fn an_empty_second_folder_is_not_asked_for() {
    let server = server(|_| {
        ok(json!({"primary": {"totalCount": 0, "conversations": []},
            "folders": [{"folder": "Secondary", "totalCount": 0, "unreadCount": 0}]}))
    })
    .await;
    let answer = run(&server, Action::Conversations, Value::Null)
        .await
        .unwrap();
    assert_eq!(server.seen().len(), 1);
    assert_eq!(
        answer["secondary"],
        json!({"total": 0, "unread": 0, "truncated": false, "conversations": []})
    );
}

#[tokio::test]
async fn a_chat_is_read_in_pages_and_sorted_by_id() {
    let token = "a+b/c=&maxItems=9";
    let server = server(move |seen| {
        let (messages, next) = if seen.path.contains("continuationToken=") {
            (json!([text_message("7", FRIEND, "first")]), "")
        } else {
            let wrong_order = json!([
                text_message("1200000000000000010", XUID, "third"),
                text_message("999999999999999999", FRIEND, "second"),
                text_message("1200000000000000011", FRIEND, "fourth"),
            ]);
            (wrong_order, token)
        };
        ok(
            json!({"conversationId": CHAT, "type": "OneToOne", "folder": "Primary",
            "readHorizon": "1200000000000000010", "messages": messages,
            "continuationToken": next}),
        )
    })
    .await;
    let first = run(&server, Action::Conversation, stdin()).await.unwrap();
    let texts = |answer: &Value| -> Vec<String> {
        let messages = answer["messages"].as_array().unwrap();
        messages
            .iter()
            .map(|m| m["parts"][0]["text"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(texts(&first), ["second", "third", "fourth"]);
    assert_eq!(first["next"], token);
    assert_eq!(first["read_to"], "1200000000000000010");
    assert_eq!(first["id"], CHAT);
    // The Player's own message is marked, and the Player not named.
    assert_eq!(first["messages"][1]["mine"], true);
    assert!(!first.to_string().contains(XUID));

    let input = json!({"xuid": FRIEND, "next": first["next"]});
    let last = run(&server, Action::Conversation, input).await.unwrap();
    assert_eq!(texts(&last), ["first"]);
    assert!(last.get("next").is_none());
    let seen = server.seen();
    assert_eq!(
        seen[0].path,
        format!("/messages/conversations/users/xuid({FRIEND})?maxItems=100")
    );
    assert!(
        seen[1]
            .path
            .ends_with("?maxItems=100&continuationToken=a%2Bb%2Fc%3D%26maxItems%3D9")
    );
}

#[tokio::test]
async fn without_every_id_the_time_decides() {
    let at = |time: &str| json!({"timestamp": time, "sender": "0"});
    let mut with_id = at("2026-12-24T10:00:02Z");
    with_id["messageId"] = "1".into();
    let messages = json!([
        with_id,
        at("2026-12-24T10:00:03Z"),
        at("2026-12-24T12:00:01+02:00")
    ]);
    let server = server(move |_| ok(json!({"messages": messages}))).await;
    let answer = run(&server, Action::Conversation, stdin()).await.unwrap();
    let times: Vec<&Value> = answer["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["at"])
        .collect();
    assert_eq!(
        times,
        [
            "2026-12-24T12:00:01+02:00",
            "2026-12-24T10:00:02Z",
            "2026-12-24T10:00:03Z"
        ]
    );
    // The sender 0 is Xbox, and a message without content says so.
    assert_eq!(answer["messages"][0]["sender"], "0");
    assert_eq!(answer["messages"][0]["parts"], json!([{"kind": "unknown"}]));
}

#[tokio::test]
async fn a_page_that_is_too_large_is_halved() {
    for (fits, sizes) in [(50, vec![100, 50]), (12, vec![100, 50, 25, 12])] {
        let server = server(move |seen| {
            if size(seen) > fits {
                status(500)
            } else {
                ok(json!({"messages": []}))
            }
        })
        .await;
        run(&server, Action::Conversation, stdin()).await.unwrap();
        assert_eq!(server.seen().iter().map(size).collect::<Vec<_>>(), sizes);
    }
    let after = |code| Reply::Status(code, vec![("Retry-After", "5".into())], String::new());
    // It ends, and only a bare 500 is about the size.
    for (reply, requests) in [
        (status(500), 4),
        (status(503), 1),
        (after(500), 1),
        (after(429), 1),
    ] {
        let server = server(move |_| reply.clone()).await;
        let failure = run(&server, Action::Conversation, stdin())
            .await
            .unwrap_err();
        assert!(matches!(failure.code, "unavailable" | "throttled"));
        assert_eq!(server.seen().len(), requests);
    }
}

#[tokio::test]
async fn a_large_page_is_given_whole_and_a_repeated_page_ends() {
    let messages: Vec<Value> = (0..100)
        .rev()
        .map(|n| text_message(&(1000 + n).to_string(), FRIEND, "x"))
        .collect();
    let server =
        server(move |_| ok(json!({"messages": messages, "continuationToken": "same"}))).await;
    let input = json!({"xuid": FRIEND, "next": "same"});
    let answer = run(&server, Action::Conversation, input).await.unwrap();
    let messages = answer["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 100);
    assert_eq!(messages[0]["id"], "1000");
    assert!(answer.get("next").is_none());
}

#[tokio::test]
async fn deleted_and_cleared_messages_are_not_shown() {
    let mut deleted = text_message("12", FRIEND, "gone");
    deleted["isDeleted"] = true.into();
    let messages = json!([
        text_message("9", FRIEND, "cleared"),
        text_message("10", FRIEND, "cleared"),
        text_message("11", FRIEND, "kept"),
        deleted
    ]);
    let server = server(move |_| {
        ok(json!({"messages": messages, "deleteHorizon": "10", "continuationToken": "t"}))
    })
    .await;
    let answer = run(&server, Action::Conversation, stdin()).await.unwrap();
    let text = answer.to_string();
    assert!(!text.contains("cleared") && !text.contains("gone"));
    assert_eq!(answer["messages"].as_array().unwrap().len(), 2);
    assert_eq!(answer["messages"][1]["deleted"], true);
    assert_eq!(answer["messages"][1]["parts"], json!([]));
    assert!(answer.get("next").is_none());
}

#[test]
fn parts_have_an_honest_kind() {
    let kinds = [
        (
            json!({"contentType": "text", "text": "a"}),
            json!({"kind": "text", "text": "a"}),
        ),
        (
            json!({"contentType": "weblink", "text": "b"}),
            json!({"kind": "link", "text": "b"}),
        ),
        (
            json!({"contentType": "directMention", "text": "c", "xuid": "1"}),
            json!({"kind": "mention", "text": "c"}),
        ),
        (
            json!({"contentType": "deeplink", "buttonText": "Go", "appUri": "x"}),
            json!({"kind": "button", "text": "Go"}),
        ),
        (
            json!({"contentType": "image", "downloadUri": "x"}),
            json!({"kind": "picture"}),
        ),
        (json!({"contentType": "voice"}), json!({"kind": "voice"})),
        (json!({"contentType": "feedItem"}), json!({"kind": "post"})),
        (json!({"contentType": "title"}), json!({"kind": "game"})),
        (
            json!({"contentType": "fivebyfive", "code": "AAAAA", "buttonText": "Redeem"}),
            json!({"kind": "code"}),
        ),
        (
            json!({"contentType": "hologram"}),
            json!({"kind": "unknown"}),
        ),
        (
            json!({"contentType": "hologram", "text": "d"}),
            json!({"kind": "unknown", "text": "d"}),
        ),
        (json!(3), json!({"kind": "unknown"})),
        (
            json!({"contentType": "text", "text": 5}),
            json!({"kind": "text"}),
        ),
    ];
    for (raw, expected) in kinds {
        assert_eq!(part(&raw, "Primary", &Value::Null), expected, "{raw}");
    }
}

#[tokio::test]
async fn the_safety_settings_hide_what_they_should() {
    let marked = |kind: &str, marks: Value| json!({"contentType": kind, "text": "rude", "unsuitableFor": marks});
    let safety = json!({"primaryInboxText": "Medium", "primaryInboxUrl": "Mature",
        "secondaryInboxText": "FamilyFriendly"});
    let hides = |raw: &Value, folder| part(raw, folder, &safety)["hidden"] == true;
    let mild = marked("text", json!(["FamilyFriendly"]));
    assert!(!hides(&mild, "Primary"));
    assert!(hides(&mild, "Secondary"));
    assert!(hides(&mild, ""));
    assert!(hides(
        &marked("text", json!(["FamilyFriendly", "Medium"])),
        "Primary"
    ));
    assert!(!hides(&marked("weblink", json!(["Medium"])), "Primary"));
    assert!(!hides(&marked("text", json!([])), "Primary"));
    // No setting for pictures here.
    assert!(hides(&marked("image", json!(["Medium"])), "Primary"));

    // A chat answer has no settings, so they are read when a part has a mark.
    for (settings, hidden) in [(ok(safety.clone()), false), (status(500), true)] {
        let mut message = text_message("1", FRIEND, "rude");
        message["contentPayload"]["content"]["parts"] = json!([mild]);
        let server = server(move |seen| {
            if seen.path == "/messages/safetySettings" {
                settings.clone()
            } else {
                ok(json!({"messages": [message], "folder": "Primary"}))
            }
        })
        .await;
        let answer = run(&server, Action::Conversation, stdin()).await.unwrap();
        assert_eq!(answer.to_string().contains("rude"), !hidden);
        assert_eq!(server.seen()[1].headers["x-xbl-contract-version"], "2");
    }
}

#[tokio::test]
async fn a_chat_that_does_not_exist_is_empty() {
    // As the service was seen to answer.
    let server = server(|_| ok(json!({"messages": [], "folder": "Unspecified"}))).await;
    let answer = run(&server, Action::Conversation, stdin()).await.unwrap();
    assert_eq!(
        answer,
        json!({"schema": 1, "command": "social conversation", "status": "ok",
            "refresh_after": 10, "messages": []})
    );
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn a_person_whom_the_chats_do_not_know_is_not_found() {
    let server = server(|_| status(404)).await;
    let failure = run(&server, Action::Conversation, stdin())
        .await
        .unwrap_err();
    assert_eq!(failure.code, "not-found");
}

#[tokio::test]
async fn marking_as_read_names_the_chat_and_the_message() {
    let server = server(|_| status(200)).await;
    run(&server, Action::MarkRead, stdin()).await.unwrap();
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "PUT");
    assert_eq!(seen[0].path, "/messages/conversations/horizon");
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "2");
    let body: Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(
        body,
        json!({"conversations": [{"conversationId": CHAT, "conversationType": "OneToOne",
            "horizonType": "Read", "horizon": "1200000000000000002"}]})
    );
}

#[tokio::test]
async fn send_text_once() {
    let server = server(|r| {
        if r.method == "GET" {
            ok(json!({"isAllowed":true}))
        } else {
            ok(json!({"messageId":"123"}))
        }
    })
    .await;
    for text in [" ".into(), "x".repeat(257), "a\0b".into()] {
        assert!(
            run(
                &server,
                Action::SendMessage,
                json!({"xuid":FRIEND,"text":text})
            )
            .await
            .is_err()
        );
    }
    // As long as it may be.
    let text = &format!("Salut 👋{}", "x".repeat(249));
    let reply = run(
        &server,
        Action::SendMessage,
        json!({"xuid":FRIEND,"text":text}),
    )
    .await
    .unwrap();
    assert_eq!(
        reply,
        json!({"schema": 1, "command": "social send-message", "status": "ok", "message_id": "123"})
    );
    let seen = server.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|r| r.headers.contains_key("signature")));
    assert!(seen[0].path.contains("CommunicateUsingText"));
    let seen = &seen[1..];
    assert_eq!(seen[0].method, "POST");
    assert_eq!(
        seen[0].path,
        format!("/messages/conversations/users/xuid({FRIEND})")
    );
    assert_eq!(seen[0].headers["x-xbl-contract-version"], "1");
    assert!(
        seen[0].headers["x-xbl-clientseqnum"]
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert_eq!(
        serde_json::from_str::<Value>(&seen[0].body).unwrap(),
        json!({"parts":[{"contentType":"text","version":0,"text":text}]})
    );
}

#[tokio::test]
async fn nothing_is_sent_for_a_player_who_signs_out_or_to_themself() {
    let server = server(|_| ok(json!({"isAllowed": true, "messageId": "123"}))).await;
    let send = |provider, to: &str| {
        let input = json!({"xuid": to, "text": "hi"});
        let mut api = api(&server.base, provider);
        async move { send_message(&mut api, &input).await.unwrap_err().code }
    };
    let leaving = Fake {
        leaves: true,
        ..Fake::new()
    };
    assert_eq!(send(leaving, FRIEND).await, "signed-out");
    assert_eq!(send(Fake::new(), XUID).await, "invalid-input");
    assert!(server.seen().iter().all(|request| request.method == "GET"));
}

#[tokio::test]
async fn nothing_is_sent_without_a_clear_permission() {
    let after = vec![("Retry-After", "17".to_string())];
    for (reply, code) in [
        (Reply::HangUp, "network"),
        (status(401), "unauthorized"),
        (status(500), "unavailable"),
        (Reply::Status(429, after, String::new()), "throttled"),
        (status(200), "forbidden"),
        (ok(json!({"isAllowed": "true"})), "forbidden"),
    ] {
        let server = server(move |_| reply.clone()).await;
        let failure = run(&server, Action::SendMessage, stdin())
            .await
            .unwrap_err();
        assert_eq!((failure.code, failure.outcome), (code, Some("not-done")));
        assert!(server.seen().iter().all(|request| request.method == "GET"));
    }
}

#[tokio::test]
async fn denied_privacy_never_posts_and_ambiguous_receipts_never_retry() {
    for allowed in [true, false] {
        let server = server(move |r| {
            if r.method == "GET" {
                ok(json!({"isAllowed":allowed}))
            } else {
                status(200)
            }
        })
        .await;
        let err = run(&server, Action::SendMessage, stdin())
            .await
            .unwrap_err();
        assert_eq!(
            err.outcome,
            Some(if allowed { "unknown" } else { "not-done" })
        );
        assert_eq!(server.seen().len(), if allowed { 2 } else { 1 });
    }
}
