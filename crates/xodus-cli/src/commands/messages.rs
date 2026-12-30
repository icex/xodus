//! The chat commands of `social`. How they are called, and how they fail, is in
//! `social_v2.rs`.
//!
//! `social conversations`, the newest first:
//!
//!   {"schema":1,"command":"social conversations","status":"ok","refresh_after":60,
//!    "primary":{"total":1,"unread":1,"truncated":false,"conversations":[
//!      {"id":"c0000000-0000-0000-0000-000000000001","type":"OneToOne",
//!       "people":["2500000000000002"],"unread":true,"muted":false,
//!       "last":{"id":"1200000000000000002","at":"2026-12-24T10:15:02.1234567Z",
//!         "sender":"2500000000000002","mine":false,"deleted":false,
//!         "parts":[{"kind":"text","text":"Ready in five?"}]}}]},
//!    "secondary":{"total":0,"unread":0,"truncated":false,"conversations":[]}}
//!
//! `secondary` holds what people the Player does not know wrote. `unread` of a
//! folder counts conversations as the service does. `people` are the others in
//! the chat, by XUID; names come from the friends list or a card.
//!
//! `social conversation`, the oldest message of the page first:
//!
//!   {"schema":1,"command":"social conversation","status":"ok","refresh_after":10,
//!    "id":"c0000000-0000-0000-0000-000000000001","type":"OneToOne",
//!    "read_to":"1200000000000000001","messages":[
//!      {"id":"1200000000000000001","at":"2026-12-24T10:14:00Z","mine":true,
//!       "deleted":false,"parts":[{"kind":"picture"}]},
//!      {"id":"1200000000000000002","at":"2026-12-24T10:15:02Z",
//!       "sender":"2500000000000002","mine":false,"deleted":true,"parts":[]}],
//!    "next":"<opaque>"}
//!
//! With somebody the Player never had a chat with, `messages` is empty.
//!
//! `next` goes back in for the page before this one, and is missing at the
//! start of the chat. `mine` marks the Player's own messages, which have no
//! `sender`. The sender `0` is Xbox itself. IDs are numbers too long for a
//! double: compare them by length and then as text.
//!
//! The kinds of a part: `text`, `link`, `mention` and `button` have a `text`;
//! `picture`, `voice`, `post`, `game` and `code` (a code to redeem, which is
//! not passed on) have none; `unknown` is anything else and may have one. A
//! part with `"hidden":true` is one that the Player's safety settings hide, or
//! that has such a mark while the settings could not be read.
//!
//! `social mark-read` takes the ID of the newest message that was seen.
//!
//! `social send-message` takes up to 256 characters, without control characters
//! other than tabs and line breaks. It asks the service first whether the two may
//! write to each other. `forbidden` is a no to that, or an account that may not
//! write to anybody. An answer without a message ID counts as `unknown`. A good
//! one is in `message_id`, as `social conversation` will give it:
//!
//!   {"schema":1,"command":"social send-message","status":"ok",
//!    "message_id":"1200000000000000003"}

use std::cmp::Reverse;

use chrono::DateTime;
use reqwest::Method;
use serde_json::{Map, Value, json};

use super::people::{digits, is_plain_id};
use super::social::{
    Api, BAD_RESPONSE, Failure, Request, SessionProvider, is_xuid, query_escape, text,
};
use super::social_v2::{INVALID_INPUT, NOT_FOUND, target};

const LIST_REFRESH: u64 = 60;
const CHAT_REFRESH: u64 = 10;
/// The service answers 500 when a page is too large for it, so ask for less.
const PAGE_SIZES: [usize; 4] = [100, 50, 25, 12];

/// One read with `maxItems`, smaller after a 500. Gives the size that worked.
async fn page<P: SessionProvider>(
    api: &mut Api<P>,
    what: &'static str,
    path: &str,
    rest: &str,
) -> Result<(Value, usize), Failure> {
    let mut sizes = PAGE_SIZES.into_iter().peekable();
    loop {
        let size = sizes.next().unwrap_or(1);
        let result = api
            .call(&Request {
                what,
                url: format!("{}{path}?maxItems={size}{rest}", api.endpoints.messages),
                contract: "1",
                ..Request::default()
            })
            .await;
        match result {
            Err(failure)
                if failure.http == Some(500)
                    && failure.retry_after.is_none()
                    && sizes.peek().is_some() => {}
            result => return Ok((result?, size)),
        }
    }
}

/// A message ID in an order: these numbers do not fit in a double, and may one
/// day not fit in 64 bits.
fn order(id: &str) -> (usize, &str) {
    let id = id.trim_start_matches('0');
    (id.len(), id)
}

fn time(value: &Value) -> Option<i64> {
    DateTime::parse_from_rfc3339(value.as_str()?)
        .ok()?
        .timestamp_nanos_opt()
}

/// Whether the safety settings of the folder hide this part. Without the
/// setting, a part with a mark is hidden.
fn hidden(part: &Value, about: &str, folder: &str, safety: &Value) -> bool {
    let Some(marks) = part["unsuitableFor"].as_array().filter(|m| !m.is_empty()) else {
        return false;
    };
    // An unknown folder counts as the one for strangers.
    let folder = if folder.eq_ignore_ascii_case("primary") {
        "primary"
    } else {
        "secondary"
    };
    let Some(setting) = safety[format!("{folder}Inbox{about}")].as_str() else {
        return true;
    };
    marks
        .iter()
        .filter_map(Value::as_str)
        .any(|mark| mark.eq_ignore_ascii_case(setting))
}

fn part(raw: &Value, folder: &str, safety: &Value) -> Value {
    let (kind, about, shown) = match raw["contentType"].as_str().unwrap_or_default() {
        "text" => ("text", "Text", "text"),
        "directMention" => ("mention", "Text", "text"),
        "weblink" => ("link", "Url", "text"),
        "deeplink" => ("button", "Url", "buttonText"),
        "image" => ("picture", "Media", ""),
        "voice" => ("voice", "Media", ""),
        "feedItem" => ("post", "Media", ""),
        "title" => ("game", "Media", ""),
        "fivebyfive" => ("code", "Text", ""),
        _ => ("unknown", "Text", "text"),
    };
    let mut part = json!({"kind": kind});
    if hidden(raw, about, folder, safety) {
        part["hidden"] = true.into();
    } else if let Some(text) = raw[shown].as_str() {
        part["text"] = text.into();
    }
    part
}

fn message(raw: &Value, player: Option<&str>, folder: &str, safety: &Value) -> Value {
    let mut message = Map::new();
    if let Some(id) = digits(&raw["messageId"]) {
        message.insert("id".into(), id.into());
    }
    if let Some(at) = text(&raw["timestamp"]) {
        message.insert("at".into(), at.into());
    }
    if let Some(sender) = digits(&raw["sender"]) {
        let mine = Some(sender.as_str()) == player;
        message.insert("mine".into(), mine.into());
        if !mine {
            message.insert("sender".into(), sender.into());
        }
    }
    let deleted = raw["isDeleted"] == true;
    message.insert("deleted".into(), deleted.into());
    let mut parts: Vec<Value> = raw_parts(raw)
        .filter(|_| !deleted)
        .map(|raw| part(raw, folder, safety))
        .collect();
    if parts.is_empty() && !deleted {
        parts.push(json!({"kind": "unknown"}));
    }
    message.insert("parts".into(), parts.into());
    message.into()
}

fn raw_parts(message: &Value) -> impl Iterator<Item = &Value> {
    message["contentPayload"]["content"]["parts"]
        .as_array()
        .into_iter()
        .flatten()
}

/// Whether the Player deleted the chat up to this message or a later one.
fn cleared(raw: &Value, conversation: &Value) -> bool {
    match (
        digits(&raw["messageId"]),
        digits(&conversation["deleteHorizon"]),
    ) {
        (Some(id), Some(horizon)) => order(&id) <= order(&horizon),
        _ => false,
    }
}

fn conversation_entry(raw: &Value, player: Option<&str>, folder: &str, safety: &Value) -> Value {
    let mut entry = Map::new();
    for (name, value) in [("id", &raw["conversationId"]), ("type", &raw["type"])] {
        if let Some(value) = text(value) {
            entry.insert(name.into(), value.into());
        }
    }
    let people: Vec<String> = raw["participants"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(digits)
        .filter(|xuid| Some(xuid.as_str()) != player)
        .collect();
    entry.insert("people".into(), people.into());
    if let Some(read) = raw["isRead"].as_bool() {
        entry.insert("unread".into(), (!read).into());
    }
    if let Some(muted) = raw["muted"].as_bool() {
        entry.insert("muted".into(), muted.into());
    }
    let last = &raw["lastMessage"];
    if last.is_object() && !cleared(last, raw) {
        entry.insert("last".into(), message(last, player, folder, safety));
    }
    entry.into()
}

/// One folder. `counts` has its totals, `asked` is how many were asked for.
fn folder<P: SessionProvider>(
    api: &Api<P>,
    name: &str,
    answer: &Value,
    counts: &Value,
    asked: usize,
    safety: &Value,
) -> Result<Value, Failure> {
    let mut raw: Vec<&Value> = answer["conversations"]
        .as_array()
        .ok_or_else(|| Failure::new(BAD_RESPONSE, "conversations: no conversations array"))?
        .iter()
        .collect();
    raw.sort_by_key(|c| {
        let last = time(&c["lastMessage"]["timestamp"]);
        Reverse(last.or_else(|| time(&c["timestamp"])))
    });
    let total = counts["totalCount"].as_u64();
    let truncated = total.map_or(raw.len() >= asked, |total| total > raw.len() as u64);
    let mut folder = json!({
        "truncated": truncated,
        "conversations": raw
            .iter()
            .map(|c| conversation_entry(c, api.player(), name, safety))
            .collect::<Vec<_>>(),
    });
    for (to, from) in [("total", "totalCount"), ("unread", "unreadCount")] {
        if let Some(count) = counts[from].as_u64() {
            folder[to] = count.into();
        }
    }
    Ok(folder)
}

pub async fn conversations<P: SessionProvider>(
    api: &mut Api<P>,
) -> Result<Map<String, Value>, Failure> {
    let what = "conversations";
    let (inbox, asked) = page(api, what, "/inbox", "").await?;
    let safety = &inbox["safetySettings"];
    let first = &inbox["primary"];
    let primary = folder(api, "Primary", first, first, asked, safety)?;
    let counts = inbox["folders"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["folder"] == "Secondary")
        .unwrap_or(&Value::Null);
    let secondary = if counts["totalCount"] == 0 {
        let none = json!({"conversations": []});
        folder(api, "Secondary", &none, counts, asked, safety)?
    } else {
        let (second, asked) = page(api, what, "/inbox/Secondary", "").await?;
        folder(api, "Secondary", &second, counts, asked, safety)?
    };
    Ok(Map::from_iter([
        ("refresh_after".to_string(), LIST_REFRESH.into()),
        ("primary".to_string(), primary),
        ("secondary".to_string(), secondary),
    ]))
}

pub async fn conversation<P: SessionProvider>(
    api: &mut Api<P>,
    input: &Value,
) -> Result<Map<String, Value>, Failure> {
    let xuid = target(input)?;
    let next = match &input["next"] {
        Value::Null => None,
        Value::String(next) if !next.is_empty() => Some(next.as_str()),
        _ => return Err(Failure::new(INVALID_INPUT, "stdin: bad next")),
    };
    let rest = next
        .map(|next| format!("&continuationToken={}", query_escape(next)))
        .unwrap_or_default();
    let path = format!("/conversations/users/xuid({xuid})");
    let (answer, _) = page(api, "conversation", &path, &rest)
        .await
        .map_err(|mut failure| {
            if failure.http == Some(404) {
                failure.code = NOT_FOUND;
            }
            failure
        })?;
    let all = answer["messages"]
        .as_array()
        .ok_or_else(|| Failure::new(BAD_RESPONSE, "conversation: no messages array"))?;
    let mut raw: Vec<&Value> = all.iter().filter(|m| !cleared(m, &answer)).collect();
    // The order of the answer cannot be relied on.
    let ids: Option<Vec<String>> = raw.iter().map(|m| digits(&m["messageId"])).collect();
    if ids.is_some() {
        raw.sort_by_cached_key(|m| {
            let id = digits(&m["messageId"]).unwrap_or_default();
            let (length, id) = order(&id);
            (length, id.to_string())
        });
    } else {
        raw.sort_by_key(|m| time(&m["timestamp"]));
    }

    // Only a message with a mark needs the settings.
    let marked = raw.iter().flat_map(|m| raw_parts(m)).any(|part| {
        part["unsuitableFor"]
            .as_array()
            .is_some_and(|m| !m.is_empty())
    });
    let safety = if marked && !answer["safetySettings"].is_object() {
        let request = Request {
            what: "safety settings",
            url: format!("{}/safetySettings", api.endpoints.messages),
            contract: "2",
            ..Request::default()
        };
        api.call(&request).await.unwrap_or_default()
    } else {
        answer["safetySettings"].clone()
    };

    let folder = answer["folder"].as_str().unwrap_or_default();
    let messages: Vec<Value> = raw
        .iter()
        .map(|m| message(m, api.player(), folder, &safety))
        .collect();
    let mut result = Map::new();
    result.insert("refresh_after".into(), CHAT_REFRESH.into());
    for (name, value) in [
        ("id", text(&answer["conversationId"]).map(str::to_string)),
        ("type", text(&answer["type"]).map(str::to_string)),
        ("read_to", digits(&answer["readHorizon"])),
        // Before a cleared message there are only more of them, and the same
        // page again would never end.
        (
            "next",
            text(&answer["continuationToken"])
                .filter(|token| raw.len() == all.len() && Some(*token) != next)
                .map(str::to_string),
        ),
    ] {
        if let Some(value) = value {
            result.insert(name.into(), value.into());
        }
    }
    result.insert("messages".into(), messages.into());
    Ok(result)
}

pub async fn mark_read<P: SessionProvider>(
    api: &mut Api<P>,
    input: &Value,
) -> Result<Map<String, Value>, Failure> {
    let conversation = input["conversation_id"]
        .as_str()
        .filter(|id| is_plain_id(id))
        .ok_or_else(|| Failure::new(INVALID_INPUT, "stdin: no conversation_id"))?;
    let message = input["message_id"]
        .as_str()
        .filter(|id| is_xuid(id) && id.len() <= 32)
        .ok_or_else(|| Failure::new(INVALID_INPUT, "stdin: no message_id"))?;
    api.write(&Request {
        what: "mark read",
        url: format!("{}/conversations/horizon", api.endpoints.messages),
        contract: "2",
        body: Some(json!({"conversations": [{
            "conversationId": conversation,
            "conversationType": "OneToOne",
            "horizonType": "Read",
            "horizon": message,
        }]})),
        method: Some(Method::PUT),
        ..Request::default()
    })
    .await?;
    Ok(Map::new())
}

pub async fn send_message<P: SessionProvider>(
    api: &mut Api<P>,
    input: &Value,
) -> Result<Map<String, Value>, Failure> {
    let (peer, text) = draft(input)?;
    api.may_write(peer).await?;
    api.post_text(peer, text).await.map(receipt)
}

/// To whom, and a text that can be sent.
pub fn draft(input: &Value) -> Result<(&str, &str), Failure> {
    let peer = target(input)?;
    let text = input["text"]
        .as_str()
        .filter(|s| {
            !s.trim().is_empty()
                && s.chars().count() <= 256
                && !s
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        })
        .ok_or_else(|| Failure::new(INVALID_INPUT, "invalid message text"))?;
    Ok((peer, text))
}

pub fn receipt(id: String) -> Map<String, Value> {
    Map::from_iter([("message_id".to_string(), id.into())])
}

#[cfg(test)]
mod tests;
