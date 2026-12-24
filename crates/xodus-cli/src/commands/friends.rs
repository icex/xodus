//! `friends`: who is on the Player's list, who is online and what they play.
//!
//! With `--json`, one object:
//!
//!   {"schema":1,"command":"friends","status":"ok","total":2,"online":1,"truncated":false,
//!    "refresh_after":30,"friends":[
//!      {"gamertag":"...","picture":"https://...","favorite":true,"follows_you":true,
//!       "state":"Online","playing":[{"title_id":"...","name":"...","device":"...",
//!       "rich_presence":"..."}]},
//!      {"gamertag":"...","favorite":false}]}
//!
//! or the failure described in `social.rs`. Online people come first, then
//! favourites, then by name.
//!
//! A field the service does not give is left out, never filled in. No `state`
//! means the service said nothing about that person, which is what privacy
//! settings look like from here; it does not mean offline. The service may
//! also report a person who hides as `Offline`, and that cannot be told apart.
//! `follows_you` is false for someone the Player added who did not add them.
//!
//! `playing` is every title active in the foreground. The service does not
//! mark which titles are games, so the Xbox app shows up there as well.
//!
//! `refresh_after` is how many seconds to wait before running this again. The
//! services count requests over five minutes, refused ones too, and a long
//! list takes several, so the wait grows with the list.
//!
//! Three documented services answer this together: the people list, a batch of
//! presence, and a batch of profiles for names and pictures. XUIDs join them
//! and are dropped before anything is written.

use std::collections::{HashMap, HashSet};
use std::process::ExitCode;

use serde_json::{Map, Value, json};
use xodus::tokens::TokenManager;

use super::social::{
    self, Api, BAD_RESPONSE, COMMAND_TIMEOUT, Failure, Request, SCHEMA, SessionProvider, Shape,
    is_xuid, picture, text,
};

/// The people read. Presence takes at most 1100 people at once, and the
/// profile service allows 10 requests in 15 seconds, so one read of this many
/// fits. Reading again soon does not: see [`refresh_after`].
const MAX_PEOPLE: usize = 1000;
const MAX_PAGES: usize = 10;
const PROFILE_BATCH: usize = 100;

/// What the people and the profile service each allow one user in
/// [`LIMIT_PERIOD`] seconds. Presence allows more and gets one request.
const LIMIT_REQUESTS: u64 = 30;
const LIMIT_PERIOD: u64 = 300;
/// Even a short list is not worth asking for more often.
const REFRESH_MIN: u64 = 30;

/// Seconds between reads that send up to `requests` to one service each and
/// stay within its limit.
fn refresh_after(requests: usize) -> u64 {
    let reads = (LIMIT_REQUESTS / (requests as u64).max(1)).max(1);
    LIMIT_PERIOD.div_ceil(reads).max(REFRESH_MIN)
}

struct Person {
    xuid: String,
    favorite: Option<bool>,
    follows_you: Option<bool>,
}

/// The whole people list, or its first [`MAX_PEOPLE`] and `true`. The number
/// is how many requests it took.
async fn people<P: SessionProvider>(
    api: &mut Api<P>,
) -> Result<(Vec<Person>, bool, usize), Failure> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut start = 0;
    for requests in 1..=MAX_PAGES {
        let answer = api
            .call(&Request {
                what: "people",
                url: format!(
                    "{}/users/me/people?view=All&startIndex={start}&maxItems={MAX_PEOPLE}",
                    api.endpoints.social
                ),
                contract: "1",
                ..Request::default()
            })
            .await?;
        let page = answer["people"]
            .as_array()
            .ok_or_else(|| Failure::new(BAD_RESPONSE, "people: no people array"))?;
        // A page may be shorter than asked for without being the last.
        start += page.len();
        let before = found.len();
        for person in page {
            let Some(xuid) = person["xuid"].as_str().filter(|x| is_xuid(x)) else {
                continue;
            };
            if seen.insert(xuid.to_string()) {
                found.push(Person {
                    xuid: xuid.to_string(),
                    favorite: person["isFavorite"].as_bool(),
                    follows_you: person["isFollowingCaller"].as_bool(),
                });
            }
        }
        let total = answer["totalCount"].as_u64().map(|n| n as usize);
        if found.len() >= MAX_PEOPLE {
            let more = found.len() > MAX_PEOPLE || total.is_none_or(|total| start < total);
            found.truncate(MAX_PEOPLE);
            return Ok((found, more, requests));
        }
        if page.is_empty() || total.is_some_and(|total| start >= total) {
            let more = total.is_some_and(|total| start < total);
            return Ok((found, more, requests));
        }
        if found.len() == before {
            // The same page again: going on would only repeat it.
            return Ok((found, true, requests));
        }
    }
    Ok((found, true, MAX_PAGES))
}

/// Presence records by XUID. People the service leaves out are not in it.
async fn presence<P: SessionProvider>(
    api: &mut Api<P>,
    people: &[Person],
) -> Result<HashMap<String, Value>, Failure> {
    let users: Vec<&str> = people.iter().map(|p| p.xuid.as_str()).collect();
    let answer = api
        .call(&Request {
            what: "presence",
            url: format!("{}/users/batch", api.endpoints.presence),
            contract: "3",
            body: Some(json!({"users": users, "level": "all"})),
            ..Request::default()
        })
        .await?;
    let records = match answer {
        // Documented: 200 without content when privacy leaves nothing to say.
        Value::Null => Vec::new(),
        Value::Array(records) => records,
        // The documentation's sample is one bare record.
        record @ Value::Object(_) if record["xuid"].is_string() => vec![record],
        _ => return Err(Failure::new(BAD_RESPONSE, "presence: no records")),
    };
    Ok(records
        .into_iter()
        .filter_map(|record| Some((record["xuid"].as_str()?.to_string(), record)))
        .collect())
}

/// Profile settings by XUID.
async fn profiles<P: SessionProvider>(
    api: &mut Api<P>,
    people: &[Person],
) -> Result<HashMap<String, HashMap<String, Value>>, Failure> {
    let mut found = HashMap::new();
    for batch in people.chunks(PROFILE_BATCH) {
        let ids: Vec<&str> = batch.iter().map(|p| p.xuid.as_str()).collect();
        let answer = api
            .call(&Request {
                what: "profiles",
                url: format!("{}/users/batch/profile/settings", api.endpoints.profile),
                contract: "2",
                body: Some(json!({
                    "userIds": ids,
                    "settings": ["Gamertag", "GameDisplayPicRaw"],
                })),
                ..Request::default()
            })
            .await?;
        let users = answer["profileUsers"]
            .as_array()
            .ok_or_else(|| Failure::new(BAD_RESPONSE, "profiles: no profileUsers array"))?;
        for user in users {
            let Some(id) = user["id"].as_str() else {
                continue;
            };
            let settings = user["settings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| Some((s["id"].as_str()?.to_string(), s["value"].clone())))
                .collect();
            found.insert(id.to_string(), settings);
        }
    }
    Ok(found)
}

/// The titles someone has in the foreground.
fn playing(record: &Value) -> Vec<Value> {
    let is = |value: &Value, name: &str| {
        value
            .as_str()
            .is_some_and(|text| text.eq_ignore_ascii_case(name))
    };
    let mut titles = Vec::new();
    for device in record["devices"].as_array().into_iter().flatten() {
        for title in device["titles"].as_array().into_iter().flatten() {
            // A title is inactive unless the service says otherwise.
            if !is(&title["state"], "active") || is(&title["placement"], "background") {
                continue;
            }
            let Some(name) = text(&title["name"]) else {
                continue;
            };
            let mut entry = Map::new();
            match &title["id"] {
                Value::String(id) => entry.insert("title_id".into(), id.clone().into()),
                Value::Number(id) => entry.insert("title_id".into(), id.to_string().into()),
                _ => None,
            };
            entry.insert("name".into(), name.into());
            if let Some(kind) = text(&device["type"]) {
                entry.insert("device".into(), kind.into());
            }
            if let Some(rich) = text(&title["activity"]["richPresence"]) {
                entry.insert("rich_presence".into(), rich.into());
            }
            titles.push(entry.into());
        }
    }
    titles
}

fn friend(
    person: &Person,
    presence: Option<&Value>,
    profile: Option<&HashMap<String, Value>>,
) -> Value {
    let mut entry = Map::new();
    let setting = |id: &str| profile.and_then(|p| p.get(id)).unwrap_or(&Value::Null);
    if let Some(gamertag) = text(setting("Gamertag")) {
        entry.insert("gamertag".into(), gamertag.into());
    }
    if let Some(url) = picture(setting("GameDisplayPicRaw")) {
        entry.insert("picture".into(), url.into());
    }
    if let Some(favorite) = person.favorite {
        entry.insert("favorite".into(), favorite.into());
    }
    if let Some(follows) = person.follows_you {
        entry.insert("follows_you".into(), follows.into());
    }
    if let Some(record) = presence
        && let Some(state) = known_state(&record["state"])
    {
        entry.insert("state".into(), state.into());
        let titles = playing(record);
        if state != "Offline" && !titles.is_empty() {
            entry.insert("playing".into(), titles.into());
        }
    }
    entry.into()
}

pub fn known_state(value: &Value) -> Option<&'static str> {
    let state = value.as_str()?;
    ["Online", "Away", "Offline"]
        .into_iter()
        .find(|known| known.eq_ignore_ascii_case(state))
}

pub fn is_online(friend: &Value) -> bool {
    matches!(friend["state"].as_str(), Some("Online" | "Away"))
}

/// Online people first, then favourites, then by name.
pub fn sort(friends: &mut [Value]) {
    friends.sort_by_cached_key(|f| {
        (
            !is_online(f),
            f["favorite"] != true,
            f["gamertag"].as_str().is_none(),
            f["gamertag"].as_str().unwrap_or_default().to_lowercase(),
        )
    });
}

pub async fn read<P: SessionProvider>(api: &mut Api<P>) -> Result<Value, Failure> {
    let (people, truncated, pages) = people(api).await?;
    let requests = pages.max(people.len().div_ceil(PROFILE_BATCH));
    let mut friends = Vec::new();
    if !people.is_empty() {
        let presence = presence(api, &people).await?;
        let profiles = profiles(api, &people).await?;
        friends = people
            .iter()
            .map(|p| friend(p, presence.get(&p.xuid), profiles.get(&p.xuid)))
            .collect();
    }
    sort(&mut friends);
    Ok(json!({
        "schema": SCHEMA,
        "command": "friends",
        "status": "ok",
        "total": friends.len(),
        "online": friends.iter().filter(|f| is_online(f)).count(),
        "truncated": truncated,
        "refresh_after": refresh_after(requests),
        "friends": friends,
    }))
}

/// `friends`.
pub async fn run(tokens: &TokenManager, json: bool, language: Option<String>) -> ExitCode {
    let shape = Shape::document("friends", json);
    let result = social::within(COMMAND_TIMEOUT, async {
        let mut api = social::player_api(tokens, language)?;
        read(&mut api).await
    })
    .await;
    let list = match result {
        Ok(list) => list,
        Err(failure) => return shape.fail(&failure),
    };
    if json {
        println!("{list}");
        return ExitCode::SUCCESS;
    }
    for friend in list["friends"].as_array().into_iter().flatten() {
        let playing: Vec<&str> = friend["playing"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["name"].as_str())
            .collect();
        println!(
            "{}  {}{}{}",
            friend["gamertag"].as_str().unwrap_or("(no name)"),
            friend["state"].as_str().unwrap_or("(hidden)"),
            if playing.is_empty() { "" } else { ": " },
            playing.join(", ")
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests;
