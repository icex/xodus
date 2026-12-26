//! The people commands of `social`. How they are called, and how they fail, is
//! in `social_v2.rs`.
//!
//! `social friends`:
//!
//!   {"schema":1,"command":"social friends","status":"ok","total":1,"online":1,
//!    "requests_received":1,"partial":false,"refresh_after":60,"friends":[
//!      {"xuid":"2500000000000002","gamertag":"QuietMaple#204",
//!       "plain_gamertag":"QuietMaple204","real_name":"Ann Example",
//!       "picture":"https://...","state":"Online","presence":"Example Quest: In the lobby",
//!       "title":{"id":"123456789","is_game":true},"favorite":true,"friend":true,
//!       "request_received":false,"request_sent":false,"blocked":false,
//!       "in_party":true,
//!       "party":{"id":"6f0d3c1e-0000-4000-8000-000000000001","join":"followed","count":2},
//!       "tier":"Gold","gamerscore":12345}]}
//!
//! Online people come first, then favourites, then by name. A field the service
//! does not give is left out: no `state` is not the same as offline.
//! `gamertag` has the suffix the Xbox apps show, `plain_gamertag` is the older
//! form without it. `title` is what the person has open, only while online.
//! `party` is there when the service tells about the party; `join` is
//! `followed` when friends can join, `local` when only invited people can, or
//! `unknown`. `partial` means that a service behind this one failed and some
//! fields may be wrong, such as somebody shown as offline.
//!
//! `social search`, at most 20 people in the service's order, without the
//! Player:
//!
//!   {"schema":1,"command":"social search","status":"ok","partial":false,
//!    "people":[{"xuid":"2500000000000002","gamertag":"QuietMaple#204",
//!    "friend":false,"gamerscore":12345}]}
//!
//! The query is trimmed and has up to 64 characters, none of them a control
//! character. The people have the fields of a friend, but the service is not
//! asked for presence here: no `state`, `title` or `party`. A missing `friend`
//! is not a no; `social person` tells.
//!
//! `social requests` is the same as `social friends` with `requests` for
//! `friends`, and without `online` and `requests_received`:
//!
//!   {"schema":1,"command":"social requests","status":"ok","total":1,"partial":false,
//!    "refresh_after":60,"requests":[{"xuid":"2500000000000003",
//!    "gamertag":"RedKite#77","friend":false,"request_received":true}]}
//!
//! `social person`, with the fields of a friend and a few more in `person`:
//!
//!   {"schema":1,"command":"social person","status":"ok","partial":false,
//!    "person":{"xuid":"2500000000000002","gamertag":"QuietMaple#204","friend":true,
//!      "bio":"Evenings only","location":"Lakeside","friends":31,"followers":10,
//!      "following":12},
//!    "recent_games":[{"id":"123456789","name":"Example Quest","picture":"https://...",
//!      "last_played":"2026-12-23T20:11:00Z","achievements":{"unlocked":12,"total":40,
//!      "gamerscore":250,"possible_gamerscore":1000,"percent":25}}]}
//!
//! The games are a second call, and people can hide them. When it fails, the
//! card is still there and `recent_games` is replaced by
//! `"recent_games_error":{"code":"forbidden"}`, with `retry_after` if given.
//!
//! `social parties`:
//!
//!   {"schema":1,"command":"social parties","status":"ok","state":"in-party",
//!    "refresh_after":60,"parties":[{"id":"6f0d3c1e-0000-4000-8000-000000000001",
//!      "mine":false,"owner":"2500000000000002","joinability":"followedByMembers",
//!      "count":2,"members":[{"mine":false,"xuid":"2500000000000002","role":"..."},
//!      {"mine":true,"role":"..."}]}]}
//!
//! `state` is `none`, `in-party`, or `unknown` for an answer this client does
//! not understand. `joinability` is `followedByMembers`, `inviteOnly` or
//! `unknown`. `mine` marks a party the Player owns, which has no `owner`, and
//! among the members the Player. The members are a second call for each party;
//! when it fails there is a `members_error` like `recent_games_error`.
//!
//! `social party-invites`, the invites that have not expired, newest first:
//!
//!   {"schema":1,"command":"social party-invites","status":"ok","total":1,
//!    "refresh_after":60,"invites":[{"id":"0a1b2c3d-0000-4000-8000-00000000abcd",
//!    "xuid":"2500000000000002","gamertag":"QuietMaple#204",
//!    "at":"2026-12-24T20:30:00Z","expires":"2026-12-24T21:30:00Z","seen":false}]}
//!
//! `xuid` and `gamertag` are of who sent it. An invite without `expires` has a
//! time this client cannot read. Reading does not mark an invite as seen.

use std::cmp::Reverse;

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use reqwest::Method;
use serde_json::{Map, Value, json};

use super::social::{
    Api, BAD_RESPONSE, Failure, Request, SessionProvider, UNAVAILABLE, is_xuid, picture,
    query_escape, text,
};
use super::social_v2::{Action, INVALID_INPUT, NOT_FOUND};

const REFRESH: u64 = 60;
const RECENT_GAMES: usize = 5;
const SEARCH_RESULTS: usize = 20;
const QUERY_MAX: usize = 64;
const PEOPLE: &str = "7";
const SOCIAL: &str = "3";

/// What the friend service's numbers mean.
const REFUSALS: &[(u64, &str)] = &[
    (1012, "friends-full"),
    (1028, "people-full"),
    (1032, "needs-parent"),
    (1040, "other-list-full"),
    (1049, "not-accepting"),
];

/// An ID or a count, which the services write as text or as a number.
pub fn digits(value: &Value) -> Option<String> {
    match value {
        Value::String(id) => Some(id.clone()),
        Value::Number(id) => Some(id.to_string()),
        _ => None,
    }
    .filter(|id| is_xuid(id))
}

fn number(value: &Value) -> Option<u64> {
    digits(value)?.parse().ok()
}

/// What someone has open: the main one, or a game before an app.
fn title(raw: &Value) -> Option<Value> {
    let (id, best) = raw["presenceDetails"]
        .as_array()?
        .iter()
        .filter(|d| {
            d["State"]
                .as_str()
                .is_none_or(|state| state.eq_ignore_ascii_case("active"))
        })
        .filter_map(|d| Some((digits(&d["TitleId"])?, d)))
        .min_by_key(|(_, d)| (d["IsPrimary"] != true, d["IsGame"] != true))?;
    let mut title = Map::new();
    title.insert("id".into(), id.into());
    if let Some(is_game) = best["IsGame"].as_bool() {
        title.insert("is_game".into(), is_game.into());
    }
    Some(title.into())
}

/// The party a friend is in, as far as the Player may see it.
fn friends_party(raw: &Value) -> Option<Value> {
    let party = raw["multiplayerSummary"]["partyDetails"]
        .as_array()?
        .first()?;
    let join = text(&party["joinRestriction"]).map(|given| {
        ["followed", "local"]
            .into_iter()
            .find(|known| known.eq_ignore_ascii_case(given))
            .unwrap_or("unknown")
    });
    let party = present([
        ("id", text(&party["sessionRef"]["name"]).map(Value::from)),
        ("join", join.map(Value::from)),
        ("count", number(&party["accepted"]).map(Value::from)),
    ]);
    (!party.is_empty()).then(|| party.into())
}

/// `Name#123`, or `Name` for somebody without a suffix.
fn with_suffix(whole: &Value, name: &Value, suffix: &Value) -> Option<String> {
    if let Some(whole) = text(whole) {
        return Some(whole.to_string());
    }
    let name = text(name)?;
    Some(match text(suffix) {
        Some(suffix) => format!("{name}#{suffix}"),
        None => name.to_string(),
    })
}

/// One person, or nothing for an entry that names nobody.
fn person(raw: &Value) -> Option<Map<String, Value>> {
    let xuid = digits(&raw["xuid"])?;
    let detail = &raw["detail"];
    let plain = text(&raw["gamertag"]);
    let gamertag = with_suffix(
        &raw["uniqueModernGamertag"],
        &raw["modernGamertag"],
        &raw["modernGamertagSuffix"],
    )
    .or(plain.map(str::to_string));
    let state = known_state(&raw["presenceState"]);
    let online = matches!(state, Some("Online" | "Away"));
    let fields = [
        ("xuid", Some(xuid.into())),
        ("gamertag", gamertag.map(Value::from)),
        ("plain_gamertag", plain.map(Value::from)),
        ("real_name", text(&raw["realName"]).map(Value::from)),
        ("picture", picture(&raw["displayPicRaw"]).map(Value::from)),
        ("state", state.map(Value::from)),
        ("presence", text(&raw["presenceText"]).map(Value::from)),
        ("title", title(raw).filter(|_| online)),
        ("favorite", raw["isFavorite"].as_bool().map(Value::from)),
        ("friend", raw["isFriend"].as_bool().map(Value::from)),
        (
            "request_received",
            raw["isFriendRequestReceived"].as_bool().map(Value::from),
        ),
        (
            "request_sent",
            raw["isFriendRequestSent"].as_bool().map(Value::from),
        ),
        ("blocked", detail["blocked"].as_bool().map(Value::from)),
        (
            "in_party",
            number(&raw["multiplayerSummary"]["inParty"]).map(|n| Value::from(n > 0)),
        ),
        ("party", friends_party(raw)),
        ("tier", text(&detail["accountTier"]).map(Value::from)),
        ("gamerscore", number(&raw["gamerScore"]).map(Value::from)),
    ];
    Some(present(fields))
}

/// An ID that may go into an address or a body: a GUID, or like one.
pub fn is_plain_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The fields that have a value.
fn present<const N: usize>(fields: [(&str, Option<Value>); N]) -> Map<String, Value> {
    fields
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_string(), value?)))
        .collect()
}

async fn ask<P: SessionProvider>(
    api: &mut Api<P>,
    what: &'static str,
    path: &str,
) -> Result<(Value, bool), Failure> {
    let (answer, partial) = api
        .call_marked(&Request {
            what,
            url: format!("{}/users/me/people/{path}", api.endpoints.people),
            contract: PEOPLE,
            ..Request::default()
        })
        .await?;
    if !answer["people"].is_array() {
        return Err(Failure::new(
            BAD_RESPONSE,
            format!("{what}: no people array"),
        ));
    }
    Ok((answer, partial))
}

fn known_state(value: &Value) -> Option<&'static str> {
    let state = value.as_str()?;
    ["Online", "Away", "Offline"]
        .into_iter()
        .find(|known| known.eq_ignore_ascii_case(state))
}

fn is_online(friend: &Value) -> bool {
    matches!(friend["state"].as_str(), Some("Online" | "Away"))
}

/// Online people first, then favourites, then by name.
fn sort(friends: &mut [Value]) {
    friends.sort_by_cached_key(|f| {
        (
            !is_online(f),
            f["favorite"] != true,
            f["gamertag"].as_str().is_none(),
            f["gamertag"].as_str().unwrap_or_default().to_lowercase(),
        )
    });
}

/// The people of an answer, in its order.
fn in_order(answer: &Value) -> impl Iterator<Item = Value> {
    answer["people"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(person)
        .map(Value::from)
}

fn persons(answer: &Value) -> Vec<Value> {
    let mut found: Vec<Value> = in_order(answer).collect();
    sort(&mut found);
    found
}

pub async fn friends<P: SessionProvider>(api: &mut Api<P>) -> Result<Map<String, Value>, Failure> {
    let (answer, partial) = ask(
        api,
        "friends",
        "friends/decoration/detail,preferredColor,presenceDetail,multiplayerSummary",
    )
    .await?;
    let friends = persons(&answer);
    let open = number(&answer["friendRequestSummary"]["friendRequestsReceivedCount"]);
    Ok(present([
        ("total", Some(friends.len().into())),
        (
            "online",
            Some(friends.iter().filter(|f| is_online(f)).count().into()),
        ),
        ("requests_received", open.map(Value::from)),
        ("partial", Some(partial.into())),
        ("refresh_after", Some(REFRESH.into())),
        ("friends", Some(friends.into())),
    ]))
}

pub async fn search<P: SessionProvider>(
    api: &mut Api<P>,
    input: &Value,
) -> Result<Map<String, Value>, Failure> {
    let query = text(&input["query"])
        .filter(|query| query.chars().count() <= QUERY_MAX && !query.chars().any(char::is_control))
        .ok_or_else(|| Failure::new(INVALID_INPUT, "stdin: no usable query"))?;
    // Other clients found that a search refuses any further decoration.
    let path = format!(
        "search/decoration/detail,preferredColor?q={}&maxItems={SEARCH_RESULTS}",
        query_escape(query)
    );
    let (answer, partial) = ask(api, "search", &path).await?;
    let people: Vec<Value> = in_order(&answer)
        .filter(|found| found["xuid"].as_str() != api.player())
        .take(SEARCH_RESULTS)
        .collect();
    Ok(present([
        ("partial", Some(partial.into())),
        ("people", Some(people.into())),
    ]))
}

pub async fn requests<P: SessionProvider>(api: &mut Api<P>) -> Result<Map<String, Value>, Failure> {
    let (answer, partial) = ask(
        api,
        "requests",
        "friendrequests(received)/decoration/detail",
    )
    .await?;
    let requests = persons(&answer);
    Ok(present([
        ("total", Some(requests.len().into())),
        ("partial", Some(partial.into())),
        ("refresh_after", Some(REFRESH.into())),
        ("requests", Some(requests.into())),
    ]))
}

/// The service's record of exactly this person.
async fn look_up<P: SessionProvider>(
    api: &mut Api<P>,
    xuid: &str,
    decoration: &str,
) -> Result<(Option<Value>, bool), Failure> {
    let path = format!("xuids({xuid})/decoration/{decoration}");
    let (answer, partial) = match ask(api, "person", &path).await {
        Err(failure) if failure.http == Some(404) => return Ok((None, false)),
        answer => answer?,
    };
    let found = answer["people"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|raw| digits(&raw["xuid"]).as_deref() == Some(xuid));
    Ok((found.cloned(), partial))
}

pub async fn card<P: SessionProvider>(
    api: &mut Api<P>,
    xuid: &str,
) -> Result<Map<String, Value>, Failure> {
    let decoration = "detail,preferredColor,presenceDetail,multiplayerSummary";
    let (raw, partial) = look_up(api, xuid, decoration).await?;
    let (raw, mut person) = raw
        .and_then(|raw| Some((person(&raw)?, raw)))
        .map(|(person, raw)| (raw, person))
        .ok_or_else(|| Failure::new(NOT_FOUND, "person: not in the answer"))?;
    let detail = &raw["detail"];
    person.extend(present([
        ("bio", text(&detail["bio"]).map(Value::from)),
        ("location", text(&detail["location"]).map(Value::from)),
        ("friends", number(&detail["friendCount"]).map(Value::from)),
        (
            "followers",
            number(&detail["followerCount"]).map(Value::from),
        ),
        (
            "following",
            number(&detail["followingCount"]).map(Value::from),
        ),
    ]));
    let (games, error) = match recent_games(api, xuid).await {
        Ok(games) => (Some(games), None),
        Err(failure) => (None, Some(partial_error(&failure))),
    };
    Ok(present([
        ("partial", Some(partial.into())),
        ("person", Some(person.into())),
        ("recent_games", games),
        ("recent_games_error", error),
    ]))
}

async fn recent_games<P: SessionProvider>(api: &mut Api<P>, xuid: &str) -> Result<Value, Failure> {
    let answer = api
        .call(&Request {
            what: "recent games",
            url: format!(
                "{}/users/xuid({xuid})/titles/titleHistory/decoration/Achievement,Image,TitleHistory?maxItems={RECENT_GAMES}&filterTo=IsGame",
                api.endpoints.titles
            ),
            contract: "3",
            ..Request::default()
        })
        .await?;
    let titles = answer["titles"]
        .as_array()
        .ok_or_else(|| Failure::new(BAD_RESPONSE, "recent games: no titles array"))?;
    Ok(titles
        .iter()
        .filter_map(|raw| {
            let progress = &raw["achievement"];
            let count = |name: &str| number(&progress[name]).map(Value::from);
            let achievements = present([
                ("unlocked", count("currentAchievements")),
                ("total", count("totalAchievements")),
                ("gamerscore", count("currentGamerscore")),
                ("possible_gamerscore", count("totalGamerscore")),
                (
                    "percent",
                    // Rounded down, as in `achievements`.
                    progress["progressPercentage"]
                        .as_f64()
                        .map(|percent| (percent.clamp(0.0, 100.0) as u64).into()),
                ),
            ]);
            let last = text(&raw["titleHistory"]["lastTimePlayed"]);
            Some(Value::from(present([
                ("id", Some(digits(&raw["titleId"])?.into())),
                ("name", text(&raw["name"]).map(Value::from)),
                ("picture", picture(&raw["displayImage"]).map(Value::from)),
                ("last_played", last.map(Value::from)),
                (
                    "achievements",
                    (!achievements.is_empty()).then(|| achievements.into()),
                ),
            ])))
        })
        .take(RECENT_GAMES)
        .collect())
}

/// `code` and `retry_after` of the smaller half of an answer that failed.
fn partial_error(failure: &Failure) -> Value {
    present([
        ("code", Some(failure.code.into())),
        ("retry_after", failure.retry_after.map(Value::from)),
    ])
    .into()
}

/// One of the values this client knows, or `unknown`.
fn joinability(value: &Value) -> Option<Value> {
    let given = value.as_str()?;
    let known = ["followedByMembers", "inviteOnly"]
        .into_iter()
        .find(|known| *known == given);
    Some(known.unwrap_or("unknown").into())
}

pub async fn parties<P: SessionProvider>(api: &mut Api<P>) -> Result<Map<String, Value>, Failure> {
    let answer = party(api, "/users/xuid({xuid})/parties").await?;
    let listed = answer.as_array();
    let mut parties = Vec::new();
    for raw in listed.into_iter().flatten() {
        let Some(id) = text(&raw["id"]).filter(|id| is_plain_id(id)) else {
            continue;
        };
        let (members, error) = match members(api, id).await {
            Ok(members) => (members, None),
            Err(failure) => (None, Some(partial_error(&failure))),
        };
        let owner = digits(&raw["owner"]);
        let mine = owner.as_deref().map(|owner| Some(owner) == api.player());
        parties.push(Value::from(present([
            ("id", Some(id.into())),
            ("mine", mine.map(Value::from)),
            (
                "owner",
                owner.filter(|_| mine == Some(false)).map(Value::from),
            ),
            ("joinability", joinability(&raw["joinability"])),
            ("count", number(&raw["memberCount"]).map(Value::from)),
            ("members", members),
            ("members_error", error),
        ])));
    }
    let state = match listed {
        Some(listed) if listed.is_empty() => "none",
        Some(_) if !parties.is_empty() => "in-party",
        _ => "unknown",
    };
    Ok(present([
        ("state", Some(state.into())),
        ("refresh_after", Some(REFRESH.into())),
        ("parties", Some(parties.into())),
    ]))
}

/// The party service answers 400 to a contract version, so there is none.
async fn party<P: SessionProvider>(api: &mut Api<P>, path: &str) -> Result<Value, Failure> {
    api.call(&Request {
        what: "party",
        url: format!("{}{path}", api.endpoints.party),
        header: Some(("X-WebRTCRelay-Alias", "PartyWebRTC")),
        ..Request::default()
    })
    .await
}

/// Who is in the party. Never ask for its `/details`: they carry every
/// member's connection data.
async fn members<P: SessionProvider>(api: &mut Api<P>, id: &str) -> Result<Option<Value>, Failure> {
    let answer = party(api, &format!("/parties/{id}")).await?;
    let Some(members) = answer["members"].as_array() else {
        return Ok(None);
    };
    let members: Vec<Value> = members
        .iter()
        .filter_map(|raw| {
            let xuid = digits(&raw["userId"])?;
            let mine = Some(xuid.as_str()) == api.player();
            Some(Value::from(present([
                ("mine", Some(mine.into())),
                ("xuid", (!mine).then(|| xuid.into())),
                ("role", text(&raw["role"]).map(Value::from)),
            ])))
        })
        .collect();
    Ok(Some(members.into()))
}

/// A time as the notification service may write it.
fn moment(value: &Value) -> Option<DateTime<Utc>> {
    let given = text(value)?;
    DateTime::parse_from_rfc3339(given)
        .map(|time| time.with_timezone(&Utc))
        .or_else(|_| {
            // Seen on game invites: 12/24/2026 6:30:00 PM, in UTC.
            NaiveDateTime::parse_from_str(given, "%m/%d/%Y %I:%M:%S %p").map(|t| t.and_utc())
        })
        .ok()
}

pub async fn party_invites<P: SessionProvider>(
    api: &mut Api<P>,
) -> Result<Map<String, Value>, Failure> {
    let answer = api
        .call(&Request {
            what: "party invites",
            url: format!(
                "{}/users/{{xuid}}/inbox?subscriptionCategory=Microsoft.Xbox.Multiplayer&subscriptionType=PartyInvites&maxItems=100",
                api.endpoints.notifications
            ),
            contract: "1",
            ..Request::default()
        })
        .await?;
    let items = answer["items"]
        .as_array()
        .ok_or_else(|| Failure::new(BAD_RESPONSE, "party invites: no items array"))?;
    let now = Utc::now();
    let written =
        |time: DateTime<Utc>| Value::from(time.to_rfc3339_opts(SecondsFormat::Secs, true));
    let mut invites: Vec<(Option<DateTime<Utc>>, Value)> = items
        .iter()
        .flat_map(|item| {
            let actions = item["Actions"].as_array().into_iter().flatten();
            actions.map(move |action| (item, action))
        })
        .filter_map(|(item, action)| {
            let actor = &action["Actor"];
            let launch = &action["LaunchInfo"];
            let xuid = digits(&actor["Id"])?;
            let (at, expires) = (
                moment(&action["ActionTime"]),
                moment(&launch["expirationTime"]),
            );
            if expires.is_some_and(|expires| expires <= now) {
                return None;
            }
            let gamertag = with_suffix(
                &actor["UniqueModernGamertag"],
                &actor["ModernGamertag"],
                &actor["ModernGamertagSuffix"],
            );
            let plain = text(&actor["ClassicGamertag"]).map(str::to_string);
            let invite = present([
                ("id", text(&launch["mpsdHandleId"]).map(Value::from)),
                ("xuid", Some(xuid.into())),
                ("gamertag", gamertag.or(plain).map(Value::from)),
                ("at", at.map(written)),
                ("expires", expires.map(written)),
                ("seen", item["Seen"].as_bool().map(Value::from)),
            ]);
            Some((at, invite.into()))
        })
        .collect();
    invites.sort_by_key(|(at, _)| Reverse(*at));
    let invites: Vec<Value> = invites.into_iter().map(|(_, invite)| invite).collect();
    Ok(present([
        ("total", Some(invites.len().into())),
        ("refresh_after", Some(REFRESH.into())),
        ("invites", Some(invites.into())),
    ]))
}

/// Whether the person is still what the button was for. A field that is
/// missing or may be a default is no answer: a wrong guess ends a friendship, or
/// asks somebody the Player blocked.
async fn still_fits<P: SessionProvider>(
    api: &mut Api<P>,
    action: Action,
    xuid: &str,
) -> Result<Result<(), Option<Value>>, Failure> {
    let (raw, partial) = look_up(api, xuid, "detail").await?;
    // The Player's own ID is known only after a call.
    if action == Action::AddFriend && Some(xuid) == api.player() {
        return Err(Failure::new(
            INVALID_INPUT,
            "a friend request to the Player themself",
        ));
    }
    // Also when they are not in the answer at all.
    if partial {
        return Err(Failure::new(
            UNAVAILABLE,
            "person: some fields are defaults",
        ));
    }
    let Some(raw) = raw else {
        return Ok(Err(None));
    };
    let flag = |of: &Value, name: &str| {
        of[name]
            .as_bool()
            .ok_or_else(|| Failure::new(BAD_RESPONSE, format!("person: no {name}")))
    };
    let friend = flag(&raw, "isFriend")?;
    let asked = flag(&raw, "isFriendRequestReceived")?;
    let fits = match action {
        Action::RemoveFriend => friend,
        Action::AddFriend => {
            !(friend
                || asked
                || flag(&raw, "isFriendRequestSent")?
                || flag(&raw["detail"], "blocked")?)
        }
        _ => asked && !friend,
    };
    Ok(if fits {
        Ok(())
    } else {
        Err(person(&raw).map(Value::from))
    })
}

/// The commands that change what a person is to the Player.
pub async fn write<P: SessionProvider>(
    api: &mut Api<P>,
    action: Action,
    xuid: &str,
) -> Result<Map<String, Value>, Failure> {
    if matches!(
        action,
        Action::AddFriend | Action::Accept | Action::Decline | Action::RemoveFriend
    ) && let Err(person) = still_fits(api, action, xuid).await?
    {
        return Ok(present([
            ("status", Some("changed".into())),
            ("person", person),
        ]));
    }
    let friendship = format!(
        "{}/users/me/people/friends/v2/xuid({xuid})",
        api.endpoints.social
    );
    let favorites = |method| {
        format!(
            "{}/users/xuid({{xuid}})/people/favorites/xuids?method={method}",
            api.endpoints.social
        )
    };
    let never = format!("{}/users/me/people/never", api.endpoints.privacy);
    let (what, method, url, contract, body) = match action {
        // One call: it accepts a request that waits, and asks without one.
        Action::Accept => ("accept", Method::PUT, friendship, SOCIAL, None),
        Action::AddFriend => ("add friend", Method::PUT, friendship, SOCIAL, None),
        Action::Decline | Action::RemoveFriend => (
            "end",
            Method::DELETE,
            format!("{friendship}?deleteRelationships=friends"),
            SOCIAL,
            None,
        ),
        Action::Favorite | Action::Unfavorite => (
            "favorite",
            Method::POST,
            favorites(if action == Action::Favorite {
                "add"
            } else {
                "remove"
            }),
            SOCIAL,
            Some(json!({"xuids": [xuid]})),
        ),
        Action::Block => (
            "block",
            Method::PUT,
            never,
            "2",
            Some(json!({"xuid": xuid})),
        ),
        Action::Unblock => (
            "unblock",
            Method::DELETE,
            never,
            "4",
            Some(json!({"xuid": xuid})),
        ),
        _ => unreachable!("not a write about a person"),
    };
    let refusals = if contract == SOCIAL { REFUSALS } else { &[] };
    api.write(&Request {
        what,
        url,
        contract,
        body,
        method: Some(method),
        refusals,
        ..Request::default()
    })
    .await?;
    Ok(Map::new())
}

#[cfg(test)]
mod tests;
