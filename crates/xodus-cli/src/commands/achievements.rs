//! `achievements`: one title's list for the Player, and the unlocks as they
//! happen.
//!
//! `achievements list --title-id N --json` writes one object:
//!
//!   {"schema":1,"command":"achievements","status":"ok","title_id":N,"total":3,"unlocked":1,
//!    "gamerscore":{"earned":10,"possible":60},"truncated":false,"achievements":[
//!      {"id":"1","name":"...","description":"...","icon":"https://...","gamerscore":10,
//!       "secret":false,"unlocked":true,"unlocked_at":"2026-01-02T03:04:05Z"},
//!      {"id":"2","name":"...","description":"...","gamerscore":20,"secret":false,
//!       "unlocked":false,"progress":{"percent":40,"current":"2","target":"5"}},
//!      {"id":"3","gamerscore":30,"secret":true,"unlocked":false}]}
//!
//! or the failure described in `social.rs`. A locked secret achievement has no
//! name, description, icon or progress: it says only that it exists. A locked
//! one that is not secret has the description the title gives for locked ones.
//! `progress` is there only when the service gives exactly one requirement
//! with numbers in it. A title without achievements is `"total":0`, not an
//! error.
//!
//! `achievements watch --title-id N --json` runs next to a game until its
//! stdin closes or it gets SIGTERM, as `presence run` does. One object per
//! line:
//!
//!   {"schema":1,"event":"baseline","title_id":N,"total":3,"unlocked":1}
//!   {"event":"unlocked","achievement":{...}}
//!   {"event":"retrying","reason":"<code>","in":N}
//!   {"event":"resumed"}
//!   {"schema":1,"event":"error","fatal":true,"code":"<code>"}
//!   {"event":"stopped"}
//!
//! The baseline is what was unlocked already; none of it is reported. After
//! it, each achievement that turns from locked to unlocked is reported once,
//! as a full entry, secret ones included since they are secret no longer.
//! Start the watch before the game: an unlock from before the baseline was
//! read is part of the baseline. When told to stop it reads once more, so that
//! an unlock from the end of the game is not lost, and that takes up to 5
//! seconds: wait for `stopped` before killing it. There is no last read before
//! the baseline, after a sign-out or while a `retrying` wait is running, and an
//! unlock the service has not listed by then is not reported by any later run.
//!
//! `retrying` is followed by `resumed` once the service answers again, or first
//! by `baseline` if that was still to come.
//! `error` ends the run with status 1, and only `signed-out`,
//! `sign-in-expired`, `unauthorized` and `forbidden` do that.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use chrono::{DateTime, Datelike, Utc};
use serde_json::{Map, Value, json};
use xodus::tokens::TokenManager;

use super::presence::{Timing, backoff, end_of_input, termination};
use super::social::{
    self, Api, BAD_RESPONSE, COMMAND_TIMEOUT, Failure, Request, SCHEMA, SIGNED_OUT,
    SessionProvider, Shape, diag, picture, text,
};

const COMMAND: &str = "achievements";
const PAGE: usize = 200;
/// Far more than any title has.
const MAX_PAGES: usize = 20;
/// A long wait looks at the sign-in this often.
const SIGN_IN_POLL: u64 = 60;
/// How long the read after a requested stop may take, sign-in included.
const LAST_READ: Duration = Duration::from_secs(5);

/// One achievement as the service gives it, with what tells it from others.
struct Achievement {
    /// Service configuration and ID: an ID alone is only unique within one.
    key: (String, String),
    raw: Value,
}

impl Achievement {
    fn new(raw: &Value) -> Option<Self> {
        let id = match &raw["id"] {
            Value::String(id) if !id.is_empty() => id.clone(),
            Value::Number(id) => id.to_string(),
            _ => return None,
        };
        let config = raw["serviceConfigId"].as_str().unwrap_or_default();
        Some(Self {
            key: (config.to_string(), id),
            raw: raw.clone(),
        })
    }

    fn unlocked(&self) -> bool {
        self.raw["progressState"]
            .as_str()
            .is_some_and(|state| state.eq_ignore_ascii_case("achieved"))
    }

    /// The service writes year 1 for "never".
    fn unlocked_at(&self) -> Option<DateTime<Utc>> {
        let text = self.raw["progression"]["timeUnlocked"].as_str()?;
        DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|time| time.with_timezone(&Utc))
            .filter(|time| self.unlocked() && time.year() > 1)
    }

    fn gamerscore(&self) -> u64 {
        self.raw["rewards"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| {
                r["type"]
                    .as_str()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("gamerscore"))
            })
            .filter_map(|r| match &r["value"] {
                Value::String(points) => points.parse::<u64>().ok(),
                points => points.as_u64(),
            })
            .sum()
    }

    fn progress(&self) -> Option<Value> {
        let requirements = self.raw["progression"]["requirements"].as_array()?;
        // How several requirements add up is up to the title.
        let [only] = requirements.as_slice() else {
            return None;
        };
        let read = |value: &Value| -> Option<(String, f64)> {
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                _ => return None,
            };
            let number = text.parse::<f64>().ok().filter(|n| n.is_finite())?;
            Some((text, number))
        };
        let (target_text, target) = read(&only["target"]).filter(|(_, n)| *n > 0.0)?;
        let (current_text, current) = read(&only["current"])?;
        // Rounded down, so that 100 always means done.
        let percent = (current / target * 100.0).clamp(0.0, 100.0).floor() as u64;
        Some(json!({"percent": percent, "current": current_text, "target": target_text}))
    }

    fn to_json(&self) -> Value {
        let unlocked = self.unlocked();
        // Without the flag, hide rather than spoil.
        let secret = self.raw["isSecret"].as_bool().unwrap_or(true);
        let mut entry = Map::new();
        entry.insert("id".into(), self.key.1.clone().into());
        if unlocked || !secret {
            if let Some(name) = text(&self.raw["name"]) {
                entry.insert("name".into(), name.into());
            }
            let locked = text(&self.raw["lockedDescription"]).filter(|_| !unlocked);
            if let Some(description) = locked.or_else(|| text(&self.raw["description"])) {
                entry.insert("description".into(), description.into());
            }
            let icon = self.raw["mediaAssets"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|asset| {
                    asset["type"]
                        .as_str()
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("icon"))
                })
                .and_then(|asset| picture(&asset["url"]));
            if let Some(icon) = icon {
                entry.insert("icon".into(), icon.into());
            }
        }
        entry.insert("gamerscore".into(), self.gamerscore().into());
        entry.insert("secret".into(), secret.into());
        entry.insert("unlocked".into(), unlocked.into());
        if let Some(at) = self.unlocked_at() {
            let at = at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            entry.insert("unlocked_at".into(), at.into());
        }
        // Of a secret one even the size of the goal is a hint.
        if let Some(progress) = self.progress().filter(|_| !unlocked && !secret) {
            entry.insert("progress".into(), progress);
        }
        entry.into()
    }
}

/// Every achievement of the title. The flag says the list was cut short.
async fn fetch<P: SessionProvider>(
    api: &mut Api<P>,
    title_id: u32,
) -> Result<(Vec<Achievement>, bool), Failure> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut tokens = HashSet::new();
    let mut continuation: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut url = format!(
            "{}/users/xuid({{xuid}})/achievements?titleId={title_id}&maxItems={PAGE}",
            api.endpoints.achievements
        );
        if let Some(token) = &continuation {
            url.push_str("&continuationToken=");
            url.push_str(&query_escape(token));
        }
        let answer = api
            .call(&Request {
                what: COMMAND,
                url,
                contract: "2",
                body: None,
            })
            .await?;
        let page = answer["achievements"]
            .as_array()
            .ok_or_else(|| Failure::new(BAD_RESPONSE, "achievements: no achievements array"))?;
        for achievement in page.iter().filter_map(Achievement::new) {
            if seen.insert(achievement.key.clone()) {
                found.push(achievement);
            }
        }
        // Only the token says whether there is more: a page may be short.
        let Some(token) = text(&answer["pagingInfo"]["continuationToken"]) else {
            return Ok((found, false));
        };
        if !tokens.insert(token.to_string()) {
            return Err(Failure::new(
                BAD_RESPONSE,
                "achievements: the same page was offered twice",
            ));
        }
        continuation = Some(token.to_string());
    }
    Ok((found, true))
}

fn query_escape(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub async fn read<P: SessionProvider>(api: &mut Api<P>, title_id: u32) -> Result<Value, Failure> {
    let (found, truncated) = fetch(api, title_id).await?;
    let earned: u64 = found
        .iter()
        .filter(|a| a.unlocked())
        .map(Achievement::gamerscore)
        .sum();
    let possible: u64 = found.iter().map(Achievement::gamerscore).sum();
    Ok(json!({
        "schema": SCHEMA,
        "command": COMMAND,
        "status": "ok",
        "title_id": title_id,
        "total": found.len(),
        "unlocked": found.iter().filter(|a| a.unlocked()).count(),
        "gamerscore": {"earned": earned, "possible": possible},
        "truncated": truncated,
        "achievements": found.iter().map(Achievement::to_json).collect::<Vec<_>>(),
    }))
}

/// `achievements list`.
pub async fn list(
    tokens: &TokenManager,
    json: bool,
    title_id: u32,
    language: Option<String>,
) -> ExitCode {
    let shape = Shape::document(COMMAND, json);
    let result = social::within(COMMAND_TIMEOUT, async {
        let mut api = social::player_api(tokens, language)?;
        read(&mut api, title_id).await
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
    println!(
        "{} of {} unlocked, {} of {} G",
        list["unlocked"],
        list["total"],
        list["gamerscore"]["earned"],
        list["gamerscore"]["possible"]
    );
    for entry in list["achievements"].as_array().into_iter().flatten() {
        println!("{}", line(entry));
    }
    ExitCode::SUCCESS
}

fn line(entry: &Value) -> String {
    format!(
        "  [{}] {} ({} G)",
        if entry["unlocked"] == true { "x" } else { " " },
        entry["name"].as_str().unwrap_or("Secret achievement"),
        entry["gamerscore"]
    )
}

/// What the watch knows. Kept apart from the loop: this alone decides what is
/// a new unlock.
struct Known {
    unlocked: HashMap<(String, String), bool>,
    since: DateTime<Utc>,
}

impl Known {
    fn baseline(found: &[Achievement], since: DateTime<Utc>) -> Self {
        let unlocked = found
            .iter()
            .map(|a| (a.key.clone(), a.unlocked()))
            .collect();
        Self { unlocked, since }
    }

    /// The unlocks not reported yet, which this marks as reported.
    ///
    /// An achievement last seen locked is new. One never seen before is new
    /// only if its unlock time is after the baseline: an answer can miss
    /// entries, and an old unlock must not show up when they return. Once
    /// unlocked stays unlocked here, whatever a later answer says.
    fn take_new<'a>(&mut self, found: &'a [Achievement]) -> Vec<&'a Achievement> {
        let mut new = Vec::new();
        for achievement in found {
            let now = achievement.unlocked();
            let fresh = match self.unlocked.get(&achievement.key) {
                Some(before) => now && !before,
                None => now && achievement.unlocked_at().is_some_and(|at| at >= self.since),
            };
            if fresh {
                new.push(achievement);
            }
            *self.unlocked.entry(achievement.key.clone()).or_default() |= now;
        }
        new
    }
}

/// The watch, apart from where its sessions and its stop come from.
pub struct Watch<P> {
    pub api: Api<P>,
    pub title_id: u32,
    /// Seconds between reads.
    pub interval: u64,
    pub timing: Timing,
    /// The limit of the read after a requested stop.
    pub last_read: Duration,
    pub json: bool,
}

impl<P: SessionProvider> Watch<P> {
    /// Returns the exit status: 0 after a requested stop, 1 after an error
    /// that ends the run.
    pub async fn run(mut self, out: &mut dyn Write, stop: impl Future<Output = ()>) -> u8 {
        tokio::pin!(stop);
        let mut known: Option<Known> = None;
        let mut failures: u32 = 0;
        loop {
            if !self.api.provider.signed_in() {
                let failure = Failure::new(SIGNED_OUT, "the account signed out");
                return self.fatal(out, &failure);
            }
            let asked = Utc::now();
            let fetched = tokio::select! {
                fetched = fetch(&mut self.api, self.title_id) => fetched,
                _ = &mut stop => return self.finish(out, known, failures).await,
            };
            let after = match fetched {
                Ok((found, _)) => {
                    match &mut known {
                        None => {
                            let unlocked = found.iter().filter(|a| a.unlocked()).count();
                            self.say(
                                out,
                                &json!({
                                    "schema": SCHEMA,
                                    "event": "baseline",
                                    "title_id": self.title_id,
                                    "total": found.len(),
                                    "unlocked": unlocked,
                                }),
                            );
                            known = Some(Known::baseline(&found, asked));
                        }
                        Some(known) => self.report(out, known, &found, failures),
                    }
                    failures = 0;
                    self.interval
                }
                Err(failure) if failure.is_final() => return self.fatal(out, &failure),
                Err(failure) => {
                    diag(COMMAND, &failure);
                    // Never sooner than the service asks, and never faster
                    // than the backoff however short that is.
                    let after = backoff(failures).max(failure.retry_after.unwrap_or(0));
                    failures = failures.saturating_add(1);
                    self.say(
                        out,
                        &json!({"event": "retrying", "reason": failure.code, "in": after}),
                    );
                    after
                }
            };
            let mut left = after;
            while left > 0 && self.api.provider.signed_in() {
                let step = left.min(SIGN_IN_POLL);
                tokio::select! {
                    _ = tokio::time::sleep(self.timing.second * step as u32) => {}
                    _ = &mut stop => {
                        // The service asked for this wait, or needs it.
                        let known = known.filter(|_| failures == 0);
                        return self.finish(out, known, failures).await;
                    }
                }
                left -= step;
            }
        }
    }

    /// What a read after the baseline has to say.
    fn report(&self, out: &mut dyn Write, known: &mut Known, found: &[Achievement], failures: u32) {
        if failures > 0 {
            self.say(out, &json!({"event": "resumed"}));
        }
        for achievement in known.take_new(found) {
            self.say(
                out,
                &json!({"event": "unlocked", "achievement": achievement.to_json()}),
            );
        }
    }

    /// A requested stop. With a baseline to compare to, one last read first:
    /// the next run would take a last unlock for an old one.
    async fn finish(&mut self, out: &mut dyn Write, known: Option<Known>, failures: u32) -> u8 {
        if let Some(mut known) = known
            && self.api.provider.signed_in()
        {
            match social::within(self.last_read, fetch(&mut self.api, self.title_id)).await {
                Ok((found, _)) => self.report(out, &mut known, &found, failures),
                Err(failure) => diag(COMMAND, &failure),
            }
        }
        self.say(out, &json!({"event": "stopped"}));
        0
    }

    fn say(&self, out: &mut dyn Write, event: &Value) {
        // A launcher that went away closed stdin too, and that ends the run.
        let _ = if self.json {
            writeln!(out, "{event}")
        } else {
            match event["event"].as_str().unwrap_or_default() {
                "baseline" => writeln!(
                    out,
                    "watching: {} of {} unlocked",
                    event["unlocked"], event["total"]
                ),
                "unlocked" => writeln!(out, "unlocked:{}", line(&event["achievement"])),
                "retrying" => writeln!(
                    out,
                    "retrying in {} s: {}",
                    event["in"],
                    event["reason"].as_str().unwrap_or_default()
                ),
                "error" => writeln!(
                    out,
                    "stopped: {}",
                    event["code"].as_str().unwrap_or_default()
                ),
                other => writeln!(out, "{other}"),
            }
        };
        let _ = out.flush();
    }

    fn fatal(&self, out: &mut dyn Write, failure: &Failure) -> u8 {
        diag(COMMAND, failure);
        self.say(
            out,
            &Shape::events(COMMAND, self.json).failure_json(failure),
        );
        1
    }
}

/// `achievements watch`.
pub async fn watch(
    tokens: &TokenManager,
    json: bool,
    title_id: u32,
    interval: u64,
    language: Option<String>,
) -> ExitCode {
    let shape = Shape::events(COMMAND, json);
    let terminated = match termination() {
        Ok(terminated) => terminated,
        Err(error) => {
            eprintln!("{COMMAND}: cannot watch for SIGTERM: {error}");
            return ExitCode::FAILURE;
        }
    };
    let api = match social::player_api(tokens, language) {
        Ok(api) => api,
        Err(failure) => return shape.fail(&failure),
    };
    let eof = end_of_input(std::io::stdin());
    let stop = async move {
        tokio::select! {
            _ = eof => {}
            _ = terminated => {}
        }
    };
    let watch = Watch {
        api,
        title_id,
        interval,
        timing: Timing::default(),
        last_read: LAST_READ,
        json,
    };
    ExitCode::from(watch.run(&mut std::io::stdout(), stop).await)
}

#[cfg(test)]
mod tests;
