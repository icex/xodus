//! `social`: friends, friend requests, profile cards and chats of the Player
//! `--profile` selects. The capability is `social-v2`, with one of its own for
//! `search` (`social-search-v1`), `add-friend` (`add-friend-v1`) and
//! `send-message` (`send-message-v1`).
//!
//!   social friends          the friends list and the number of open requests
//!   social search           players whose name fits a text      needs a query
//!   social requests         the friend requests the Player received
//!   social person           one person, with recent games       needs a person
//!   social parties          the parties the Player is in
//!   social party-invites    the party invites waiting for the Player
//!   social conversations    the chats, without their messages
//!   social conversation     one chat, a page at a time         needs a person
//!   social add-friend       send a friend request              needs a person
//!   social accept           accept a friend request            needs a person
//!   social decline          decline a friend request           needs a person
//!   social remove-friend    end a friendship                   needs a person
//!   social favorite         and `unfavorite`                   needs a person
//!   social block            and `unblock`                      needs a person
//!   social mark-read        mark a chat as read                needs a message
//!   social send-message     send one text to a person          needs a text
//!   social chat-session     the last ones and `conversation` for one open chat,
//!                           until stdin closes: see `chat_session.rs`
//!
//! # Input
//!
//! What a command needs is one line of JSON on stdin, never an argument, since
//! every user of the machine can see those:
//!
//!   a person    {"xuid":"2500000000000002"}
//!   a query     {"query":"Quiet Maple"}
//!   a text      {"xuid":"2500000000000002","text":"Hello"}
//!   a chat      {"xuid":"2500000000000002","next":"<from the page before>"}
//!   a message   {"conversation_id":"c0000000-...","message_id":"1200000000000000002"}
//!
//! The other commands do not read stdin.
//!
//! # Output
//!
//! Always one JSON object on stdout, without a flag for it. The answers to
//! reads are in `people.rs` and `messages.rs`. A write answers
//!
//!   {"schema":1,"command":"social accept","status":"ok"}
//!
//! once the service took it. Read again to show what came of it. Add-friend,
//! accept, decline and remove-friend first look at that person once more,
//! because the service has one call for accepting and asking, and one for
//! declining and removing. If the request or the friendship is no longer there,
//! they do nothing and answer, with exit status 0,
//!
//!   {"schema":1,"command":"social accept","status":"changed","person":{...}}
//!
//! with the person as it is now, without presence. `person` is missing when
//! the service no longer gives one. Add-friend answers the same about somebody
//! who is a friend, has a request from the Player or for the Player, or is
//! blocked. After its `ok` the two may be friends at once, if the other person
//! asked at that moment.
//!
//! # Failures
//!
//! As in `social.rs`. A failed write also has an `outcome`:
//!
//!   {"schema":1,"command":"social accept","status":"error","code":"timeout","outcome":"unknown"}
//!
//!   not-done   nothing was changed
//!   unknown    the service may have done it. Read again before offering it
//!              once more
//!
//! A write is sent once and never repeated. The codes that only `social` has:
//!
//!   invalid-input     stdin was not what the command needs
//!   not-found         the service knows no such person
//!   friends-full      the Player's friends list is full
//!   people-full       the Player's list of people is full
//!   needs-parent      a parent has to agree
//!   other-list-full   the other person's list is full
//!   not-accepting     the other person's settings refuse friend requests
//!
//! # How often
//!
//! `refresh_after` in an answer is how many seconds to wait before the same
//! read. No limit is published for those services, so the numbers are ours.
//! Published are, for each user, 10 requests in 15 seconds and 30 in 300 for
//! the friend and favourite writes together, and the same for block and
//! unblock. Nothing here waits by itself; keep to `retry_after`.

use std::io::{BufRead, BufReader, Read};
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use serde_json::{Map, Value};
use xodus::tokens::TokenManager;

use super::social::{self, Api, COMMAND_TIMEOUT, Failure, SCHEMA, SessionProvider, Shape, is_xuid};
use super::{chat_session, messages, people};

pub const INVALID_INPUT: &str = "invalid-input";
pub const NOT_FOUND: &str = "not-found";

/// More than any input, and little enough to hold.
pub const INPUT_MAX: u64 = 16 * 1024;

#[derive(Subcommand, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    #[command(about = "The friends list and the number of open requests")]
    Friends,
    #[command(about = "Players whose name fits a text")]
    Search,
    #[command(about = "The friend requests received")]
    Requests,
    #[command(about = "One person's card with recent games")]
    Person,
    #[command(about = "The parties the account is in")]
    Parties,
    #[command(about = "The party invites that are waiting")]
    PartyInvites,
    #[command(about = "The list of chats")]
    Conversations,
    #[command(about = "One chat, a page at a time")]
    Conversation,
    #[command(about = "Send a friend request")]
    AddFriend,
    #[command(about = "Accept a friend request")]
    Accept,
    #[command(about = "Decline a friend request")]
    Decline,
    #[command(about = "End a friendship")]
    RemoveFriend,
    #[command(about = "Make a friend a favourite")]
    Favorite,
    #[command(about = "Make a friend no favourite")]
    Unfavorite,
    #[command(about = "Block a person")]
    Block,
    #[command(about = "Unblock a person")]
    Unblock,
    #[command(about = "Mark a chat as read up to a message")]
    MarkRead,
    #[command(about = "Send a one-to-one text message")]
    SendMessage,
    #[command(about = "Read and write one chat until stdin closes or SIGTERM")]
    ChatSession,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Friends => "social friends",
            Self::Search => "social search",
            Self::Requests => "social requests",
            Self::Person => "social person",
            Self::Parties => "social parties",
            Self::PartyInvites => "social party-invites",
            Self::Conversations => "social conversations",
            Self::Conversation => "social conversation",
            Self::AddFriend => "social add-friend",
            Self::Accept => "social accept",
            Self::Decline => "social decline",
            Self::RemoveFriend => "social remove-friend",
            Self::Favorite => "social favorite",
            Self::Unfavorite => "social unfavorite",
            Self::Block => "social block",
            Self::Unblock => "social unblock",
            Self::SendMessage => "social send-message",
            Self::MarkRead => "social mark-read",
            Self::ChatSession => "social chat-session",
        }
    }

    fn reads_stdin(self) -> bool {
        !matches!(
            self,
            Self::Friends
                | Self::Requests
                | Self::Parties
                | Self::PartyInvites
                | Self::Conversations
        )
    }

    pub fn writes(self) -> bool {
        self.reads_stdin() && !matches!(self, Self::Search | Self::Person | Self::Conversation)
    }

    pub fn shape(self) -> Shape {
        if self.writes() {
            Shape::write(self.name())
        } else {
            Shape::document(self.name(), true)
        }
    }
}

/// The first line of `reader` as JSON. It is read on a plain thread, because a
/// blocking read tokio owns would hold up the end of the process.
async fn input<R: Read + Send + 'static>(reader: R) -> Result<Value, Failure> {
    let (done, line) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = Vec::new();
        let read = BufReader::new(reader.take(INPUT_MAX)).read_until(b'\n', &mut line);
        let _ = done.send(read.map(|_| line));
    });
    let invalid = |detail: String| Failure::new(INVALID_INPUT, detail);
    let line = line
        .await
        .map_err(|_| invalid("stdin: not read".into()))?
        .map_err(|e| invalid(format!("stdin: {}", e.kind())))?;
    // Position only: serde quotes the text it choked on.
    serde_json::from_slice(&line).map_err(|e| {
        invalid(format!(
            "stdin: not one line of JSON at column {}",
            e.column()
        ))
    })
}

/// The person the input names. Only digits get into an address.
pub fn target(input: &Value) -> Result<&str, Failure> {
    input["xuid"]
        .as_str()
        .filter(|xuid| is_xuid(xuid) && xuid.len() <= 20)
        .ok_or_else(|| Failure::new(INVALID_INPUT, "stdin: no xuid"))
}

pub async fn dispatch<P: SessionProvider>(
    api: &mut Api<P>,
    action: Action,
    input: &Value,
) -> Result<Map<String, Value>, Failure> {
    match action {
        Action::Friends => people::friends(api).await,
        Action::Search => people::search(api, input).await,
        Action::Requests => people::requests(api).await,
        Action::Person => people::card(api, target(input)?).await,
        Action::Parties => people::parties(api).await,
        Action::PartyInvites => people::party_invites(api).await,
        Action::Conversations => messages::conversations(api).await,
        Action::Conversation => messages::conversation(api, input).await,
        Action::SendMessage => messages::send_message(api, input).await,
        Action::MarkRead => messages::mark_read(api, input).await,
        Action::ChatSession => Err(Failure::new(INVALID_INPUT, "not one command")),
        Action::AddFriend
        | Action::Accept
        | Action::Decline
        | Action::RemoveFriend
        | Action::Favorite
        | Action::Unfavorite
        | Action::Block
        | Action::Unblock => people::write(api, action, target(input)?).await,
    }
}

/// The whole command, for any session and any stdin.
async fn perform<P: SessionProvider>(
    api: &mut Api<P>,
    action: Action,
    stdin: impl Read + Send + 'static,
    limit: Duration,
) -> Result<Value, Failure> {
    let result = social::within(limit, async {
        let input = if action.reads_stdin() {
            input(stdin).await?
        } else {
            Value::Null
        };
        dispatch(api, action, &input).await
    })
    .await;
    finish(api, action, result)
}

/// The whole answer, or a failure that says what became of a write.
pub fn finish<P: SessionProvider>(
    api: &Api<P>,
    action: Action,
    result: Result<Map<String, Value>, Failure>,
) -> Result<Value, Failure> {
    match result {
        Ok(mut answer) => {
            answer.insert("schema".into(), SCHEMA.into());
            answer.insert("command".into(), action.name().into());
            answer.entry("status").or_insert("ok".into());
            Ok(answer.into())
        }
        Err(mut failure) => {
            if action.writes() {
                failure.outcome = Some(api.outcome(&failure));
            }
            Err(failure)
        }
    }
}

/// `social`.
pub async fn run(tokens: &TokenManager, action: Action, language: Option<String>) -> ExitCode {
    if action == Action::ChatSession {
        return chat_session::run(tokens, language).await;
    }
    report(social::player_api(tokens, language), action).await
}

async fn report<P: SessionProvider>(api: Result<Api<P>, Failure>, action: Action) -> ExitCode {
    let shape = action.shape();
    let result = match api {
        Ok(mut api) => perform(&mut api, action, std::io::stdin(), COMMAND_TIMEOUT).await,
        Err(failure) => Err(failure),
    };
    match result {
        Ok(answer) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
        Err(failure) => shape.fail(&failure),
    }
}

#[cfg(test)]
pub(crate) mod tests;
