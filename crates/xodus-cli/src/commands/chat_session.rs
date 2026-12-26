//! `social chat-session`: one open chat, for as long as it is open. The
//! capability is `chat-session-v1`.
//!
//! `social conversation`, `mark-read` and `send-message` sign in and open their
//! connections anew each time. Over a slow line that takes seconds. This one
//! process does the same work and keeps both, in memory only and for one Player.
//!
//! The first line on stdin names the person, for whom it gets ready to send:
//!
//!   {"xuid":"2500000000000002"}
//!
//! Each line after that is the input of one of the three commands, with its name
//! in `do` and a number:
//!
//!   {"request":1,"do":"conversation","xuid":"2500000000000002"}
//!   {"request":2,"do":"send-message","xuid":"2500000000000002","text":"Hello"}
//!   {"request":3,"do":"mark-read","conversation_id":"c0000000-...","message_id":"..."}
//!
//! and has one line as its answer: what that command writes, with the number.
//!
//!   {"request":2,"schema":1,"command":"social send-message","status":"ok",
//!    "message_id":"1200000000000000003"}
//!
//! Messages go out one after the other, in their order. The rest is done one at
//! a time as well, but beside them, so an answer can overtake another one.
//!
//! A message with `"behind":2` goes out only if the one of request 2 was the last
//! one before it and did so too. So a launcher can hand over several at once.
//!
//! What the commands promise stays. Before every message the service is asked
//! anew whether the two may write to each other: somebody can block the Player
//! at any time. A message is one POST, and nothing is sent a second time, also not
//! after a 401. So that it does not get lost on a connection that has died
//! meanwhile, that has to answer a read first, at the same time as the question.
//! Every request has the time limit of a command, from when its line was read.
//!
//! When stdin closes, which also happens when the launcher dies, the messages
//! that were handed over still go out, as with a command of their own, and then it
//! ends. SIGTERM ends it at once: only a write that has begun may still finish. A
//! message that does not go out is answered with `"outcome":"not-done"`. If it
//! cannot begin, or gets a line that makes no sense, it says so in an object
//! without `request` and with exit status 1. What has no answer by then was not
//! begun.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

use serde_json::{Map, Value};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::sync::watch;
use xodus::api::xbox::UserAuthError;
use xodus::tokens::TokenManager;

use super::messages;
use super::presence::termination;
use super::social::{
    self, Api, COMMAND_TIMEOUT, Failure, REFUSED, SIGN_IN_FAILED, SessionProvider, TIMEOUT, within,
};
use super::social_v2::{Action, INPUT_MAX, INVALID_INPUT, dispatch, finish, target};

/// One line of stdin after the first.
struct Job {
    number: u64,
    behind: Option<u64>,
    action: Action,
    input: Value,
    since: Instant,
}

impl Job {
    fn read(line: &[u8]) -> Result<Job, Failure> {
        let input = json(line)?;
        let action = match input["do"].as_str() {
            Some("conversation") => Action::Conversation,
            Some("mark-read") => Action::MarkRead,
            Some("send-message") => Action::SendMessage,
            _ => return Err(Failure::new(INVALID_INPUT, "stdin: nothing to do")),
        };
        let number = |name: &str| {
            let number = input[name].as_u64();
            number.ok_or_else(|| Failure::new(INVALID_INPUT, format!("stdin: no {name}")))
        };
        Ok(Job {
            number: number("request")?,
            behind: input.get("behind").map(|_| number("behind")).transpose()?,
            action,
            input,
            since: Instant::now(),
        })
    }

    /// Does part of it in the time that is left.
    async fn within<T>(
        &self,
        work: impl Future<Output = Result<T, Failure>>,
    ) -> Result<T, Failure> {
        within(COMMAND_TIMEOUT.saturating_sub(self.since.elapsed()), work).await
    }

    fn answer<P: SessionProvider>(
        &self,
        api: &Api<P>,
        result: Result<Map<String, Value>, Failure>,
    ) -> Value {
        let mut answer = finish(api, self.action, result).unwrap_or_else(|failure| {
            social::diag("social chat-session", &failure);
            self.action.shape().failure_json(&failure)
        });
        answer["request"] = self.number.into();
        answer
    }
}

fn json(line: &[u8]) -> Result<Value, Failure> {
    // Position only: serde quotes the text it choked on.
    serde_json::from_slice(line).map_err(|e| {
        let detail = format!("stdin: not one line of JSON at column {}", e.column());
        Failure::new(INVALID_INPUT, detail)
    })
}

/// The lines of `reader`, on a plain thread as in [`super::presence`]. One that
/// was cut off by the end is not passed on.
fn lines<R: Read + Send + 'static>(reader: R) -> UnboundedReceiver<Vec<u8>> {
    let (sender, lines) = unbounded_channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            let read = (&mut reader).take(INPUT_MAX).read_until(b'\n', &mut line);
            let is_whole = line.ends_with(b"\n") || line.len() as u64 == INPUT_MAX;
            if read.is_err() || !is_whole || sender.send(line).is_err() {
                return;
            }
        }
    });
    lines
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum End {
    No,
    /// Stdin closed. Nobody waits for a reading any more.
    Closed,
    /// Nothing begins any more.
    Now,
}

/// It has come this far.
async fn reached(ending: &mut watch::Receiver<End>, end: End) {
    let _ = ending.wait_for(|now| *now >= end).await;
}

async fn next(
    jobs: &mut UnboundedReceiver<Job>,
    ending: &mut watch::Receiver<End>,
    end: End,
) -> Option<Job> {
    tokio::select! {
        biased;
        _ = reached(ending, end) => None,
        job = jobs.recv() => job,
    }
}

async fn read_and_mark<P: SessionProvider>(
    mut api: Api<P>,
    mut jobs: UnboundedReceiver<Job>,
    mut ending: watch::Receiver<End>,
    say: &impl Fn(Value),
) {
    while let Some(job) = next(&mut jobs, &mut ending, End::Closed).await {
        api.begin();
        let work = job.within(async {
            api.check_player()?;
            dispatch(&mut api, job.action, &job.input).await
        });
        let result = if job.action.writes() {
            work.await
        } else {
            tokio::select! {
                biased;
                _ = reached(&mut ending, End::Closed) => return,
                result = work => result,
            }
        };
        say(job.answer(&api, result));
    }
}

async fn send<P: SessionProvider>(
    person: &str,
    mut api: Api<P>,
    mut jobs: UnboundedReceiver<Job>,
    mut ending: watch::Receiver<End>,
    say: &impl Fn(Value),
) {
    let too_late = || Failure::new(TIMEOUT, "it was ended before");
    let mut closing = ending.clone();
    let is_needless = async {
        reached(&mut closing, End::Closed).await;
        if !jobs.is_empty() {
            std::future::pending::<()>().await;
        }
    };
    // The sign-in and the connections for the first message. The answer is not
    // used, and what goes wrong is said when there is a message.
    tokio::select! {
        biased;
        _ = reached(&mut ending, End::Now) => {}
        _ = is_needless => {}
        _ = within(COMMAND_TIMEOUT, api.may_write(person)) => {}
    }
    // The last one, if it went out.
    let mut last = None;
    while let Some(job) = next(&mut jobs, &mut ending, End::Now).await {
        api.begin();
        let result = async {
            let (peer, text) = messages::draft(&job.input)?;
            if job.behind.is_some() && job.behind != last {
                return Err(Failure::new(REFUSED, "the one before it did not go out"));
            }
            tokio::select! {
                biased;
                _ = reached(&mut ending, End::Now) => return Err(too_late()),
                allowed = job.within(api.may_write(peer)) => allowed?,
            }
            // From here on only its time limit ends it.
            let id = job.within(api.post_text(peer, text)).await?;
            Ok(messages::receipt(id))
        }
        .await;
        last = result.is_ok().then_some(job.number);
        say(job.answer(&api, result));
    }
    api.begin();
    while let Ok(job) = jobs.try_recv() {
        say(job.answer(&api, Err(too_late())));
    }
}

/// The whole session, for any sign-in, stdin and stdout.
pub async fn serve<P: SessionProvider>(
    mut reads: Api<P>,
    mut sends: Api<P>,
    stdin: impl Read + Send + 'static,
    say: impl Fn(Value),
    stop: impl Future<Output = ()>,
) -> Result<(), Failure> {
    tokio::pin!(stop);
    let mut lines = lines(stdin);
    let first = tokio::select! {
        line = lines.recv() => line,
        _ = &mut stop => None,
    };
    let Some(first) = first else {
        return Ok(());
    };
    let first = json(&first)?;
    let person = target(&first)?;
    reads.keep_connections();
    sends.keep_connections();
    let (to_read, for_reads) = unbounded_channel();
    let (to_send, for_sends) = unbounded_channel();
    let (to_end, ending) = watch::channel(End::No);
    let sort = async move {
        let result = loop {
            let line = tokio::select! {
                line = lines.recv() => line,
                _ = &mut stop => break Ok(()),
            };
            let Some(line) = line else {
                // Without these the two end once they have done it all.
                drop((to_read, to_send));
                to_end.send_replace(End::Closed);
                tokio::select! {
                    _ = to_end.closed() => {}
                    _ = &mut stop => {}
                }
                break Ok(());
            };
            let job = match Job::read(&line) {
                Err(failure) => break Err(failure),
                Ok(job) => job,
            };
            // Whoever wrote to somebody else here has mixed up two chats.
            if job.action != Action::MarkRead && target(&job.input).ok() != Some(person) {
                break Err(Failure::new(INVALID_INPUT, "stdin: another person"));
            }
            let _ = match job.action {
                Action::SendMessage => to_send.send(job),
                _ => to_read.send(job),
            };
        };
        to_end.send_replace(End::Now);
        result
    };
    let (result, (), ()) = tokio::join!(
        sort,
        read_and_mark(reads, for_reads, ending.clone(), &say),
        send(person, sends, for_sends, ending, &say),
    );
    result
}

/// `social chat-session`.
pub async fn run(tokens: &TokenManager, language: Option<String>) -> ExitCode {
    let result = async {
        let stop = termination().map_err(|error| {
            Failure::new(SIGN_IN_FAILED, format!("cannot watch for SIGTERM: {error}"))
        })?;
        // Whoever signs in here later is somebody else.
        let tokens = tokens.clone().pin_user().map_err(UserAuthError::from)?;
        let sends = social::player_api(&tokens, language)?;
        serve(sends.beside()?, sends, std::io::stdin(), say, stop).await
    }
    .await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => Action::ChatSession.shape().fail(&failure),
    }
}

/// A launcher that went away does not read it any more.
pub fn say(answer: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{answer}").and_then(|()| out.flush());
}

#[cfg(test)]
pub(crate) mod tests;
