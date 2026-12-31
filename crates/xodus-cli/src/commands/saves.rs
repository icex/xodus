//! The Player's saves of one game in Xbox's cloud (connected storage, what a
//! game writes with XGameSave), for a launcher that keeps them in step.
//!
//! This is sign-in and network only. Where a game keeps its saves, which side
//! is newer, what to ask the player and what to back up is the launcher's part.
//! `docs/saves.md` describes the commands, their JSON and the files.
//!
//!   saves list    what is there
//!   saves fetch   downloads it into a folder
//!   saves push    carries out a plan: uploads, changes, deletes
//!
//! `list` and `fetch` send only GET requests unless they are asked to hold the
//! service's lock. No token, user ID, container name or address goes to stderr.
//!
//! The tests run against `crates/saves-stand-in`. The real service has not been
//! tried.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use uuid::Uuid;
use xodus::api::xbox::RequestSigner;
use xodus::models::secrets::Token;
use xodus::tokens::TokenManager;

use super::presence::{
    XBOXLIVE_RELYING_PARTY, correlation_vector, end_of_input, private_dir, retry_after, termination,
};
use super::social::{
    BAD_RESPONSE, FORBIDDEN, Failure, NETWORK, NOT_DONE, SCHEMA, SIGN_IN_FAILED, THROTTLE_FALLBACK,
    THROTTLED, TIMEOUT, UNAUTHORIZED, UNAVAILABLE, UNKNOWN, diag, service_code,
    with_device_renewal,
};
use super::xblcheck::TitleIdentity;

mod service;
mod snapshot;

use service::{Access, AccessProvider, Cancel, Limits, Listing, Service, Target};
use snapshot::{Blob, Container, Folder, Plan};

// Codes that only these commands have. The rest are those of `social`.
pub const NOT_FOUND: &str = "not-found";
pub const LOCKED: &str = "locked";
pub const LOCK_LOST: &str = "lock-lost";
pub const CHANGED: &str = "changed";
pub const QUOTA: &str = "quota";
pub const NO_TITLE_IDENTITY: &str = "no-title-identity";
pub const DAMAGED: &str = "damaged";
pub const UNSUPPORTED: &str = "unsupported";
/// A file or folder of ours.
pub const LOCAL: &str = "local";
pub const CANCELLED: &str = "cancelled";
pub const WRONG_OWNER: &str = "wrong-owner";

/// The `outcome` of a push that changed some containers and no others.
pub const PARTIAL: &str = "partial";

/// The whole sign-in, several requests, ends within this.
#[cfg_attr(feature = "saves-test-server", allow(dead_code))]
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(60);
/// Bytes that hardly get smaller are a little larger as gzip.
const GZIP_ROOM: u64 = 1024 * 1024;
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

#[derive(Args)]
pub struct Common {
    #[arg(long, default_value_t = false, help = "Emit JSON")]
    json: bool,
    #[arg(
        long,
        help = "The installed game directory holding MicrosoftGame.config"
    )]
    game_dir: PathBuf,
    #[arg(long, help = "The game's service configuration ID", value_parser = parse_scid)]
    scid: Uuid,
    #[arg(
        long,
        value_name = "NAME_HASH",
        help = "The game's package family name; it has to match its config"
    )]
    family: String,
}

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "List the saves in the cloud; changes nothing")]
    List {
        #[command(flatten)]
        common: Common,
        #[arg(
            long,
            help = "Hold the service's lock meanwhile, to find out if another device has it"
        )]
        lock: bool,
    },
    #[command(about = "Download the saves into a folder; changes nothing in the cloud")]
    Fetch {
        #[command(flatten)]
        common: Common,
        #[arg(
            long,
            help = "An empty or new folder, or one that an earlier fetch left"
        )]
        into: PathBuf,
        #[arg(
            long,
            help = "A JSON file with the saves to download (default: all of them)"
        )]
        want: Option<PathBuf>,
        #[arg(long, help = "Hold the service's lock meanwhile")]
        lock: bool,
    },
    #[command(about = "Upload, replace and delete saves in the cloud, as a plan says")]
    Push {
        #[command(flatten)]
        common: Common,
        #[arg(long, help = "The JSON file with the plan")]
        plan: PathBuf,
        #[arg(long, help = "The folder with the new contents, named by SHA-256")]
        blobs: PathBuf,
    },
}

fn parse_scid(text: &str) -> Result<Uuid, String> {
    Uuid::parse_str(text)
        .ok()
        .filter(|_| text.len() == 36)
        .ok_or_else(|| "expected a GUID with dashes".into())
}

impl Action {
    fn common(&self) -> &Common {
        match self {
            Self::List { common, .. } | Self::Fetch { common, .. } | Self::Push { common, .. } => {
                common
            }
        }
    }

    pub fn shape(&self) -> Shape {
        Shape {
            kind: match self {
                Self::List { .. } => Kind::List,
                Self::Fetch { .. } => Kind::Fetch,
                Self::Push { .. } => Kind::Push,
            },
            json: self.common().json,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    List,
    Fetch,
    Push,
}

/// How a command reports, known before it starts.
#[derive(Clone, Copy)]
pub struct Shape {
    kind: Kind,
    json: bool,
}

impl Shape {
    fn failure_json(&self, failure: &Failure) -> Value {
        let mut value = match self.kind {
            Kind::List => json!({"schema": SCHEMA, "command": "saves-list", "status": "error"}),
            Kind::Fetch | Kind::Push => json!({"schema": SCHEMA, "event": "error"}),
        };
        value["code"] = failure.code.into();
        if let Some(status) = failure.http {
            value["http"] = status.into();
        }
        if let Some(seconds) = failure.retry_after {
            value["retry_after"] = seconds.into();
        }
        if self.kind == Kind::Push {
            value["outcome"] = failure.outcome.unwrap_or(NOT_DONE).into();
        }
        value
    }

    fn fail(&self, out: &mut dyn Write, failure: &Failure) -> ExitCode {
        diag("saves", failure);
        if self.json {
            line(out, &self.failure_json(failure).to_string());
        }
        ExitCode::FAILURE
    }

    /// The sign-in cannot even be looked up.
    pub fn no_sign_in(&self, detail: &str) -> ExitCode {
        let failure = Failure::new(SIGN_IN_FAILED, detail);
        self.fail(&mut std::io::stdout(), &failure)
    }
}

/// A launcher that has gone away closes stdin too, and that ends the command.
/// A failed write has nothing better to do.
fn line(out: &mut dyn Write, text: &str) {
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
}

/// The events of a fetch or a push, at most four about progress in a second.
struct Events<'o> {
    json: bool,
    out: &'o mut (dyn Write + Send),
    last: Option<Instant>,
    done: u64,
}

impl Events<'_> {
    fn tell(&mut self, event: Value) {
        if event["event"] == "progress" {
            let done = event["done"].as_u64().unwrap_or(0);
            if done <= self.done || self.last.is_some_and(|at| at.elapsed() < PROGRESS_EVERY) {
                return;
            }
            self.done = done;
            self.last = Some(Instant::now());
        }
        if self.json {
            line(self.out, &event.to_string());
        } else {
            line(self.out, &event_text(&event));
        }
    }
}

fn event_text(event: &Value) -> String {
    match event["event"].as_str().unwrap_or_default() {
        "started" => format!("{} bytes", event["total"]),
        "progress" => format!("{} of {} bytes", event["done"], event["total"]),
        "stored" => format!("stored {}", event["container"]["name"]),
        "deleted" => format!("deleted {}", event["name"]),
        other => other.to_string(),
    }
}

/// Signs in with the game's own identity, and leaves its title token out: the
/// storage service is reported to refuse one, and to take device and user.
#[cfg_attr(feature = "saves-test-server", allow(dead_code))]
struct GameSession<'a> {
    client: reqwest::Client,
    tokens: &'a TokenManager,
    identity: TitleIdentity,
}

#[async_trait]
impl AccessProvider for GameSession<'_> {
    async fn access(&mut self) -> Result<Access, Failure> {
        tokio::time::timeout(SIGN_IN_TIMEOUT, self.sign_in())
            .await
            .unwrap_or_else(|_| Err(Failure::new(TIMEOUT, "the sign-in took too long")))
    }
}

#[cfg_attr(feature = "saves-test-server", allow(dead_code))]
impl GameSession<'_> {
    async fn sign_in(&self) -> Result<Access, Failure> {
        use xodus::api::xbox::UserAuthError;
        // The user first: with nobody signed in there is nothing to ask the
        // network, and no device to register.
        let user = self.tokens.get_user_sts_token();
        let Token::Legacy(_) = user.map_err(UserAuthError::from)? else {
            return Err(Failure::new(SIGN_IN_FAILED, "unsupported user token form"));
        };
        // Pinned, a renewed token is not stored for an account that signed out
        // meanwhile.
        let tokens = self.tokens.clone().pin_user();
        let tokens = &tokens.map_err(UserAuthError::from)?;
        let client = &self.client;
        xodus::tokens::device::ensure_device_credentials(client, tokens)
            .await
            .map_err(|error| Failure::new(SIGN_IN_FAILED, error))?;
        let TitleIdentity {
            title_id,
            client_id,
        } = &self.identity;
        let identity = with_device_renewal(
            || async {
                if client_id.is_empty() {
                    xodus::auth::authenticate_win32(client, tokens, *title_id).await
                } else {
                    xodus::auth::authenticate_sisu(client, tokens, client_id, *title_id).await
                }
            },
            || xodus::tokens::device::refresh_device_credentials(client, tokens),
        )
        .await?;
        let signer = RequestSigner::from_pkcs8(&identity.key_pkcs8)
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no signing key"))?;
        let token = xodus::api::xbox::request_xsts_token(
            client,
            identity.user_token,
            Some(identity.device_token),
            None,
            XBOXLIVE_RELYING_PARTY,
            Some(&signer),
        )
        .await
        // Not `forbidden`, which is the storage service's word about a game.
        .map_err(|e| Failure::sign_in_step("Xbox authorization", e, UNAUTHORIZED))?;
        let xuid = token
            .xuid()
            .and_then(|xuid| xuid.parse().ok())
            .filter(|_| token.user_hash().is_some())
            .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "the token names no user"))?;
        Ok(Access {
            authorization: xodus::api::xbox::get_xsts_auth_header(token),
            signer,
            xuid,
        })
    }
}

/// `<Name>_<hash>` of the package, from the `Identity` in its config. The hash
/// is the first 8 bytes of the SHA-256 of the publisher in UTF-16, written in
/// Crockford's base 32.
fn family_name(config: &str) -> Option<String> {
    use quick_xml::events::Event;
    use sha2::{Digest, Sha256};
    const DIGITS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut reader = quick_xml::Reader::from_str(config);
    let (name, publisher) = loop {
        match reader.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref() == "Identity" => {
                let value = |name: &str| {
                    let found = e.try_get_attribute(name).ok()??;
                    let text = found.normalized_value(quick_xml::XmlVersion::Implicit1_0);
                    Some(text.ok()?.into_owned())
                };
                break (value("Name")?, value("Publisher")?);
            }
            Event::Eof => return None,
            _ => {}
        }
    };
    let bytes: Vec<u8> = publisher
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha256::digest(&bytes);
    let first = digest[..8]
        .iter()
        .fold(0u128, |n, b| n << 8 | u128::from(*b));
    // 64 bits and one more make 13 digits.
    let digit = |at: u32| char::from(DIGITS[(first << 1 >> (5 * at)) as usize & 31]);
    let hash: String = (0..13).rev().map(digit).collect();
    Some(format!("{name}_{hash}"))
}

/// Who the game is, from its own config. The family name goes to the service
/// with every request, so it is never one that the game does not have.
fn identity(common: &Common) -> Result<TitleIdentity, Failure> {
    let none = |why: &str| Failure::new(NO_TITLE_IDENTITY, why);
    let path = super::xblcheck::game_config_path(&common.game_dir);
    let config =
        std::fs::read_to_string(path).map_err(|_| none("the game's config cannot be read"))?;
    let family = family_name(&config).ok_or_else(|| none("the config names no package"))?;
    if !family.eq_ignore_ascii_case(&common.family) {
        return Err(none("--family is not the game's own"));
    }
    super::xblcheck::identity_from_game_dir(&common.game_dir)
        .map_err(|_| none("the config has no usable TitleId"))
}

/// Our own files of these commands: `.saves` next to the account profiles.
fn state_dir(root: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = root.join(".saves");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    private_dir(&dir, true)?;
    Ok(dir)
}

/// Who holds the service's lock, apart from the user: 32 random digits, made
/// once for a profile. With the same ones after a crash, the lock that was left
/// behind is still ours.
fn lock_id(dir: &Path, profile: &str) -> std::io::Result<String> {
    let name = format!("{profile}.lock-id");
    let path = dir.join(&name);
    let read = || {
        let id = std::fs::read_to_string(&path).ok()?;
        let valid = id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());
        valid.then_some(id)
    };
    if let Some(id) = read() {
        return Ok(id);
    }
    snapshot::write_file(dir, &name, Uuid::new_v4().simple().to_string().as_bytes())?;
    // Another command may have made one at the same time. The last one counts.
    read().ok_or_else(|| std::io::Error::other("the lock's ID cannot be read back"))
}

/// Two commands of one profile have the same lock ID, so the service cannot
/// tell them apart, and the first to end would give the lock back for both.
fn only_one(dir: &Path, profile: &str, scid: &Uuid) -> Result<std::fs::File, Failure> {
    use fs2::FileExt;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(format!("{profile}-{}.lock", scid.simple())))
        .map_err(|e| Failure::new(LOCAL, format!("our lock: {e}")))?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(Failure::new(
            LOCKED,
            "another command on this computer is syncing these saves",
        )),
        Err(e) => Err(Failure::new(LOCAL, format!("our lock: {e}"))),
    }
}

/// Set when stdin closes or a signal asks for the end.
fn cancel_on_request() -> Result<Cancel, Failure> {
    let signals =
        termination().map_err(|e| Failure::new(LOCAL, format!("cannot watch for signals: {e}")))?;
    let end = end_of_input(std::io::stdin());
    let (sender, cancel) = Cancel::new();
    tokio::spawn(async move {
        tokio::select! {
            () = end => {}
            () = signals => {}
        }
        let _ = sender.send(true);
    });
    Ok(cancel)
}

/// What is the same for the real service and for the stand-in.
struct Setup<'a> {
    provider: Box<dyn AccessProvider + 'a>,
    service: String,
    limits: Limits,
    cancel: Cancel,
    profile: &'a str,
    /// Where the account profiles are.
    root: &'a Path,
}

/// `saves`, for the signed-in Player of `--profile`.
#[cfg(not(feature = "saves-test-server"))]
pub async fn run(tokens: &TokenManager, root: &Path, action: Action) -> ExitCode {
    let shape = action.shape();
    let mut out = std::io::stdout();
    let setup = (|| {
        // The time limit of one request of the sign-in.
        let client = reqwest::Client::builder()
            .user_agent(format!("xodus-cli/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| Failure::new(LOCAL, format!("no HTTP client: {}", e.without_url())))?;
        Ok(Setup {
            provider: Box::new(GameSession {
                client,
                tokens,
                identity: identity(action.common())?,
            }),
            service: service::SERVICE.into(),
            limits: Limits::default(),
            cancel: cancel_on_request()?,
            profile: tokens.profile_id().unwrap_or("default"),
            root,
        })
    })();
    match setup {
        Ok(setup) => execute(setup, &action, &mut out).await,
        Err(failure) => shape.fail(&mut out, &failure),
    }
}

/// `saves` in a build for tests: against `saves-stand-in`, with a made-up
/// Player and no credential store. Such a build never talks to the real service.
#[cfg(feature = "saves-test-server")]
pub async fn run_with_stand_in(action: Action, profile: Option<&str>) -> ExitCode {
    let shape = action.shape();
    let mut out = std::io::stdout();
    let (Some((service, xuid)), Ok(root)) = (stand_in::settings(), xodus::profiles::root()) else {
        eprintln!("saves: this build is for tests and needs a stand-in server");
        return ExitCode::from(2);
    };
    let profile = profile.unwrap_or("default");
    if profile != "default" && !xodus::profiles::valid_id(profile) {
        eprintln!("saves: invalid account profile ID");
        return ExitCode::from(2);
    }
    let setup = identity(action.common()).and_then(|_| {
        Ok(Setup {
            provider: Box::new(stand_in::MadeUp(xuid)),
            service,
            limits: Limits::default(),
            cancel: cancel_on_request()?,
            profile,
            root: &root,
        })
    });
    match setup {
        Ok(setup) => execute(setup, &action, &mut out).await,
        Err(failure) => shape.fail(&mut out, &failure),
    }
}

#[cfg(any(test, feature = "saves-test-server"))]
mod stand_in {
    use super::*;

    /// The Player and key that `saves-stand-in` knows.
    pub struct MadeUp(pub u64);

    #[async_trait]
    impl AccessProvider for MadeUp {
        async fn access(&mut self) -> Result<Access, Failure> {
            let signer = RequestSigner::from_pkcs8(&saves_stand_in::test_key_pkcs8())
                .ok_or_else(|| Failure::new(SIGN_IN_FAILED, "no signing key"))?;
            Ok(Access {
                authorization: saves_stand_in::authorization(self.0),
                signer,
                xuid: self.0,
            })
        }
    }

    #[cfg(feature = "saves-test-server")]
    pub fn settings() -> Option<(String, u64)> {
        let url = std::env::var("XODUS_SAVES_TEST_URL").ok()?;
        let port: u16 = url.strip_prefix("http://127.0.0.1:")?.parse().ok()?;
        let owner = std::env::var("XODUS_SAVES_TEST_OWNER").ok()?;
        let xuid = u64::from_str_radix(&owner, 16).ok()?;
        (owner.len() == 16).then(|| (format!("http://127.0.0.1:{port}"), xuid))
    }
}

async fn execute(setup: Setup<'_>, action: &Action, out: &mut (dyn Write + Send)) -> ExitCode {
    let shape = action.shape();
    let mut events = Events {
        json: shape.json,
        out,
        last: None,
        done: 0,
    };
    match carry_out(setup, action, &mut events).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => shape.fail(events.out, &failure),
    }
}

async fn carry_out(
    setup: Setup<'_>,
    action: &Action,
    events: &mut Events<'_>,
) -> Result<(), Failure> {
    let common = action.common();
    let holds_lock = match action {
        Action::List { lock, .. } | Action::Fetch { lock, .. } => *lock,
        Action::Push { .. } => true,
    };
    // Reading alone leaves no trace, here neither.
    let (lock_id, _only_one) = if holds_lock {
        let local = |e| Failure::new(LOCAL, format!("our own files: {e}"));
        let dir = state_dir(setup.root).map_err(local)?;
        let one = only_one(&dir, setup.profile, &common.scid)?;
        (lock_id(&dir, setup.profile).map_err(local)?, Some(one))
    } else {
        (String::new(), None)
    };
    let target = Target {
        service: setup.service,
        scid: common.scid,
        family: common.family.clone(),
        lock_id,
    };
    let mut service = Service::new(setup.provider, target, setup.limits, setup.cancel)?;
    match action {
        Action::List { .. } => {
            let owner = service.owner().await?;
            let listing = locked(&mut service, holds_lock, async |service| {
                service.list().await
            })
            .await?;
            if events.json {
                line(events.out, &listing_json(&owner, &listing).to_string());
            } else {
                line(events.out, listing_text(&listing).trim_end());
            }
            Ok(())
        }
        Action::Fetch { into, want, .. } => {
            let want = want.as_deref().map(snapshot::read_want).transpose()?;
            let mut folder = Folder::open(into, &common.scid)?;
            folder.begin()?;
            let owner = service.owner().await?;
            let result = locked(&mut service, holds_lock, async |service| {
                fetch(service, &owner, want.as_deref(), &mut folder, events).await
            })
            .await;
            if let Err(failure) = result {
                // What is there serves the next try. Without the note it is
                // only fetched again.
                let _ = folder.keep();
                return Err(failure);
            }
            folder.finish()?;
            events.tell(json!({"event": "done", "snapshot": "snapshot.json"}));
            Ok(())
        }
        Action::Push { plan, blobs, .. } => {
            let plan = Plan::read(plan, blobs)?;
            let mut contents = snapshot::contents(blobs.clone());
            service
                .push(&plan, &mut contents, &mut |event| events.tell(event))
                .await
        }
    }
}

/// Runs `work`, with the service's lock around it if that is wanted.
async fn locked<T>(
    service: &mut Service<'_>,
    holds_lock: bool,
    work: impl AsyncFnOnce(&mut Service<'_>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let result = match holds_lock {
        true => match service.lock().await {
            Ok(_) => work(service).await,
            Err(failure) => Err(failure),
        },
        false => work(service).await,
    };
    service.release(false).await;
    result
}

fn listing_json(owner: &str, listing: &Listing) -> Value {
    let containers: Vec<Value> = listing.containers.values().map(|c| c.to_json()).collect();
    json!({
        "schema": SCHEMA,
        "command": "saves-list",
        "status": "ok",
        "owner": owner,
        "never_saved": listing.never_saved,
        "size": listing.size(),
        "containers": containers,
    })
}

fn listing_text(listing: &Listing) -> String {
    if listing.never_saved {
        return "never saved in the cloud".into();
    }
    let rows = listing.containers.values().map(|entry| {
        let time = service::time_text(entry.time).filter(|_| entry.time > 0);
        let time = time.as_deref().and_then(|t| t.get(..19));
        // Quoted: a name can hold anything.
        format!(
            "{}  {:>10}  {:?}  {:?}\n",
            time.unwrap_or("time not known     "),
            entry.size,
            entry.name,
            entry.display_name
        )
    });
    let rows: String = rows.collect();
    format!("{rows}{} bytes in all", listing.size())
}

/// Downloads into `folder`. It is complete when this returns well.
async fn fetch(
    service: &mut Service<'_>,
    owner: &str,
    want: Option<&[snapshot::Expected]>,
    folder: &mut Folder,
    events: &mut Events<'_>,
) -> Result<(), Failure> {
    let moved = || Failure::new(CHANGED, "the cloud has other saves by now");
    let listing = service.list().await?.containers;
    let wanted: Vec<service::Entry> = match want {
        None => listing.values().cloned().collect(),
        Some(want) => {
            let find = |w: &snapshot::Expected| {
                let entry = listing.get(&w.name).filter(|entry| entry.etag == w.etag);
                entry.cloned().ok_or_else(moved)
            };
            want.iter().map(find).collect::<Result<_, _>>()?
        }
    };
    let total = service::sum(wanted.iter().map(|entry| entry.size));
    if total > service::MAX_TOTAL {
        return Err(Failure::new(UNSUPPORTED, "more than can be synced"));
    }
    events.tell(json!({"schema": SCHEMA, "event": "started", "owner": owner, "total": total}));
    let mut done = 0;
    for entry in &wanted {
        fetch_container(service, entry, folder, &mut |bytes| {
            // Compressed parts can count for less than they are.
            let done = (done + bytes).min(total);
            events.tell(json!({"event": "progress", "done": done, "total": total}));
        })
        .await?;
        done += entry.size;
    }
    let after = service.list().await?.containers;
    let same = |entry: &service::Entry| {
        let now = after.get(&entry.name);
        now.is_some_and(|now| now.etag == entry.etag)
    };
    let as_many = want.is_some() || after.len() == wanted.len();
    if as_many && wanted.iter().all(same) {
        Ok(())
    } else {
        Err(moved())
    }
}

async fn fetch_container(
    service: &mut Service<'_>,
    entry: &service::Entry,
    folder: &mut Folder,
    progress: &mut (dyn FnMut(u64) + Send),
) -> Result<(), Failure> {
    let mut container = Container {
        name: entry.name.clone(),
        display_name: entry.display_name.clone(),
        etag: entry.etag.clone(),
        time: entry.time.to_string(),
        size: entry.size,
        blobs: Vec::new(),
    };
    // Parts whose size the manifest does not give. Only their sum can tell if
    // they are right.
    let mut unsure = Vec::new();
    let mut done = 0;
    let atoms = service.manifest(&entry.name).await?;
    if service::sum(atoms.iter().filter_map(|atom| atom.size)) > entry.size {
        // The limits were checked with the size in the list.
        return Err(Failure::new(CHANGED, "a save is larger than the list says"));
    }
    let mut held = 0;
    for atom in atoms {
        if let Some(blob) = folder.known(&entry.name, &entry.etag, &atom.atom) {
            done += blob.size;
            progress(done);
            container.blobs.push(Blob {
                name: atom.name,
                ..blob
            });
            continue;
        }
        let (content, is_gzip) = service
            .blob(&atom.atom, &mut |bytes| {
                done += bytes;
                progress(done);
            })
            .await?;
        match atom.size {
            Some(size) => {
                let content = snapshot::settled(content, is_gzip, size)?;
                container.blobs.push(folder.add(&atom, &content)?);
                folder.note(container.clone());
            }
            None => {
                // They are all in memory until the last one is there.
                held += content.len() as u64;
                if held > entry.size.saturating_add(GZIP_ROOM) {
                    return Err(snapshot::damaged());
                }
                unsure.push((atom, content, is_gzip));
            }
        }
    }
    if !unsure.is_empty() {
        let sure = service::sum(container.blobs.iter().map(|blob| blob.size));
        if sure + held == entry.size {
            let is_packed = |(_, content, is_gzip): &(service::Atom, Vec<u8>, bool)| {
                *is_gzip && snapshot::unpacked(content, true, service::MAX_BLOB).is_some()
            };
            if unsure.iter().any(is_packed) {
                return Err(snapshot::unclear());
            }
        } else {
            let mut left = entry.size.checked_sub(sure);
            for (_, content, is_gzip) in &mut unsure {
                let room = left.ok_or_else(snapshot::damaged)?;
                if let Some(unpacked) = snapshot::unpacked(content, *is_gzip, room) {
                    *content = unpacked;
                }
                left = room.checked_sub(content.len() as u64);
            }
            if left != Some(0) {
                return Err(snapshot::damaged());
            }
        }
        for (atom, content, _) in &unsure {
            container.blobs.push(folder.add(atom, content)?);
        }
    }
    folder.note(container);
    Ok(())
}

#[cfg(test)]
mod tests;
