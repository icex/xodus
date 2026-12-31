//! `saves` as the launcher runs it: as a process, with pipes, against the
//! stand-in server. Only with `--features saves-test-server`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use saves_stand_in::{Action, Rule, StandIn};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const XUID: u64 = 0x0009_0000_0000_0001;
const OWNER: &str = "0009000000000001";
const SCID: &str = "00000000-0000-0000-0000-000012345678";
const PROFILE: &str = "0123456789abcdef0123456789abcdef";

/// One computer: a home of its own, and the same game.
struct Device {
    home: TempDir,
    url: String,
}

struct Finished {
    status: Option<i32>,
    lines: Vec<Value>,
    errors: String,
}

impl Device {
    fn new(url: String) -> Self {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("game")).unwrap();
        std::fs::create_dir(home.path().join("blobs")).unwrap();
        let config = r#"<Game><Identity Name="Fixture.Game" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"/><TitleId>12345678</TitleId></Game>"#;
        std::fs::write(home.path().join("game/MicrosoftGame.config"), config).unwrap();
        Self { home, url }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn command(&self, what: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xodus-cli"));
        command
            .args(["--profile", PROFILE, "saves", what, "--json"])
            .args(["--scid", SCID, "--family", "Fixture.Game_8wekyb3d8bbwe"])
            .arg("--game-dir")
            .arg(self.path("game"))
            .env_clear()
            .env("HOME", self.home.path())
            // A credential store that is asked for would fail here.
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .env("XODUS_SAVES_TEST_URL", &self.url)
            .env("XODUS_SAVES_TEST_OWNER", OWNER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn list(&self) -> Finished {
        finish(self.command("list").spawn().unwrap())
    }

    fn fetch(&self, into: &str) -> Finished {
        let mut command = self.command("fetch");
        finish(command.arg("--into").arg(self.path(into)).spawn().unwrap())
    }

    /// Writes one save as a launcher would, after it saw the list `seen`.
    fn push(&self, seen: &Value, name: &str, content: &[u8]) -> Command {
        let sha256: String = Sha256::digest(content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::write(self.path("blobs").join(&sha256), content).unwrap();
        let plan = json!({
            "schema": 1,
            "owner": OWNER,
            "expect": seen["containers"].as_array().unwrap().iter()
                .map(|c| json!({"name": c["name"], "etag": c["etag"]})).collect::<Vec<_>>(),
            "put": [{"name": name, "display_name": "Slot", "time": "133700000000000000",
                "blobs": [{"name": "data", "size": content.len(), "sha256": sha256,
                           "atom": null}]}],
            "delete": [],
        });
        std::fs::write(self.path("plan.json"), plan.to_string()).unwrap();
        let mut command = self.command("push");
        command
            .arg("--plan")
            .arg(self.path("plan.json"))
            .arg("--blobs")
            .arg(self.path("blobs"));
        command
    }
}

/// Waits with stdin open, as the launcher does.
fn finish(mut child: Child) -> Finished {
    let _open = child.stdin.take();
    let mut errors = String::new();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut errors)
        .unwrap();
    Finished {
        status: child.wait().unwrap().code(),
        lines: out
            .lines()
            .map(|line| serde_json::from_str(line).expect("only JSON on stdout"))
            .collect(),
        errors,
    }
}

fn content(folder: &Path) -> BTreeMap<String, Vec<u8>> {
    let snapshot = std::fs::read(folder.join("snapshot.json")).unwrap();
    let snapshot: Value = serde_json::from_slice(&snapshot).unwrap();
    let containers = snapshot["containers"].as_array().unwrap().iter();
    containers
        .map(|c| {
            let file = c["blobs"][0]["sha256"].as_str().unwrap();
            let content = std::fs::read(folder.join("blobs").join(file)).unwrap();
            (c["name"].as_str().unwrap().to_string(), content)
        })
        .collect()
}

#[test]
fn two_devices_play_in_turn_and_then_at_once() {
    let server = StandIn::start().unwrap();
    let (one, two) = (Device::new(server.url()), Device::new(server.url()));

    let empty = one.list();
    assert_eq!(empty.status, Some(0), "{}", empty.errors);
    assert_eq!(empty.lines[0]["never_saved"], true);
    let first = finish(one.push(&empty.lines[0], "slot", b"one").spawn().unwrap());
    assert_eq!(first.status, Some(0), "{}", first.errors);

    let seen = two.list();
    assert_eq!(two.fetch("first").status, Some(0));
    assert_eq!(content(&two.path("first"))["slot"], b"one");
    let second = finish(two.push(&seen.lines[0], "slot", b"two").spawn().unwrap());
    assert_eq!(second.status, Some(0), "{}", second.errors);

    // The first still believes in its own state, and must not win with it.
    let done = first.lines.last().unwrap();
    let late = finish(one.push(done, "slot", b"three").spawn().unwrap());
    assert_eq!(late.status, Some(1));
    let error = late.lines.last().unwrap();
    assert_eq!(
        *error,
        json!({"schema": 1, "event": "error", "code": "changed", "outcome": "not-done"})
    );
    assert_eq!(one.fetch("late").status, Some(0));
    assert_eq!(content(&one.path("late"))["slot"], b"two");
    assert!(server.faults().is_empty(), "{:?}", server.faults());

    // Two devices are two holders of the lock.
    let requests = server.requests();
    let holders = requests.iter().filter(|r| r.method == "PUT");
    let mut holders: Vec<&str> = holders
        .map(|r| r.header("x-xbl-lock-ext"))
        .filter(|id| !id.is_empty())
        .collect();
    holders.sort();
    holders.dedup();
    assert_eq!(holders.len(), 2);
}

#[test]
fn closing_stdin_or_a_signal_ends_a_push_and_frees_the_lock() {
    for by_signal in [false, true] {
        let server = StandIn::start().unwrap();
        let device = Device::new(server.url());
        let seen = device.list();
        // It hangs in the middle of the upload.
        let wait = Action::Wait { ms: 20_000 };
        server.rule(Rule::on("PUT", "/blob-store/", wait).after(1));
        let content = vec![7; 3 * 1024 * 1024];
        let mut child = device
            .push(&seen.lines[0], "slot", &content)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let progress = lines.find(|l| l.as_ref().unwrap().contains("progress"));
        assert!(progress.is_some());
        let started = Instant::now();
        let stdin = child.stdin.take();
        if by_signal {
            let id = child.id().to_string();
            Command::new("kill").arg(id).status().unwrap();
        } else {
            drop(stdin);
        }
        let last: Value = serde_json::from_str(&lines.last().unwrap().unwrap()).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(1));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(last["code"], "cancelled");
        assert_eq!(last["outcome"], "not-done");
        assert!(server.space(XUID, SCID, |s| s.lock.is_none() && s.containers.is_empty()));
    }
}

#[test]
fn stderr_names_nothing_that_is_private() {
    let server = StandIn::start().unwrap();
    let device = Device::new(server.url());
    server.space(XUID, SCID, |s| {
        s.put("private-name", "Private Title", &[("private-part", b"x")]);
    });
    let seen = device.list().lines.remove(0);
    for n in 0..12 {
        for action in [Action::Drop, Action::Html, Action::Cut { after: 100 }] {
            server.forget();
            let seen = device.list().lines.pop().unwrap_or_else(|| seen.clone());
            server.rule(Rule::nth(n, action));
            let content = format!("content {n}");
            let mut command = device.push(&seen, "private-name", content.as_bytes());
            // What a person sets for a report.
            command.env("XODUS_LOG", "warn");
            let result = finish(command.spawn().unwrap());
            let id = std::fs::read_to_string(
                device
                    .path(".local/state/xodus/accounts/.saves")
                    .join(format!("{PROFILE}.lock-id")),
            );
            let id = id.unwrap();
            for private in [
                "private",
                "Private",
                "stand-in-token",
                "XBL3.0",
                OWNER,
                &XUID.to_string(),
                "http",
                "127.0.0.1",
                &id,
                device.home.path().to_str().unwrap(),
            ] {
                let errors = result.errors.replace("HTTP", "");
                assert!(!errors.contains(private), "{private}: {errors}");
            }
        }
    }
}

#[test]
fn a_build_for_tests_talks_to_this_computer_only() {
    let device = Device::new(String::new());
    for url in [
        "",
        "https://titlestorage.xboxlive.com",
        "http://127.0.0.1",
        "http://127.0.0.1:80@example.org",
        "http://127.0.0.1:80/x",
        "http://localhost:80",
    ] {
        let mut command = device.command("list");
        command.env("XODUS_SAVES_TEST_URL", url);
        let result = finish(command.spawn().unwrap());
        assert_eq!((result.status, result.lines.len()), (Some(2), 0), "{url}");
    }
    let mut command = device.command("list");
    command.env_remove("XODUS_SAVES_TEST_URL");
    assert_eq!(finish(command.spawn().unwrap()).status, Some(2));
}
