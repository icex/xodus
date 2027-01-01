//! The commands against `saves-stand-in`. It is strict: whatever it notes as the
//! client's fault fails the test, see [`Rig::run`].

use std::collections::BTreeMap;

use saves_stand_in::{Action as Fault, Gzip, Rule, StandIn};
use tempfile::TempDir;

use super::snapshot::digest;
use super::*;

const XUID: u64 = 0x0009_0000_0000_0001;
const OWNER: &str = "0009000000000001";
const SCID: &str = "00000000-0000-0000-0000-000012345678";
const FAMILY: &str = "Fixture.Game_8wekyb3d8bbwe";
const PROFILE: &str = "0123456789abcdef0123456789abcdef";
const CONFIG: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1">
  <Identity Name="Fixture.Game" Version="1.0.0.0"
    Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" />
  <TitleId>12345678</TitleId>
</Game>"#;

type Contents = BTreeMap<String, BTreeMap<String, Vec<u8>>>;

struct Rig {
    server: StandIn,
    dir: TempDir,
    limits: Limits,
}

struct Outcome {
    good: bool,
    lines: Vec<Value>,
    text: String,
}

impl Outcome {
    fn last(&self) -> &Value {
        self.lines.last().expect("some output")
    }

    fn code(&self) -> &str {
        self.last()["code"].as_str().unwrap_or("ok")
    }

    fn outcome(&self) -> &str {
        self.last()["outcome"].as_str().unwrap_or("none")
    }

    fn events(&self, kind: &str) -> Vec<&Value> {
        self.lines.iter().filter(|l| l["event"] == kind).collect()
    }
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let game = dir.path().join("game");
        std::fs::create_dir(&game).unwrap();
        std::fs::create_dir(dir.path().join("blobs")).unwrap();
        std::fs::write(game.join("MicrosoftGame.config"), CONFIG).unwrap();
        Self {
            server: StandIn::start().unwrap(),
            dir,
            limits: Limits {
                quiet: Duration::from_secs(20),
                quiet_upload: Duration::from_secs(20),
                grace: Duration::from_secs(2),
                release: Duration::from_secs(8),
                renew: Duration::from_secs(60),
                pause: Duration::from_millis(1),
            },
        }
    }

    /// Two saves with two parts each, and one more.
    fn filled() -> Self {
        let rig = Self::new();
        rig.server.space(XUID, SCID, |space| {
            space.put("a", "Save A", &[("one", b"a-one"), ("two", b"a-two")]);
            space.put("b", "Save B", &[("one", b"b-one"), ("two", b"b-two!")]);
            space.put("c", "Save C", &[("one", b"c-one")]);
        });
        rig
    }

    fn common(&self) -> Common {
        Common {
            json: true,
            game_dir: self.dir.path().join("game"),
            scid: SCID.parse().unwrap(),
            family: FAMILY.into(),
        }
    }

    async fn run_until(&self, action: Action, cancel: Cancel) -> Outcome {
        let mut out = Vec::new();
        let root = self.dir.path().join("accounts");
        let setup = Setup {
            provider: Box::new(stand_in::MadeUp(XUID)),
            service: self.server.url(),
            limits: self.limits,
            cancel,
            profile: PROFILE,
            root: &root,
        };
        let status = execute(setup, &action, &mut out).await;
        assert_eq!(self.server.faults(), Vec::<String>::new());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("stand-in-token"), "{text}");
        assert!(!text.contains(&XUID.to_string()), "{text}");
        let lines = text.lines().filter_map(|l| serde_json::from_str(l).ok());
        Outcome {
            good: status == ExitCode::SUCCESS,
            lines: lines.collect(),
            text,
        }
    }

    async fn run(&self, action: Action) -> Outcome {
        let (_sender, cancel) = Cancel::new();
        self.run_until(action, cancel).await
    }

    fn list_action(&self, lock: bool) -> Action {
        let common = self.common();
        Action::List { common, lock }
    }

    async fn list(&self) -> Outcome {
        self.run(self.list_action(false)).await
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join("download")
    }

    fn fetch_action(&self, want: Option<Value>, lock: bool) -> Action {
        let want = want.map(|want| {
            let path = self.dir.path().join("want.json");
            std::fs::write(&path, want.to_string()).unwrap();
            path
        });
        Action::Fetch {
            common: self.common(),
            into: self.folder(),
            want,
            lock,
        }
    }

    async fn fetch(&self) -> Outcome {
        self.run(self.fetch_action(None, false)).await
    }

    /// What a finished download holds.
    fn downloaded(&self) -> Contents {
        let text = std::fs::read(self.folder().join("snapshot.json")).unwrap();
        let snapshot: Value = serde_json::from_slice(&text).unwrap();
        assert_eq!(snapshot["schema"], 1);
        assert_eq!(snapshot["scid"], SCID);
        let mut all = Contents::new();
        for container in snapshot["containers"].as_array().unwrap() {
            let blobs = container["blobs"].as_array().unwrap().iter().map(|blob| {
                let sha256 = blob["sha256"].as_str().unwrap();
                let content = std::fs::read(self.folder().join("blobs").join(sha256)).unwrap();
                assert_eq!(digest(&content), sha256);
                assert_eq!(blob["size"], content.len());
                (blob["name"].as_str().unwrap().to_string(), content)
            });
            all.insert(container["name"].as_str().unwrap().into(), blobs.collect());
        }
        all
    }

    /// What the cloud holds.
    fn stored(&self) -> Contents {
        self.server.space(XUID, SCID, |space| {
            let names: Vec<String> = space.containers.keys().cloned().collect();
            let content = |name: String| {
                let content = space.content(&name).unwrap();
                (name, content)
            };
            names.into_iter().map(content).collect()
        })
    }

    fn etag(&self, name: &str) -> String {
        self.server
            .space(XUID, SCID, |space| space.containers[name].etag.clone())
    }

    fn atom(&self, name: &str, blob: &str) -> String {
        self.server.space(XUID, SCID, |space| {
            let atoms = &space.containers[name].atoms;
            atoms.iter().find(|a| a.name == blob).unwrap().atom.clone()
        })
    }

    /// The list as a launcher would expect it now.
    fn expect(&self) -> Value {
        let names = self.stored().into_keys();
        names
            .map(|name| json!({"name": name, "etag": self.etag(&name)}))
            .collect()
    }

    /// A blob for a plan. Without an atom its content is put in the folder.
    fn blob(&self, name: &str, content: &[u8], atom: Option<String>) -> Value {
        let sha256 = digest(content);
        if atom.is_none() {
            let path = self.dir.path().join("blobs").join(&sha256);
            std::fs::write(path, content).unwrap();
        }
        json!({"name": name, "size": content.len(), "sha256": sha256, "atom": atom})
    }

    fn plan(&self, put: Value, delete: Value) -> Value {
        json!({"schema": 1, "owner": OWNER, "expect": self.expect(),
               "put": put, "delete": delete})
    }

    /// Changes one part of `a`, adds `d`, deletes `b`, leaves `c`.
    fn usual_plan(&self) -> Value {
        let kept = self.atom("a", "one");
        let put = json!([
            {"name": "d", "display_name": "Save D", "time": "133700000000000001",
             "blobs": [self.blob("one", b"d-one", None), self.blob("two", b"", None)]},
            {"name": "a", "display_name": "Save A, later", "time": "133700000000000000",
             "blobs": [self.blob("one", b"a-one", Some(kept)),
                       self.blob("two", b"a-two, changed", None)]},
        ]);
        self.plan(put, json!(["b"]))
    }

    fn push_action(&self, plan: &Value) -> Action {
        let path = self.dir.path().join("plan.json");
        std::fs::write(&path, plan.to_string()).unwrap();
        Action::Push {
            common: self.common(),
            plan: path,
            blobs: self.dir.path().join("blobs"),
        }
    }

    async fn push(&self, plan: &Value) -> Outcome {
        self.run(self.push_action(plan)).await
    }

    /// The requests so far, as `METHOD what`.
    fn requests(&self) -> Vec<String> {
        let requests = self.server.requests();
        requests
            .iter()
            .map(|r| {
                let what = r.path.split_once(SCID).map_or("", |(_, rest)| rest);
                let what = match what {
                    "" => "list",
                    "/lock" => "lock",
                    _ if r.path.starts_with("/blob-store/") => "block",
                    _ if what.starts_with("/atoms/") && r.query.contains("commit") => "commit",
                    _ if what.starts_with("/atoms/") => "atom",
                    _ if what.ends_with(",binary") => "blob",
                    _ => what.trim_start_matches('/'),
                };
                format!("{} {what}", r.method)
            })
            .collect()
    }

    fn count(&self, request: &str) -> usize {
        self.requests().iter().filter(|r| *r == request).count()
    }

    fn is_locked(&self) -> bool {
        self.server.space(XUID, SCID, |space| space.lock.is_some())
    }
}

fn target(before: &Contents) -> Contents {
    let mut after = before.clone();
    after.remove("b");
    let part = |name: &str, content: &[u8]| (name.to_string(), content.to_vec());
    after.insert(
        "a".into(),
        [part("one", b"a-one"), part("two", b"a-two, changed")].into(),
    );
    after.insert("d".into(), [part("one", b"d-one"), part("two", b"")].into());
    after
}

// ----- list ------------------------------------------------------------------

#[tokio::test]
async fn a_list_is_one_document_and_sends_only_gets() {
    let rig = Rig::filled();
    let result = rig.list().await;
    assert!(result.good);
    assert_eq!(result.lines.len(), 1);
    let list = result.last();
    assert_eq!(list["schema"], 1);
    assert_eq!(list["command"], "saves-list");
    assert_eq!(list["status"], "ok");
    assert_eq!(list["owner"], OWNER);
    assert_eq!(list["never_saved"], false);
    assert_eq!(list["size"], 26);
    assert_eq!(
        list["containers"][0],
        json!({"name": "a", "display_name": "Save A", "etag": rig.etag("a"),
               "time": "133651611225700000", "size": 10})
    );
    assert_eq!(rig.requests(), ["GET list"]);
    // Nothing of ours is written for it either.
    assert!(!rig.dir.path().join("accounts").exists());
}

#[tokio::test]
async fn a_list_with_the_lock_takes_it_and_gives_it_back() {
    let rig = Rig::filled();
    assert!(rig.run(rig.list_action(true)).await.good);
    assert_eq!(rig.requests(), ["PUT lock", "GET list", "DELETE lock"]);
    assert!(!rig.is_locked());
    let told = rig.server.space(XUID, SCID, |space| space.told_uploaded);
    assert_eq!(told, Some(false));

    rig.server.forget();
    rig.server.space(XUID, SCID, |space| space.lose_lock(true));
    let result = rig.run(rig.list_action(true)).await;
    assert_eq!((result.good, result.code()), (false, LOCKED));
    assert_eq!(result.last()["http"], 409);
    assert_eq!(rig.requests(), ["PUT lock"]);
}

#[tokio::test]
async fn the_lock_has_one_id_for_a_profile_and_one_command_at_a_time() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::filled();
    rig.run(rig.list_action(true)).await;
    rig.run(rig.list_action(true)).await;
    let ids: Vec<String> = rig
        .server
        .requests()
        .iter()
        .map(|r| r.header("x-xbl-lock-ext").to_string())
        .collect();
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");

    let dir = rig.dir.path().join("accounts/.saves");
    let file = dir.join(format!("{PROFILE}.lock-id"));
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&dir), mode(&file)), (0o700, 0o600));
    assert_eq!(
        ids[0],
        format!("{}_{XUID}", std::fs::read_to_string(&file).unwrap())
    );
    assert_ne!(lock_id(&dir, "default").unwrap(), ids[0][..32]);

    rig.server.forget();
    let _other = only_one(&dir, PROFILE, &SCID.parse().unwrap());
    let result = rig.run(rig.list_action(true)).await;
    assert_eq!(result.code(), LOCKED);
    assert!(rig.requests().is_empty());
    // Reading without the lock does not mind.
    assert!(rig.list().await.good);
}

#[tokio::test]
async fn never_saved_is_only_what_the_service_calls_so() {
    let rig = Rig::new();
    let result = rig.list().await;
    assert!(result.good);
    assert_eq!(result.last()["never_saved"], true);
    assert_eq!(result.last()["containers"], json!([]));

    for body in ["", r#"{"code":2006}"#, r#"{"code":null}"#, "2005"] {
        rig.server.rule(Rule::nth(0, status(404, body)));
        assert_eq!(rig.list().await.code(), NOT_FOUND, "{body}");
    }
}

fn status(status: u16, body: &str) -> Fault {
    Fault::Answer {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

#[tokio::test]
async fn every_refusal_has_its_code() {
    let rig = Rig::filled();
    for (number, code) in [
        (302, BAD_RESPONSE),
        (400, BAD_RESPONSE),
        (403, FORBIDDEN),
        (404, NOT_FOUND),
        (408, TIMEOUT),
        (409, LOCKED),
        (412, CHANGED),
        (413, QUOTA),
        (500, UNAVAILABLE),
        (503, UNAVAILABLE),
    ] {
        rig.server.rule(Rule::nth(0, status(number, "")));
        let result = rig.list().await;
        assert_eq!((result.good, result.code()), (false, code), "{number}");
        assert_eq!(result.last()["http"], number);
        assert_eq!(result.last()["command"], "saves-list");
        assert_eq!(result.last()["status"], "error");
        assert!(result.last().get("outcome").is_none());
        assert_eq!(rig.count("GET list"), 1, "{number}: asked again");
        rig.server.forget();
    }
    for (header, expected) in [(Some("17"), 17), (None, THROTTLE_FALLBACK)] {
        let headers = header.map(|v| ("Retry-After".to_string(), v.to_string()));
        rig.server.rule(Rule::nth(
            0,
            Fault::Answer {
                status: 429,
                headers: headers.into_iter().collect(),
                body: String::new(),
            },
        ));
        let result = rig.list().await;
        assert_eq!(result.code(), THROTTLED);
        assert_eq!(result.last()["retry_after"], expected);
    }
}

#[tokio::test]
async fn a_401_earns_one_new_token() {
    let rig = Rig::filled();
    rig.server.rule(Rule::nth(0, status(401, "")));
    assert!(rig.list().await.good);
    assert_eq!(rig.count("GET list"), 2);
    rig.server.forget();
    rig.server.rule(Rule::nth(0, status(401, "")));
    rig.server.rule(Rule::nth(0, status(401, "")));
    assert_eq!(rig.list().await.code(), UNAUTHORIZED);
    assert_eq!(rig.count("GET list"), 2);
}

#[tokio::test]
async fn a_list_that_is_cut_or_something_else_is_not_an_empty_one() {
    let rig = Rig::filled();
    for (fault, code) in [
        (Fault::Drop, NETWORK),
        (Fault::LoseAnswer, NETWORK),
        (Fault::Cut { after: 20 }, NETWORK),
        (Fault::Cut { after: 200 }, NETWORK),
        (Fault::Html, BAD_RESPONSE),
        (status(200, ""), BAD_RESPONSE),
        (status(204, ""), BAD_RESPONSE),
        (status(200, "{}"), BAD_RESPONSE),
        (status(200, "null"), BAD_RESPONSE),
        (status(200, r#"{"blobs":[]}"#), BAD_RESPONSE),
    ] {
        rig.server.rule(Rule::nth(0, fault));
        let result = rig.list().await;
        assert_eq!((result.good, result.code()), (false, code));
    }
    let mut rig = rig;
    rig.limits.quiet = Duration::from_millis(100);
    rig.server.rule(Rule::nth(0, Fault::Wait { ms: 5000 }));
    assert_eq!(rig.list().await.code(), TIMEOUT);

    let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", nobody.local_addr().unwrap());
    drop(nobody);
    let target = Target {
        service: address,
        scid: SCID.parse().unwrap(),
        family: FAMILY.into(),
        lock_id: String::new(),
    };
    let provider = Box::new(stand_in::MadeUp(XUID));
    let mut service = Service::new(provider, target, rig.limits, Cancel::new().1).unwrap();
    let failure = service.list().await.unwrap_err();
    // Never sent, so there is nothing to look up.
    assert_eq!((failure.code, failure.outcome), (NETWORK, None));
}

#[tokio::test]
async fn pages_are_read_to_the_end_or_the_list_is_none() {
    let rig = Rig::new();
    rig.server.space(XUID, SCID, |space| {
        for n in 0..7 {
            space.put(&format!("slot {n}"), "", &[("data", b"x")]);
        }
    });
    rig.server.set(|s| s.page = 3);
    let result = rig.list().await;
    assert_eq!(result.last()["containers"].as_array().unwrap().len(), 7);
    assert_eq!(rig.count("GET list"), 3);

    for change in [
        |s: &mut saves_stand_in::Settings| s.leave_out = 1,
        |s: &mut saves_stand_in::Settings| s.repeat_token = true,
        |s: &mut saves_stand_in::Settings| s.repeat_record = true,
    ] {
        rig.server.set(|s| {
            *s = Default::default();
            s.page = 3;
            change(s);
        });
        rig.server.forget();
        assert_eq!(rig.list().await.code(), BAD_RESPONSE);
        assert!(rig.count("GET list") <= 3);
    }
    // One more save while the pages are read.
    rig.server.set(|s| {
        *s = Default::default();
        s.page = 3;
    });
    let name = "slot 9".into();
    rig.server.rule(Rule::nth(1, Fault::Change { name }));
    assert_eq!(rig.list().await.code(), BAD_RESPONSE);
}

#[tokio::test]
async fn records_that_cannot_be_used_are_said_so() {
    let good = json!({"fileName": "x,savedGame", "displayName": null, "eTag": "e",
        "size": 1});
    let rig = Rig::new();
    let answer = |records: Vec<Value>| {
        let count = records.len();
        let page = json!({"blobs": records, "pagingInfo": {"totalItems": count}});
        Rule::nth(0, status(200, &page.to_string()))
    };
    rig.server.rule(answer(vec![good.clone()]));
    let result = rig.list().await;
    // The other spellings, and no time.
    let expected = json!({"name": "x", "display_name": "", "etag": "e", "time": "0", "size": 1});
    assert_eq!(result.last()["containers"][0], expected);

    let with = |key: &str, value: Value| {
        let mut record = good.clone();
        record[key] = value;
        record
    };
    for (record, code) in [
        (with("fileName", json!("x")), UNSUPPORTED),
        (with("fileName", json!("x,binary")), UNSUPPORTED),
        (with("fileName", json!(",savedgame")), UNSUPPORTED),
        (with("fileName", json!("../x,savedgame")), UNSUPPORTED),
        (with("fileName", json!("a\\b,savedgame")), UNSUPPORTED),
        (with("fileName", json!("ü")), UNSUPPORTED),
        (with("fileName", Value::Null), BAD_RESPONSE),
        (with("eTag", json!("")), BAD_RESPONSE),
        (with("eTag", json!("a\nb")), BAD_RESPONSE),
        (with("size", json!(-1)), BAD_RESPONSE),
        (with("size", json!("1")), BAD_RESPONSE),
        (with("clientFileTime", json!("yesterday")), BAD_RESPONSE),
    ] {
        rig.server.rule(answer(vec![record.clone()]));
        assert_eq!(rig.list().await.code(), code, "{record}");
    }
    let twin = |name: &str| with("fileName", json!(name));
    rig.server
        .rule(answer(vec![twin("x,savedgame"), twin("X,savedgame")]));
    assert_eq!(rig.list().await.code(), UNSUPPORTED);
}

#[tokio::test]
async fn a_list_for_people() {
    let rig = Rig::filled();
    let mut action = rig.list_action(false);
    if let Action::List { common, .. } = &mut action {
        common.json = false;
    }
    let result = rig.run(action).await;
    assert!(result.good);
    assert!(
        result
            .text
            .starts_with("2024-07-11T08:45:22          10  \"a\"  \"Save A\"\n"),
        "{}",
        result.text
    );
    assert!(result.text.ends_with("26 bytes in all\n"));
}

// ----- fetch -----------------------------------------------------------------

#[tokio::test]
async fn a_fetch_brings_everything_with_gets_only() {
    for as_map in [false, true] {
        for gzip in [Gzip::No, Gzip::Said, Gzip::Silent] {
            let rig = Rig::filled();
            rig.server.space(XUID, SCID, |space| {
                space.put("deep/näme %2F", "", &[("empty", b"")]);
            });
            rig.server.set(|s| {
                s.manifest_as_map = as_map;
                s.gzip = gzip;
            });
            let result = rig.fetch().await;
            assert!(result.good, "{as_map} {gzip:?}: {}", result.text);
            assert_eq!(rig.downloaded(), rig.stored());
            assert!(!rig.folder().join("part.json").exists());
            assert!(rig.requests().iter().all(|r| r.starts_with("GET ")));
            assert_eq!(result.lines[0]["event"], "started");
            assert_eq!(result.lines[0]["owner"], OWNER);
            assert_eq!(result.lines[0]["total"], 26);
            assert_eq!(
                *result.last(),
                json!({"event": "done", "snapshot": "snapshot.json"})
            );
        }
    }
}

#[tokio::test]
async fn a_gzip_file_of_the_games_own_stays_one() {
    use std::io::Write as _;
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    packed.write_all(b"the game packed this").unwrap();
    let packed = packed.finish().unwrap();
    for as_map in [false, true] {
        let rig = Rig::new();
        rig.server
            .space(XUID, SCID, |s| s.put("a", "", &[("data", &packed)]));
        rig.server.set(|s| s.manifest_as_map = as_map);
        for gzip in [Gzip::No, Gzip::Said] {
            rig.server.set(|s| s.gzip = gzip);
            assert!(rig.fetch().await.good);
            assert_eq!(rig.downloaded()["a"]["data"], packed);
            std::fs::remove_dir_all(rig.folder()).unwrap();
        }
    }
}

/// The size fits the compressed bytes, and the answer says that they are that. It
/// cannot be told what the game has saved, so nothing is taken for it.
#[tokio::test]
async fn compressed_bytes_are_never_taken_for_the_save() {
    for as_map in [false, true] {
        let rig = Rig::filled();
        rig.server.set(|s| {
            s.manifest_as_map = as_map;
            s.gzip = Gzip::Counted;
        });
        assert_eq!(rig.fetch().await.code(), UNSUPPORTED, "{as_map}");
        assert!(!rig.folder().join("snapshot.json").exists());
    }
}

/// Sizes that no save has are no reason to panic, to count wrong, or to hold
/// more than was said.
#[tokio::test]
async fn sizes_that_cannot_be_are_refused() {
    let record = |name: &str, size: u64| {
        json!({"fileName": format!("{name},savedgame"), "displayName": "", "etag": "e",
               "size": size})
    };
    let page = json!({"blobs": [record("a", u64::MAX), record("b", 2)],
                      "pagingInfo": {"totalItems": 2}});
    let rig = Rig::filled();
    for _ in 0..2 {
        rig.server
            .rule(Rule::on("GET", "maxItems", status(200, &page.to_string())));
    }
    assert_eq!(rig.list().await.last()["size"], u64::MAX);
    assert_eq!(rig.fetch().await.code(), UNSUPPORTED);

    // One save has more in it than the list says.
    let rig = Rig::filled();
    let part = |name: &str| json!({"name": name, "atom": rig.atom("a", "one"), "size": 6});
    let manifest = json!({"atoms": [part("one"), part("two")]}).to_string();
    rig.server
        .rule(Rule::on("GET", "savedgames/a", status(200, &manifest)));
    assert_eq!(rig.fetch().await.code(), CHANGED);
    assert_eq!(rig.count("GET blob"), 0);

    // The same where only the bytes themselves can tell.
    let rig = Rig::filled();
    rig.server.set(|s| s.manifest_as_map = true);
    let large = "x".repeat(3 << 20);
    rig.server
        .rule(Rule::on("GET", ",binary", status(200, &large)));
    assert_eq!(rig.fetch().await.code(), DAMAGED);
    assert_eq!(rig.count("GET blob"), 1);
}

#[tokio::test]
async fn a_part_of_another_size_is_damaged() {
    for as_map in [false, true] {
        for wrong in ["b-on", "b-one and more", "\u{1f}\u{8b}"] {
            let rig = Rig::filled();
            rig.server.set(|s| s.manifest_as_map = as_map);
            let part = rig.atom("b", "one");
            rig.server.rule(Rule::on("GET", &part, status(200, wrong)));
            assert_eq!(rig.fetch().await.code(), DAMAGED, "{as_map} {wrong}");
            assert!(!rig.folder().join("snapshot.json").exists());
        }
    }
}

#[tokio::test]
async fn a_fetch_goes_on_after_a_cut_at_any_request() {
    let count = {
        let rig = Rig::filled();
        rig.fetch().await;
        rig.requests().len()
    };
    // Two lists, three manifests, five parts.
    assert_eq!(count, 10);
    for n in 0..count {
        for fault in [Fault::Drop, Fault::Cut { after: 48 }] {
            let rig = Rig::filled();
            rig.server.rule(Rule::nth(n, fault));
            let result = rig.fetch().await;
            assert_eq!(result.code(), NETWORK, "{n}");
            assert!(result.last().get("outcome").is_none());
            assert!(!rig.folder().join("snapshot.json").exists());
            let first = rig.count("GET blob");
            rig.server.forget();
            assert!(rig.fetch().await.good, "{n}");
            assert_eq!(rig.downloaded(), rig.stored());
            // What was there is not fetched again; the one that was cut is.
            let cut_a_part = usize::from(first + rig.count("GET blob") == 6);
            assert_eq!(first + rig.count("GET blob"), 5 + cut_a_part, "{n}");
        }
    }
}

#[tokio::test]
async fn a_folder_is_used_again_only_as_far_as_it_is_right() {
    let rig = Rig::filled();
    assert!(rig.fetch().await.good);
    // One save is newer, and one file was changed by somebody.
    rig.server
        .space(XUID, SCID, |s| s.put("c", "", &[("one", b"c-new")]));
    let spoilt = rig.folder().join("blobs").join(digest(b"a-one"));
    std::fs::write(&spoilt, b"A-one").unwrap();
    std::fs::write(rig.folder().join(".new-left-behind"), b"x").unwrap();
    rig.server.forget();
    assert!(rig.fetch().await.good);
    assert_eq!(rig.count("GET blob"), 2);
    assert_eq!(rig.downloaded(), rig.stored());
    assert!(!rig.folder().join(".new-left-behind").exists());
    assert_eq!(rig.folder().join("blobs").read_dir().unwrap().count(), 5);

    // An unreadable note costs time, no more.
    std::fs::write(rig.folder().join("snapshot.json"), b"{").unwrap();
    assert!(rig.fetch().await.good);
    assert_eq!(rig.downloaded(), rig.stored());
}

#[tokio::test]
async fn a_folder_with_something_else_is_left_alone() {
    for name in ["mine.txt", "blobs", "snapshot.json"] {
        let rig = Rig::filled();
        std::fs::create_dir(rig.folder()).unwrap();
        let path = rig.folder().join(name);
        // A file for the folder, and a link for the files.
        if name == "snapshot.json" {
            std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        } else {
            std::fs::write(&path, b"mine").unwrap();
        }
        let result = rig.fetch().await;
        assert_eq!(result.code(), LOCAL, "{name}");
        assert!(rig.requests().is_empty());
        assert_eq!(rig.folder().read_dir().unwrap().count(), 1);
    }
}

#[tokio::test]
async fn only_wanted_saves_are_fetched_and_only_as_they_were() {
    let rig = Rig::filled();
    let want = |etag: String| json!({"schema": 1, "containers": [{"name": "b", "etag": etag}]});
    let good = want(rig.etag("b"));
    let result = rig.run(rig.fetch_action(Some(good.clone()), false)).await;
    assert!(result.good);
    assert_eq!(result.lines[0]["total"], 11);
    assert_eq!(rig.downloaded().keys().collect::<Vec<_>>(), ["b"]);

    let old = rig.run(rig.fetch_action(Some(want("old".into())), false));
    assert_eq!(old.await.code(), CHANGED);
    // Another save that changes meanwhile does not matter, this one does.
    for (name, code) in [("a", "ok"), ("new", "ok"), ("b", CHANGED)] {
        rig.server
            .rule(Rule::on("GET", "maxItems", Fault::Change { name: name.into() }).after(1));
        let action = rig.fetch_action(Some(good.clone()), false);
        assert_eq!(rig.run(action).await.code(), code, "{name}");
    }
    for wrong in [
        json!({}),
        json!({"schema": 2, "containers": []}),
        json!({"schema": 1, "containers": [{"name": "b", "etag": "x"}, {"name": "b", "etag": "x"}]}),
    ] {
        let action = rig.fetch_action(Some(wrong), false);
        assert_eq!(rig.run(action).await.code(), LOCAL);
    }
}

#[tokio::test]
async fn a_whole_fetch_is_one_state_of_the_cloud() {
    for name in ["a", "new"] {
        let rig = Rig::filled();
        let name = name.to_string();
        rig.server
            .rule(Rule::on("GET", "maxItems", Fault::Change { name }).after(1));
        let result = rig.fetch().await;
        assert_eq!(result.code(), CHANGED);
        assert!(!rig.folder().join("snapshot.json").exists());
    }
}

#[tokio::test]
async fn a_fetch_of_nothing_is_an_empty_state() {
    let rig = Rig::new();
    assert!(rig.fetch().await.good);
    assert!(rig.downloaded().is_empty());
}

#[tokio::test]
async fn a_fetch_with_the_lock_notices_when_it_is_lost() {
    let mut rig = Rig::filled();
    rig.limits.renew = Duration::ZERO;
    assert!(rig.run(rig.fetch_action(None, true)).await.good);
    assert!(!rig.is_locked());
    assert!(rig.count("PUT lock") > 5);
    std::fs::remove_dir_all(rig.folder()).unwrap();
    rig.server.forget();
    rig.server.rule(Rule::nth(6, Fault::GiveLockAway));
    let result = rig.run(rig.fetch_action(None, true)).await;
    assert_eq!(result.code(), LOCK_LOST);
    assert_eq!(rig.count("DELETE lock"), 0);
}

// ----- push ------------------------------------------------------------------

#[tokio::test]
async fn a_push_does_things_in_this_order() {
    let rig = Rig::filled();
    let before = rig.stored();
    let untouched = rig.etag("c");
    let result = rig.push(&rig.usual_plan()).await;
    assert!(result.good, "{}", result.text);
    assert_eq!(rig.stored(), target(&before));
    assert_eq!(rig.etag("c"), untouched);
    #[rustfmt::skip]
    assert_eq!(rig.requests(), [
        "PUT lock", "GET list",
        "GET savedgames/a", "POST atom", "PUT block", "POST commit",
        "PUT lock", "PUT savedgames/a", "GET list", "GET savedgames/a",
        "POST atom", "PUT block", "POST commit", "POST atom", "POST commit",
        "PUT lock", "PUT savedgames/d", "GET list", "GET savedgames/d",
        "PUT lock", "DELETE savedgames/b", "GET list",
        "GET list", "DELETE lock",
    ]);
    assert!(!rig.is_locked());
    let told = rig.server.space(XUID, SCID, |space| space.told_uploaded);
    assert_eq!(told, Some(true));

    let kinds: Vec<&str> = result
        .lines
        .iter()
        .filter_map(|l| l["event"].as_str())
        .filter(|kind| *kind != "progress")
        .collect();
    assert_eq!(kinds, ["started", "stored", "stored", "deleted", "done"]);
    assert_eq!(
        result.lines[0],
        json!({"schema": 1, "event": "started", "owner": OWNER, "total": 19,
               "quota": 268_435_456})
    );
    let stored = &result.events("stored")[0]["container"];
    assert_eq!(stored["name"], "a");
    assert_eq!(stored["etag"], rig.etag("a"));
    assert_eq!(stored["time"], "133700000000000000");
    assert_eq!(stored["size"], 19);
    assert_eq!(stored["blobs"][0]["atom"], rig.atom("a", "one"));
    assert_eq!(stored["blobs"][1]["atom"], rig.atom("a", "two"));
    assert_eq!(stored["blobs"][1]["sha256"], digest(b"a-two, changed"));
    assert_eq!(result.events("deleted")[0]["name"], "b");
    assert_eq!(result.last()["released"], true);
    let names: Vec<&Value> = result.last()["containers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["name"])
        .collect();
    assert_eq!(names, ["a", "c", "d"]);

    let requests = rig.server.requests();
    let put = |name: &str| {
        let find = |r: &&saves_stand_in::Request| r.method == "PUT" && r.path.ends_with(name);
        requests.iter().find(find).unwrap()
    };
    assert_eq!(put("/a").value("displayName").unwrap(), "Save A, later");
    assert_eq!(
        put("/a").value("clientFileTime").unwrap(),
        "2024-09-05T08:53:20.0000000Z"
    );
    assert!(!put("/a").header("if-match").is_empty());
    assert!(put("/d").header("if-match").is_empty());
}

#[tokio::test]
async fn a_large_part_goes_up_in_blocks() {
    let content: Vec<u8> = (0..2_600_000u32).map(|n| (n * 7 / 5) as u8).collect();
    let mut rig = Rig::new();
    rig.limits.renew = Duration::ZERO;
    let put = json!([{"name": "big", "display_name": "", "time": "0",
        "blobs": [rig.blob("data", &content, None)]}]);
    let result = rig.push(&rig.plan(put, json!([]))).await;
    assert!(result.good, "{}", result.text);
    assert_eq!(rig.stored()["big"]["data"], content);
    assert_eq!(rig.count("PUT block"), 3);
    // Renewed between the blocks, too.
    assert!(rig.count("PUT lock") >= 6);
    let progress = result.events("progress");
    assert!(progress.len() <= 3);
    assert!(progress.iter().all(|p| p["total"] == content.len()));
}

#[tokio::test]
async fn a_push_that_may_not_begin_changes_nothing() {
    let rig = Rig::filled();
    let before = rig.stored();
    let mut other = rig.usual_plan();
    other["owner"] = "0009000000000002".into();
    let result = rig.push(&other).await;
    assert_eq!((result.code(), result.outcome()), (WRONG_OWNER, NOT_DONE));
    assert!(rig.requests().is_empty());

    // The cloud's list is not the one the launcher saw.
    let expect = rig.expect();
    let all = expect.as_array().unwrap();
    let mut old = all.clone();
    old[2]["etag"] = "old".into();
    let more = [all.clone(), vec![json!({"name": "e", "etag": "x"})]].concat();
    for wrong in [json!([all[0], all[1]]), json!(old), json!(more)] {
        let mut plan = rig.usual_plan();
        plan["expect"] = wrong;
        rig.server.forget();
        let result = rig.push(&plan).await;
        assert_eq!((result.code(), result.outcome()), (CHANGED, NOT_DONE));
        assert_eq!(rig.requests(), ["PUT lock", "GET list", "DELETE lock"]);
    }

    // 26 bytes, less the 10 and 11 of a and b, and 19 and 5 new ones.
    rig.server.set(|s| s.quota = Some(28));
    rig.server.forget();
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (QUOTA, NOT_DONE));
    assert_eq!(rig.requests(), ["PUT lock", "GET list", "DELETE lock"]);
    let told = rig.server.space(XUID, SCID, |space| space.told_uploaded);
    assert_eq!(told, Some(false));
    assert_eq!(rig.stored(), before);
    rig.server.set(|s| s.quota = None);
    let result = rig.push(&rig.usual_plan()).await;
    assert!(result.good);
    assert_eq!(result.lines[0]["quota"], 256 * 1024 * 1024);
}

#[tokio::test]
async fn a_part_that_should_stay_has_to_be_there() {
    let rig = Rig::filled();
    let before = rig.stored();
    for wrong in [rig.atom("b", "one"), Uuid::new_v4().to_string()] {
        let blobs = json!([rig.blob("one", b"a-one", Some(wrong))]);
        let put = json!([{"name": "a", "display_name": "", "time": "0", "blobs": blobs}]);
        let result = rig.push(&rig.plan(put, json!([]))).await;
        assert_eq!((result.code(), result.outcome()), (CHANGED, NOT_DONE));
    }
    assert_eq!(rig.stored(), before);
}

#[tokio::test]
async fn a_plan_is_checked_before_anything_is_sent() {
    let rig = Rig::filled();
    let good = rig.usual_plan();
    let change = |path: &str, value: Value| {
        let mut plan = good.clone();
        *plan.pointer_mut(path).unwrap() = value;
        plan
    };
    let long = "x".repeat(64);
    for (plan, code) in [
        (json!([]), LOCAL),
        (change("/schema", json!(2)), LOCAL),
        (change("/owner", json!("1")), LOCAL),
        (change("/put/0/name", json!("a/../b")), UNSUPPORTED),
        (change("/put/0/name", json!("C")), UNSUPPORTED),
        (change("/put/0/name", json!("a")), LOCAL),
        (change("/put/0/name", json!("b")), LOCAL),
        (change("/put/0/time", json!("now")), LOCAL),
        (change("/put/0/time", json!("18446744073709551615")), LOCAL),
        (change("/put/0/blobs/0/name", json!(long)), UNSUPPORTED),
        (change("/put/0/blobs/0/name", json!("two")), LOCAL),
        (change("/put/0/blobs/0/name", json!("TWO")), UNSUPPORTED),
        (change("/put/0/blobs/0/size", json!(4)), LOCAL),
        (
            change("/put/0/blobs/0/size", json!(1u64 << 40)),
            UNSUPPORTED,
        ),
        (
            change("/put/0/blobs/0/sha256", json!("../plan.json")),
            LOCAL,
        ),
        (change("/put/0/blobs/0/sha256", json!(digest(b"no"))), LOCAL),
        (change("/put/0/blobs/0/atom", json!(SCID)), LOCAL),
        (change("/put/1/blobs/0/atom", json!("x")), LOCAL),
        (change("/delete/0", json!("e")), LOCAL),
    ] {
        let result = rig.push(&plan).await;
        assert_eq!(
            (result.code(), result.outcome()),
            (code, NOT_DONE),
            "{plan}"
        );
    }
    assert!(rig.requests().is_empty());
    std::fs::write(
        rig.dir.path().join("blobs").join(digest(b"d-one")),
        b"D-one",
    )
    .unwrap();
    assert_eq!(rig.run(rig.push_action(&good)).await.code(), LOCAL);
    assert!(rig.requests().is_empty());
}

#[tokio::test]
async fn an_upload_goes_to_a_storage_host_or_nowhere() {
    let elsewhere = StandIn::start().unwrap();
    let rig = Rig::filled();
    let before = rig.stored();
    rig.server.set(|s| s.blob_host = Some(elsewhere.url()));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (BAD_RESPONSE, NOT_DONE));
    assert!(elsewhere.requests().is_empty());
    assert_eq!(rig.stored(), before);
    assert!(!rig.is_locked());
}

#[tokio::test]
async fn a_part_is_tried_three_times_under_new_ids() {
    for (part, count) in [("/blob-store/", 3), ("/atoms/", 3)] {
        let rig = Rig::filled();
        let before = rig.stored();
        for _ in 0..2 {
            let fault = Rule::on("", part, status(503, ""));
            rig.server.rule(fault);
        }
        assert!(rig.push(&rig.usual_plan()).await.good);
        assert_eq!(rig.stored(), target(&before));

        let rig = Rig::filled();
        for _ in 0..3 {
            rig.server.rule(Rule::on("", part, status(503, "")));
        }
        let result = rig.push(&rig.usual_plan()).await;
        assert_eq!((result.code(), result.outcome()), (UNAVAILABLE, NOT_DONE));
        assert_eq!(rig.stored(), before);
        let requests = rig.server.requests();
        let mut tried: Vec<&str> = requests
            .iter()
            .filter(|r| r.path.contains("/atoms/") && !r.query.contains("commit"))
            .map(|r| r.path.as_str())
            .collect();
        tried.dedup();
        assert_eq!(tried.len(), count);
    }
    // An address that is over is not the service that lets nobody in.
    let rig = Rig::filled();
    for _ in 0..3 {
        rig.server
            .rule(Rule::on("", "/blob-store/", status(403, "")));
    }
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!(result.code(), UNAVAILABLE);
    assert!(result.last().get("http").is_none());
    // No loop when the service asks to wait.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("POST", "/atoms/", status(429, "")));
    assert_eq!(rig.push(&rig.usual_plan()).await.code(), THROTTLED);
    assert_eq!(rig.count("POST atom"), 1);
}

#[tokio::test]
async fn a_lost_answer_is_looked_up_and_not_sent_again() {
    for (method, request) in [
        ("PUT", "PUT savedgames/a"),
        ("DELETE", "DELETE savedgames/b"),
    ] {
        // It was done: go on.
        let rig = Rig::filled();
        let before = rig.stored();
        rig.server
            .rule(Rule::on(method, "/savedgames/", Fault::LoseAnswer));
        let result = rig.push(&rig.usual_plan()).await;
        assert!(result.good, "{}", result.text);
        assert_eq!(rig.count(request), 1);
        assert_eq!(rig.stored(), target(&before));

        // It was not: stop, and do not claim to know.
        for (fault, code) in [
            (Fault::Drop, NETWORK),
            (status(502, ""), UNAVAILABLE),
            (status(302, ""), BAD_RESPONSE),
        ] {
            let rig = Rig::filled();
            rig.server.rule(Rule::on(method, "/savedgames/", fault));
            let result = rig.push(&rig.usual_plan()).await;
            assert_eq!((result.code(), result.outcome()), (code, UNKNOWN));
            assert_eq!(rig.count(request), 1);
            assert!(!rig.is_locked());
        }
    }
    // Accepted by something that is not the service.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("PUT", "/savedgames/", Fault::Html));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (BAD_RESPONSE, UNKNOWN));
}

#[tokio::test]
async fn a_save_that_changes_meanwhile_is_noticed() {
    let change = |name: &str| Fault::Change { name: name.into() };
    // The same save, before it is written: the service says 412.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("PUT", "/savedgames/a", change("a")));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (CHANGED, NOT_DONE));
    assert_eq!(result.last()["http"], 412);
    // The same save, after it is written.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("GET", "maxItems", change("a")).after(1));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (CHANGED, UNKNOWN));
    assert!(result.events("stored").is_empty());
    // Another one: what was written is said, then it stops.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("GET", "maxItems", change("c")).after(1));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (CHANGED, PARTIAL));
    assert_eq!(result.events("stored").len(), 1);
    assert_eq!(rig.count("PUT savedgames/d"), 0);
    // Gone before it is deleted.
    let rig = Rig::filled();
    rig.server
        .rule(Rule::on("DELETE", "/savedgames/b", status(404, "")));
    let result = rig.push(&rig.usual_plan()).await;
    assert_eq!((result.code(), result.outcome()), (CHANGED, PARTIAL));
}

/// Whether what a push said is true, whatever happened to it.
fn check(rig: &Rig, before: &Contents, result: &Outcome, case: &str) {
    let now = rig.stored();
    let after = target(before);
    let mut said = before.clone();
    for stored in result.events("stored") {
        let name = stored["container"]["name"].as_str().unwrap();
        said.insert(name.into(), after[name].clone());
    }
    for deleted in result.events("deleted") {
        said.remove(deleted["name"].as_str().unwrap());
    }
    let changes = result.events("stored").len() + result.events("deleted").len();
    match result.outcome() {
        "none" => {
            assert!(result.good, "{case}");
            assert_eq!(result.last()["event"], "done", "{case}");
            assert_eq!(now, after, "{case}");
        }
        NOT_DONE => {
            assert_eq!(changes, 0, "{case}");
            assert_eq!(now, *before, "{case}");
        }
        PARTIAL => {
            assert!(changes > 0, "{case}");
            assert_eq!(now, said, "{case}");
        }
        UNKNOWN => {
            let mut different = 0;
            for name in ["a", "b", "c", "d"] {
                let is_said = now.get(name) == said.get(name);
                different += usize::from(!is_said);
                assert!(
                    is_said || now.get(name) == after.get(name),
                    "{case}: {name}"
                );
            }
            assert!(different <= 1, "{case}");
        }
        other => panic!("{case}: {other}"),
    }
    for request in [
        "PUT savedgames/a",
        "PUT savedgames/d",
        "DELETE savedgames/b",
    ] {
        assert!(rig.count(request) <= 1, "{case}: {request} sent again");
    }
}

/// The requests of an undisturbed push.
const PUSH: usize = 24;

#[test]
fn whatever_fails_at_any_request_the_push_says_what_is_true() {
    type Named = (&'static str, fn() -> Fault);
    let faults: [Named; 6] = [
        ("dropped", || Fault::Drop),
        ("answer lost", || Fault::LoseAnswer),
        ("cut in the body", || Fault::Cut { after: 110 }),
        ("500", || status(500, "")),
        ("403", || status(403, "")),
        ("html", || Fault::Html),
    ];
    // Two at a time: a debug build takes long to sign and to check, and other
    // tests in this program count on not being kept waiting.
    std::thread::scope(|scope| {
        for half in faults.chunks(faults.len() / 2) {
            scope.spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                for (what, fault) in half {
                    runtime.block_on(fail_at_every_request(what, *fault));
                }
            });
        }
    });
}

async fn fail_at_every_request(what: &str, fault: fn() -> Fault) {
    for n in 0..PUSH {
        let rig = Rig::filled();
        let before = rig.stored();
        rig.server.rule(Rule::nth(n, fault()));
        let result = rig.push(&rig.usual_plan()).await;
        let case = format!("{what} at {n}: {}", result.text);
        check(&rig, &before, &result, &case);
        // Given back, unless giving it back is what failed.
        let requests = rig.requests();
        let failed_there = requests.get(n).is_some_and(|r| r == "DELETE lock");
        assert!(!rig.is_locked() || failed_there, "{case}");
        if failed_there && what != "answer lost" && !what.starts_with("cut") {
            assert_eq!(result.last()["released"], what == "html", "{case}");
        }
    }
}

#[tokio::test]
async fn whenever_the_lock_is_lost_nothing_more_is_written() {
    let faults: [fn() -> Fault; 2] = [|| Fault::LoseLock, || Fault::GiveLockAway];
    for (given, fault) in faults.into_iter().enumerate() {
        for n in 0..PUSH {
            let rig = Rig::filled();
            let before = rig.stored();
            rig.server.rule(Rule::nth(n, fault()));
            let result = rig.push(&rig.usual_plan()).await;
            let case = format!("{given} at {n}: {}", result.text);
            check(&rig, &before, &result, &case);
            // Before it was taken: nobody had it, or another device did. After
            // the last change nothing is left to be stopped.
            let expected = match n {
                0 if given == 1 => LOCKED,
                0 => "ok",
                21.. => "ok",
                _ => LOCK_LOST,
            };
            assert_eq!(result.code(), expected, "{case}");
            let writes = |r: &String| !r.starts_with("GET ") && !r.contains("lock");
            let refused = rig
                .requests()
                .iter()
                .skip(n + 1)
                .filter(|r| writes(r))
                .count();
            // At most a part that no save names yet.
            assert!(expected != LOCK_LOST || refused <= 3, "{case}");
            if expected == LOCK_LOST {
                assert_eq!(rig.count("DELETE lock"), 0, "{case}");
            }
        }
    }
}

#[tokio::test]
async fn a_cancel_at_any_request_ends_it_and_frees_the_lock() {
    for n in 0..PUSH {
        let rig = Rig::filled();
        let before = rig.stored();
        let (sender, cancel) = Cancel::new();
        let stop = Fault::Call(Box::new(move || {
            sender.send_replace(true);
        }));
        rig.server.rule(Rule::nth(n, stop));
        let action = rig.push_action(&rig.usual_plan());
        let result = rig.run_until(action, cancel).await;
        let case = format!("at {n}: {}", result.text);
        check(&rig, &before, &result, &case);
        assert!(!rig.is_locked(), "{case}");
        // The request under way, and the one that frees the lock. After the last
        // list everything is done.
        let expected = if n >= PUSH - 2 { "ok" } else { CANCELLED };
        assert_eq!(result.code(), expected, "{case}");
        assert_eq!(rig.requests().len(), (n + 2).min(PUSH), "{case}");
        assert_eq!(rig.requests().last().unwrap(), "DELETE lock", "{case}");
    }
}

#[tokio::test]
async fn a_cancel_does_not_wait_for_a_service_that_does_not_answer() {
    // The list, and the change of a save.
    for (n, outcome) in [(1, NOT_DONE), (7, UNKNOWN)] {
        let rig = Rig::filled();
        let (sender, cancel) = Cancel::new();
        rig.server.rule(Rule::nth(n, Fault::Wait { ms: 30_000 }));
        let action = rig.push_action(&rig.usual_plan());
        let cancelling = async {
            while rig.requests().len() <= n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            sender.send_replace(true);
            Instant::now()
        };
        let (result, asked) = tokio::join!(rig.run_until(action, cancel), cancelling);
        assert_eq!((result.code(), result.outcome()), (CANCELLED, outcome));
        assert!(asked.elapsed() < Duration::from_secs(10));
    }
    // What the launcher waits is longer than both together.
    let limits = Limits::default();
    assert!(limits.grace + limits.release < Duration::from_secs(10));
}

#[tokio::test]
async fn a_cancel_before_the_first_request_sends_none() {
    let rig = Rig::filled();
    let plan = rig.usual_plan();
    for action in [
        rig.list_action(true),
        rig.fetch_action(None, true),
        rig.push_action(&plan),
    ] {
        let (sender, cancel) = Cancel::new();
        sender.send_replace(true);
        assert_eq!(rig.run_until(action, cancel).await.code(), CANCELLED);
        assert!(rig.requests().is_empty());
    }
}

/// Signs in as one Player first and as another afterwards.
struct Switched(u64);

#[async_trait]
impl AccessProvider for Switched {
    async fn access(&mut self) -> Result<Access, Failure> {
        self.0 += 1;
        stand_in::MadeUp(self.0 - 1).access().await
    }
}

#[tokio::test]
async fn a_new_token_of_another_player_is_not_used() {
    let rig = Rig::filled();
    rig.server.rule(Rule::nth(0, status(401, "")));
    let target = Target {
        service: rig.server.url(),
        scid: SCID.parse().unwrap(),
        family: FAMILY.into(),
        lock_id: String::new(),
    };
    let provider = Box::new(Switched(XUID));
    let mut service = Service::new(provider, target, rig.limits, Cancel::new().1).unwrap();
    assert_eq!(service.list().await.unwrap_err().code, WRONG_OWNER);
    assert_eq!(rig.requests().len(), 1);
}

// ----- the rest --------------------------------------------------------------

#[test]
fn a_game_is_who_its_config_says() {
    let rig = Rig::new();
    assert_eq!(family_name(CONFIG).as_deref(), Some(FAMILY));
    let title = identity(&rig.common()).unwrap();
    assert_eq!(title.title_id, 0x1234_5678);
    assert!(title.client_id.is_empty());

    let mut other = rig.common();
    other.family = "Other.Game_8wekyb3d8bbwe".into();
    let code = |common: &Common| identity(common).err().map(|failure| failure.code);
    assert_eq!(code(&other), Some(NO_TITLE_IDENTITY));
    let config = rig.dir.path().join("game/MicrosoftGame.config");
    for broken in [
        CONFIG.replace("Identity", "Entity"),
        CONFIG.replace("12345678", "0"),
        CONFIG.replace("TitleId", "Title"),
        String::new(),
    ] {
        std::fs::write(&config, broken).unwrap();
        assert_eq!(code(&rig.common()), Some(NO_TITLE_IDENTITY));
    }
    std::fs::remove_file(&config).unwrap();
    assert_eq!(code(&rig.common()), Some(NO_TITLE_IDENTITY));
}

#[test]
fn a_failed_sign_in_is_reported_in_the_commands_own_way() {
    let failure = Failure::new(SIGN_IN_FAILED, "x");
    let json = |kind| Shape { kind, json: true }.failure_json(&failure);
    assert_eq!(
        json(Kind::List),
        json!({"schema": 1, "command": "saves-list", "status": "error", "code": "sign-in-failed"})
    );
    assert_eq!(
        json(Kind::Fetch),
        json!({"schema": 1, "event": "error", "code": "sign-in-failed"})
    );
    assert_eq!(
        json(Kind::Push),
        json!({"schema": 1, "event": "error", "code": "sign-in-failed", "outcome": "not-done"})
    );
}

#[tokio::test]
async fn nobody_signed_in_is_signed_out_without_a_request() {
    let tokens = TokenManager::with_memory();
    for client_id in ["", "an-app"] {
        let mut session = GameSession {
            // Any request would fail, and not as `signed-out`.
            client: reqwest::Client::builder()
                .proxy(reqwest::Proxy::all("http://127.0.0.1:1").unwrap())
                .build()
                .unwrap(),
            tokens: &tokens,
            identity: TitleIdentity {
                title_id: 1,
                client_id: client_id.into(),
            },
        };
        let failure = session.access().await.err().unwrap();
        assert_eq!(failure.code, super::super::social::SIGNED_OUT);
    }
}

#[test]
fn the_launcher_can_see_that_this_client_has_it() {
    assert!(super::super::profiles::CAPABILITIES.contains(&"cloud-saves-v1"));
}
