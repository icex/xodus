//! What the service keeps, and its routes.

use std::collections::BTreeMap;
use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::http::{Answer, Request, decoded};
use crate::{Gzip, State};

/// Where blob addresses begin.
pub const BLOBS: &str = "/blob-store/";
/// The signed part of a blob address. The client must send it as it came.
const SIGNED: &str = "sv=2024-01-01&sr=b&sig=a%2Bb%2Fc%3D&se=2099-01-01T00%3A00%3A00Z";
const BLOCK: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atom {
    pub name: String,
    pub atom: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub display_name: String,
    pub etag: String,
    /// As the client sent it.
    pub time: String,
    pub atoms: Vec<Atom>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    pub holder: String,
    pub change: String,
}

#[derive(Debug, Default, Clone)]
struct Upload {
    size: u64,
    blocks: BTreeMap<String, Vec<u8>>,
}

/// One Player's saves of one game.
#[derive(Debug, Default)]
pub struct Space {
    pub family: Option<String>,
    pub containers: BTreeMap<String, Container>,
    /// Committed.
    pub atoms: BTreeMap<String, Vec<u8>>,
    pub lock: Option<Lock>,
    uploads: BTreeMap<String, Upload>,
    /// Holders that lost the lock to a test. A write from one of them is
    /// refused, but it is not the client's fault.
    robbed: Vec<String>,
    /// Whether the last release said that new saves were uploaded.
    pub told_uploaded: Option<bool>,
    count: u64,
}

#[derive(Debug, Default)]
pub struct Store {
    spaces: BTreeMap<(u64, String), Space>,
}

/// A container for `/_test/container`, its blobs in Base64.
#[derive(Deserialize)]
pub struct Made {
    /// 16 hexadecimal digits, as `XODUS_SAVES_TEST_OWNER`.
    owner: String,
    scid: String,
    name: String,
    #[serde(default)]
    display_name: String,
    blobs: BTreeMap<String, String>,
}

pub fn etag(number: u64) -> String {
    format!("\"0x8D{number:013X}\"")
}

/// The Player, the game and the rest of a path below the service's root.
pub fn place(path: &str) -> Option<(u64, String, String)> {
    let rest = path.strip_prefix("/connectedstorage/users/xuid(")?;
    let (xuid, rest) = rest.split_once(")/scids/")?;
    let (scid, rest) = rest.split_once('/').unwrap_or((rest, ""));
    let lower = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c) || c == '-';
    let valid = scid.len() == 36 && scid.chars().all(lower) && xuid.parse::<u64>().is_ok();
    valid.then(|| {
        (
            xuid.parse().unwrap_or(0),
            scid.to_string(),
            rest.to_string(),
        )
    })
}

fn guid(text: &str) -> Option<String> {
    let valid = text.len() == 36 && Uuid::parse_str(text).is_ok();
    valid.then(|| text.to_ascii_uppercase())
}

impl Store {
    pub fn space(&mut self, xuid: u64, scid: &str) -> &mut Space {
        self.spaces
            .entry((xuid, scid.to_ascii_lowercase()))
            .or_default()
    }

    pub fn each(&mut self, mut work: impl FnMut(&mut Space)) {
        self.spaces.values_mut().for_each(&mut work);
    }

    pub fn make(&mut self, made: Made) -> Result<(), String> {
        let owner = u64::from_str_radix(&made.owner, 16).map_err(|e| e.to_string())?;
        let mut blobs = Vec::new();
        for (name, content) in &made.blobs {
            let content = STANDARD.decode(content).map_err(|e| e.to_string())?;
            blobs.push((name.as_str(), content));
        }
        let blobs: Vec<(&str, &[u8])> = blobs.iter().map(|(n, c)| (*n, c.as_slice())).collect();
        self.space(owner, &made.scid)
            .put(&made.name, &made.display_name, &blobs);
        Ok(())
    }

    pub fn report(&self) -> Value {
        let spaces = self.spaces.iter().map(|((xuid, scid), space)| {
            let containers = space.containers.iter().map(|(name, container)| {
                let blobs: serde_json::Map<String, Value> = container
                    .atoms
                    .iter()
                    .map(|a| {
                        (
                            a.name.clone(),
                            STANDARD.encode(&space.atoms[&a.atom]).into(),
                        )
                    })
                    .collect();
                json!({"name": name, "display_name": container.display_name,
                       "etag": container.etag, "time": container.time, "blobs": blobs})
            });
            json!({"owner": format!("{xuid:016X}"), "scid": scid,
                   "locked": space.lock.is_some(),
                   "containers": containers.collect::<Vec<_>>()})
        });
        spaces.collect()
    }
}

impl Space {
    fn next_etag(&mut self) -> String {
        self.count += 1;
        etag(self.count)
    }

    /// Writes a container as another device would, with new atoms.
    pub fn put(&mut self, name: &str, display_name: &str, blobs: &[(&str, &[u8])]) {
        let mut atoms = Vec::new();
        for (blob, content) in blobs {
            let atom = Uuid::new_v4().to_string().to_ascii_uppercase();
            self.atoms.insert(atom.clone(), content.to_vec());
            atoms.push(Atom {
                name: blob.to_string(),
                atom,
            });
        }
        let container = Container {
            display_name: display_name.into(),
            etag: self.next_etag(),
            time: "2024-07-11T08:45:22.5700000Z".into(),
            atoms,
        };
        self.containers.insert(name.into(), container);
    }

    /// The content of a container by blob name.
    pub fn content(&self, name: &str) -> Option<BTreeMap<String, Vec<u8>>> {
        let atoms = &self.containers.get(name)?.atoms;
        let blobs = atoms
            .iter()
            .map(|a| (a.name.clone(), self.atoms[&a.atom].clone()));
        Some(blobs.collect())
    }

    /// Takes the lock from whoever has it, and gives it to another device.
    pub fn lose_lock(&mut self, to_another: bool) {
        self.robbed.extend(self.lock.take().map(|lock| lock.holder));
        if to_another {
            self.lock = Some(Lock {
                holder: "another-device".into(),
                change: Uuid::new_v4().to_string(),
            });
        }
    }

    /// The size that the service gives for a part.
    fn told(&self, atom: &str, gzip: Gzip) -> usize {
        match gzip {
            Gzip::Counted => packed(&self.atoms[atom]).len(),
            _ => self.atoms[atom].len(),
        }
    }

    fn size(&self, container: &Container) -> u64 {
        let sizes = container.atoms.iter().map(|a| self.atoms[&a.atom].len());
        sizes.sum::<usize>() as u64
    }
}

fn refused(status: u16, code: u64) -> Answer {
    Answer::json(status, &json!({"code": code, "description": "stand-in"}))
}

fn packed(content: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    encoder.write_all(content).expect("memory");
    encoder.finish().expect("memory")
}

impl State {
    fn holds(&mut self, request: &Request, xuid: u64, scid: &str) -> Option<Answer> {
        let holder = request.header("x-xbl-lock-ext").to_string();
        let space = self.store.space(xuid, scid);
        if space.lock.as_ref().is_some_and(|l| l.holder == holder) {
            return None;
        }
        if !space.robbed.contains(&holder) {
            self.fault(request, "a write without the lock");
        }
        Some(refused(409, 2019))
    }

    pub(crate) fn storage(&mut self, request: &Request) -> Answer {
        let Some((xuid, scid, rest)) = place(&request.path) else {
            return Answer::new(404);
        };
        let method = request.method.as_str();
        let writes = method != "GET" && rest != "lock";
        if writes && let Some(refusal) = self.holds(request, xuid, &scid) {
            return refusal;
        }
        if let Some(name) = rest.strip_prefix("savedgames/") {
            let name = decoded(name);
            return match method {
                "GET" => self.manifest(xuid, &scid, &name),
                "PUT" => self.put_container(request, xuid, &scid, &name),
                "DELETE" => match self.store.space(xuid, &scid).containers.remove(&name) {
                    Some(_) => Answer::new(200),
                    None => Answer::new(404),
                },
                _ => self.unknown(request),
            };
        }
        if let Some(atom) = rest.strip_prefix("atoms/")
            && method == "POST"
        {
            return self.atom(request, xuid, &scid, atom);
        }
        match (method, rest.as_str()) {
            ("GET", "") => self.list(request, xuid, &scid),
            ("PUT", "lock") => self.lock(request, xuid, &scid),
            ("DELETE", "lock") => self.unlock(request, xuid, &scid),
            ("GET", rest) => match rest.strip_suffix(",binary").and_then(guid) {
                Some(atom) => self.blob(request, xuid, &scid, &atom),
                None => self.unknown(request),
            },
            _ => self.unknown(request),
        }
    }

    fn unknown(&mut self, request: &Request) -> Answer {
        self.fault(request, "an unknown route");
        Answer::new(404)
    }

    fn list(&mut self, request: &Request, xuid: u64, scid: &str) -> Answer {
        let settings = self.settings.clone();
        let space = self.store.space(xuid, scid);
        if space.containers.is_empty() {
            return refused(404, 2005);
        }
        let asked = request.value("maxItems").and_then(|n| n.parse().ok());
        let page = settings.page.min(asked.unwrap_or(100)).max(1);
        let token = request.value("continuationToken");
        let start = match token.as_deref().map(|t| t.strip_prefix("next+/=")) {
            None => 0,
            Some(Some(start)) => start.parse().unwrap_or(0),
            Some(None) => return Answer::new(400),
        };
        let records: Vec<Value> = space
            .containers
            .iter()
            .map(|(name, container)| {
                json!({"fileName": format!("{name},savedgame"),
                       "displayName": container.display_name,
                       "etag": container.etag,
                       "clientFileTime": container.time,
                       "size": container.atoms.iter()
                           .map(|a| space.told(&a.atom, settings.gzip)).sum::<usize>()})
            })
            .collect();
        let total = records.len();
        let shown = total - settings.leave_out.min(total);
        let end = (start + page).min(shown);
        let from = start - usize::from(settings.repeat_record && start > 0);
        let next = if end >= shown {
            Value::Null
        } else if settings.repeat_token && start > 0 {
            token.into()
        } else {
            format!("next+/={end}").into()
        };
        Answer::json(
            200,
            &json!({"blobs": records.get(from..end).unwrap_or_default(),
                    "pagingInfo": {"totalItems": total, "continuationToken": next}}),
        )
    }

    fn manifest(&mut self, xuid: u64, scid: &str, name: &str) -> Answer {
        let (as_map, gzip) = (self.settings.manifest_as_map, self.settings.gzip);
        let space = self.store.space(xuid, scid);
        let Some(container) = space.containers.get(name) else {
            return Answer::new(404);
        };
        let atoms: Value = if as_map {
            let pairs = container
                .atoms
                .iter()
                .map(|a| (a.name.clone(), format!("{},binary", a.atom).into()));
            Value::Object(pairs.collect())
        } else {
            let atoms = container.atoms.iter();
            atoms
                .map(|a| json!({"name": a.name, "atom": a.atom, "size": space.told(&a.atom, gzip)}))
                .collect()
        };
        Answer::json(200, &json!({"atoms": atoms})).with("ETag", &container.etag)
    }

    fn blob(&mut self, request: &Request, xuid: u64, scid: &str, atom: &str) -> Answer {
        if request.header("accept-encoding") != "identity" {
            self.fault(request, "a blob asked for in another form");
        }
        let gzip = self.settings.gzip;
        let Some(content) = self.store.space(xuid, scid).atoms.get(atom) else {
            return Answer::new(404);
        };
        let body = match gzip {
            Gzip::No => content.clone(),
            Gzip::Said | Gzip::Silent | Gzip::Counted => packed(content),
        };
        let answer = Answer {
            body,
            ..Answer::new(200)
        };
        match gzip {
            Gzip::Said | Gzip::Counted => answer.with("Content-Encoding", "gzip"),
            _ => answer,
        }
    }

    fn atom(&mut self, request: &Request, xuid: u64, scid: &str, atom: &str) -> Answer {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let (Some(atom), Some(size)) = (guid(atom), body["size"].as_u64()) else {
            self.fault(request, "an atom without a GUID or a size");
            return Answer::new(400);
        };
        let root = self.blob_root();
        let space = self.store.space(xuid, scid);
        if space.atoms.contains_key(&atom) {
            self.fault(request, "an atom written again");
            return Answer::new(409);
        }
        if request.value("commit").as_deref() != Some("true") {
            if space.uploads.contains_key(&atom) {
                self.fault(request, "an atom begun again");
                return Answer::new(409);
            }
            let upload = Upload {
                size,
                ..Upload::default()
            };
            space.uploads.insert(atom.clone(), upload);
            let address = format!("{root}{BLOBS}{xuid}/{scid}/{atom}?{SIGNED}");
            return Answer::json(200, &json!({"blobUri": address}));
        }
        let content = space.uploads.get(&atom).and_then(|upload| {
            let mut content = Vec::new();
            for id in body["blockIds"].as_array()? {
                content.extend_from_slice(upload.blocks.get(id.as_str()?)?);
            }
            (upload.size == size && content.len() as u64 == size).then_some(content)
        });
        let Some(content) = content else {
            self.fault(request, "a commit that does not fit its blocks");
            return Answer::new(400);
        };
        space.uploads.remove(&atom);
        space.atoms.insert(atom, content);
        Answer::new(200)
    }

    pub(crate) fn put_block(&mut self, request: &Request) -> Answer {
        let rest = request.path.strip_prefix(BLOBS).unwrap_or_default();
        let mut parts = rest.split('/');
        let (xuid, scid, atom) = (parts.next(), parts.next(), parts.next());
        let xuid = xuid.and_then(|x| x.parse().ok()).unwrap_or(0);
        let atom = atom.and_then(guid).unwrap_or_default();
        let id = request.value("blockid").unwrap_or_default();
        let shape = request.method == "PUT"
            && request
                .query
                .strip_prefix(SIGNED)
                .is_some_and(|rest| rest.starts_with("&comp=block&blockid="))
            && STANDARD.decode(&id).is_ok_and(|id| !id.is_empty());
        if !shape || request.body.is_empty() || request.body.len() > BLOCK {
            self.fault(request, "a block that is not as it should be");
            return Answer::new(400);
        }
        let space = self.store.space(xuid, scid.unwrap_or_default());
        let Some(upload) = space.uploads.get_mut(&atom) else {
            self.fault(request, "a block for an unknown atom");
            return Answer::new(404);
        };
        if upload.blocks.keys().any(|other| other.len() != id.len()) {
            self.fault(request, "block ids of different lengths");
            return Answer::new(400);
        }
        upload.blocks.insert(id, request.body.clone());
        Answer::new(201)
    }

    fn put_container(&mut self, request: &Request, xuid: u64, scid: &str, name: &str) -> Answer {
        let settings = self.settings.clone();
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let time = request.value("clientFileTime").unwrap_or_default();
        let display_name = request.value("displayName");
        let mut atoms = Vec::new();
        for record in body["atoms"].as_array().into_iter().flatten() {
            let (Some(name), Some(atom)) = (record["name"].as_str(), record["atom"].as_str())
            else {
                continue;
            };
            atoms.push(Atom {
                name: name.into(),
                atom: atom.to_ascii_uppercase(),
            });
        }
        let space = self.store.space(xuid, scid);
        let known = atoms.iter().all(|a| space.atoms.contains_key(&a.atom));
        let is_time = chrono::DateTime::parse_from_rfc3339(&time).is_ok()
            && time.len() == 28
            && time.ends_with('Z');
        if body["atoms"].as_array().map(Vec::len) != Some(atoms.len()) || display_name.is_none() {
            self.fault(request, "a container that is not as it should be");
            return Answer::new(400);
        }
        if !is_time {
            self.fault(request, "a time that is not as it should be");
            return Answer::new(400);
        }
        if !known {
            self.fault(request, "a container with an atom that was not committed");
            return Answer::new(400);
        }
        let there = space.containers.get(name);
        let expected = request.header("if-match");
        if settings.honour_if_match
            && !expected.is_empty()
            && there.map(|c| c.etag.as_str()) != Some(expected)
        {
            return Answer::new(412);
        }
        let mut container = Container {
            display_name: display_name.unwrap_or_default(),
            etag: String::new(),
            time,
            atoms,
        };
        let others = space.containers.iter().filter(|(other, _)| *other != name);
        let sum: u64 = others.map(|(_, c)| space.size(c)).sum();
        if sum + space.size(&container) > settings.quota.unwrap_or(256 * 1024 * 1024) {
            return Answer::new(413);
        }
        container.etag = space.next_etag();
        let etag = container.etag.clone();
        space.containers.insert(name.into(), container);
        Answer::new(200).with("ETag", &etag)
    }

    fn lock(&mut self, request: &Request, xuid: u64, scid: &str) -> Answer {
        let holder = request.header("x-xbl-lock-ext").to_string();
        // 32 random digits, and whose it is.
        let shaped = holder.split_once('_').is_some_and(|(id, owner)| {
            id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) && owner == xuid.to_string()
        });
        let version = request.header("x-xbl-lock-ver");
        if !shaped || version != "1" || request.value("friendlyName").is_none() {
            self.fault(request, "a lock that is not asked for as it should be");
            return Answer::new(400);
        }
        let quota = self.settings.quota;
        let space = self.store.space(xuid, scid);
        let status = match &space.lock {
            Some(lock) if lock.holder != holder => return refused(409, 2019),
            Some(_) => 200,
            None => {
                space.robbed.retain(|other| *other != holder);
                space.lock = Some(Lock {
                    holder,
                    change: Uuid::new_v4().to_string(),
                });
                201
            }
        };
        let change = space.lock.as_ref().map(|lock| lock.change.clone());
        let mut body = json!({"ownerChangeId": change});
        if let Some(quota) = quota {
            body["quotaBytes"] = quota.into();
        }
        Answer::json(status, &body)
    }

    fn unlock(&mut self, request: &Request, xuid: u64, scid: &str) -> Answer {
        let Some(uploaded) = request.value("newSavesUploaded") else {
            self.fault(
                request,
                "a release that does not say if saves were uploaded",
            );
            return Answer::new(400);
        };
        let holder = request.header("x-xbl-lock-ext").to_string();
        let space = self.store.space(xuid, scid);
        match &space.lock {
            Some(lock) if lock.holder != holder => refused(409, 2019),
            _ => {
                space.lock = None;
                space.told_uploaded = Some(uploaded == "true");
                Answer::new(200)
            }
        }
    }
}
