//! The files that pass between the launcher and `saves`: the folder that a
//! fetch fills, the list of what it should fetch, and the plan of a push.
//!
//! Nothing here is about how a game or Windows keeps saves on this computer.
//! That is the launcher's part.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::service::{
    Atom, MAX_BLOB, MAX_TOTAL, guid, is_blob_name, is_container_name, sum, time_text,
};
use super::*;

const SNAPSHOT: &str = "snapshot.json";
const NOTE: &str = "part.json";
const BLOBS: &str = "blobs";
/// What a file is called until it is complete.
const NEW: &str = ".new-";
const MAX_JSON: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blob {
    pub name: String,
    /// The GUID of the content in the cloud. In a plan, `None` for content that
    /// is not there yet.
    pub atom: Option<String>,
    pub size: u64,
    /// In lower case. Also the name of the file.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub name: String,
    pub display_name: String,
    pub etag: String,
    /// FILETIME, as text: too large for a number in JSON.
    pub time: String,
    pub size: u64,
    pub blobs: Vec<Blob>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    schema: u32,
    scid: String,
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expected {
    pub name: String,
    pub etag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Put {
    pub name: String,
    pub display_name: String,
    /// FILETIME, as text.
    pub time: String,
    pub blobs: Vec<Blob>,
}

impl Put {
    pub fn size(&self) -> u64 {
        sum(self.blobs.iter().map(|blob| blob.size))
    }

    pub fn filetime(&self) -> Option<u64> {
        self.time.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    schema: u32,
    /// 16 hexadecimal digits.
    pub owner: String,
    /// All that the cloud has, as the launcher last saw it.
    pub expect: Vec<Expected>,
    pub put: Vec<Put>,
    pub delete: Vec<String>,
}

#[derive(Deserialize)]
struct Want {
    schema: u32,
    containers: Vec<Expected>,
}

fn local(what: &str, error: impl std::fmt::Display) -> Failure {
    Failure::new(LOCAL, format!("{what}: {error}"))
}

fn wrong(what: &str, why: &str) -> Failure {
    Failure::new(LOCAL, format!("{what}: {why}"))
}

/// A file of ours that is not a link and not larger than it may be.
fn read_file(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other("too large"));
    }
    Ok(bytes)
}

fn read_json<T: DeserializeOwned>(what: &str, path: &Path) -> Result<T, Failure> {
    let bytes = read_file(path, MAX_JSON).map_err(|e| local(what, e))?;
    serde_json::from_slice(&bytes).map_err(|e| {
        // Not the message of serde, which quotes names.
        let (line, column) = (e.line(), e.column());
        wrong(what, &format!("wrong at line {line} column {column}"))
    })
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn digest(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The content of `<dir>/<sha256>`, if it is that.
fn read_blob(dir: &Path, blob: &Blob) -> Result<Vec<u8>, Failure> {
    const WHAT: &str = "a file with a part of a save";
    let content = read_file(&dir.join(&blob.sha256), MAX_BLOB).map_err(|e| local(WHAT, e))?;
    if content.len() as u64 != blob.size || digest(&content) != blob.sha256 {
        return Err(wrong(WHAT, "not the content it should have"));
    }
    Ok(content)
}

/// Refuses names that come twice, also when only their case differs: games
/// under Wine do not tell those apart.
fn all_different<'t>(what: &str, names: impl Iterator<Item = &'t str>) -> Result<(), Failure> {
    let mut seen = BTreeSet::new();
    let mut folded = BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(wrong(what, "a name twice"));
        }
        if !folded.insert(name.to_lowercase()) {
            return Err(Failure::new(
                UNSUPPORTED,
                format!("{what}: two names that differ only in case"),
            ));
        }
    }
    Ok(())
}

/// The containers that a fetch should bring, with the etags they should have.
pub fn read_want(path: &Path) -> Result<Vec<Expected>, Failure> {
    const WHAT: &str = "the list of wanted saves";
    let want: Want = read_json(WHAT, path)?;
    if want.schema != SCHEMA {
        return Err(wrong(WHAT, "of another version"));
    }
    all_different(WHAT, want.containers.iter().map(|c| c.name.as_str()))?;
    Ok(want.containers)
}

impl Plan {
    /// Reads a plan and checks all of it, the content of the files too, so that
    /// nothing is begun that cannot be finished.
    pub fn read(path: &Path, blobs: &Path) -> Result<Self, Failure> {
        const WHAT: &str = "the plan";
        let mut plan: Plan = read_json(WHAT, path)?;
        if plan.schema != SCHEMA {
            return Err(wrong(WHAT, "of another version"));
        }
        let is_owner = plan.owner.len() == 16
            && plan
                .owner
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
        if !is_owner {
            return Err(wrong(WHAT, "no owner"));
        }
        plan.put.sort_by(|a, b| a.name.cmp(&b.name));
        plan.delete.sort();
        all_different(WHAT, plan.expect.iter().map(|e| e.name.as_str()))?;
        let expected: BTreeSet<&str> = plan.expect.iter().map(|e| e.name.as_str()).collect();
        // What the cloud has afterwards. A save that only changes the case of
        // its name is one too many.
        let kept = expected
            .iter()
            .copied()
            .filter(|name| plan.put.iter().all(|p| p.name != *name))
            .filter(|name| plan.delete.iter().all(|d| d != name));
        all_different(WHAT, kept.chain(plan.put.iter().map(|p| p.name.as_str())))?;
        all_different(
            WHAT,
            (plan.delete.iter().map(String::as_str))
                .chain(plan.put.iter().map(|p| p.name.as_str())),
        )?;
        if plan.delete.iter().any(|d| !expected.contains(d.as_str())) {
            return Err(wrong(WHAT, "it deletes what is not there"));
        }
        for put in &mut plan.put {
            if !is_container_name(&put.name) {
                return Err(Failure::new(UNSUPPORTED, "a name that cannot be used"));
            }
            if put.filetime().and_then(time_text).is_none() {
                return Err(wrong(WHAT, "a time that is none"));
            }
            all_different(WHAT, put.blobs.iter().map(|b| b.name.as_str()))?;
            for blob in &mut put.blobs {
                if !is_blob_name(&blob.name) || blob.size > MAX_BLOB {
                    return Err(Failure::new(UNSUPPORTED, "a part that cannot be used"));
                }
                if !is_digest(&blob.sha256) {
                    return Err(wrong(WHAT, "a SHA-256 that is none"));
                }
                match &blob.atom {
                    None => {
                        read_blob(blobs, blob)?;
                    }
                    Some(_) if !expected.contains(put.name.as_str()) => {
                        return Err(wrong(WHAT, "a new save that keeps a part"));
                    }
                    Some(atom) => {
                        let atom = guid(atom).ok_or_else(|| wrong(WHAT, "a GUID that is none"))?;
                        blob.atom = Some(atom);
                    }
                }
            }
        }
        if sum(plan.put.iter().map(Put::size)) > MAX_TOTAL {
            return Err(Failure::new(UNSUPPORTED, "more than can be synced"));
        }
        Ok(plan)
    }

    /// Bytes that are not in the cloud yet.
    pub fn upload_size(&self) -> u64 {
        let blobs = self.put.iter().flat_map(|put| &put.blobs);
        sum(blobs.filter(|b| b.atom.is_none()).map(|b| b.size))
    }
}

/// Gives a push the bytes of its new blobs.
pub fn contents(dir: PathBuf) -> impl FnMut(&Blob) -> Result<Vec<u8>, Failure> + Send {
    move |blob| read_blob(&dir, blob)
}

/// The folder that a fetch fills:
///
///   blobs/<sha256>   content, one file for equal contents
///   part.json        what is done, to go on after an interruption
///   snapshot.json    written last: with it, the folder is complete
#[derive(Debug)]
pub struct Folder {
    dir: PathBuf,
    scid: String,
    /// From an earlier fetch into the same folder.
    earlier: Vec<Container>,
    /// From this one, in order.
    done: Vec<Container>,
}

impl Folder {
    /// An empty or new folder, or one that an earlier fetch left. Anything else
    /// is refused, so that a wrong path harms nothing.
    pub fn open(dir: &Path, scid: &Uuid) -> Result<Self, Failure> {
        const WHAT: &str = "the folder for the download";
        let made = std::fs::DirBuilder::new().mode(0o700).create(dir);
        match made {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(local(WHAT, e)),
            _ => {}
        }
        let entries = std::fs::read_dir(dir).map_err(|e| local(WHAT, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| local(WHAT, e))?;
            let kind = entry.file_type().map_err(|e| local(WHAT, e))?;
            let name = entry.file_name();
            let ours = match name.to_str() {
                Some(BLOBS) => kind.is_dir(),
                Some(SNAPSHOT | NOTE) => kind.is_file(),
                Some(name) => name.starts_with(NEW) && kind.is_file(),
                None => false,
            };
            if !ours {
                return Err(wrong(WHAT, "it holds something else"));
            }
        }
        let mut folder = Self {
            dir: dir.into(),
            scid: super::service::guid_text(scid),
            earlier: Vec::new(),
            done: Vec::new(),
        };
        let blobs = folder.blobs();
        match std::fs::DirBuilder::new().mode(0o700).create(&blobs) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(local(WHAT, e)),
            _ => {}
        }
        for name in [NOTE, SNAPSHOT] {
            // One that cannot be read only means that more is fetched again.
            let read: Result<Snapshot, _> = read_json(WHAT, &dir.join(name));
            if let Ok(read) = read
                && read.schema == SCHEMA
                && read.scid == folder.scid
            {
                folder.earlier.extend(read.containers);
            }
        }
        Ok(folder)
    }

    fn blobs(&self) -> PathBuf {
        self.dir.join(BLOBS)
    }

    /// From here on the folder is not complete, until [`Self::finish`].
    pub fn begin(&mut self) -> Result<(), Failure> {
        self.keep()?;
        match std::fs::remove_file(self.dir.join(SNAPSHOT)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(local("the old download", e)),
            _ => Ok(()),
        }
    }

    /// A blob that an earlier fetch brought, if its file is still right.
    pub fn known(&self, name: &str, etag: &str, atom: &str) -> Option<Blob> {
        let same = |c: &&Container| c.name == name && c.etag == etag;
        let blobs = self.earlier.iter().filter(same).flat_map(|c| &c.blobs);
        blobs
            .filter(|blob| blob.atom.as_deref() == Some(atom) && is_digest(&blob.sha256))
            .find(|blob| read_blob(&self.blobs(), blob).is_ok())
            .cloned()
    }

    /// Writes the content of a part.
    pub fn add(&self, atom: &Atom, content: &[u8]) -> Result<Blob, Failure> {
        let sha256 = digest(content);
        write_file(&self.blobs(), &sha256, content)
            .map_err(|e| local("writing a part of a save", e))?;
        Ok(Blob {
            name: atom.name.clone(),
            atom: Some(atom.atom.clone()),
            size: content.len() as u64,
            sha256,
        })
    }

    /// A container of which some or all blobs are there.
    pub fn note(&mut self, container: Container) {
        self.done.retain(|c| c.name != container.name);
        self.done.push(container);
    }

    /// Writes down what is there, so that the next fetch can go on.
    pub fn keep(&self) -> Result<(), Failure> {
        let containers = self.done.iter().chain(&self.earlier).cloned().collect();
        self.write(NOTE, containers)
    }

    fn write(&self, name: &str, containers: Vec<Container>) -> Result<(), Failure> {
        let snapshot = Snapshot {
            schema: SCHEMA,
            scid: self.scid.clone(),
            containers,
        };
        let text = serde_json::to_vec(&snapshot).map_err(|e| local("the download", e))?;
        write_file(&self.dir, name, &text).map_err(|e| local("writing the download", e))
    }

    /// Removes what nothing names, then says that the folder is complete.
    pub fn finish(self) -> Result<(), Failure> {
        let sweep = || -> std::io::Result<()> {
            let named: BTreeSet<&str> = (self.done.iter())
                .flat_map(|c| c.blobs.iter().map(|b| b.sha256.as_str()))
                .collect();
            for (dir, all) in [(self.blobs(), true), (self.dir.clone(), false)] {
                for entry in std::fs::read_dir(&dir)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let name = name.to_str().unwrap_or_default();
                    if name.starts_with(NEW) || (all && !named.contains(name)) {
                        std::fs::remove_file(entry.path())?;
                    }
                }
            }
            std::fs::File::open(self.blobs())?.sync_all()
        };
        sweep().map_err(|e| local("tidying the download", e))?;
        self.write(SNAPSHOT, self.done.clone())?;
        let end = || -> std::io::Result<()> {
            std::fs::File::open(&self.dir)?.sync_all()?;
            std::fs::remove_file(self.dir.join(NOTE))
        };
        end().map_err(|e| local("the download", e))
    }
}

/// Complete or not at all, and only for this user to read.
pub fn write_file(dir: &Path, name: &str, content: &[u8]) -> std::io::Result<()> {
    let temporary = dir.join(format!("{NEW}{}", Uuid::new_v4().simple()));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::rename(&temporary, dir.join(name))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// The bytes that a manifest's `size` speaks of. An answer of the right size is
/// taken as it is, since a game may keep gzip files itself, but not if the
/// answer calls itself compressed and is.
pub fn settled(content: Vec<u8>, is_gzip: bool, size: u64) -> Result<Vec<u8>, Failure> {
    let fits = |content: &[u8]| content.len() as u64 == size;
    if fits(&content) && !is_gzip {
        return Ok(content);
    }
    match unpacked(&content, is_gzip, MAX_BLOB) {
        Some(unpacked) if fits(&unpacked) => Ok(unpacked),
        Some(_) if fits(&content) => Err(unclear()),
        None if fits(&content) => Ok(content),
        _ => Err(damaged()),
    }
}

pub fn damaged() -> Failure {
    Failure::new(DAMAGED, "a part does not have the size it should have")
}

/// The size is that of the compressed bytes, so it does not tell what the game
/// saved. Bytes that the game cannot read must not take the place of a save.
pub fn unclear() -> Failure {
    Failure::new(UNSUPPORTED, "a compressed part, by its size too")
}

/// What is packed in there, if it is gzip and has no more than `limit` bytes.
pub fn unpacked(content: &[u8], is_gzip: bool, limit: u64) -> Option<Vec<u8>> {
    let limit = limit.min(MAX_BLOB);
    if !is_gzip && !content.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut out = Vec::new();
    let read = flate2::read::MultiGzDecoder::new(content)
        .take(limit + 1)
        .read_to_end(&mut out);
    (read.is_ok() && out.len() as u64 <= limit).then_some(out)
}
