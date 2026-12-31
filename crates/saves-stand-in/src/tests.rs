//! The strict side of the stand-in: a server that lets everything pass would
//! make every test of the client pass too.

use super::*;
use std::io::{Read, Write};

const OWNER: u64 = 0x0009_0000_0000_0001;
const SCID: &str = "00000000-0000-0000-0000-000012345678";
const LOCK: &str = "0123456789abcdef0123456789abcdef";

fn root() -> String {
    format!("/connectedstorage/users/xuid({OWNER})/scids/{SCID}")
}

/// Sends a request with everything it needs, after `change` had its way.
fn send(
    server: &StandIn,
    method: &str,
    target: &str,
    body: &str,
    change: impl FnOnce(&mut Vec<(String, String)>),
) -> (u16, String) {
    use p256::ecdsa::signature::Signer;
    let authorization = authorization(OWNER);
    let mut message = Vec::new();
    let time = 1u64.to_be_bytes();
    for part in [
        &1u32.to_be_bytes()[..],
        &time[..],
        method.as_bytes(),
        target.as_bytes(),
        authorization.as_bytes(),
        body.as_bytes(),
    ] {
        message.extend_from_slice(part);
        message.push(0);
    }
    let key = SigningKey::from_slice(&TEST_KEY).unwrap();
    let signature: Signature = key.sign(&message);
    let mut header = 1u32.to_be_bytes().to_vec();
    header.extend_from_slice(&time);
    header.extend_from_slice(&signature.to_bytes());
    let mut headers: Vec<(String, String)> = [
        ("authorization", authorization.as_str()),
        ("x-xbl-contract-version", "107"),
        ("x-xbl-pfn", "Fixture_8wekyb3d8bbwe"),
        ("ms-cv", &uuid::Uuid::new_v4().to_string()),
        ("signature", &STANDARD.encode(header)),
        ("x-xbl-lock-ver", "1"),
        ("x-xbl-lock-ext", &format!("{LOCK}_{OWNER}")),
        ("accept-encoding", "identity"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .to_vec();
    change(&mut headers);
    let mut text = format!("{method} {target} HTTP/1.1\r\nConnection: close\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    let mut stream = TcpStream::connect(server.address).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer.split(' ').nth(1).map_or(0, |s| s.parse().unwrap());
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, body.to_string())
}

fn without(name: &'static str) -> impl FnOnce(&mut Vec<(String, String)>) {
    move |headers| headers.retain(|(other, _)| other != name)
}

#[test]
fn a_request_that_lacks_something_is_refused_and_noted() {
    for name in [
        "authorization",
        "signature",
        "x-xbl-pfn",
        "x-xbl-contract-version",
        "ms-cv",
    ] {
        let server = StandIn::start().unwrap();
        let (status, _) = send(&server, "GET", &root(), "", without(name));
        assert!((400..500).contains(&status), "{name}: {status}");
        assert_eq!(server.faults().len(), 1, "{name}");
    }
    let server = StandIn::start().unwrap();
    assert_eq!(send(&server, "GET", &root(), "", |_| {}).0, 404);
    assert!(server.faults().is_empty(), "{:?}", server.faults());
}

#[test]
fn a_signature_belongs_to_its_request() {
    let server = StandIn::start().unwrap();
    let mut other = String::new();
    send(&server, "GET", &root(), "", |headers| {
        other = headers[4].1.clone();
    });
    server.forget();
    let target = format!("{}?maxItems=100", root());
    let (status, _) = send(&server, "GET", &target, "", |headers| headers[4].1 = other);
    assert_eq!(status, 401);
    assert_eq!(server.faults().len(), 1);
}

#[test]
fn a_write_needs_the_lock_and_committed_atoms() {
    let server = StandIn::start().unwrap();
    let atom = "11111111-2222-3333-4444-555555555555";
    let target = format!(
        "{}/savedgames/slot?clientFileTime=2024-07-11T08%3A45%3A22.5700000Z&displayName=S",
        root()
    );
    let body = json!({"atoms": [{"name": "data", "atom": atom, "size": 1}]}).to_string();
    assert_eq!(send(&server, "PUT", &target, &body, |_| {}).0, 409);
    assert_eq!(server.faults().len(), 1);

    let lock = format!("{}/lock?friendlyName=Test", root());
    assert_eq!(send(&server, "PUT", &lock, "", |_| {}).0, 201);
    assert_eq!(send(&server, "PUT", &lock, "", |_| {}).0, 200);
    server.forget();
    assert_eq!(send(&server, "PUT", &target, &body, |_| {}).0, 400);
    assert_eq!(server.faults().len(), 1);
    assert!(server.space(OWNER, SCID, |s| s.containers.is_empty()));

    let forced = format!("{lock}&breakLock=true");
    assert_eq!(send(&server, "PUT", &forced, "", |_| {}).0, 400);
    assert_eq!(server.faults().len(), 2);

    // Another device has it: that is refused, and nobody's fault.
    server.forget();
    server.space(OWNER, SCID, |s| s.lose_lock(true));
    assert_eq!(send(&server, "PUT", &lock, "", |_| {}).0, 409);
    assert_eq!(send(&server, "PUT", &target, &body, |_| {}).0, 409);
    assert!(server.faults().is_empty());
}

#[test]
fn a_blob_address_wants_no_sign_in_and_its_query_as_it_was() {
    let server = StandIn::start().unwrap();
    let lock = format!("{}/lock?friendlyName=Test", root());
    send(&server, "PUT", &lock, "", |_| {});
    let atom = format!("{}/atoms/11111111-2222-3333-4444-555555555555", root());
    let (status, answer) = send(&server, "POST", &atom, r#"{"size":3}"#, |_| {});
    assert_eq!(status, 200);
    let answer: Value = serde_json::from_str(&answer).unwrap();
    let address = answer["blobUri"].as_str().unwrap();
    let path = address.strip_prefix(&server.url()).unwrap();
    let good = format!("{path}&comp=block&blockid=QUJD");
    assert_eq!(send(&server, "PUT", &good, "abc", |_| {}).0, 400);
    let bare = |headers: &mut Vec<(String, String)>| headers.clear();
    let changed = good.replace("%2B", "+");
    assert_eq!(send(&server, "PUT", &changed, "abc", bare).0, 400);
    assert_eq!(server.faults().len(), 2);
    assert_eq!(send(&server, "PUT", &good, "abc", bare).0, 201);
    let commit = format!("{atom}?commit=true");
    let wrong = r#"{"blockIds":["QUJE"],"size":3}"#;
    assert_eq!(send(&server, "POST", &commit, wrong, |_| {}).0, 400);
    let right = r#"{"blockIds":["QUJD"],"size":3}"#;
    assert_eq!(send(&server, "POST", &commit, right, |_| {}).0, 200);
    assert_eq!(server.faults().len(), 3);
}

#[test]
fn it_can_be_steered_over_http() {
    let server = StandIn::start().unwrap();
    let container = json!({"owner": "0009000000000001", "scid": SCID, "name": "slot",
        "display_name": "Slot", "blobs": {"data": "QUJD"}});
    let post = |what: &str, body: &str| send(&server, "POST", what, body, |_| {}).0;
    assert_eq!(post("/_test/container", &container.to_string()), 200);
    assert_eq!(post("/_test/settings", r#"{"page":1}"#), 200);
    assert_eq!(post("/_test/settings", r#"{"pages":1}"#), 400);
    let rule = r#"{"method":"GET","action":{"answer":{"status":429}}}"#;
    assert_eq!(post("/_test/rule", rule), 200);
    assert_eq!(post("/_test/rule", r#"{"action":"lose-lock"}"#), 200);
    assert_eq!(send(&server, "GET", &root(), "", |_| {}).0, 429);
    assert_eq!(send(&server, "GET", &root(), "", |_| {}).0, 200);
    let (_, state) = send(&server, "GET", "/_test/state", "", |_| {});
    let state: Value = serde_json::from_str(&state).unwrap();
    assert_eq!(state["requests"].as_array().unwrap().len(), 2);
    assert_eq!(state["spaces"][0]["containers"][0]["blobs"]["data"], "QUJD");
}
