//! `saves` in the program as it is built: the setting that replaces service and
//! sign-in in tests is only in a build for tests.

const PROGRAM: &str = env!("CARGO_BIN_EXE_xodus-cli");

fn contains(program: &[u8], text: &str) -> bool {
    let text = text.as_bytes();
    program.windows(text.len()).any(|part| part == text)
}

#[test]
fn only_a_build_for_tests_knows_the_stand_in() {
    let program = std::fs::read(PROGRAM).unwrap();
    // To see that this finds anything at all.
    assert!(contains(&program, "titlestorage.xboxlive.com"));
    for name in ["XODUS_SAVES_TEST", "stand-in-token"] {
        let expected = cfg!(feature = "saves-test-server");
        assert_eq!(contains(&program, name), expected, "{name}");
    }
}

#[test]
fn the_lock_is_never_taken_by_force() {
    let program = std::fs::read(PROGRAM).unwrap();
    // The stand-in looks for it, to refuse it. It spells it in lower case.
    assert!(!contains(&program, "breakLock"));
}

/// Without a credential store there is no sign-in, and that is said the way the
/// launcher reads it. Only Linux can be without one: a Mac always has its keychain.
#[cfg(all(target_os = "linux", not(feature = "saves-test-server")))]
#[test]
fn no_credential_store_is_reported_as_json() {
    use std::process::{Command, Stdio};
    let home = tempfile::tempdir().unwrap();
    let run = |arguments: &[&str]| {
        let output = Command::new(PROGRAM)
            .args(["saves", "list", "--json", "--game-dir", "/nonexistent"])
            .args(["--family", "Fixture.Game_8wekyb3d8bbwe"])
            .args(arguments)
            .env_clear()
            .env("HOME", home.path())
            // Nobody's real one.
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (output.status.code(), output.stdout)
    };
    let (status, out) = run(&["--scid", "00000000-0000-0000-0000-000012345678"]);
    assert_eq!(status, Some(1));
    let out: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(out["command"], "saves-list");
    assert_eq!(out["code"], "sign-in-failed");
    for wrong in [&[][..], &["--scid", "12345678"][..]] {
        let (status, out) = run(wrong);
        assert_eq!((status, out.len()), (Some(2), 0));
    }
}
