//! The stand-in as a program, for tests that run the real client:
//!
//!   saves-stand-in [port]
//!
//! It prints its address on the first line, and ends when its stdin closes. A
//! test steers it over HTTP:
//!
//!   GET  /_test/state           requests, faults of the client, what is stored
//!   POST /_test/container       {"owner","scid","name","display_name","blobs":{"<name>":"<Base64>"}}
//!   POST /_test/settings        the fields of `Settings`; the ones left out go back to normal
//!   POST /_test/rule            {"method","target","skip","action"}, see `Rule` and `Action`
//!   POST /_test/give-lock-away  another device has the lock
//!   POST /_test/free-lock       nobody has it
//!   POST /_test/forget          forget requests, faults and rules

use std::io::Read;

fn main() -> std::io::Result<()> {
    let port = match std::env::args().nth(1).map(|port| port.parse()) {
        None => 0,
        Some(Ok(port)) => port,
        Some(Err(_)) => {
            eprintln!("usage: saves-stand-in [port]");
            std::process::exit(2);
        }
    };
    let server = saves_stand_in::StandIn::on_port(port)?;
    println!("{}", server.url());
    std::io::stdin().read_to_end(&mut Vec::new())?;
    Ok(())
}
