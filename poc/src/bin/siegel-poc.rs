//! Command-line client for the Siegel proof of concept of the two-server OPRF (fictitious data only).
//!
//! For each name the client builds `x = "siegel-poc-v1|" + name`, sends `x` to server A,
//! and prints the 64-byte answer: the name's code under A's key.
//! The same name always gets the same code, and a different name a different code.

use clap::{Parser, Subcommand};
use reqwest::blocking::Client;

/// Put in front of every name, so codes from this PoC can never equal codes from a later version.
const DOMAIN_PREFIX: &[u8] = b"siegel-poc-v1|";

#[derive(Parser)]
#[command(about = "Client for the Siegel proof of concept of the two-server OPRF (fictitious data only)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compute the code of each name with server A.
    Match {
        /// Base URL of server A.
        #[arg(long, default_value = "http://127.0.0.1:3001")]
        server_a: String,
        /// Fictitious names, used exactly as typed (no normalisation).
        #[arg(required = true)]
        names: Vec<String>,
    },
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Sends `x` to server A and returns A's 64-byte answer.
fn code_from_a(http: &Client, url_a: &str, x: &[u8]) -> Vec<u8> {
    let endpoint = format!("{}/evaluate-plain", url_a.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .body(x.to_vec())
        .send()
        .expect("server A did not answer");
    assert!(response.status().is_success(), "server A answered {}", response.status());
    response.bytes().expect("could not read server A's answer").to_vec()
}

fn main() {
    let Command::Match { server_a, names } = Cli::parse().command;
    let http = Client::new();

    for name in &names {
        // x = prefix + the name exactly as typed, as UTF-8 bytes.
        let x = [DOMAIN_PREFIX, name.as_bytes()].concat();
        let code = code_from_a(&http, &server_a, &x);
        println!("{name}  {}", to_hex(&code));
    }
}
