//! Command-line client for the Siegel proof of concept of the two-server OPRF (fictitious data only).
//!
//! For each name the client builds `x = "siegel-poc-v1|" + name` and gets its match code from two
//! servers, A then B, without either server ever seeing the name:
//!
//! ```text
//!   blind x     -> send to A -> A applies its key -> finalize -> y   (64 bytes, stays here)
//!   blind y     -> send to B -> B applies its key -> finalize -> z   (64 bytes, the match code)
//! ```
//!
//! Each blind mixes in a fresh random number `r`, and finalize takes it back out:
//! `(point(x) · r) · keyA / r == point(x) · keyA`. So each server only sees random-looking
//! values, and the code can only be computed when both servers answer.

use clap::{Parser, Subcommand};
use rand_core::OsRng;
use reqwest::blocking::Client;
use voprf::{BlindedElement, EvaluationElement, OprfClient, Ristretto255};

/// Length of a serialized ristretto255 element: what we send and what we expect back.
const ELEMENT_LEN: usize = 32;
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
    /// Compute the match code of each name with servers A and B.
    Match {
        /// Base URL of server A.
        #[arg(long, default_value = "http://127.0.0.1:3001")]
        server_a: String,
        /// Base URL of server B.
        #[arg(long, default_value = "http://127.0.0.1:3002")]
        server_b: String,
        /// Fictitious names, used exactly as typed (no normalisation).
        #[arg(required = true)]
        names: Vec<String>,
    },
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Sends one blinded element to the server at `url` and returns its evaluated element.
/// `label` (A or B) is only used in messages.
///
/// The answer must be exactly 32 bytes: `deserialize` reads the first 32 bytes and silently
/// ignores the rest, so the length is checked here (Pitfall 1 in PLAN.md).
fn evaluate_at(
    http: &Client,
    label: &str,
    url: &str,
    blinded: &BlindedElement<Ristretto255>,
) -> EvaluationElement<Ristretto255> {
    let endpoint = format!("{}/evaluate", url.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .body(blinded.serialize().to_vec())
        .send()
        .unwrap_or_else(|e| panic!("server {label} did not answer: {e}"));
    assert!(response.status().is_success(), "server {label} answered {}", response.status());

    let body = response
        .bytes()
        .unwrap_or_else(|e| panic!("could not read server {label}'s answer: {e}"));
    assert_eq!(body.len(), ELEMENT_LEN, "server {label}'s answer has the wrong length");
    EvaluationElement::deserialize(&body)
        .unwrap_or_else(|_| panic!("server {label}'s answer is not a valid group element"))
}

/// One OPRF round: blinds `input`, has the server apply its key, and finalizes to 64 bytes.
///
/// `blind` draws a fresh random number from the operating system (`OsRng`) on every call,
/// so the same input sent twice looks different to the server each time.
fn oprf_round(http: &Client, label: &str, url: &str, input: &[u8]) -> Vec<u8> {
    let blind = OprfClient::<Ristretto255>::blind(input, &mut OsRng).expect("cannot blind input");
    let evaluated = evaluate_at(http, label, url, &blind.message);
    let output = blind
        .state
        .finalize(input, &evaluated)
        .unwrap_or_else(|_| panic!("cannot finalize with server {label}'s answer"));
    output.to_vec()
}

/// Computes the 64-byte match code `z` of `x`: first with A's key, then with B's key.
fn match_code(http: &Client, url_a: &str, url_b: &str, x: &[u8]) -> Vec<u8> {
    // y depends on x and A's key. It never leaves this function: never sent, never printed.
    let y = oprf_round(http, "A", url_a, x);
    // z depends on y and B's key, so it needs both servers.
    oprf_round(http, "B", url_b, &y)
}

fn main() {
    let Command::Match { server_a, server_b, names } = Cli::parse().command;
    let http = Client::new();

    for name in &names {
        // x = prefix + the name exactly as typed, as UTF-8 bytes.
        let x = [DOMAIN_PREFIX, name.as_bytes()].concat();
        let code = match_code(&http, &server_a, &server_b, &x);
        println!("{name}  {}", to_hex(&code));
    }
}
