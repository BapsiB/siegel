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

use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use rand_core::OsRng;
use reqwest::blocking::Client;
use reqwest::StatusCode;
use voprf::{BlindedElement, EvaluationElement, OprfClient, Ristretto255};

/// Length of a serialized ristretto255 element: what we send and what we expect back.
const ELEMENT_LEN: usize = 32;
/// Put in front of every name, so codes from this PoC can never equal codes from a later version.
const DOMAIN_PREFIX: &[u8] = b"siegel-poc-v1|";
/// How many hex characters of each code are printed.
///
/// A full code is 128 hex characters, too long to read or compare by eye. 8 characters
/// (32 bits) are enough to see at a glance which lines look alike; two different codes share
/// the same 8 characters only about once in 4 billion. The `equal:` line never relies on this
/// prefix: it compares the full 64-byte codes.
const SHOWN_HEX: usize = 8;

#[derive(Parser)]
#[command(
    about = "Client for the Siegel proof of concept of the two-server OPRF (fictitious data only)"
)]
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

/// Lowercase hex of `bytes`, used to print the codes.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Turns an error and all its causes into one line, e.g.
/// "error sending request for url (...): client error (Connect): ... Connection refused".
/// reqwest's top-level message alone hides the useful part, which is in the causes.
fn describe(err: &dyn Error) -> String {
    let mut text = err.to_string();
    let mut cause = err.source();
    while let Some(c) = cause {
        text.push_str(": ");
        text.push_str(&c.to_string());
        cause = c.source();
    }
    text
}

/// Sends one blinded element to the server at `url` and returns its evaluated element,
/// or the reason it failed.
///
/// The answer must have status 200 and be exactly 32 bytes: `deserialize` reads the first
/// 32 bytes and silently ignores the rest, so the length is checked here (Pitfall 1 in PLAN.md).
fn evaluate_at(
    http: &Client,
    url: &str,
    blinded: &BlindedElement<Ristretto255>,
) -> Result<EvaluationElement<Ristretto255>, String> {
    let endpoint = format!("{}/evaluate", url.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .body(blinded.serialize().to_vec())
        .send()
        .map_err(|e| describe(&e))?;

    let status = response.status();
    if status != StatusCode::OK {
        return Err(format!("HTTP status {status}"));
    }
    let body = response.bytes().map_err(|e| describe(&e))?;
    if body.len() != ELEMENT_LEN {
        return Err(format!(
            "answer is {} bytes, expected {ELEMENT_LEN}",
            body.len()
        ));
    }
    EvaluationElement::deserialize(&body).map_err(|_| "answer is not a valid group element".into())
}

/// One OPRF round: blinds `input`, has the server apply its key, and finalizes to 64 bytes.
/// On failure, returns the message to print, e.g. "server B at http://...: HTTP status 400".
///
/// `blind` draws a fresh random number from the operating system (`OsRng`) on every call,
/// so the same input sent twice looks different to the server each time.
fn oprf_round(http: &Client, label: &str, url: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let server_error = |reason: String| format!("server {label} at {url}: {reason}");

    let blind = OprfClient::<Ristretto255>::blind(input, &mut OsRng)
        .map_err(|e| format!("cannot blind input for server {label}: {e:?}"))?;
    let evaluated = evaluate_at(http, url, &blind.message).map_err(server_error)?;
    let output = blind
        .state
        .finalize(input, &evaluated)
        .map_err(|e| server_error(format!("cannot finalize with its answer: {e:?}")))?;
    Ok(output.to_vec())
}

/// Computes the 64-byte match code `z` of `x`: first with A's key, then with B's key.
fn match_code(http: &Client, url_a: &str, url_b: &str, x: &[u8]) -> Result<Vec<u8>, String> {
    // y depends on x and A's key. It never leaves this function: never sent, never printed.
    let y = oprf_round(http, "A", url_a, x)?;
    // z depends on y and B's key, so it needs both servers.
    oprf_round(http, "B", url_b, &y)
}

/// Groups the 1-based indices of equal codes, e.g. codes [c, c, d] -> [[1, 2]].
/// Only groups with at least two members are returned, in order of their first index.
fn equal_groups(codes: &[Vec<u8>]) -> Vec<Vec<usize>> {
    let mut grouped = vec![false; codes.len()];
    let mut groups = Vec::new();
    for i in 0..codes.len() {
        if grouped[i] {
            continue;
        }
        // Full 64-byte comparison, never the printed 8-character prefix.
        let group: Vec<usize> = (i..codes.len()).filter(|&j| codes[j] == codes[i]).collect();
        for &j in &group {
            grouped[j] = true;
        }
        if group.len() > 1 {
            groups.push(group.iter().map(|j| j + 1).collect());
        }
    }
    groups
}

/// Runs `match`: computes the code of every name, then prints one line per name and the
/// `equal:` line. If any server fails, prints only the error to stderr and exits with 1.
fn main() -> ExitCode {
    let Command::Match {
        server_a,
        server_b,
        names,
    } = Cli::parse().command;

    // Plain HTTP to 127.0.0.1 only (no TLS). 5 s so a hung server cannot block forever.
    let http = match Client::builder().timeout(Duration::from_secs(5)).build() {
        Ok(http) => http,
        Err(e) => {
            eprintln!("error: cannot create HTTP client: {}", describe(&e));
            return ExitCode::FAILURE;
        }
    };

    // Compute every code first, then print: nothing is printed unless every name got its code.
    // On the first failure, print only to stderr and exit with status 1.
    let codes: Result<Vec<Vec<u8>>, String> = names
        .iter()
        .map(|name| {
            // x = prefix + the name exactly as typed, as UTF-8 bytes.
            let x = [DOMAIN_PREFIX, name.as_bytes()].concat();
            match_code(&http, &server_a, &server_b, &x)
        })
        .collect();
    let codes = match codes {
        Ok(codes) => codes,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::FAILURE;
        }
    };

    // One line per name: index, name (padded so the codes line up), first 8 hex characters.
    //   1  Anna Schmidt  3f9a1c2e
    //   2  Anna Schmidt  3f9a1c2e
    //   3  Anna Schmid   b71d09aa
    let width = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
    for (i, (name, code)) in names.iter().zip(&codes).enumerate() {
        println!("{}  {name:<width$}  {}", i + 1, &to_hex(code)[..SHOWN_HEX]);
    }

    // Last line: groups of equal codes, e.g. "equal: 1=2" or "equal: 1=2 3=5", or "equal: none".
    let groups = equal_groups(&codes);
    if groups.is_empty() {
        println!("equal: none");
    } else {
        let text: Vec<String> = groups
            .iter()
            .map(|g| g.iter().map(usize::to_string).collect::<Vec<_>>().join("="))
            .collect();
        println!("equal: {}", text.join(" "));
    }

    ExitCode::SUCCESS
}
