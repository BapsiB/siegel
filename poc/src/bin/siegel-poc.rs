//! Command-line client for the Siegel proof of concept of the two-server OPRF (fictitious data only).
//!
//! For each name the client builds `x = "siegel-poc-v1|" + name` and gets the name's code under
//! server A's key without A ever seeing `x`:
//!
//! ```text
//!   blind x     -> point(x) mixed with a fresh random number r   (looks random to A)
//!   send to A   -> A applies its key                             (A never sees x)
//!   finalize    -> r is taken back out, then hashed with x       (64-byte code)
//! ```
//!
//! The result is the same as if A had computed the code from `x` directly, because
//! `(point(x) · r) · keyA / r == point(x) · keyA`.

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

/// Sends one blinded element to server A and returns A's evaluated element.
///
/// The answer must be exactly 32 bytes: `deserialize` reads the first 32 bytes and silently
/// ignores the rest, so the length is checked here (Pitfall 1 in PLAN.md).
fn evaluate_at_a(
    http: &Client,
    url_a: &str,
    blinded: &BlindedElement<Ristretto255>,
) -> EvaluationElement<Ristretto255> {
    let endpoint = format!("{}/evaluate", url_a.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .body(blinded.serialize().to_vec())
        .send()
        .expect("server A did not answer");
    assert!(response.status().is_success(), "server A answered {}", response.status());

    let body = response.bytes().expect("could not read server A's answer");
    assert_eq!(body.len(), ELEMENT_LEN, "server A's answer has the wrong length");
    EvaluationElement::deserialize(&body).expect("server A's answer is not a valid group element")
}

/// Computes the 64-byte code of `x` under server A's key.
///
/// `blind` draws a fresh random number from the operating system (`OsRng`) on every call,
/// so the same name sent twice looks different to A each time.
fn code_from_a(http: &Client, url_a: &str, x: &[u8]) -> Vec<u8> {
    let blind = OprfClient::<Ristretto255>::blind(x, &mut OsRng).expect("cannot blind x");
    let evaluated = evaluate_at_a(http, url_a, &blind.message);
    let code = blind
        .state
        .finalize(x, &evaluated)
        .expect("cannot finalize with server A's answer");
    code.to_vec()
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
