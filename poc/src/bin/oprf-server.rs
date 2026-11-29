//! One OPRF server for the Siegel proof of concept (fictitious data only).
//!
//! It holds one random ristretto255 OPRF key, created at startup and never printed or saved,
//! and answers `POST /evaluate` with the blind evaluation of a 32-byte blinded element.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use clap::Parser;
use rand_core::OsRng;
use voprf::{BlindedElement, OprfServer, Ristretto255};

/// Length of a serialized ristretto255 element.
const ELEMENT_LEN: usize = 32;

#[derive(Parser)]
#[command(about = "OPRF server for the Siegel proof of concept (fictitious data only)")]
struct Args {
    /// Name shown in every log line, for example A or B.
    #[arg(long)]
    name: String,
    /// Port on 127.0.0.1. 0 lets the operating system pick a free port.
    #[arg(long)]
    port: u16,
}

struct AppState {
    name: String,
    server: OprfServer<Ristretto255>,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn evaluate(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    println!("[{}] received {}", state.name, to_hex(&body));

    // Pitfall 1: deserialize reads the first 32 bytes and ignores the rest, so check the length here.
    if body.len() != ELEMENT_LEN {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Rejects invalid encodings and the identity element.
    let Ok(blinded) = BlindedElement::<Ristretto255>::deserialize(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let evaluated = state.server.blind_evaluate(&blinded);
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        evaluated.serialize().to_vec(),
    )
        .into_response()
}

/// `POST /evaluate-plain`: takes the input `x` itself (not blinded) and returns the 64-byte
/// OPRF output `hash(x, key · point(x))`, computed in one go by `voprf`'s `OprfServer::evaluate`.
async fn evaluate_plain(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    println!("[{}] received plain {}", state.name, to_hex(&body));

    // voprf refuses inputs longer than 65,535 bytes; an empty name makes no sense either.
    if body.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(output) = state.server.evaluate(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        output.to_vec(),
    )
        .into_response()
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let server = OprfServer::<Ristretto255>::new(&mut OsRng).expect("failed to create the OPRF key");
    let state = Arc::new(AppState { name: args.name, server });

    // 127.0.0.1 only, never 0.0.0.0.
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, args.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {addr}: {e}"));
    let bound = listener.local_addr().expect("no local address");
    // Printed only once the socket is open: the tests treat this line as "ready".
    println!("[{}] listening on {bound}", state.name);

    let app = Router::new()
        .route("/evaluate", post(evaluate))
        .route("/evaluate-plain", post(evaluate_plain))
        .with_state(state);
    axum::serve(listener, app).await.expect("server failed");
}
