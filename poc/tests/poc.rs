//! Tests T1 to T6 from PLAN.md.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};

use rand_core::OsRng;
use voprf::{Group, OprfClient, OprfServer, Ristretto255};

/// Parses a hex string, such as the RFC test vectors, into bytes. Panics on invalid hex.
fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

/// Lowercase hex of `bytes`, the format the servers log in, so T6 can search the logs for it.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One OPRF-mode test vector.
struct Vector {
    input: &'static str,
    blind: &'static str,
    blinded_element: &'static str,
    evaluation_element: &'static str,
    output: &'static str,
}

// RFC 9497, Appendix A.1.1 (ristretto255-SHA512, OPRF mode):
// https://www.rfc-editor.org/rfc/rfc9497#appendix-A.1.1
// Cross-checked against voprf 0.5.0 src/tests/cfrg_vectors.rs: identical.
const SEED: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
const KEY_INFO: &str = "74657374206b6579"; // "test key"
const SK_SM: &str = "5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e";

const VECTORS: [Vector; 2] = [
    // A.1.1.1. Test Vector 1, Batch Size 1
    Vector {
        input: "00",
        blind: "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
        blinded_element: "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
        evaluation_element: "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e",
        output: "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3\
                 ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6",
    },
    // A.1.1.2. Test Vector 2, Batch Size 1
    Vector {
        input: "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        blind: "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
        blinded_element: "da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418",
        evaluation_element: "b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25",
        output: "f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4\
                 f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73",
    },
];

/// T1: `voprf` reproduces both RFC 9497 vectors step by step: the key from the seed, the
/// blinded element, the server's evaluation and the final output.
#[test]
fn t1_rfc9497_vectors() {
    let server =
        OprfServer::<Ristretto255>::new_from_seed(&from_hex(SEED), &from_hex(KEY_INFO)).unwrap();
    assert_eq!(server.serialize().to_vec(), from_hex(SK_SM), "skSm");

    for (i, v) in VECTORS.iter().enumerate() {
        let input = from_hex(v.input);
        let blind = Ristretto255::deserialize_scalar(&from_hex(v.blind)).unwrap();

        let blinded =
            OprfClient::<Ristretto255>::deterministic_blind_unchecked(&input, blind).unwrap();
        assert_eq!(
            blinded.message.serialize().to_vec(),
            from_hex(v.blinded_element),
            "vector {}: BlindedElement",
            i + 1
        );

        let evaluated = server.blind_evaluate(&blinded.message);
        assert_eq!(
            evaluated.serialize().to_vec(),
            from_hex(v.evaluation_element),
            "vector {}: EvaluationElement",
            i + 1
        );

        let output = blinded.state.finalize(&input, &evaluated).unwrap();
        assert_eq!(
            output.to_vec(),
            from_hex(v.output),
            "vector {}: Output",
            i + 1
        );
    }
}

/// Blinding with a random number and taking it back out gives the same code as computing it
/// directly from `x`: `(point(x) · r) · key / r == point(x) · key`.
///
/// For each name, `OprfServer::evaluate` computes the code directly from `x`. Then the name is
/// blinded three times with a fresh random number each time, and each round must finalize to that
/// same code, while what the server receives is different every time.
#[test]
fn blinding_cancels_out() {
    let server = OprfServer::<Ristretto255>::new(&mut OsRng).unwrap();

    for name in ["Anna Schmidt", "Anna Schmid"] {
        let x = [b"siegel-poc-v1|".as_slice(), name.as_bytes()].concat();
        let direct = server.evaluate(&x).unwrap();

        let mut received = Vec::new();
        for _ in 0..3 {
            let blind = OprfClient::<Ristretto255>::blind(&x, &mut OsRng).unwrap();
            let evaluated = server.blind_evaluate(&blind.message);
            let code = blind.state.finalize(&x, &evaluated).unwrap();

            assert_eq!(
                code, direct,
                "{name}: blinded code differs from direct code"
            );
            received.push(blind.message.serialize().to_vec());
        }

        assert_ne!(
            received[0], received[1],
            "{name}: server saw the same value twice"
        );
        assert_ne!(
            received[1], received[2],
            "{name}: server saw the same value twice"
        );
        assert_ne!(
            received[0], received[2],
            "{name}: server saw the same value twice"
        );
    }
}

/// A running `oprf-server`. Dropping it kills the process.
struct Server {
    child: Child,
    stdout: BufReader<ChildStdout>,
    url: String,
}

impl Server {
    /// Kills the server and returns everything it printed after the `listening` line.
    fn stop_and_read_log(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut log = String::new();
        self.stdout
            .read_to_string(&mut log)
            .expect("cannot read server stdout");
        log
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `oprf-server --name <name> --port 0` and waits for its `listening` line, which the
/// server prints only once its socket is open. The operating system picks the port.
fn start_server(name: &str) -> Server {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oprf-server"))
        .args(["--name", name, "--port", "0"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("cannot start oprf-server");
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .expect("cannot read server stdout");
    let prefix = format!("[{name}] listening on ");
    let addr = line
        .trim_end()
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("server {name}: unexpected first line {line:?}"));
    let url = format!("http://{addr}");

    Server { child, stdout, url }
}

/// Runs `siegel-poc match --server-a <a> --server-b <b> <names>` and returns its exit status,
/// stdout and stderr.
fn run_client(a: &str, b: &str, names: &[&str]) -> (ExitStatus, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_siegel-poc"))
        .args(["match", "--server-a", a, "--server-b", b])
        .args(names)
        .output()
        .expect("cannot run siegel-poc");
    (
        output.status,
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// The last stdout line, e.g. "equal: 1=2".
fn last_line(stdout: &str) -> &str {
    stdout.lines().last().unwrap_or("")
}

/// T2: the same name typed twice gets the same code.
#[test]
fn t2_same_name_matches() {
    let (a, b) = (start_server("A"), start_server("B"));
    let (status, stdout, stderr) = run_client(&a.url, &b.url, &["Anna Schmidt", "Anna Schmidt"]);

    assert!(status.success(), "exit {status}, stderr: {stderr}");
    assert_eq!(last_line(&stdout), "equal: 1=2", "stdout:\n{stdout}");
}

/// T3: names that differ by one letter or only by case get different codes.
#[test]
fn t3_different_names_do_not_match() {
    let (a, b) = (start_server("A"), start_server("B"));
    let (status, stdout, stderr) = run_client(
        &a.url,
        &b.url,
        &["Anna Schmidt", "Anna Schmid", "anna schmidt"],
    );

    assert!(status.success(), "exit {status}, stderr: {stderr}");
    assert_eq!(last_line(&stdout), "equal: none", "stdout:\n{stdout}");
}

/// T4: with server A stopped, then with server B stopped, the client prints no code, exits
/// with an error and names the server that failed.
#[test]
fn t4_no_code_without_both_servers() {
    for stopped in ["A", "B"] {
        let (mut a, mut b) = (start_server("A"), start_server("B"));
        match stopped {
            "A" => a.stop_and_read_log(),
            _ => b.stop_and_read_log(),
        };
        let (status, stdout, stderr) = run_client(&a.url, &b.url, &["Anna Schmidt"]);

        assert!(
            !status.success(),
            "server {stopped} stopped: client exited 0"
        );
        assert_eq!(
            stdout, "",
            "server {stopped} stopped: client printed to stdout"
        );
        assert!(
            stderr.contains(&format!("server {stopped} at ")),
            "server {stopped} stopped: stderr does not name it: {stderr}"
        );
    }
}

/// T5: the same name sent twice reaches server A as two different values, because each blind
/// uses a fresh random number.
#[test]
fn t5_server_sees_fresh_values() {
    let (mut a, b) = (start_server("A"), start_server("B"));
    let (status, stdout, stderr) = run_client(&a.url, &b.url, &["Anna Schmidt", "Anna Schmidt"]);
    assert!(status.success(), "exit {status}, stderr: {stderr}");
    assert_eq!(last_line(&stdout), "equal: 1=2", "stdout:\n{stdout}");

    let log = a.stop_and_read_log();
    let received: Vec<&str> = log
        .lines()
        .filter_map(|l| l.strip_prefix("[A] received "))
        .collect();
    assert_eq!(received.len(), 2, "A's log:\n{log}");
    assert_ne!(
        received[0], received[1],
        "A saw the same value twice:\n{log}"
    );
}

/// T6: neither server's log contains any name or any `x`, as text or as hex.
#[test]
fn t6_servers_never_see_names() {
    let names = [
        "Anna Schmidt",
        "Anna Schmidt",
        "Anna Schmid",
        "anna schmidt",
    ];
    let (mut a, mut b) = (start_server("A"), start_server("B"));
    let (status, _, stderr) = run_client(&a.url, &b.url, &names[..2]);
    assert!(status.success(), "exit {status}, stderr: {stderr}");
    let (status, _, stderr) = run_client(&a.url, &b.url, &names[1..]);
    assert!(status.success(), "exit {status}, stderr: {stderr}");

    let logs = [("A", a.stop_and_read_log()), ("B", b.stop_and_read_log())];
    // Both logs must hold the requests, or the search below would pass trivially.
    for (server, log) in &logs {
        assert!(
            log.contains("received "),
            "{server}'s log has no requests:\n{log}"
        );
    }

    for name in names {
        let x = [b"siegel-poc-v1|".as_slice(), name.as_bytes()].concat();
        let forbidden = [
            name.to_string(),
            String::from_utf8(x.clone()).unwrap(),
            to_hex(name.as_bytes()),
            to_hex(&x),
        ];
        for (server, log) in &logs {
            for f in &forbidden {
                assert!(
                    !log.contains(f.as_str()),
                    "{server}'s log contains {f:?}:\n{log}"
                );
            }
        }
    }
}
