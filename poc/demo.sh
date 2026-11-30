#!/usr/bin/env bash
# Demo of the Siegel proof of concept of the two-server OPRF (fictitious data only).
#
# Builds the release binaries, starts servers A (port 3001) and B (port 3002) on 127.0.0.1,
# shows that equal names get equal codes, that different names do not, that no code can be
# computed without server B, and finally prints what server A saw.
# Runs on macOS's bash 3.2. Both servers are stopped on every exit, including Ctrl-C.
set -euo pipefail

cd "$(dirname "$0")"

PORT_A=3001
PORT_B=3002
SERVER=target/release/oprf-server
CLIENT=target/release/siegel-poc

LOG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/siegel-demo.XXXXXX")
PID_A=""
PID_B=""

cleanup() {
    for pid in $PID_A $PID_B; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$LOG_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
    echo "error: $*" >&2
    exit 1
}

# True when something already accepts connections on 127.0.0.1:$1.
port_taken() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# Starts server $1 on port $2 in the background, logging to $LOG_DIR/$1.log.
# Sets PID_A or PID_B.
start_server() {
    "$SERVER" --name "$1" --port "$2" >"$LOG_DIR/$1.log" 2>&1 &
    eval "PID_$1=$!"
}

# Waits up to 10 s for server $1 to print its "listening" line.
wait_for_server() {
    local pid
    eval "pid=\$PID_$1"
    for _ in $(seq 1 100); do
        if grep -q "listening on" "$LOG_DIR/$1.log"; then
            return 0
        fi
        kill -0 "$pid" 2>/dev/null || fail "server $1 exited: $(cat "$LOG_DIR/$1.log")"
        sleep 0.1
    done
    fail "server $1 did not start within 10 s"
}

# Prints a headline, the client command with its names in quotes, then runs it.
show() {
    local headline=$1
    shift
    local shown="siegel-poc match"
    local name
    for name in "$@"; do
        shown="$shown \"$name\""
    done
    echo
    echo "=== $headline"
    echo "\$ $shown"
    "$CLIENT" match "$@"
}

echo "Building release binaries..."
cargo build --release --quiet

port_taken "$PORT_A" && fail "port $PORT_A is already in use, so server A cannot start"
port_taken "$PORT_B" && fail "port $PORT_B is already in use, so server B cannot start"

start_server A "$PORT_A"
start_server B "$PORT_B"
wait_for_server A
wait_for_server B
head -n 1 "$LOG_DIR/A.log"
head -n 1 "$LOG_DIR/B.log"

show "The same name twice gets the same code" "Anna Schmidt" "Anna Schmidt"
show "Different names get different codes" "Anna Schmidt" "Anna Schmid" "anna schmidt"

kill "$PID_B"
wait "$PID_B" 2>/dev/null || true
PID_B=""
show "Server B is stopped" "Anna Schmidt" || true
echo "(expected: no code without server B)"

echo
echo "=== Everything server A received: random-looking hex, never a name"
cat "$LOG_DIR/A.log"
