# quic: QUIC in Zig: sans-I/O packet and frame codecs, transport parameters, and the loss recovery a connection needs. `just --list` shows the recipes.
# AGENTS.md holds the working conventions.

[private]
default:
    @just --list

[doc("Unit tests, including the TLS driver, loopback, and seam suites over baskingspot/tls. The tls pin is the native-default release; the default needs no OpenSSL, and the libcrypto backends use the devshell's openssl and pkg-config")]
[group("test")]
test:
    timeout {{ test_timeout }} zig build test --summary all

# A backstop, not a fix: a fixture that parks waiting for a handshake that will
# never complete used to stall the runner until its job timeout. Fifteen minutes
# turns that into a failed recipe. It cannot say which test hung; #33 is that.
test_timeout := "900"

[doc("Unit tests of the codecs alone, built with -Dno-tls: no quic-tls module, no tls dependency, and no C toolchain in the build. CI runs this so the escape hatch cannot rot")]
[group("test")]
test-no-tls:
    timeout {{ test_timeout }} zig build test -Dno-tls --summary all

[doc("Build and run the hello world, examples/echo.zig: a `quic-io` server and client in one process, a real TLS 1.3 handshake over loopback, and one stream echoed back")]
[group("test")]
example:
    zig build example-bin
    ./zig-out/bin/echo

[doc("Build and run examples/machine.zig, for embedders: `quic.Conn` driven directly over a `quic.Storage`, with a stub handshake, no sockets, and a lost packet resent")]
[group("test")]
machine:
    zig build machine-bin
    ./zig-out/bin/machine

[doc("Fuzz the codecs with an iteration budget, for example `just fuzz 50M`. A budget is required: without one the build runner opens a web UI and waits")]
[group("test")]
fuzz LIMIT="10M":
    #!/usr/bin/env bash
    # Zig 0.17.0's build runner exits 0 when a fuzz target fails, so the
    # failure has to be read out of the output. Without this, a crash in CI
    # would look like a pass.
    set -uo pipefail
    output=$(zig build test -Doptimize=safe --fuzz={{ LIMIT }} 2>&1)
    status=$?
    printf '%s\n' "$output"
    if [ "$status" -ne 0 ] || printf '%s' "$output" | grep -q "exited with code"; then
        echo "fuzz: a target found a failure" >&2
        exit 1
    fi

[doc("Answer a foreign client's first Initial with a Retry, then with version negotiation, and assert on the bytes it sends back. Needs quiche-client on PATH; skips with the exact command when it is absent")]
[group("test")]
interop:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v quiche-client >/dev/null 2>&1; then
        echo "interop: SKIP no quiche-client, so no foreign peer was reached."
        echo "interop: it is not in nixpkgs. Build it from a checkout:"
        echo "  git clone --depth 1 https://github.com/cloudflare/quiche"
        echo "  cd quiche && cargo build --release --bin quiche-client"
        echo 'interop: then: PATH="$PWD/target/release:$PATH" just interop'
        exit 0
    fi
    zig build interop-bin
    for mode in retry vn; do
        port=$(( 40000 + RANDOM % 20000 ))
        ./zig-out/bin/interop "$mode" "$port" &
        pid=$!
        sleep 0.3
        timeout 10 quiche-client --no-verify --idle-timeout 3000 "https://127.0.0.1:$port/" >/dev/null 2>&1 || true
        wait "$pid" || exit 1
    done

[doc("A real TLS 1.3 handshake over loopback UDP: an hq-interop server and client in this repo exchange one GET and its response, and the recipe fails unless the client printed the body")]
[group("test")]
interop-hq:
    #!/usr/bin/env bash
    set -uo pipefail
    zig build hq-bin || exit 1
    expected="hello from baskingspot/quic"
    server=""
    trap '[ -n "$server" ] && kill "$server" 2>/dev/null' EXIT
    # A port may be taken, and the server then exits on its own: try a few.
    for attempt in 1 2 3 4 5; do
        port=$(( 40000 + RANDOM % 20000 ))
        ./zig-out/bin/hq_server tests/fixtures/server.crt tests/fixtures/server.key "$port" &
        server=$!
        sleep 0.3
        kill -0 "$server" 2>/dev/null && break
        server=""
    done
    if [ -z "$server" ]; then
        echo "interop-hq: FAIL the server would not stay up on any port" >&2
        exit 1
    fi
    body=$(./zig-out/bin/hq_client "$port" /index.html) || {
        echo "interop-hq: FAIL the client exited non-zero" >&2
        exit 1
    }
    echo "$body"
    if [ "$body" != "$expected" ]; then
        echo "interop-hq: FAIL expected '$expected'" >&2
        exit 1
    fi
    # The server exits by itself once it has answered, so its status counts too.
    wait "$server" || {
        server=""
        echo "interop-hq: FAIL the server exited non-zero" >&2
        exit 1
    }
    server=""
    echo "interop-hq: ok"

[doc("The same GET against hq_server from a quic-go client (tools/interop_go), a QUIC stack that is not ours. Needs go; skips with a message when it is absent")]
[group("test")]
interop-go: (_interop-go "interop_go")

[doc("The same GET against hq_server from a golang.org/x/net/quic client (tools/interop_go_xnet), the Go team's own QUIC stack. Needs go; skips with a message when it is absent")]
[group("test")]
interop-go-xnet: (_interop-go "interop_go_xnet")

# Build the Go peer in tools/<NAME>, start hq_server on a free port, and fail
# unless the peer prints the body hq_server answers with.
[private]
_interop-go NAME:
    #!/usr/bin/env bash
    set -uo pipefail
    if ! command -v go >/dev/null 2>&1; then
        echo "{{ NAME }}: SKIP no go on PATH, so no foreign peer was reached."
        echo "{{ NAME }}: go is not on PATH; run this in the dev shell."
        exit 0
    fi
    zig build hq-bin || exit 1
    (cd tools/{{ NAME }} && go build -o ../../zig-out/bin/{{ NAME }} .) || exit 1
    expected="hello from baskingspot/quic"
    server=""
    trap '[ -n "$server" ] && kill "$server" 2>/dev/null' EXIT
    # A port may be taken, and the server then exits on its own: try a few.
    for attempt in 1 2 3 4 5; do
        port=$(( 40000 + RANDOM % 20000 ))
        ./zig-out/bin/hq_server tests/fixtures/server.crt tests/fixtures/server.key "$port" &
        server=$!
        sleep 0.3
        kill -0 "$server" 2>/dev/null && break
        server=""
    done
    if [ -z "$server" ]; then
        echo "{{ NAME }}: FAIL the server would not stay up on any port" >&2
        exit 1
    fi
    body=$(./zig-out/bin/{{ NAME }} "$port" /index.html) || {
        echo "{{ NAME }}: FAIL the client exited non-zero" >&2
        exit 1
    }
    echo "$body"
    if [ "$body" != "$expected" ]; then
        echo "{{ NAME }}: FAIL expected '$expected'" >&2
        exit 1
    fi
    # The server exits by itself once it has answered, so its status counts too.
    wait "$server" || {
        server=""
        echo "{{ NAME }}: FAIL the server exited non-zero" >&2
        exit 1
    }
    server=""
    echo "{{ NAME }}: ok"

[doc("Lint Zig, Nix, Markdown, the workflows, and this justfile: ziglint, the shared house ast-grep rules, ziglint fmt, nix fmt, oxfmt, actionlint, zizmor, and just --fmt")]
[group("lint")]
lint:
    ziglint
    baskingspot-lint src
    ziglint fmt --check src tools examples tests build.zig
    # The validator validates itself first: the fixtures are what tell the next
    # person who edits it that a rule they changed stopped working.
    zig run tools/changelog.zig -- --self-test
    zig run tools/changelog.zig
    nix fmt -- --ci
    oxfmt --check README.md AGENTS.md .github
    actionlint
    zizmor .
    just --fmt --check

[doc("Format everything lint checks")]
[group("lint")]
fmt:
    ziglint fmt src tools examples tests build.zig
    nix fmt
    oxfmt README.md AGENTS.md .github
    just --fmt

[doc("Temporary DirectRecvHook sensitivity mutations; isolated branch only")]
[group("ci")]
ci:
    python3 tools/direct_recv_sensitivity.py
