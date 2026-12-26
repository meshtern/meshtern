#!/usr/bin/env bash
# Bootstrap the verified community engine and the pinned Linux Cargo tool.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
cache=${MESHTERN_CACHE:-"$HOME/.cache/meshtern-p0"}
export PATH="$HOME/.cargo/bin:$PATH" CARGO_FORK_AUTO_UPDATE=0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
mkdir -p "$cache/huacnlee" "$root/.local"
cache=$(realpath "$cache")
fetch() {
    local output=$1 url=$2 sha=$3
    if [[ ! -f $output ]]; then
        curl --fail --silent --show-error --location "$url" -o "$output.part"
        printf '%s  %s\n' "$sha" "$output.part" | sha256sum --check --status
        mv "$output.part" "$output"
        return
    fi
    printf '%s  %s\n' "$sha" "$output" | sha256sum --check --quiet
}

version=0.103.0-6
archive="cargo-$version-x86_64-unknown-linux-gnu.tar.gz"
if [[ $(uname -m) == x86_64 ]]; then
    expected=63790fde92edf216f0d32b10f80ef765580cdf1d93fd27ad0f6bd7cd855194b7
    if ! echo "$expected  $cache/huacnlee/cargo" | sha256sum --status -c - 2>/dev/null; then
        fetch "$cache/huacnlee/$archive" "https://github.com/huacnlee/cargo/releases/download/v$version/$archive" \
            f372e8a1bc0b8d2839c3c3f43684de81d153ee3c33952767cb12abe127fe06ec
        tar xzf "$cache/huacnlee/$archive" -C "$cache/huacnlee" cargo
        echo "$expected  $cache/huacnlee/cargo" | sha256sum --check --quiet
    fi
    export PATH="$cache/huacnlee:$PATH"
fi
cargo -V | grep -F 'huacnlee/cargo' >&2

revision=f7186de73ef4fbd63f1c0b778fbd56919977058a
fetch "$cache/et.tgz" "https://codeload.github.com/EasyTier/EasyTier/tar.gz/$revision" \
    fff80069165d06cc0833070fe05208abc4d823855bb90d715cf208ccc8c32636
fetch "$cache/protoc.tgz" 'https://static.crates.io/crates/protoc-bin-vendored-linux-x86_64/protoc-bin-vendored-linux-x86_64-3.2.0.crate' \
    b38b07546580df720fa464ce124c4b03630a6fb83e05c336fea2a241df7e5d78
if [[ ! -x "$cache/protoc/bin/protoc" ]]; then
    mkdir -p "$cache/protoc"
    tar xzf "$cache/protoc.tgz" --strip-components=1 -C "$cache/protoc"
fi
export PROTOC="$cache/protoc/bin/protoc" PROTOC_INCLUDE="$cache/protoc/include"
if ! { sha256sum "$cache/et.tgz" p0/managed-udp.patch tools/cargo.sh | cmp -s - .local/pinned.sha256 &&
       sha256sum --status -c .local/upstream.sha256 2>/dev/null; }; then
    mkdir -p .local/upstream
    tar xzf "$cache/et.tgz" --strip-components=1 -C .local/upstream
    patch -s -d .local/upstream -p1 < p0/managed-udp.patch
    # The embedded agent uses the Rust library only. Skip the standalone DLL and its PE export limit.
    sed -i 's/^crate-type = \["rlib", "cdylib"\]$/crate-type = ["rlib"]/' .local/upstream/easytier-core/Cargo.toml
    # A relay multiplexes many services onto one UDP session. Enlarge only its data receive ring.
    sed -i '/let (session_recv_rx_socket, session_recv_tx_socket) =$/ { n; s/RingSocket::pair(UDP_SESSION_QUEUE_CAPACITY)/RingSocket::pair(1024)/; }' \
        .local/upstream/easytier-core/src/socket/udp/session.rs
    sha256sum .local/upstream/easytier-core/{Cargo.toml,src/socket/udp/{virtual_socket,layer,session}.rs} > .local/upstream.sha256
    sha256sum "$cache/et.tgz" p0/managed-udp.patch tools/cargo.sh > .local/pinned.sha256
fi
exec cargo "$@"
