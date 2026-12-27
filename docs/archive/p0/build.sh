#!/usr/bin/env bash
set -euo pipefail

src=$(cd "$(dirname "$0")" && pwd)
cache=${MESHTERN_CACHE:-"$HOME/.cache/meshtern-p0"}
export PATH="$HOME/.cargo/bin:$PATH"
revision=f7186de73ef4fbd63f1c0b778fbd56919977058a
mkdir -p "$cache/host/src"
cd "$cache"

fetch() {
    local file=$1 url=$2 expected=$3
    if [[ ! -f $file ]]; then
        curl -fsSL "$url" -o "$file.part"
        mv "$file.part" "$file"
    fi
    printf '%s  %s\n' "$expected" "$file" | sha256sum --check
}

cargo_version=0.103.0-6
archive="cargo-$cargo_version-x86_64-unknown-linux-gnu.tar.gz"
mkdir -p huacnlee
binary_sha=63790fde92edf216f0d32b10f80ef765580cdf1d93fd27ad0f6bd7cd855194b7
if ! echo "$binary_sha  huacnlee/cargo" | sha256sum --status -c - 2>/dev/null; then
    fetch "huacnlee/$archive" "https://github.com/huacnlee/cargo/releases/download/v$cargo_version/$archive" \
        f372e8a1bc0b8d2839c3c3f43684de81d153ee3c33952767cb12abe127fe06ec
    tar xzf "huacnlee/$archive" -C huacnlee cargo
fi
export CARGO_FORK_AUTO_UPDATE=0
export PATH="$PWD/huacnlee:$PATH"

fetch et.tgz "https://codeload.github.com/EasyTier/EasyTier/tar.gz/$revision" \
    fff80069165d06cc0833070fe05208abc4d823855bb90d715cf208ccc8c32636
fetch protoc.tgz "https://static.crates.io/crates/protoc-bin-vendored-linux-x86_64/protoc-bin-vendored-linux-x86_64-3.2.0.crate" \
    b38b07546580df720fa464ce124c4b03630a6fb83e05c336fea2a241df7e5d78
mkdir -p upstream protoc
if ! { sha256sum et.tgz protoc.tgz "$src/managed-udp.patch" | cmp -s - sources.sha256 &&
       sha256sum --status -c patched.sha256 2>/dev/null; }; then
    tar xzf et.tgz --strip-components=1 -C upstream
    tar xzf protoc.tgz --strip-components=1 -C protoc
    patch -d upstream -p1 < "$src/managed-udp.patch"
    sha256sum upstream/easytier-core/src/socket/udp/{virtual_socket,layer}.rs protoc/bin/protoc > patched.sha256
    sha256sum et.tgz protoc.tgz "$src/managed-udp.patch" > sources.sha256
fi
export PROTOC="$PWD/protoc/bin/protoc" PROTOC_INCLUDE="$PWD/protoc/include"
cp "$src"/Cargo.{toml,lock} host/
cp "$src"/src/*.rs host/src/
cd host
../huacnlee/cargo -V
../huacnlee/cargo build --locked -j "${CARGO_BUILD_JOBS:-6}"
