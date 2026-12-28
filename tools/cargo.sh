#!/usr/bin/env bash
# Bootstrap the pinned Linux Cargo tool and protoc. Cargo fetches the engine by commit.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${MESHTERN_CACHE:-"$HOME/.cache/meshtern-p0"}
export PATH="$HOME/.cargo/bin:$PATH" CARGO_FORK_AUTO_UPDATE=0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
mkdir -p "$cache/huacnlee"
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
arch=$(uname -m)
case "$arch" in
    x86_64)
        cargo_archive_sha=f372e8a1bc0b8d2839c3c3f43684de81d153ee3c33952767cb12abe127fe06ec
        expected=63790fde92edf216f0d32b10f80ef765580cdf1d93fd27ad0f6bd7cd855194b7
        protoc_dir="$cache/protoc"
        crate=protoc-bin-vendored-linux-x86_64
        protoc_version=3.2.0
        checksum=b38b07546580df720fa464ce124c4b03630a6fb83e05c336fea2a241df7e5d78
        ;;
    aarch64)
        cargo_archive_sha=2b3d75ad820ff5968b0a817e7973ab2d94338662b6231d1746abf0edb4d53766
        expected=b7357375734365eaf21b025bcc0da412c0e9417c8415659aa7b56a200e1f18b5
        protoc_dir="$cache/protoc-aarch64"
        crate=protoc-bin-vendored-linux-aarch_64
        protoc_version=3.3.0
        checksum=73fa2624782ca04cd44f51554566717377acd240e4c0016d757dd74fccc9324f
        ;;
    *) echo "Unsupported Linux host: $arch" >&2; exit 1 ;;
esac
archive="cargo-$version-$arch-unknown-linux-gnu.tar.gz"
if ! echo "$expected  $cache/huacnlee/cargo" | sha256sum --status -c - 2>/dev/null; then
    fetch "$cache/huacnlee/$archive" "https://github.com/huacnlee/cargo/releases/download/v$version/$archive" "$cargo_archive_sha"
    tar xzf "$cache/huacnlee/$archive" -C "$cache/huacnlee" cargo
    echo "$expected  $cache/huacnlee/cargo" | sha256sum --check --quiet
fi
export PATH="$cache/huacnlee:$PATH"
cargo -V | grep -F 'huacnlee/cargo' >&2

fetch "$protoc_dir.tgz" "https://static.crates.io/crates/$crate/$crate-$protoc_version.crate" "$checksum"
if [[ ! -x "$protoc_dir/bin/protoc" ]]; then
    mkdir -p "$protoc_dir"
    tar xzf "$protoc_dir.tgz" --strip-components=1 -C "$protoc_dir"
fi
export PROTOC="$protoc_dir/bin/protoc" PROTOC_INCLUDE="$protoc_dir/include"
export CARGO_NET_GIT_FETCH_WITH_CLI=${CARGO_NET_GIT_FETCH_WITH_CLI:-true}
if [[ -z "${RUSTC_WRAPPER:-}" && "${MESHTERN_SCCACHE:-0}" == "1" ]]; then
    for candidate in "$HOME/.local/bin/sccache" "$HOME/.cargo/bin/sccache" "$(command -v sccache 2>/dev/null || true)"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            export RUSTC_WRAPPER="$candidate"
            export SCCACHE_DIR="${SCCACHE_DIR:-$HOME/.cache/sccache}"
            break
        fi
    done
fi
exec cargo "$@"
