#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
cache=$(realpath -m "${MESHTERN_CACHE:-$HOME/.cache/meshtern-p0}")
export MESHTERN_CACHE="$cache"
mkdir -p "$cache/runs"
out=$(mktemp -d "$cache/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
echo "P0 results: $out"
sha256sum Cargo.{toml,lock} *.sh *.py src/*.rs managed-udp.patch > "$out/source.sha256"
bash build.sh 2>&1 | tee "$out/build.log"
binary="$cache/host/target/debug/meshtern-p0"
{
    printf 'run=%s\n' "$(basename "$out")"
    date -u -Is
    uname -srm
    grep PRETTY_NAME /etc/os-release
    grep -m1 'model name' /proc/cpuinfo
    nproc
    grep MemTotal /proc/meminfo
    rustc -V
    CARGO_FORK_AUTO_UPDATE=0 "$cache/huacnlee/cargo" -V
    python3 -V
    ip -V
    iptables --version
    (cd "$cache" && sha256sum et.tgz protoc.tgz huacnlee/cargo host/target/debug/meshtern-p0 && cat patched.sha256)
} > "$out/environment.txt"
for mode in fixed remap nat; do
    unshare -Urn -- python3 -B exercise.py "$binary" "$mode" "$out/$mode" 2>&1 | tee "$out/$mode.log"
done
(
    cd "$cache/host"
    export PATH="$cache/huacnlee:$PATH" CARGO_FORK_AUTO_UPDATE=0 CARGO="$cache/huacnlee/cargo"
    export PROTOC="$cache/protoc/bin/protoc" PROTOC_INCLUDE="$cache/protoc/include"
    set -x
    "$CARGO" fmt --check
    "$CARGO" clippy --locked --no-deps --all-targets -j "${CARGO_BUILD_JOBS:-6}" -- -D warnings
    "$CARGO" test --locked -j "${CARGO_BUILD_JOBS:-6}"
) 2>&1 | tee "$out/checks.log"
sha256sum -c "$out/source.sha256"
(cd "$out" && sha256sum *.log *.txt source.sha256 */*.jsonl > results.sha256)
echo "P0 complete: $out"
