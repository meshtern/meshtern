#!/usr/bin/env bash
set -euo pipefail
target=$1
rustup target add "$target"
npm ci --prefix apps/web
npm run build --prefix apps/web
for asset in index.html console.js console.css team.png tern.svg apple-touch-icon.png; do
    test -s "apps/web/dist/$asset"
done

profile=release
if [[ $target == *-unknown-linux-musl ]]; then
    profile=release-lite
    cpu=${target%%-*}
    key=${target//-/_}
    export STAGING_DIR="$RUNNER_TEMP/$cpu/staging_dir"
    compiler=("$STAGING_DIR"/toolchain-"$cpu"*/bin/"$cpu"-openwrt-linux-musl-gcc)
    export "CC_$key=${compiler[0]}" "AR_$key=${compiler[0]%gcc}ar"
    export "CARGO_TARGET_${key^^}_LINKER=${compiler[0]}" "CARGO_TARGET_${key^^}_RUSTFLAGS=-C target-feature=+crt-static"
    export CARGO_PROFILE_RELEASE_LITE_PANIC=unwind
fi
bash tools/cargo.sh build --locked --profile "$profile" -p meshtern --bin meshtern --features console --target "$target"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
bash tools/edge-licenses.sh "$stage"
python3 - "$stage" <<'PY'
import json
import shutil
import sys
from pathlib import Path

web = Path("apps/web")
notices = Path(sys.argv[1]) / "third-party/web"
versions = []
for path, package in json.loads((web / "package-lock.json").read_text())["packages"].items():
    if not path or package.get("dev"):
        continue
    name = path.removeprefix("node_modules/")
    versions.append(f"{name} {package['version']} ({package['license']})")
    dest = notices / name
    dest.mkdir(parents=True)
    for file in (web / path).iterdir():
        if file.name.lower().startswith(("license", "copyright", "notice")):
            shutil.copyfile(file, dest / file.name)
    if not any(dest.iterdir()):
        raise SystemExit(f"Missing license for {name}")
(notices / "VERSIONS.txt").write_text("\n".join(versions) + "\n")
PY

binary=${CARGO_TARGET_DIR:-target}/$target/$profile/meshtern
mkdir -p out "$stage/deploy"
case "$target" in
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl)
        if readelf -lW -d "$binary" | grep -E 'INTERP|\(NEEDED\)'; then
            echo "Expected a static musl executable" >&2
            exit 1
        fi
        if [[ $cpu == x86_64 ]]; then
            arch=amd64
            "$binary" --version | grep -Fx "meshtern ${TAG#v}"
        fi
        if [[ $cpu == aarch64 ]]; then
            arch=arm64
            readelf -h "$binary" | grep -F AArch64
        fi
        install -m755 "$binary" "$stage/meshtern"
        install -m644 deploy/{compose.yaml,Dockerfile} "$stage/deploy/"
        archive="MeshTern-$TAG-Linux-$arch.tar.gz"
        ;;
    x86_64-pc-windows-gnu)
        mkdir "$stage/service"
        x86_64-w64-mingw32-strip -o "$stage/service/meshtern.exe" "$binary.exe"
        install -m644 deploy/install-service.ps1 "$stage/deploy/"
        archive=meshtern-win-service.tar.gz
        ;;
esac
output="$PWD/out/$archive"
(cd "$stage" && tar -czf "$output" -- *)
echo "bundle=out/$archive" >> "$GITHUB_OUTPUT"
