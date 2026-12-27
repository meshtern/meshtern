#!/usr/bin/env bash
set -euo pipefail
target=$1
rustup target add "$target"
npm ci --prefix apps/web
npm run build --prefix apps/web
for asset in index.html console.js console.css team.png tern.svg; do
    test -s "apps/web/dist/$asset"
done

bash tools/cargo.sh build --locked --release -p meshtern --bin meshtern --features console --target "$target"
stage=$PWD/out/bundle
bash tools/edge-licenses.sh "$stage"
git archive HEAD Cargo.lock DESIGN.md README.md README.zh-CN.md apps/{desktop,web,android,openwrt}/README.md \
    apps/web/package-lock.json apps/web/public deploy docs tools/{cargo,edge-licenses}.sh | tar -xC "$stage"
python3 - <<'PY'
import json
import shutil
from pathlib import Path

web = Path("apps/web")
notices = Path("out/bundle/third-party/web")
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

binary=target/$target/release/meshtern
case "$target" in
    x86_64-unknown-linux-gnu)
        strip -o "$stage/meshtern" "$binary"
        "$stage/meshtern" --version | grep -Fx "meshtern ${TAG#v}"
        archive="MeshTern-$TAG-Linux-amd64.tar.gz"
        ;;
    aarch64-unknown-linux-gnu)
        aarch64-linux-gnu-strip -o "$stage/meshtern" "$binary"
        readelf -h "$stage/meshtern" | grep -F AArch64
        archive="MeshTern-$TAG-Linux-arm64.tar.gz"
        ;;
    x86_64-pc-windows-gnu)
        mkdir "$stage/service"
        x86_64-w64-mingw32-strip -o "$stage/service/meshtern.exe" "$binary.exe"
        archive=meshtern-win-service.tar.gz
        ;;
esac
(cd "$stage" && tar -czf "../$archive" -- *)
echo "bundle=out/$archive" >> "$GITHUB_OUTPUT"
