#!/usr/bin/env bash
set -euo pipefail

# Seed the draft once from the private fork with:
# git archive --prefix="MeshTern-EasyTier-${rev:0:12}/" "$rev" > "MeshTern-EasyTier-${rev:0:12}.tar"
rev=$(awk -F'#' '/^source = "git\+.*MeshTern-EasyTier.git/ {print substr($2, 1, 40); exit}' Cargo.lock)
tag=v$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/meshtern/Cargo.toml)
name=MeshTern-EasyTier-${rev:0:12}
archive=$RUNNER_TEMP/$name.tar
gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern "$name.tar*" --dir "$RUNNER_TEMP"
if [[ -f $archive.gz ]]; then
    gzip -dc "$archive.gz" > "$archive"
fi
echo "e3636bf36ba4a35f9896b98172e380d4054e38fdbb9b4de035059eb14c0c7c21  $archive" | sha256sum -c -
test "$(git get-tar-commit-id < "$archive")" = "$rev"

if [[ ${1:-} == prepare ]]; then
    grep -F "$name.tar.gz" NOTICE
    gzip -n -9 -c "$archive" > "$archive.gz"
    gh release upload "$tag" "$archive.gz" --repo "$GITHUB_REPOSITORY" --clobber
    echo "source=$name.tar.gz" >> "$GITHUB_OUTPUT"
    exit 0
fi

# Cargo directory sources use the workspace manifests and the original locked Git source ID.
# The entire archive above is pinned, including all members and their licenses.
engine=${CARGO_HOME:-$HOME/.cargo}/git/checkouts/meshtern-easytier-release/${rev:0:7}
mkdir -p "$engine" .cargo
tar -xf "$archive" --strip-components=1 -C "$engine"
for manifest in "$engine"/*/Cargo.toml; do
    printf '{"files":{},"package":null}\n' > "${manifest%/*}/.cargo-checksum.json"
done
cat > .cargo/config.toml <<EOF
[source.easytier]
git = "https://github.com/r1172464137/MeshTern-EasyTier.git"
rev = "$rev"
replace-with = "pinned"

[source.pinned]
directory = "$engine"
EOF
