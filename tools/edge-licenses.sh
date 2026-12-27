#!/usr/bin/env bash
# Run after Cargo fetches the EasyTier revision from Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${1:?Supply the binary package license directory}
revision=$(awk -F'#' '/^source = "git\+.*MeshTern-EasyTier.git/ {print substr($2, 1, 7); exit}' Cargo.lock)
source_dir=("${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/meshtern-easytier-*/"$revision")
install -d "$dest/third-party/EasyTier"
install -m644 LICENSE NOTICE "$dest/"
install -m644 "${source_dir[0]}/LICENSE" "$dest/third-party/EasyTier/"
install -m644 /usr/share/common-licenses/GPL-3 "$dest/third-party/EasyTier/GPL-3.0.txt"
