#!/usr/bin/env bash
# Rebuild on the host, then exercise the image on an isolated Docker network.
set -euo pipefail
cd "$(dirname "$0")/../.."
docker_arch=$(docker info --format '{{.Architecture}}')
case "$docker_arch" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *)
        echo "Unsupported Docker architecture: $docker_arch" >&2
        exit 1
        ;;
esac
mkdir -p "out/container/linux-$arch" out/container/third-party
install -m 755 "${1:-target/debug/meshtern}" "out/container/linux-$arch/meshtern"
cp LICENSE NOTICE out/container/
name="meshtern-lab-$RANDOM-$$"
image="$name:local"
volume="$name-state"
home=/var/lib/meshtern
docker build -q -f deploy/Dockerfile -t "$image" out/container
docker volume create "$volume" >/dev/null
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null
    docker image rm "$image" >/dev/null
}
trap cleanup EXIT
options=(--network none --cap-drop ALL --read-only -v "$volume:$home")
one() { docker run --rm "${options[@]}" "$image" "$@"; }
start() {
    docker run -d --name "$name" "${options[@]}" "$image" >/dev/null
    for i in $(seq 1 20); do
        if docker exec "$name" meshtern api GET health >/dev/null 2>&1; then return; fi
        sleep 0.25
    done
    docker logs "$name"
    return 1
}
one init >/dev/null
start
create='{"name":"Container","login":"owner","password":"only for a disposable loopback example"}'
printf '%s' "$create" | docker exec -i "$name" meshtern api POST tenants --input - --token-file "$home/operator.token" >/dev/null
docker exec "$name" meshtern backup "$home/snapshot.db"
docker rm -f "$name" >/dev/null
start
docker exec "$name" meshtern api GET tenants --token-file "$home/operator.token" | grep -q Container
docker rm -f "$name" >/dev/null
one recover "$home/snapshot.db" | grep -q '"epoch": 2'
start
docker exec "$name" meshtern api GET tenants --token-file "$home/operator.token" | grep -q Container
echo '{"deployment":"docker","network":"none","checks":["init","create","replace","backup","recover","reopen"],"result":"ok"}'
