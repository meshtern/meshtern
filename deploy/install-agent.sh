#!/usr/bin/env bash
set -euo pipefail
set +x
export -n MESHTERN_ENROLLMENT_KEY
export LC_ALL=C
umask 077

usage() {
    cat <<'EOF'
Usage: bash install-agent.sh --server HTTPS_ORIGIN --grpc HTTPS_ORIGIN [options]
       bash install-agent.sh --uninstall [--service-name NAME] [--purge] [--home DIR]

  --version TAG          GitHub release tag (required for downloads)
  --bundle FILE          Trusted local Linux release tar.gz instead of a download
  --binary FILE          Trusted local meshtern executable instead of a download
  --ca FILE              Local deployment CA (default /etc/meshtern/ca.pem)
  --ca-url URL           HTTPS source if the CA is absent, requires --ca-sha256
  --ca-sha256 HEX        Pin the X.509 DER SHA-256 fingerprint of a single CA certificate
  --name NAME            Device name (default hostname)
  --tenant ID            Organization for enrollment
  --home DIR             Dedicated device directory (default /var/lib/meshtern)
  --tun NAME             Tunnel interface (default mt0)
  --listen IP:PORT       Local UDP/TCP listener (default 0.0.0.0:31000)
  --advertise HOST:PORT  Fixed endpoint instead of discovery
  --service-name NAME    Unit name without .service (default meshtern-agent)
  --uninstall            Stop and disable the service, remove its unit and environment file
  --purge                Also delete the installed device state on uninstall
  --help                 Show this help

Run as root. Export MESHTERN_ENROLLMENT_KEY for first enrollment only.
EOF
}

die() {
    printf 'install-agent: %s\n' "$1" >&2
    exit 1
}

server='' grpc='' name='' tenant='' home=/var/lib/meshtern
listen=0.0.0.0:31000 advertise='' tun=mt0 service_name=meshtern-agent
ca='' ca_url='' ca_sha256='' version='' binary='' bundle=''
uninstall=false purge=false
while (($#)); do
    case "$1" in
        --help) usage; exit 0 ;;
        --uninstall) uninstall=true ;;
        --purge) purge=true ;;
        --server|--grpc|--name|--tenant|--home|--listen|--advertise|--tun|--ca|--ca-url|--ca-sha256|--version|--binary|--bundle|--service-name)
            [[ -n ${2:-} && $2 != --* ]] || die "Missing value for $1"
            option=${1#--}
            printf -v "${option//-/_}" '%s' "$2"
            shift ;;
        *) die 'Unknown argument. See --help.' ;;
    esac
    shift
done

[[ $service_name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,246}$ && $service_name != *.service ]] ||
    die 'Invalid --service-name (omit .service)'
[[ $home =~ ^/[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)+$ && $(realpath -m -- "$home") == "$home" ]] ||
    die 'Use an absolute, dedicated --home path without symlinks or special characters'
unit=$service_name.service
unit_file=/etc/systemd/system/$unit
env_file="/etc/meshtern/${service_name}.env"
ca_file=/etc/meshtern/ca.pem
target=/usr/local/bin/meshtern
marker="# Managed by MeshTern install-agent.sh for $unit"

check_ownership() {
    ((EUID == 0)) || die 'Run as root'
    command -v systemctl >/dev/null || die 'systemctl is required'
    [[ ! -L /etc/meshtern ]] || die 'Refusing to use a symlink for /etc/meshtern'
    for file in "$unit_file" "$env_file"; do
        [[ ! -L $file && ( ! -e $file || $(head -n 1 "$file") == "$marker" ) ]] ||
            die "Refusing to replace or remove unrelated $file"
    done
}

if $uninstall; then
    check_ownership
    if $purge; then
        grep -Fxq "MESHTERN_HOME=$home" "$env_file" || die 'Pass the installed --home to purge'
    fi
    if [[ -f $unit_file ]]; then
        systemctl disable --now "$unit"
        rm -f -- "$unit_file"
    fi
    rm -f -- "$env_file"
    systemctl daemon-reload
    if $purge; then
        rm -f -- "$home"/{device.json,pending.json,server.lock,service.json,exit.json,control-address.json,wg.key}
        rmdir --ignore-fail-on-non-empty -- "$home"
    fi
    exit 0
fi
$purge && die '--purge requires --uninstall'

check_port() {
    ((10#$1 > 0 && 10#$1 <= 65535)) || die 'Port must be in the range 1–65535'
}

host='([A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])'
for origin in "$server" "$grpc"; do
    [[ $origin =~ ^https://$host(:([0-9]{1,5}))?/?$ ]] || die 'Supply --server and --grpc as HTTPS origins'
    check_port "${BASH_REMATCH[3]:-443}"
done
[[ $tun =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,14}$ ]] || die 'Invalid --tun'
octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
ip="(($octet\.){3}$octet|\[[0-9A-Fa-f:.]+\])"
[[ $listen =~ ^$ip:[0-9]{1,5}$ ]] || die 'Invalid --listen, expected IP:PORT'
check_port "${listen##*:}"
if [[ -n $advertise ]]; then
    [[ $advertise =~ ^$host:[0-9]{1,5}$ ]] || die 'Invalid --advertise, expected HOST:PORT'
    check_port "${advertise##*:}"
fi
[[ -z $binary || -z $bundle ]] || die 'Choose either --binary or --bundle'
if [[ -z $binary && -z $bundle ]]; then
    [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]] ||
        die 'Supply a release --version such as v0.1.1-beta.3, or use --binary or --bundle'
fi
[[ -z $ca_sha256 || $ca_sha256 =~ ^[[:xdigit:]]{64}$ ]] || die 'Invalid --ca-sha256'
if [[ -n $ca_url ]]; then
    [[ -z $ca && $ca_url == https://* && -n $ca_sha256 ]] ||
        die 'Use an HTTPS --ca-url with --ca-sha256 and without --ca'
fi
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die 'Unsupported architecture. Use amd64 or arm64.' ;;
esac
check_ownership
for directory in /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    [[ ! -e $directory/$unit ]] || die "Refusing to shadow an existing $unit"
done
[[ ! -e $home/issuer.json ]] || die 'Use a separate device home'
[[ ! -L $home/device.json && ! -L $home/pending.json ]] || die 'Refusing symlinked device state'
if [[ -d $home && ! -f $home/device.json && ! -f $home/pending.json ]]; then
    [[ -z $(ls -A -- "$home") ]] || die 'Use an empty directory or an existing device home'
fi

work=$(mktemp -d)
staged=''
cleanup() {
    rm -rf -- "$work"
    if [[ -n $staged ]]; then rm -f -- "$staged"; fi
}
trap cleanup EXIT

download() {
    curl -q --fail --silent --show-error --location --proto '=https' --connect-timeout 15 --output "$2" "$1"
}

if [[ -z $ca && -f $ca_file ]]; then ca=$ca_file; fi
if [[ -n $ca ]]; then
    install -m 0600 -- "$ca" "$work/ca.pem"
fi
if [[ -z $ca ]]; then
    [[ -n $ca_url ]] || die 'Supply --ca or --ca-url with --ca-sha256'
    download "$ca_url" "$work/ca.pem"
fi
[[ -s $work/ca.pem ]] || die 'Empty CA file'
if [[ -n $ca_sha256 ]]; then
    digest=$(awk '
        /^[[:space:]]*-----BEGIN CERTIFICATE-----[[:space:]]*$/ && state == 0 { state = 1; next }
        /^[[:space:]]*-----END CERTIFICATE-----[[:space:]]*$/ && state == 1 { state = 2; next }
        /^[[:space:]]*$/ { next }
        state != 1 || /[^[:space:]A-Za-z0-9+\/=]/ { exit 1 }
        { gsub(/[[:space:]]/, ""); printf "%s", $0; body = 1 }
        END { if (state != 2 || !body) exit 1 }
    ' "$work/ca.pem" | base64 -d | sha256sum) || die 'Expected a single PEM CA certificate'
    [[ ${digest%% *} == "${ca_sha256,,}" ]] || die 'CA SHA-256 mismatch'
fi
[[ -f $home/device.json || -n ${MESHTERN_ENROLLMENT_KEY:-} ]] || die 'Export MESHTERN_ENROLLMENT_KEY for enrollment'
if [[ -z $binary && -z $bundle ]]; then
    asset=MeshTern-$version-Linux-$arch.tar.gz
    release=https://github.com/meshtern/meshtern/releases/download/$version
    bundle=$work/$asset
    download "$release/$asset" "$bundle"
    download "$release/SHA256SUMS.txt" "$work/SHA256SUMS.txt"
    (cd "$work" && sha256sum -c --ignore-missing SHA256SUMS.txt | grep -Fx "$asset: OK") ||
        die 'Missing or invalid release bundle checksum'
fi
if [[ -n $bundle ]]; then
    binary=$work/meshtern
    tar -xOzf "$bundle" -- meshtern > "$binary"
fi
[[ -f $binary && -s $binary ]] || die 'Missing or empty meshtern executable'

atomic_install() {
    staged=$(mktemp "$3.XXXXXXXX")
    install -m "$1" -- "$2" "$staged"
    if [[ $3 == "$target" ]]; then "$staged" --version; fi
    mv -fT -- "$staged" "$3"
    staged=''
}

(umask 022; mkdir -p /usr/local/bin /etc/meshtern)
install -d -m 0700 -- "$home"
atomic_install 0755 "$binary" "$target"
atomic_install 0644 "$work/ca.pem" "$ca_file"
if [[ ! -f $home/device.json ]]; then
    enroll=(enroll --server "${server%/}" --grpc "${grpc%/}" --ca "$ca_file" --name="${name:-$(hostname)}")
    if [[ -n $tenant ]]; then enroll+=(--tenant="$tenant"); fi
    MESHTERN_HOME=$home MESHTERN_ENROLLMENT_KEY=$MESHTERN_ENROLLMENT_KEY "$target" "${enroll[@]}"
    [[ -f $home/device.json ]] || die 'Enrollment pending. Retry with the same options and key after approval.'
fi
unset MESHTERN_ENROLLMENT_KEY

printf '%s\nMESHTERN_HOME=%s\n' "$marker" "$home" > "$work/agent.env"
cat > "$work/agent.service" <<EOF
$marker
[Unit]
Description=MeshTern network agent
Wants=network-online.target
After=network-online.target

[Service]
EnvironmentFile=$env_file
ExecStart=$target agent --tun $tun --listen $listen${advertise:+ --advertise $advertise}
Restart=always
RestartSec=5
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=$home

[Install]
WantedBy=multi-user.target
EOF
atomic_install 0600 "$work/agent.env" "$env_file"
atomic_install 0644 "$work/agent.service" "$unit_file"
systemctl daemon-reload
running=false
if systemctl is-active --quiet "$unit"; then running=true; fi
systemctl enable --now "$unit"
if $running; then systemctl restart "$unit"; fi
systemctl --no-pager status "$unit"
