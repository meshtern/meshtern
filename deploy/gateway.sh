#!/usr/bin/env bash
# The host administrator controls IPv4 and IPv6 forwarding on a dedicated Linux gateway.
set -euo pipefail
if [[ $# -lt 4 || ( $1 != up && $1 != down ) ]]; then
    echo 'Usage: bash gateway.sh up|down TUN EGRESS PREFIX [PREFIX...]' >&2
    exit 2
fi
action=$1
tun=$2
out=$3
shift 3
chain="MT-$tun"
for tool in iptables ip6tables; do
    prefixes=()
    for prefix in "$@"; do
        if [[ $tool == iptables && $prefix == *:* || $tool == ip6tables && $prefix != *:* ]]; then
            continue
        fi
        prefixes+=("$prefix")
    done
    if ((${#prefixes[@]} == 0)); then continue; fi
    if [[ $action == down ]]; then
        "$tool" -w -D FORWARD -i "$tun" -j "$chain"
        "$tool" -w -D FORWARD -o "$tun" -i "$out" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        for prefix in "${prefixes[@]}"; do
            "$tool" -w -t nat -D POSTROUTING -o "$out" -d "$prefix" -m mark --mark 0x4d55 -m comment --comment "$chain" -j MASQUERADE
        done
        "$tool" -w -t mangle -D FORWARD -i "$tun" -o "$out" -j MARK --set-mark 0x4d55
        "$tool" -w -F "$chain"
        "$tool" -w -X "$chain"
        continue
    fi
    "$tool" -w -N "$chain"
    "$tool" -w -A "$chain" -j DROP
    "$tool" -w -I FORWARD -i "$tun" -j "$chain"
    "$tool" -w -t mangle -A FORWARD -i "$tun" -o "$out" -j MARK --set-mark 0x4d55
    "$tool" -w -I FORWARD -o "$tun" -i "$out" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    for prefix in "${prefixes[@]}"; do
        "$tool" -w -t nat -A POSTROUTING -o "$out" -d "$prefix" -m mark --mark 0x4d55 -m comment --comment "$chain" -j MASQUERADE
        "$tool" -w -I "$chain" -o "$out" -d "$prefix" -j ACCEPT
    done
done
