#!/usr/bin/env bash
# Run with bash tests/lab/openwrt_firewall.sh on Linux with ip, nft and unshare.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec unshare -Urnm -- bash -seu -o pipefail <<'LAB'
mount -t sysfs none /sys
files=apps/openwrt/meshtern/files
. "$files/meshtern-common.sh"
. "$files/meshtern.init"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rules="$tmp/fw"
agent_lock="$tmp/agent.lock"
fw4_lock="$tmp/fw4.lock"
mkdir "$rules"

declare -A config
uci() {
	local key=${3#meshtern.main.}
	[[ -v config[$key] ]] || return 1
	printf '%s\n' "${config[$key]}"
}
invalid() {
	if meshtern_router_services >/dev/null; then
		echo "Accepted invalid selection: ${config[service_ports]}" >&2
		exit 1
	fi
}

[[ $(meshtern_router_services) == off ]]
while read -r option key value; do
	[[ $option != option ]] || config[$key]=${value//\'/}
done < "$files/meshtern.config"
[[ $(meshtern_router_services) == off ]]
unset 'config[service_ports]'
config[manage_services]=1
config[service_https]=1
[[ $(meshtern_router_services) == https ]]
config[manage_services]=0
[[ $(meshtern_router_services) == off ]]
config[manage_services]=policy
[[ $(meshtern_router_services) == policy ]]
config[manage_services]=1
config[service_ports]='tcp:443 tcp:80 udp:80'
config[service_https]=0
[[ $(meshtern_router_services) == 'https http udp:80' ]]
config[service_https]=1
config[service_ports]='tcp:80 tcp:1 udp:443 udp:65535'
config[service_ping]=1
[[ $(meshtern_router_services) == 'https ping http tcp:1 udp:443 udp:65535' ]]
config[service_ports]='tcp:443'
invalid
config[service_https]=0
config[service_ping]=0
for bad in '' ' ' policy 'tcp:0' 'tcp:01' 'udp:65536' 'tcp:22-80' 'udp:*' 'tcp:1 tcp:1' 'udp:1 bad'; do
	config[service_ports]=$bad
	invalid
done
config[service_ports]=$(printf 'udp:%s ' {1..64})
[[ $(meshtern_router_services) == "${config[service_ports]% }" ]]
config[service_http]=1
invalid
config[manage_services]=unexpected
invalid
echo 'PASS old configuration, mode changes, canonical ports and limits'

fw4() {
	[[ "$*" == '-q zone home' ]]
	printf '%s\n' lo mt0 br-test
}
reload_fw4() {
	nft -f - <<EOF
table inet fw4
flush table inet fw4
include "$rules/*-sets.nft"
table inet fw4 {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "wan" udp dport 500 counter accept
		iifname "mt0" tcp dport 22 counter accept
		include "$rules/*-input.nft"
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		include "$rules/*-forward.nft"
		iifname "manual" accept
		iifname "wan" tcp dport 22 accept comment "MeshTern LAN"
	}
	chain srcnat {
		type nat hook postrouting priority srcnat; policy accept;
		include "$rules/*-srcnat.nft"
		oifname "wan" masquerade
	}
}
EOF
}
snapshot() { nft -s -nn list table inet fw4; }
reload_fw4
manual=$(snapshot)
forward=$(cat /proc/sys/net/ipv4/ip_forward)
forward6=$(cat /proc/sys/net/ipv6/conf/all/forwarding)
tun=mt0
lan_zone=home
ip link add br-test type dummy
ip link set br-test up
ip address add 198.51.100.1/24 dev br-test
routes=$(lan_routes)
[[ -z $routes ]]
prepare_forwarding
[[ ! -s "$rules/lan-srcnat.nft" && $(snapshot) == *'iifname "mt0" drop'* ]]
clear_firewall
[[ $(snapshot) == "$manual" ]]
ip address add 192.168.5.1/24 dev br-test
ip -6 address add fd00:5::1/64 dev br-test nodad
ip -6 address add fd00:7::1/128 dev br-test nodad
routes=$(lan_routes)
[[ $routes == $'br-test ip 192.168.5.0/24\nbr-test ip6 fd00:5::/64' ]]
prepare_forwarding
install_input
[[ $(snapshot) == *'iifname "mt0" ip saddr . ip daddr . udp dport @meshtern_input_udp counter accept'* ]]
[[ $(nft -st list set inet fw4 meshtern_input_udp) == *'timeout 3s'* ]]
nft add element inet fw4 meshtern_input_udp '{ 198.18.0.1 . 192.168.5.1 . 53 }'
[[ $(snapshot) == *198.18.0.1* ]]
reload_fw4
[[ $(snapshot) != *198.18.0.1* && $(snapshot) == *'ip daddr 192.168.5.0/24 masquerade'* ]]
[[ $(snapshot) == *'ip6 daddr fd00:5::/64 masquerade'* ]]
rm "$rules/"*.nft
tun=mt1
clear_firewall
[[ $(snapshot) == "$manual" && $(cat /proc/sys/net/ipv4/ip_forward) == "$forward" ]]
[[ $(cat /proc/sys/net/ipv6/conf/all/forwarding) == "$forward6" ]]
echo 'PASS delayed LAN, fw4 reload, orphan cleanup and unchanged manual/WAN rules'

mkdir "$rules"
cat > "$rules/router-sets.nft" <<'OLD'
add set inet fw4 meshtern_input_tcp { type ipv4_addr . ipv4_addr . inet_service; flags timeout; timeout 3s; }
add set inet fw4 meshtern_input_ping { type ipv4_addr . ipv4_addr; flags timeout; timeout 3s; }
flush set inet fw4 meshtern_input_tcp
flush set inet fw4 meshtern_input_ping
OLD
cat > "$rules/router-input.nft" <<'OLD'
iifname "old0" ip saddr . ip daddr . tcp dport @meshtern_input_tcp counter accept
iifname "old0" icmp type echo-request ip saddr . ip daddr @meshtern_input_ping counter accept
OLD
cat > "$rules/lan-forward.nft" <<'OLD'
iifname "old0" oifname "br-test" ip daddr 192.168.5.0/24 accept
iifname "br-test" oifname "old0" ip saddr 192.168.5.0/24 ct state established,related accept
iifname "old0" drop
oifname "old0" drop
OLD
echo 'iifname "old0" oifname "br-test" ip daddr 192.168.5.0/24 masquerade' > "$rules/lan-srcnat.nft"
reload_fw4
clear_firewall
[[ $(snapshot) == "$manual" ]]
echo 'PASS previous release cleanup after TUN change'

export MESHTERN_ROUTER_SERVICES=policy
run_agent "$tun" 1 "$routes" sh -s "$tmp/pid" <<'AGENT' &
echo "$$" > "$1"
exec sleep 20
AGENT
agent=$!
for i in {1..100}; do
	[[ ! -s $tmp/pid ]] || break
	sleep .05
done
[[ $(snapshot) == *'iifname "mt1" ip saddr . ip daddr . tcp dport @meshtern_input_tcp'* ]]
[[ $(cat "$tmp/pid") == "$agent" ]]
kill -KILL "$agent"
wait "$agent" 2>/dev/null && exit 1
for i in {1..100}; do
	[[ -d $rules ]] || break
	sleep .05
done
[[ $(snapshot) == "$manual" && ! -d $rules ]]
install_input
nft add element inet fw4 meshtern_input_udp '{ 198.18.0.3 . 192.168.5.1 . 53 }'
nft add rule inet fw4 input iifname '"manual"' ip saddr . ip daddr . udp dport @meshtern_input_udp accept
clear_firewall
[[ $(snapshot) == *'iifname "manual" ip saddr . ip daddr . udp dport @meshtern_input_udp accept'* ]]
[[ $(snapshot) != *198.18.0.3* && $(snapshot) != *'iifname "mt1"'* ]]
reload_fw4
clear_firewall
[[ $(snapshot) == "$manual" ]]
nft add set inet fw4 meshtern_input_udp '{ type ipv4_addr; }'
nft add element inet fw4 meshtern_input_udp '{ 198.18.0.2 }'
foreign=$(snapshot)
[[ $(run_agent "$tun" 0 '' printenv MESHTERN_ROUTER_SERVICES) == failed ]]
[[ $(snapshot) == "$foreign" ]]
echo 'PASS agent kill, manual reference to a managed set and same-name manual set protection'
LAB
