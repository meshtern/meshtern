#!/usr/bin/env bash
# Run with bash tests/lab/openwrt_firewall.sh on Linux with Python 3, ip, ss, nft and unshare.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec unshare -Urnm -- bash -seu -o pipefail <<'LAB'
mount -t sysfs none /sys
files=apps/openwrt/meshtern/files
. "$files/meshtern-common.sh"
. "$files/meshtern.init"
tmp=$(mktemp -d)
trap 'jobs -pr | xargs -r kill 2>/dev/null || :; rm -rf "$tmp"' EXIT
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
[[ ${config[allow_p2p_wan]} == 0 && ${config[port_mapping]} == 0 ]]
procd_open_instance() { command_args=(); environment=(); }
procd_close_instance() { :; }
procd_set_param() {
	case "$1" in
		command) command_args+=("${@:2}") ;;
		env) environment+=("${@:2}") ;;
	esac
}
procd_append_param() { procd_set_param "$@"; }
check_instance() {
	local routes='' lan_devices='' router_services
	meshtern_load
	router_services=$(meshtern_router_services)
	register_agent
	[[ ${command_args[7]} == "$1" && ${command_args[8]} == /usr/bin/meshtern-agent ]]
	[[ ${environment[*]} == "MESHTERN_ROUTER_SERVICES=$router_services MESHTERN_ROUTER_LAN=$2" ]]
}
unset 'config[allow_p2p_wan]' 'config[port_mapping]'
check_instance '' ''
for mode in 0 policy 1; do
	config[manage_services]=$mode
	config[service_https]=1
	config[allow_p2p_wan]=1
	config[port_mapping]=0
	check_instance 31000 ''
	config[port_mapping]=1
	check_instance 31000 ' MESHTERN_PORT_MAPPING=1'
	config[allow_p2p_wan]=0
	check_instance '' ' MESHTERN_PORT_MAPPING=1'
	for bad in true 01 -1 2 ''; do
		config[allow_p2p_wan]=$bad
		config[port_mapping]=$bad
		check_instance '' ''
	done
done
config[allow_p2p_wan]=1
config[listen]='[::]:65535'
check_instance 65535 ''
config[listen]='0.0.0.0:00053'
check_instance 53 ''
config[listen]='0.0.0.0:0'
check_instance '' ''
for bad in '0.0.0.0:65536' '0.0.0.0:53 udp dport 67' 'host:123'; do
	config[listen]=$bad
	if meshtern_load; then exit 1; fi
done
config[listen]='0.0.0.0:31000'
config[manage_services]=0
echo 'PASS default, upgraded and explicit opt-ins across all router firewall modes'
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
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
		iifname "wan" udp dport 500 counter accept
		iifname "wan" jump input_wan
		iifname "mt0" tcp dport 22 counter accept
		include "$rules/*-input.nft"
	}
	chain input_wan {
		ip saddr 192.0.2.9 udp dport 31000 drop
		udp dport 1701 counter accept comment "MeshTern WAN"
		udp dport 1702 counter accept comment "MeshTern WAN 1:2"
		tcp dport 22 counter accept comment "MeshTern WAN"
		include "$rules/*-wan.nft"
		jump reject_from_wan
	}
	chain reject_from_wan {
		drop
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
run_agent "$tun" 1 "$routes" '' sh -s "$tmp/pid" <<'AGENT' &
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
[[ $(run_agent "$tun" 0 '' '' printenv MESHTERN_ROUTER_SERVICES) == failed ]]
[[ $(snapshot) == "$foreign" ]]
echo 'PASS agent kill, manual reference to a managed set and same-name manual set protection'

unshare -n -- sleep 60 &
peer=$!
for i in {1..100}; do
	[[ $(readlink "/proc/$peer/ns/net") == "$(readlink /proc/self/ns/net)" ]] || break
	sleep .05
done
from_wan() { nsenter -t "$peer" -n -- "$@"; }
ip link set lo up
ip link add wan type veth peer name edge netns "$peer"
ip link set wan up
ip addr add 192.0.2.1/24 dev wan
ip -6 addr add fd00:91::1/64 dev wan nodad
from_wan ip link set edge up
from_wan ip addr add 192.0.2.2/24 dev edge
from_wan ip addr add 192.0.2.9/24 dev edge
from_wan ip -6 addr add fd00:91::2/64 dev edge nodad

# Bind the tunnel sockets before replacing service.json, just like the agent.
cat > "$tmp/listener.py" <<'PY'
import pathlib, socket, sys, time

home, address, port, mode = sys.argv[1:]
family = socket.AF_INET6 if ':' in address else socket.AF_INET
udp = socket.socket(family, socket.SOCK_DGRAM)
tcp = socket.socket(family, socket.SOCK_STREAM)
for listener in (udp, tcp):
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, mode != 'dual')
    listener.bind((address, int(port)))
tcp.listen()
if mode == 'fail':
    time.sleep(1.5)
    sys.exit(1)
ready = pathlib.Path(home) / 'service.json'
ready.with_suffix('.new').write_text('{}')
ready.with_suffix('.new').replace(ready)
while True:
    packet, source = udp.recvfrom(128)
    udp.sendto(packet, source)
PY
export MESHTERN_ROUTER_SERVICES=off
start_listener() {
	run_agent "$tun" 0 '' "$2" python3 "$tmp/listener.py" "$tmp" "$1" "$2" "$3" &
	agent=$!
}
check_wan() {
	local expected="$1" rule
	for i in {1..100}; do
		[[ $(nft -s list chain inet fw4 input_wan) != *"$expected"* ]] || break
		sleep .05
	done
	rule=$(cat "$rules/p2p-wan.nft")
	[[ $rule == "$expected comment \"MeshTern WAN $agent:"* ]]
	[[ $(nft -s list chain inet fw4 input_wan) == *"udp dport 31000 drop"*"$rule"*'jump reject_from_wan'* ]]
}
stop_listener() {
	kill "-$1" "$agent"
	wait "$agent" 2>/dev/null && exit 1
	for i in {1..100}; do
		[[ -d $rules ]] || break
		sleep .05
	done
	[[ $(snapshot) == "$foreign" && ! -d $rules ]]
}
python3 "$tmp/listener.py" "$tmp" 127.0.0.1 31000 ipv4 &
holder=$!
for i in {1..100}; do
	[[ ! -f $tmp/service.json ]] || break
	sleep .05
done
[[ -f $tmp/service.json ]]
if wan_rule "$holder" 31000; then exit 1; fi
LC_ALL=C start_listener 0.0.0.0 31000 ipv4 2>"$tmp/conflict"
wait "$agent" && exit 1
grep -q 'Address already in use' "$tmp/conflict"
[[ $(snapshot) == "$foreign" && ! -f $rules/p2p-wan.nft ]]
kill "$holder"
wait "$holder" 2>/dev/null || :
start_listener 0.0.0.0 31000 fail
sleep 1.2
[[ $(snapshot) == "$foreign" && ! -f $rules/p2p-wan.nft ]]
wait "$agent" && exit 1
start_listener 0.0.0.0 31000 ipv4
check_wan 'meta nfproto ipv4 udp dport 31000 counter accept'
if wan_rule "$peer" 31000; then exit 1; fi
if wan_rule "$agent" 65535; then exit 1; fi
before_reload=$(snapshot)
reload_fw4
[[ $(snapshot) == "$before_reload" ]]
probe_wan() {
	from_wan python3 - "$@" <<'PY'
import socket, sys

host, port = sys.argv[1:]
family = socket.AF_INET6 if ':' in host else socket.AF_INET
source = 'fd00:91::2' if family == socket.AF_INET6 else '192.0.2.2'
cases = [(socket.SOCK_DGRAM, source, True), (socket.SOCK_STREAM, source, False)]
if port == '31000':
    cases.append((socket.SOCK_DGRAM, '192.0.2.9', False))
for protocol, source, allowed in cases:
    with socket.socket(family, protocol) as client:
        client.settimeout(.4)
        client.bind((source, 0))
        try:
            client.connect((host, int(port)))
            if protocol == socket.SOCK_DGRAM:
                client.send(b'tunnel')
                assert client.recv(128) == b'tunnel'
            assert allowed
        except TimeoutError:
            assert not allowed
PY
}
probe_wan 192.0.2.1 31000
stop_listener TERM
start_listener 192.0.2.1 65535 ipv4
check_wan 'ip daddr 192.0.2.1 udp dport 65535 counter accept'
probe_wan 192.0.2.1 65535
rm "$rules/p2p-wan.nft"
stop_listener KILL
start_listener fd00:91::1 31123 ipv6
check_wan 'ip6 daddr fd00:91::1 udp dport 31123 counter accept'
probe_wan fd00:91::1 31123
rm "$rules/p2p-wan"
stop_listener TERM
start_listener :: 31124 ipv6
check_wan 'meta nfproto ipv6 udp dport 31124 counter accept'
probe_wan fd00:91::1 31124
stop_listener TERM
start_listener :: 31125 dual
check_wan 'udp dport 31125 counter accept'
probe_wan fd00:91::1 31125
probe_wan 192.0.2.1 31125
stop_listener KILL
[[ $(cat /proc/sys/net/ipv4/ip_forward) == "$forward" ]]
[[ $(cat /proc/sys/net/ipv6/conf/all/forwarding) == "$forward6" ]]
echo 'PASS live WAN UDP only, bound addresses, startup failure, fw4 reload, stop and crash cleanup'
LAB
