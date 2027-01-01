# Shared boundary for /etc/config/meshtern. Never evaluate UCI values as commands.
meshtern_load() {
	home=$(uci -q get meshtern.main.home)
	tun=$(uci -q get meshtern.main.tun)
	listen=$(uci -q get meshtern.main.listen)
	advertise=$(uci -q get meshtern.main.advertise) || advertise=
	server_url=$(uci -q get meshtern.main.server_url) || server_url=
	grpc_url=$(uci -q get meshtern.main.grpc_url) || grpc_url=
	ca_file=$(uci -q get meshtern.main.ca_file) || ca_file=
	subnet_router=$(uci -q get meshtern.main.subnet_router) || subnet_router=0
	case "$home:$ca_file" in *..*|*[!A-Za-z0-9_./:-]*) return 1 ;; esac
	case "$home" in /etc/meshtern|/etc/meshtern/*) ;; *) return 1 ;; esac
	case "$ca_file" in ''|/etc/meshtern/*.pem|/etc/ssl/certs/*.pem) ;; *) return 1 ;; esac
	case "$tun" in ''|-*|*[!A-Za-z0-9-]*) return 1 ;; esac
	[ "${#tun}" -le 15 ] || return 1
	case "$subnet_router" in
		0) lan_zone= ;;
		1)
			lan_zone=$(uci -q get meshtern.main.lan_zone)
			case "$lan_zone" in ''|wan|wan6|*[!A-Za-z0-9_]*) return 1 ;; esac
			;;
		*) return 1 ;;
	esac
	local url
	for url in "$server_url" "$grpc_url"; do
		[ -n "$url" ] || continue
		case "$url" in *[!A-Za-z0-9.:/\[\]-]*) return 1 ;; esac
		printf '%s\n' "$url" | grep -Eq '^https://([a-zA-Z0-9][a-zA-Z0-9.-]*|\[[a-fA-F0-9:]+\])(:[1-9][0-9]{0,4})?/?$' || return 1
	done
	case "$listen$advertise" in *[!A-Za-z0-9.:\[\]-]*) return 1 ;; esac
	printf '%s\n' "$listen" | grep -Eq '^([0-9.]+|\[[a-fA-F0-9:]+\]):[0-9]{1,5}$' || return 1
	[ -z "$advertise" ] || printf '%s\n' "$advertise" | grep -Eq '^([a-zA-Z0-9][a-zA-Z0-9.-]*|\[[a-fA-F0-9:]+\]):[1-9][0-9]{0,4}$' || return 1
	for url in "${server_url%/}" "${grpc_url%/}" "$listen" "$advertise"; do
		case "${url##*:}" in ''|*[!0-9]*) continue ;; esac
		[ "${url##*:}" -le 65535 ] || return 1
	done
	return 0
}

meshtern_router_services() {
	local mode service port ports selected='' count=0
	mode=$(uci -q get meshtern.main.manage_services) || mode=0
	case "$mode" in
		0) echo off; return ;;
		policy) echo policy; return ;;
		1) ;; # The original local opt-in always means a restricted list.
		*) return 1 ;;
	esac
	for service in http https ping; do
		case "$(uci -q get "meshtern.main.service_$service")" in
			1) selected="${selected:+$selected }$service"; count=$((count + 1)) ;;
			0|'') ;;
			*) return 1 ;;
		esac
	done
	ports=$(uci -q get meshtern.main.service_ports) || ports=
	case "$ports" in *[!tcpud0-9:\ ]*) return 1 ;; esac
	for service in $ports; do
		case "$service" in tcp:*|udp:*) ;; *) return 1 ;; esac
		port=${service#*:}
		case "$port" in ''|0*|*[!0-9]*|??????*) return 1 ;; esac
		[ "$port" -le 65535 ] || return 1
		case "$service" in tcp:80) service=http ;; tcp:443) service=https ;; esac
		case " $selected " in *" $service "*) return 1 ;; esac
		[ "$count" -lt 64 ] || return 1
		selected="${selected:+$selected }$service"
		count=$((count + 1))
	done
	[ -n "$selected" ] || return 1
	printf '%s\n' "$selected"
}
