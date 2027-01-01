"""After building with --features console, run on Linux with ip, nft, iptables and ping:

MESHTERN_SECONDS=60 unshare -Urn -- python3 tests/lab/router_input.py target/debug/meshtern
unshare -Urn -- python3 tests/lab/router_input.py target/debug/meshtern /path/to/beta.3/meshtern
unshare -Urn -- python3 tests/lab/router_input.py target/debug/meshtern /path/to/0.1.2-rc.1/meshtern
"""

from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

from mesh import ROOT, Center, check, denied, emit, exchange, listen, ms, remove, resource, rule, run, stop, wait_for
from path_withdrawal import cut
from sites import Site

LAN = "192.168.5.0/24"
ROUTER = "192.168.5.202"
HOST = "192.168.5.10"
SERVICES = [("tcp", 80), ("icmp", 8)]
CUSTOM = [("tcp", 8443), ("udp", 8443)]


def firewall(gateway, older, presets_only=False):
    folder = gateway.home / "firewall"
    gateway.command("sh", "-ec", '. "$1"; rules=$2; tun=mt0; prepare_input', "test",
                    ROOT / "apps/openwrt/meshtern/files/meshtern.init", folder)
    hooks = (folder / "router-input.nft").read_text()
    sets = (folder / "router-sets.nft").read_text()
    if presets_only:
        hooks, sets = ("".join(line for line in data.splitlines(True) if "meshtern_input_udp" not in line)
                       for data in (hooks, sets))
    reject = "\n jump handle_reject\n"
    rules = "table inet fw4\n" + sets + """
    table inet fw4 {
        chain handle_reject { counter drop; }
        chain input {
            type filter hook input priority filter; policy drop;
            iifname != "mt0" accept
            ct state established,related accept
            iifname "mt0" tcp dport 22 counter drop
    """ + (reject + hooks if older else hooks + reject) + "\n}\n}\n"
    with gateway.net.enter():
        subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)


def start(gateway, services):
    gateway.start(env={**os.environ, "MESHTERN_ROUTER_SERVICES": services, "MESHTERN_ROUTER_LAN": "lan"})


def http(client, gateway, ip):
    with listen(gateway.net, 80) as listener, client.tcp(ip, 80, 2) as sock:
        peer, remote = listener.accept()
        with peer:
            check(remote[0] == client.address, "HTTP source address")
            request = f"GET / HTTP/1.1\r\nHost: {ip}\r\n\r\n".encode()
            sock.sendall(request)
            check(peer.recv(1024) == request, "HTTP request")
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            check(sock.recv(1024).startswith(b"HTTP/1.1 200 OK"), "HTTP response")


def ping(device, ip, allowed):
    with device.net.enter():
        result = subprocess.run(["ping", "-n", "-c1", "-W1", ip], stdout=subprocess.DEVNULL)
        check((result.returncode == 0) == allowed, "unexpected ping result " + ip)


def datagram(device, gateway, ip, allowed):
    with listen(gateway.net, 8443, False, ip) as server, device.net.socket(socket.SOCK_DGRAM) as sock:
        server.settimeout(2 if allowed else 0.4)
        sock.settimeout(2)
        sock.sendto(b"router", (ip, 8443))
        try:
            payload, addr = server.recvfrom(64)
        except TimeoutError:
            check(not allowed, "missing UDP request to " + ip)
            return
        check(allowed and payload == b"router" and addr[0] == device.address, "unexpected UDP request")
        server.sendto(b"ack", addr)
        check(sock.recvfrom(64) == (b"ack", (ip, 8443)), "wrong UDP response address")


def wildcard_udp(client, gateway):
    for pair in ((ROUTER, gateway.address), (gateway.address, ROUTER)):
        with listen(gateway.net, 8443, False) as server, client.net.socket(socket.SOCK_DGRAM) as sock:
            server.settimeout(2)
            sock.settimeout(2)
            for ip in pair:
                sock.sendto(ip.encode(), (ip, 8443))
            requests = [server.recvfrom(64) for _ in pair]
            check(all(addr[0] == client.address for _, addr in requests), "UDP source address")
            for data, addr in reversed(requests):
                server.sendto(data, addr)
            replies = {sock.recvfrom(64) for _ in pair}
            check(replies == {(ip.encode(), (ip, 8443)) for ip in pair}, "crossed wildcard UDP replies")


def exercise(exe, seconds):
    with ExitStack() as stack:
        center = Center(stack, exe, 4)
        center.net = center.network("home", "100.78.0.0/24")
        other = center.enroll(4)
        gateway = center.enroll(2)
        client = center.enroll(1)
        relay = center.enroll(3, relay=True)
        center.api("PUT", f"devices/{gateway.id}/posture", {"tags": ["gateway"], "compliant": True})
        site = Site(stack, "home", "192.168.5")
        site.attach(gateway.net, 202)
        with gateway.net.enter():
            Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
            run("nft", "add", "table", "ip", "lan_nat")
            run("nft", "add", "chain", "ip", "lan_nat", "postrouting",
                "{type nat hook postrouting priority srcnat;}")
            run("nft", "add", "rule", "ip", "lan_nat", "postrouting",
                'oifname "lan" ip daddr ' + LAN + ' masquerade')
        firewall(gateway, True)
        for node in (other, client, relay):
            node.start()
        subnet = resource("lan", center.net, [gateway], kind="subnet", mapped=LAN, backend=LAN)
        behind = rule("behind", center.net, {"kind": "subnet", "id": "lan"}, [client, other],
                      SERVICES + CUSTOM + [("tcp", 22), ("tcp", 443)])

        def local(mode, ports=SERVICES):
            return rule("local", center.net, gateway.target(router_access=mode), [client], ports, grade="critical")

        def gateway_rule(enabled=True, sources=(client,), **options):
            target = {"kind": "subnet", "id": "lan", "include_gateway": enabled}
            change = rule("through", center.net, target, sources, [], **options)
            change["rule"]["services"] = [
                {"protocol": proto, "port": 1, "last": 65535} for proto in ("tcp", "udp")
            ] + [{"protocol": proto, "port": 0, "last": 255} for proto in ("icmp", "icmpv6")]
            return change

        def status():
            device = next(d for d in center.api("GET", "inventory")["devices"] if d["id"] == gateway.id)
            return device["memberships"][0].get("router_input", {})

        def reported(name, source, service, state, addresses):
            grants = center.api("GET", "inventory")["router_grants"].get(name, [])
            return {"source": source.id, "service": service, "state": state, "lan_addresses": addresses} in grants

        def failure(operation, reason):
            def receipt():
                result = center.api("GET", "operations/" + operation["operation_id"])
                return any(t["reason"] == reason for t in result["targets"])
            wait_for(receipt, reason)

        def elements(address):
            return address in gateway.command("nft", "-nn", "list", "set", "inet", "fw4", "meshtern_input_tcp")

        def after_restart():
            # A recent heartbeat can still describe the old gateway. Prove the
            # new process forwards traffic before testing a single UDP datagram.
            with listen(site.net, 80) as server, client.tcp(HOST, 80, 10) as sock:
                with server.accept()[0] as peer:
                    peer.sendall(b"ok")
                    check(sock.recv(2) == b"ok", "gateway did not recover after restart")

        for services, reason in ((None, "ROUTER_UNSUPPORTED"), ("failed", "ROUTER_FIREWALL_FAILED")):
            if services is None:
                gateway.start()
            if services:
                start(gateway, services)
            center.confirm(center.policy(subnet, gateway_rule(host=HOST)))
            wait_for(lambda: client.ready("lan"), "forwarded host route")
            after_restart()
            failure(center.policy(gateway_rule(host=ROUTER)), reason)
            with listen(gateway.net, 80):
                denied(client, ROUTER, 80)
            center.confirm(center.policy(remove("through")))
            stop(gateway.proc)
        emit("forwarded_host", unmanaged=True, failed_manager=True)
        start(gateway, "off")
        center.confirm(center.policy(behind))
        wait_for(lambda: client.ready("lan") and other.ready("lan"), "route to LAN")
        duplicate = rule("duplicate", center.net, gateway.target(mapped=ROUTER + "/32"), [client], SERVICES)
        center.api("POST", "policy/preview", {"changes": [duplicate]}, expected=(409,))
        check(exchange(client, site, HOST, 80) == ROUTER, "other LAN host")
        with listen(gateway.net, 80):
            denied(client, ROUTER, 80)
        failure(center.policy(gateway_rule()), "ROUTER_DISABLED")
        check(exchange(client, site, HOST, 80) == ROUTER, "disabled input broke forwarding")
        check(not elements(ROUTER), "disabled subnet input")
        center.confirm(center.policy(remove("through")))
        op = center.policy(local("virtual_and_lan"))
        failure(op, "ROUTER_DISABLED")
        check(not elements(ROUTER), "disabled locally")
        manual = rule("old", center.net, gateway.target(), [client], [("tcp", 80)])
        gateway.command("nft", "insert", "rule", "inet", "fw4", "input",
                        f'iifname "mt0" ip saddr {client.address} ip daddr {gateway.address} tcp dport 80 accept')
        center.confirm(center.policy(manual))
        wait_for(lambda: client.ready(gateway.target_id), "manual route")
        http(client, gateway, gateway.address)
        failure(op, "ROUTER_DISABLED")
        forced = rule("forced", center.net, gateway.target(router_access="virtual"), [client],
                      [("tcp", 80)], [relay], grade="critical")
        failure(center.policy(forced), "ROUTER_DISABLED")
        http(client, gateway, gateway.address)
        center.confirm(center.policy(remove("forced")))
        center.confirm(center.policy(remove("old")))
        stop(gateway.proc)
        gateway.command("nft", "delete", "table", "inet", "fw4")

        def forced_rule(ports):
            return rule("forced", center.net, gateway.target(router_access="virtual"), [client],
                        ports, [relay], grade="critical")

        def has_path(ports, path):
            return any(s["id"] == gateway.target_id and s["path"] == path
                       and {(p["protocol"], p["port"]) for p in s["services"]} == set(ports)
                       for s in client.local()["services"])

        for managed, independent in (("tcp", "udp"), ("udp", "tcp")):
            firewall(gateway, True)
            gateway.command("nft", "insert", "rule", "inet", "fw4", "input",
                            f'iifname "mt0" ip saddr {client.address} ip daddr {gateway.address} '
                            f'{independent} dport 8443 accept')
            start(gateway, f"http ping {managed}:8443")
            ordinary = rule("ordinary", center.net, gateway.target(), [client], CUSTOM)
            center.confirm(center.policy(ordinary))
            wait_for(lambda: has_path(CUSTOM, "direct"), "independent rule")
            after_restart()
            failure(center.policy(forced_rule(CUSTOM)), "ROUTER_SERVICE_DENIED")
            def mixed_paths():
                return has_path([(managed, 8443)], "relay") and has_path([(independent, 8443)], "direct")
            wait_for(lambda: reported("forced", client, managed + ":8443", "applied", [])
                     and reported("forced", client, independent + ":8443", "blocked", [])
                     and mixed_paths(), "partially managed relay and independent path")
            datagram(client, gateway, gateway.address, True)
            check(exchange(client, gateway, gateway.address, 8443) == client.address, "mixed relay TCP")
            wide = rule("ordinary", center.net, gateway.target(), [client], [(independent, 8443)])
            wide["rule"]["services"].append({"protocol": managed, "port": 1, "last": 65535})
            center.confirm(center.policy(wide))

            def direct_services():
                return {(p["protocol"], p["port"], p["last"]) for s in client.local()["services"]
                        if s["id"] == gateway.target_id and s["path"] == "direct" for p in s["services"]}

            expected = {(independent, 8443, None), (managed, 1, 8442), (managed, 8444, 65535)}
            expected.update((proto, port, None) for proto, port in SERVICES)
            wait_for(lambda: direct_services() == expected and has_path([(managed, 8443)], "relay"),
                     "managed port excluded from direct ranges")
            center.confirm(center.policy(remove("ordinary")))
            if independent == "udp":
                datagram(client, gateway, gateway.address, False)
            if independent == "tcp":
                with listen(gateway.net, 8443):
                    denied(client, gateway.address, 8443)
            center.confirm(center.policy(ordinary))
            wait_for(mixed_paths, "restored device rule")
            blocked = [(independent, 8443)]
            center.policy(forced_rule(blocked))
            wait_for(lambda: has_path(blocked, "unavailable"), "relay without managed services")
            wait_for(lambda: has_path(CUSTOM, "direct"), "manual service after relay withdrawal")
            if independent == "udp":
                datagram(client, gateway, gateway.address, True)
            if independent == "tcp":
                check(exchange(client, gateway, gateway.address, 8443) == client.address, "manual TCP")
            center.confirm(center.policy(remove("ordinary"), remove("forced")))
            stop(gateway.proc)
            gateway.command("nft", "delete", "table", "inet", "fw4")
        emit("partial_relay", manual_tcp=True, manual_udp=True)
        firewall(gateway, True)
        start(gateway, "http ping tcp:8443 udp:8443")
        center.confirm(op)
        wait_for(lambda: client.ready("lan") and client.ready(gateway.target_id), "router services")
        wait_for(lambda: gateway.local("diagnose")["links"] >= 2, "tunnels after gateway restart")
        wait_for(lambda: ROUTER in status().get("lan_addresses", []), "LAN inventory")
        gateway.command("ip", "route", "add", "local", "192.168.5.204", "dev", "lan")
        gateway.command("ip", "addr", "add", "192.168.5.203/24", "dev", "lan")
        wait_for(lambda: elements("192.168.5.203"), "new local address")
        check(not elements("192.168.5.204"), "local route without a LAN interface address")
        wait_for(lambda: "192.168.5.203" in status().get("lan_addresses", []), "second LAN address")
        web = rule("behind", center.net, {"kind": "subnet", "id": "lan"}, [client, other], [("tcp", 80)])
        echo = rule("echo", center.net, {"kind": "subnet", "id": "lan"}, [client], [("icmp", 8)], host=ROUTER)
        center.confirm(center.policy(web, echo))
        wait_for(lambda: status().get("lan_addresses") == [ROUTER], "shared service addresses")
        wait_for(lambda: reported("local", client, "http", "applied", [ROUTER, "192.168.5.203"])
                 and reported("local", client, "ping", "applied", [ROUTER]), "service-specific LAN addresses")
        http(client, gateway, "192.168.5.203")
        ping(client, "192.168.5.203", False)
        center.confirm(center.policy(behind, remove("echo")))
        gateway.command("ip", "addr", "del", "192.168.5.203/24", "dev", "lan")
        wait_for(lambda: not elements("192.168.5.203"), "remove local address")
        gateway.command("ip", "route", "del", "local", "192.168.5.204", "dev", "lan")
        emit("dual_address", client=client.address, gateway=gateway.address, lan=ROUTER)
        for initial, hops, ports in (("direct", [], CUSTOM), ("relay", [relay], [("udp", 8443)])):
            ordinary = rule("ordinary", center.net, gateway.target(), [client], ports, hops)
            center.confirm(center.policy(ordinary, local("virtual_and_lan", SERVICES + CUSTOM)))
            with listen(gateway.net, 8443, False) as server, client.net.socket(socket.SOCK_DGRAM) as sock:
                server.settimeout(2)
                sock.settimeout(2)
                for stage, services, path in (("before", ports, initial), ("after", CUSTOM, "relay")):
                    if stage == "after":
                        center.confirm(center.policy(local("virtual_and_lan"), forced_rule(CUSTOM)))
                    wait_for(lambda: has_path(services, path), "ordinary and managed " + path)
                    sock.sendto(stage.encode(), (gateway.address, 8443))
                    data, addr = server.recvfrom(64)
                    server.sendto(data, addr)
                    check(sock.recvfrom(64) == (stage.encode(), (gateway.address, 8443)), "UDP path change")
            datagram(client, gateway, gateway.address, True)
            check(exchange(client, gateway, gateway.address, 8443) == client.address, "required relay TCP")
            http(client, gateway, gateway.address)
            center.confirm(center.policy(remove("ordinary"), remove("forced")))
        emit("required_relay", ordinary=True, tcp=True, udp=True)
        for path in ("direct", "relay"):
            if path == "relay":
                cut(client, gateway)
                cut(gateway, client)
            def connected():
                return all((client.ready(key) or {}).get("path") == path for key in ("lan", gateway.target_id))
            wait_for(connected, "path " + path, 25)
            center.confirm(center.policy(local("virtual_and_lan", SERVICES + CUSTOM)))
            wait_for(lambda: reported("local", client, "udp:8443", "applied", [ROUTER]), "UDP grant")
            wildcard_udp(client, gateway)
            for ip in (ROUTER, gateway.address):
                datagram(client, gateway, ip, True)
                check(exchange(client, gateway, ip, 8443) == client.address, "TCP and UDP on one port")
            datagram(other, gateway, ROUTER, False)
            center.confirm(center.policy(local("virtual_and_lan", SERVICES + [("tcp", 8443)])), 5)
            for ip in (ROUTER, gateway.address):
                datagram(client, gateway, ip, False)
                check(exchange(client, gateway, ip, 8443) == client.address, "UDP removal interrupted TCP")
            center.confirm(center.policy(local("virtual_and_lan")), 5)
            before = ms()
            count = 0
            while ms() - before < seconds * 1000:
                for ip in (ROUTER, gateway.address):
                    http(client, gateway, ip)
                    ping(client, ip, True)
                count += 1
                time.sleep(0.5)
            check(connected(), "path changed")
            with listen(gateway.net, 80), listen(gateway.net, 443), listen(gateway.net, 22):
                denied(other, ROUTER, 80)
                denied(client, ROUTER, 22)
                denied(client, ROUTER, 443)
                ping(other, ROUTER, False)
            check(exchange(other, site, HOST, 80) == ROUTER, "subnet-only device")
            emit("router_path", path=path, rounds=count, seconds=seconds, result="ok")
            if path == "direct":
                gateway.command("nft", "insert", "rule", "inet", "fw4", "input", 'iifname "mt0" tcp dport 80 drop')
                with listen(gateway.net, 80):
                    for ip in (ROUTER, gateway.address):
                        denied(client, ip, 80)
                        ping(client, ip, True)
                gateway.command("nft", "delete", "table", "inet", "fw4")
                wait_for(lambda: status().get("state") == "failed", "missing input hooks")
                with listen(gateway.net, 80):
                    denied(client, ROUTER, 80)
                check(exchange(client, site, HOST, 80) == ROUTER, "failed input affected forwarding")
                center.confirm(center.policy(gateway_rule(host=HOST)))
                firewall(gateway, False)
                wait_for(lambda: elements(ROUTER), "restore after fw4 reload")
                center.confirm(center.policy(remove("through")))
        check(relay.local("diagnose")["relay_forwarded"] > 0, "relay not used")

        with listen(gateway.net, 80) as listener, client.tcp(ROUTER, 80) as sock:
            with listener.accept()[0] as peer, client.tcp(gateway.address, 80) as virtual, listener.accept()[0] as kept:
                sock.sendall(b"before")
                check(peer.recv(6) == b"before", "connection before revocation")
                virtual.sendall(b"before")
                check(kept.recv(6) == b"before", "virtual connection before revocation")
                start_ms = ms()
                center.confirm(center.policy(local("virtual")), 5)
                check(not elements(ROUTER) and elements(gateway.address), "LAN-only withdrawal")
                elapsed = ms() - start_ms
                check(elapsed < 5000, "slow withdrawal")
                emit("lan_revoked", receipt_ms=elapsed)
                virtual.sendall(b"kept")
                kept.settimeout(2)
                check(kept.recv(4) == b"kept", "LAN withdrawal interrupted the virtual session")
                sock.sendall(b"after")
                peer.settimeout(0.5)
                try:
                    check(not peer.recv(5), "established flow survived withdrawal")
                except (TimeoutError, ConnectionResetError):
                    pass
                until = ms() + 10000
                while ms() < until:
                    denied(client, ROUTER, 80)
                    check(not elements(ROUTER), "withdrawn authorization reappeared")
        http(client, gateway, gateway.address)
        ping(client, ROUTER, False)
        ping(client, gateway.address, True)
        check(exchange(client, site, HOST, 80) == ROUTER, "LAN route lost")
        rejected = center.policy(local("virtual_and_lan", [("tcp", 443)]))
        failure(rejected, "ROUTER_SERVICE_DENIED")
        check(not elements(ROUTER) and not elements(gateway.address), "unapproved service installed")
        center.confirm(center.policy(local("virtual_and_lan", [("tcp", 443), ("tcp", 80)])))
        failure(rejected, "ROUTER_SERVICE_DENIED")
        http(client, gateway, ROUTER)
        http(client, gateway, gateway.address)
        with listen(gateway.net, 443):
            denied(client, ROUTER, 443)
        center.confirm(center.policy(local("virtual_and_lan", [("tcp", 443)])))
        check(not elements(ROUTER) and not elements(gateway.address), "removed HTTP remained installed")
        failure(rejected, "ROUTER_SERVICE_DENIED")
        independent = rule("independent", center.net, gateway.target(router_access="virtual"), [other],
                           [("tcp", 80)], grade="critical")
        center.confirm(center.policy(independent))
        wait_for(lambda: reported("independent", other, "http", "applied", []), "independent grant")
        http(other, gateway, gateway.address)
        failure(rejected, "ROUTER_SERVICE_DENIED")
        center.confirm(center.policy(remove("independent")))
        host_only = rule("behind", center.net, {"kind": "subnet", "id": "lan"}, [client, other], SERVICES, host=HOST)
        center.confirm(center.policy(host_only))
        failure(rejected, "ROUTER_SERVICE_DENIED")
        failure(center.policy(local("virtual_and_lan")), "ROUTER_LAN_UNAVAILABLE")
        wait_for(lambda: reported("local", client, "http", "no_lan", []), "virtual-only grant")
        http(client, gateway, gateway.address)
        check(not elements(ROUTER), "authorization for another LAN host enabled router input")
        check(exchange(client, site, HOST, 80) == ROUTER, "host-only subnet")
        center.confirm(center.policy(behind))
        center.confirm(center.policy(remove("local"), gateway_rule()))
        http(client, gateway, ROUTER)
        with listen(gateway.net, 443):
            denied(client, ROUTER, 443)
        check(not elements(gateway.address), "custom subnet rule added virtual access")
        center.confirm(center.policy(remove("through")))
        gateway.command("nft", "add", "chain", "inet", "fw4", "input_vpn")
        gateway.command("nft", "insert", "rule", "inet", "fw4", "input",
                        'iifname { "test0", "mt0" } jump input_vpn')
        gateway.command("nft", "add", "rule", "inet", "fw4", "input_vpn",
                        'tcp dport { 22, 443 } accept')
        gateway.command("nft", "add", "rule", "inet", "fw4", "input_vpn",
                        f'ip saddr {{ {other.address}, 192.0.2.10 }} tcp dport 80 accept')
        center.confirm(center.policy(local("virtual_and_lan")))
        wait_for(lambda: reported("local", client, "http", "applied", [ROUTER]), "unrelated manual rules")
        gateway.command("nft", "add", "set", "inet", "fw4", "vpn_ports",
                        "{ type inet_service; elements = { 80, 8080 }; }")
        gateway.command("nft", "add", "rule", "inet", "fw4", "input_vpn",
                        f'ip saddr {client.address} tcp dport @vpn_ports accept')
        wait_for(lambda: status().get("state") == "manual", "named set in fw4 zone")
        gateway.command("nft", "flush", "chain", "inet", "fw4", "input_vpn")
        wait_for(lambda: status().get("state") == "applied", "manual conflict cleared")
        gateway.command("nft", "insert", "rule", "inet", "fw4", "input",
                        f'iifname "mt0" ip saddr 100.78.0.0/24 ip daddr {ROUTER} tcp dport 80-81 counter accept')
        wait_for(lambda: status().get("state") == "manual", "overlapping manual range")
        gateway.command("nft", "insert", "rule", "inet", "fw4", "input",
                        f'iifname "mt0" ip saddr {client.address} ip daddr {gateway.address} tcp dport 80 counter accept')
        failure(center.policy(local("virtual")), "ROUTER_MANUAL_RULE")
        center.confirm(center.policy(remove("local"), manual))
        check(not elements(gateway.address), "retained managed service after removal")
        http(client, gateway, gateway.address)
        gateway.command("nft", "delete", "table", "inet", "fw4")
        firewall(gateway, True)
        center.confirm(center.policy(remove("old")))
        center.confirm(center.policy(local("virtual_and_lan")))
        gateway.freeze(True, reject=True)
        wait_for(lambda: not elements(ROUTER), "loss of authority", 5)
        gateway.freeze(False, reject=True)
        wait_for(lambda: elements(ROUTER), "reconnect")
        gateway.proc.kill()
        gateway.proc.wait(timeout=5)
        wait_for(lambda: not elements(ROUTER), "orphan authorization", 4)
        start(gateway, "http https ping")
        wait_for(lambda: elements(ROUTER), "restart")
        center.confirm(center.policy(local("virtual_and_lan", [("tcp", 443)])))
        wait_for(lambda: client.ready("lan") and client.ready(gateway.target_id), "HTTPS after restart")
        for ip in (ROUTER, gateway.address):
            check(exchange(client, gateway, ip, 443) == client.address, "HTTPS port")
            with listen(gateway.net, 80):
                denied(client, ip, 80)
        center.confirm(center.policy(remove("local")))
        check(not elements(ROUTER) and not elements(gateway.address), "remove")
        stop(gateway.proc)
        start(gateway, "policy")
        wait_for(lambda: status().get("policy_managed"), "policy mode")
        check(not elements(ROUTER), "policy mode needs an explicit rule")
        center.confirm(center.policy(local("virtual_and_lan", CUSTOM)))
        wait_for(lambda: client.ready("lan") and client.ready(gateway.target_id), "policy mode services")
        after_restart()
        for ip in (ROUTER, gateway.address):
            datagram(client, gateway, ip, True)
            check(exchange(client, gateway, ip, 8443) == client.address, "policy mode TCP")
            with listen(gateway.net, 80):
                denied(client, ip, 80)
        datagram(other, gateway, ROUTER, False)
        center.confirm(center.policy(remove("local")), 5)
        datagram(client, gateway, ROUTER, False)
        check(exchange(client, site, HOST, 80) == ROUTER, "subnet after managed withdrawal")
        center.confirm(center.policy(gateway_rule()))
        http(client, gateway, ROUTER)
        datagram(client, gateway, ROUTER, True)
        ping(client, ROUTER, True)
        ping(client, gateway.address, False)
        check(not elements(gateway.address), "subnet opened the virtual IP")
        with listen(gateway.net, 80):
            denied(client, gateway.address, 80)
            denied(other, ROUTER, 80)
        check(exchange(other, site, HOST, 80) == ROUTER, "legacy rule lost forwarding")
        for port in (1, 4444, 65535):
            check(exchange(client, gateway, ROUTER, port) == client.address, "TCP interval")
        gateway.command("ip", "addr", "add", "192.168.5.203/24", "dev", "lan")
        wait_for(lambda: elements("192.168.5.203"), "new gateway address")
        http(client, gateway, "192.168.5.203")
        center.confirm(center.policy(gateway_rule(host=ROUTER)))
        with listen(gateway.net, 80):
            denied(client, "192.168.5.203", 80)
        check(not elements("192.168.5.203"), "host restriction ignored")
        gateway.command("ip", "addr", "del", "192.168.5.203/24", "dev", "lan")
        center.confirm(center.policy(gateway_rule(sources=[client, other]), local("virtual_and_lan")))
        http(other, gateway, ROUTER)
        http(client, gateway, gateway.address)
        center.confirm(center.policy(gateway_rule(False)))
        http(client, gateway, ROUTER)
        with listen(gateway.net, 80):
            denied(other, ROUTER, 80)
        center.confirm(center.policy(remove("local")))
        check(not elements(ROUTER), "opt-out retained a LAN entry")
        with listen(gateway.net, 80):
            denied(client, ROUTER, 80)
        check(exchange(client, site, HOST, 80) == ROUTER, "opt-out lost subnet forwarding")
        emit("subnet_gateway", result="ok", virtual_ip="independent", ranges=True, opt_out=True)

        # An optional router grant must not make a rule limited to a different host fail.
        center.confirm(center.policy(remove("behind"), gateway_rule(host=HOST)))
        check(exchange(client, site, HOST, 80) == ROUTER, "host-only subnet grant")
        check(not elements(ROUTER), "host-only grant opened the router")
        center.confirm(center.policy(remove("through")))

        # An ordinary subnet session survives changes to local access in either direction.
        target = {"kind": "subnet", "id": "lan"}
        legacy = rule("through", center.net, target, [client], SERVICES)
        center.confirm(center.policy(legacy))
        wait_for(lambda: client.ready("lan"), "legacy subnet session")
        with listen(site.net, 80) as server, client.tcp(HOST, 80, 3) as sock, server.accept()[0] as peer:
            peer.settimeout(2)
            def forwarded_session():
                sock.sendall(b"ok")
                check(peer.recv(2) == b"ok", "toggling local access interrupted forwarding")
                peer.sendall(b"ok")
                check(sock.recv(2) == b"ok", "toggling local access interrupted replies")

            def toggle(enabled):
                change = rule("through", center.net, dict(target, include_gateway=enabled), [client], SERVICES)
                center.confirm(center.policy(change))
                check(elements(ROUTER) == enabled, "LAN authorization not reconciled")
                forwarded_session()

            forwarded_session()
            toggle(True)
            with listen(gateway.net, 80) as router, client.tcp(ROUTER, 80, 3) as local_sock, router.accept()[0] as local_peer:
                local_peer.settimeout(1)
                local_sock.sendall(b"ok")
                check(local_peer.recv(2) == b"ok", "gateway session unavailable")
                toggle(False)
                try:
                    local_sock.sendall(b"x")
                    check(not local_peer.recv(1), "gateway session survived opt-out")
                except (TimeoutError, ConnectionResetError, BrokenPipeError):
                    pass
            toggle(True)
        center.confirm(center.policy(remove("through")))

        # Matching grants differ only in how they can reach the router itself.
        for balance, name in (("primary", "behind"), ("client_target", "behind"), ("connection", "zz-lan")):
            same = resource("lan", center.net, [gateway], kind="subnet", mapped=LAN, backend=LAN, balance=balance)
            host = ROUTER if name == "zz-lan" else None
            forwarded = rule(name, center.net, target, [client], SERVICES, host=host)
            required = rule("through", center.net, dict(target, include_gateway=True), [client], SERVICES, [relay])
            center.confirm(center.policy(same, forwarded, required))
            wait_for(lambda: any(s["id"] == "lan" and s["path"] == "relay" for s in client.local()["services"]),
                     "required subnet relay")
            before = relay.local("diagnose")["relay_forwarded"]
            http(client, gateway, ROUTER)
            check(relay.local("diagnose")["relay_forwarded"] > before, "gateway did not use required relay")
            check(exchange(client, site, HOST, 80) == ROUTER, "overlap lost forwarding")
            center.confirm(center.policy(remove(name), remove("through")))
        emit("subnet_overlap", host_only=True, established_tcp=True, required_relay=True)

        ports = [("tcp", 8443), ("tcp", 8444)]
        center.confirm(center.policy(forced_rule(ports)))
        wait_for(lambda: has_path(ports, "relay"), "both relay ports")
        narrowed = center.policy(forced_rule(ports[1:]))
        center.confirm(narrowed)
        wait_for(lambda: client.local()["networks"][0]["revision"] >= narrowed["policy_rev"], "client port update")
        check(has_path(ports[1:], "relay") and not has_path(ports, "relay"), "stale relay ports")
        with listen(gateway.net, 8444):
            probe = client.local("diagnose", resource=gateway.target_id)
            check(probe["status"] == "resource_reachable", "probe used withdrawn relay port")
        center.confirm(center.policy(remove("forced")))

        def single_host(name, include, hops=()):
            return rule(name, center.net, dict(target, include_gateway=include), [other],
                        ports[:1], hops, host=ROUTER)

        center.confirm(center.policy(single_host("behind", False), single_host("through", True, [relay])))
        wait_for(lambda: (other.ready("lan") or {}).get("path") == "relay", "host via required relay")
        check(exchange(other, gateway, ROUTER, 8443) == other.address, "host relay")
        stop(relay.proc)
        def unavailable():
            rows = [s for s in other.local()["services"] if s["id"] == "lan"]
            return rows and all(s["path"] == "unavailable" and not s["healthy_executors"] for s in rows)
        wait_for(unavailable, "host must not advertise a forwarding-only path")
        with listen(gateway.net, 8443):
            denied(other, ROUTER, 8443)
        center.confirm(center.policy(single_host("behind", True)))
        wait_for(lambda: (other.ready("lan") or {}).get("path") == "direct", "independent host path")
        check(exchange(other, gateway, ROUTER, 8443) == other.address, "direct host grant")
        emit("router_paths", narrowed_ports=True, offline_relay=True, independent_direct=True)
        emit("router_input", result="ok", revoke=True, expiry=True, restart=True, reload=True)


def upgrade(current, previous):
    preset_agent = subprocess.check_output([previous, "--version"], text=True).strip() == "meshtern 0.1.1-beta.3"
    with ExitStack() as stack:
        center = Center(stack, previous)
        gateway, client = center.enroll(1), center.enroll(2)
        center.api("PUT", f"devices/{gateway.id}/posture", {"tags": ["gateway"], "compliant": True})
        client.start()
        firewall(gateway, False)
        gateway.cmd[0] = current
        start(gateway, "policy")

        def access(services):
            return rule("manage", center.net, gateway.target(router_access="virtual"),
                        [client], services, grade="critical")

        def status():
            device = next(d for d in center.api("GET", "inventory")["devices"] if d["id"] == gateway.id)
            return device["memberships"][0].get("router_input", {})

        def connected():
            return gateway.local("diagnose")["links"] and client.ready(gateway.target_id)

        center.confirm(center.policy(access(SERVICES)))
        wait_for(lambda: connected() and status().get("state") == "applied", "old center")
        http(client, gateway, gateway.address)
        stop(gateway.proc)
        stop(center.server)
        backup = center.root / "before-upgrade.sqlite"
        subprocess.run([*center.cmd, "backup", backup], check=True)
        center.cmd[0] = current
        center.start()
        gateway.command("nft", "delete", "table", "inet", "fw4")
        firewall(gateway, False, presets_only=preset_agent)
        gateway.cmd[0] = previous
        start(gateway, "http ping")
        wait_for(lambda: connected() and status().get("state") == "applied", "old agent")
        subnet = resource("lan", center.net, [gateway], kind="subnet", mapped=LAN, backend=LAN)
        through = rule("through", center.net, {"kind": "subnet", "id": "lan", "include_gateway": True},
                       [client], SERVICES)
        op = center.policy(subnet, through)
        wait_for(lambda: any(t["reason"] == "ROUTER_UNSUPPORTED" for t in
                             center.api("GET", "operations/" + op["operation_id"])["targets"]), "old gateway support")
        center.confirm(center.policy(remove("through"), {"action": "remove_resource", "resource_id": "lan"}))
        op = center.policy(access(SERVICES + CUSTOM))
        reason = "ROUTER_UNSUPPORTED" if preset_agent else "ROUTER_SERVICE_DENIED"
        wait_for(lambda: any(t["reason"] == reason for t in
                             center.api("GET", "operations/" + op["operation_id"])["targets"]), "old port support")
        http(client, gateway, gateway.address)
        datagram(client, gateway, gateway.address, False)
        stop(gateway.proc)
        gateway.command("nft", "delete", "table", "inet", "fw4")
        firewall(gateway, False)
        gateway.cmd[0] = current
        start(gateway, "policy")
        center.confirm(op)
        wait_for(lambda: connected() and status().get("policy_managed"), "both upgraded")
        datagram(client, gateway, gateway.address, True)
        stop(center.server)
        center.cmd[0] = previous
        subprocess.run([*center.cmd, "recover", backup], check=True, stdout=subprocess.DEVNULL)
        password = secrets.token_urlsafe(24)
        subprocess.run([*center.cmd, "recover-admin", "owner"], check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "MESHTERN_PASSWORD": password})
        center.start()
        center.token = center.login("owner", password)
        inventory = center.api("GET", "inventory")
        check(not inventory["rules"] and all(d["status"] == "revoked" for d in inventory["devices"]),
              "recovery revived a rule or an old device")
        wait_for(lambda: "8443" not in gateway.command("nft", "-nn", "list", "set", "inet", "fw4",
                                                     "meshtern_input_udp"), "recovery cleanup", 5)
        check(center.enroll(3).id not in (gateway.id, client.id), "recovery reused an old device")
        emit("router_upgrade", result="ok", old_center=True, old_agent=True, backup_restored=True)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        upgrade(*sys.argv[1:])
        sys.exit(0)
    exercise(sys.argv[1], int(os.environ.get("MESHTERN_SECONDS", 60)))
