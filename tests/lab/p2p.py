"""Run in unshare -Urn. Exercise automatic UDP paths across two independent NATs."""

import os
import select
import socket
import struct
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path

from mesh import Center, Network, check, denied, emit, exchange, listen, ms, remove, rule, run, wait_for
from transports import DNS, WEB


@contextmanager
def peers(exe, count=3, *, cross_network=False):
    with ExitStack() as stack, Network(stack).enter():
        center = Center(stack, exe, count, nat=True)
        networks = [center.network("branch", "100.75.1.0/24")] if cross_network else None
        yield center, center.enroll(1, nat=True), center.enroll(2, networks, nat=True)


def incoming(gateway, peer, **matches):
    """Count packets at the WAN before conntrack rewrites or rejects them."""
    tool = "ip6tables" if ":" in peer else "iptables"
    with gateway.enter():
        for match in matches.values():
            run(tool, "-t", "mangle", "-A", "PREROUTING", "-i", "wan", "-s", peer,
                "-p", "udp", *match.split())

    def read():
        with gateway.enter():
            rows = run(tool, "-t", "mangle", "-nvxL", "PREROUTING").splitlines()[2:]
        return {key: int(row.split()[0]) for key, row in zip(matches, rows, strict=True)}

    return read


def start(center, source, target):
    for agent in center.devices.values():
        agent.start()
    wait_for(lambda: all(agent.ready() for agent in center.devices.values()), "automatic discovery")
    center.confirm(center.policy(access(source, target)))


def access(source, target, hops=()):
    return rule("files", source.center.net, target.target(), [source], [("tcp", WEB), ("udp", DNS)], hops)


def netcheck(agent):
    status = agent.local("diagnose")["netcheck"]
    check(not status["port_mapped"], "agent opened a port mapping by default")
    return status


def traffic(source, target, *, family=None, relay=None):
    path = "relay" if relay else "direct"
    route = source.ready(target.target_id)
    check(route and route["path"] == path and route["transport"] == "udp", f"expected UDP {path}: {route}")
    check(route["address_family"] == family, f"unexpected direct address family: {route}")
    if path == "direct":
        check(route["direct_kind"] == "public", "private path hid NAT traversal")
    before = relay.local("diagnose")["relay_forwarded"] if relay else 0
    check(exchange(source, target, target.address) == source.address, "TCP identity changed")
    # Larger than discovery and heartbeat frames, so probes alone cannot satisfy the WAN counters.
    payload = os.urandom(960)
    with listen(target.net, DNS, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
        client.sendto(payload, (target.address, DNS))
        data, peer = server.recvfrom(1200)
        check(data == payload and peer[0] == source.address, "UDP delivery or identity changed")
        server.sendto(data, peer)
        check(client.recv(1200) == payload, "UDP reply missing")
    if relay:
        check(relay.local("diagnose")["relay_forwarded"] > before, "relay not traversed")


def dual_nat(exe):
    with peers(exe) as (center, source, target):
        for node in (source, target):
            node.command("iptables", "-t", "mangle", "-A", "OUTPUT", "-p", "udp",
                         "-m", "multiport", "--dports", "1900,5351")
        start(center, source, target)
        wait_for(lambda: source.ready(target.target_id), "double NAT without any relay")
        traffic(source, target, family="ipv4")
        for node in (source, target):
            status = netcheck(node)
            check(status["observed_endpoint"] == node.endpoint, "missing automatic public endpoint")
            check(status["ipv4_mapping"] == "unknown", "classified a single IPv4 observation")
            rows = node.command("iptables", "-t", "mangle", "-nvxL", "OUTPUT").splitlines()[2:]
            check(len(rows) == 1 and int(rows[0].split()[0]) == 0, "default agent contacted the gateway")
        emit("p2p_dual_nat", transport="udp", relay=False, manual_endpoints=False)


def gateway_mapping(exe):
    with peers(exe, 4) as (center, source, target), listen(center.gateways[0], 5351, False) as gateway:
        relay = center.enroll(4, relay=True, nat=True)
        # Use a public-form address on this isolated link. The real agent rejects benchmark ranges.
        public = "93.184.216.34"
        with center.gateways[0].enter():
            run("ip", "addr", "add", public + "/32", "dev", "wan")
            run("iptables", "-I", "FORWARD", "-i", "lan", "-d", target.ip, "-m", "conntrack",
                "--ctstate", "NEW", "-j", "DROP")
        with center.gateways[1].enter():
            run("ip", "route", "add", public, "via", source.ip)
        requests = incoming(center.gateways[0], target.ip, mapped=f"-d {public} --dport 44123")
        gateway.settimeout(0.1)

        def mapping(server=gateway, router=center.gateways[0], host="172.25.1.2", wan=public):
            try:
                request, caller = server.recvfrom(128)
            except TimeoutError:
                return None
            check(caller[0] == host, "gateway request came from the wrong interface")
            if request == b"\0\0":
                server.sendto(struct.pack("!BBHI4s", 0, 128, 0, 100, socket.inet_aton(wan)), caller)
                return None
            version, op, reserved, local, external, lifetime = struct.unpack("!BBHHHI", request)
            check((version, op, reserved, local) == (0, 1, 0, 31123), "unexpected NAT-PMP mapping scope")
            check(lifetime or not external, "deletion must target a single internal port")
            change = "-I" if lifetime else "-D"
            with router.enter():
                run("iptables", "-t", "nat", change, "PREROUTING", "-i", "wan", "-d", wan,
                    "-p", "udp", "--dport", "44123", "-j", "DNAT", "--to-destination", f"{host}:31123")
                run("iptables", change, "FORWARD", "-i", "wan", "-d", host,
                    "-p", "udp", "--dport", "31123", "-m", "conntrack", "--ctstate", "DNAT", "-j", "ACCEPT")
            response = struct.pack("!BBHIHHI", 0, 129, 0, 100, local, 44123 if lifetime else 0, lifetime)
            server.sendto(response, caller)
            return "create" if lifetime else "delete"

        source.start(listen="0.0.0.0:31123", env={**os.environ, "MESHTERN_PORT_MAPPING": "1"})
        target.start()
        relay.start()
        wait_for(lambda: all(agent.ready() for agent in center.devices.values()), "gateway mapping clients")
        center.confirm(center.policy(access(source, target, [relay])))
        wait_for(lambda: source.ready(target.target_id), "mandatory relay before enabling direct traffic")
        check(not select.select([gateway], [], [], 0.3)[0], "required relay triggered NAT-PMP")
        def acquire():
            center.confirm(center.policy(access(source, target)))
            check(wait_for(mapping, "NAT-PMP lease request") == "create", "expected a mapping")
            wait_for(lambda: source.local("diagnose")["netcheck"]["port_mapped"], "active port mapping")

        acquire()
        wait_for(lambda: requests()["mapped"] and (source.ready(target.target_id) or {}).get("path") == "direct",
                 "peer reached the assigned port")
        traffic(source, target, family="ipv4")
        center.confirm(center.policy(remove("files")))
        check(wait_for(mapping, "NAT-PMP lease cleanup", 5) == "delete", "expected port cleanup")
        wait_for(lambda: not source.local("diagnose")["netcheck"]["port_mapped"], "lease withdrawal")

        acquire()
        # Keep the established control stream and the old gateway alive across a default route change.
        other = center.gateways[2]
        run("ip", "link", "add", "lan2", "type", "veth", "peer", "name", "eth1")
        source.net.interface("eth1", "172.25.4.2/24")
        other.interface("lan2", "172.25.4.1/24")
        with other.enter():
            run("ip", "addr", "add", "93.184.216.35/32", "dev", "wan")
            run("iptables", "-I", "FORWARD", "-i", "lan2", "-j", "ACCEPT")
        source.command("ip", "route", "add", "default", "via", "172.25.1.1", "metric", "100")
        source.command("ip", "rule", "add", "from", "172.25.1.2", "table", "120", "priority", "20")
        source.command("ip", "route", "add", "default", "via", "172.25.1.1", "table", "120")
        with listen(other, 5351, False) as second:
            second.settimeout(0.1)

            def moved():
                return mapping(second, other, "172.25.4.2", "93.184.216.35")

            source.command("ip", "route", "replace", "default", "via", "172.25.4.1")
            check(wait_for(mapping, "old gateway cleanup", 17) == "delete", "old mapping retained")
            check(wait_for(moved, "new gateway lease", 5) == "create", "mapping did not follow route")
            wait_for(lambda: source.local("diagnose")["netcheck"]["port_mapped"], "new mapping active")
            source.proc.terminate()
            check(wait_for(moved, "shutdown cleanup", 5) == "delete", "new mapping retained")
        check(source.proc.wait(timeout=3) == 0, "agent did not exit cleanly")
        emit("p2p_gateway", port=31123, mapped_with_required_relay=False, revoked=True, moved=True, shutdown=True)


def recovery(exe):
    with peers(exe, 5) as (center, phone, home):
        relay = center.enroll(4, relay=True, nat=True)
        reflector = center.enroll(5, nat=True)
        center.api("PUT", f"devices/{reflector.id}/posture", {"tags": ["p2p"], "compliant": True})
        mobile, router = center.gateways[:2]
        nat = ("POSTROUTING", "-o", "wan", "-p", "udp", "--sport", "31000")
        for gateway, addr in [(mobile, phone.ip + ":43001"), (router, home.ip + ":42002")]:
            with gateway.enter():
                run("iptables", "-t", "nat", "-I", *nat, "-j", "SNAT", "--to-source", addr)

        def remap(action):
            with mobile.enter():
                for destination, port in [(center.addr, 42001), (reflector.ip, 42003)]:
                    run("iptables", "-t", "nat", action, *nat, "-d", destination,
                        "-j", "SNAT", "--to-source", f"{phone.ip}:{port}")

        # Expire short discovery tuples before the next probe. The live relay keeps its own mapping.
        with mobile.enter():
            Path("/proc/sys/net/netfilter/nf_conntrack_udp_timeout").write_text("2\n")
        remap("-I")
        at_phone = incoming(mobile, home.ip, total="", stale="--sport 42002 --dport 42001",
                            data="--sport 42002 --dport 43001 -m length --length 900:")
        at_home = incoming(router, phone.ip, total="", changed="--sport 43001 --dport 42002",
                           data="--sport 43001 --dport 42002 -m length --length 900:")
        start(center, phone, home)
        wait_for(lambda: at_phone()["stale"] and at_home()["changed"], "different UDP mappings by destination")
        wait_for(lambda: netcheck(phone)["ipv4_mapping"] == "variable"
                 and netcheck(home)["ipv4_mapping"] == "consistent", "two independent mapping observations")
        wait_for(lambda: phone.ready(home.target_id), "automatic relay")
        traffic(phone, home, relay=relay)
        check(not at_phone()["data"] and not at_home()["data"], "unexpected direct traffic")
        emit("p2p_fallback", discovery_ports=[42001, 42003], peer_port=43001, phone=at_phone(), home=at_home())

        with listen(home.net, WEB) as server, phone.tcp(home.address, WEB, 3) as client:
            with server.accept()[0] as peer:
                peer.settimeout(3)
                client.sendall(b"a")
                check(peer.recv(1) == b"a", "missing relay stream")
                restored = ms()
                remap("-D")
                wait_for(lambda: (phone.ready(home.target_id) or {}).get("path") == "direct",
                         "automatic upgrade from relay after rediscovery", 30)
                elapsed = ms() - restored
                client.sendall(b"b")
                check(peer.recv(1) == b"b", "upgrade lost the existing TCP stream")
        traffic(phone, home, family="ipv4")
        check(at_phone()["data"] and at_home()["data"], "business did not cross both NATs")
        wait_for(lambda: netcheck(phone)["ipv4_mapping"] == "consistent", "stable phone mapping")
        check(not reflector.local("diagnose")["links"], "reflector acquired a peer tunnel")
        emit("p2p_upgrade", recovery_ms=elapsed, retained_tcp=True, phone=at_phone(), home=at_home())

        center.confirm(center.policy(access(phone, home, [relay])))
        wait_for(lambda: (phone.ready(home.target_id) or {}).get("path") == "relay"
                 and all(node.local("diagnose")["links"] == 1 for node in (phone, home)), "forced relay")
        direct = at_phone(), at_home()
        traffic(phone, home, relay=relay)
        check((at_phone(), at_home()) == direct, "direct packets despite required relay")
        center.confirm(center.policy(remove("files")))
        wait_for(lambda: (status := phone.ready()) and not status["services"]
                 and all(not node.local("diagnose")["links"] for node in (phone, home, relay)), "withdrawn links")
        with listen(home.net, WEB):
            denied(phone, home.address, WEB)
        emit("p2p_policy", forced_relay=True, bypass=False, revoked=True)


def dual_stack(exe):
    with peers(exe, 4, cross_network=True) as (center, source, target):
        relay = center.enroll(4, relay=True, nat=True)
        counters = []
        for node, gateway in zip((source, target), center.gateways[:2], strict=True):
            local, remote = node.index, 3 - node.index
            with gateway.enter():
                Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1\n")
                run("ip", "-6", "addr", "add", f"2001:db8:{local}::1/64", "dev", "lan", "nodad")
                run("ip", "-6", "addr", "add", f"2001:db8:42::{local}/64", "dev", "wan", "nodad")
                run("ip", "-6", "route", "add", f"2001:db8:{remote}::/64", "via", f"2001:db8:42::{remote}")
            node.command("ip", "-6", "addr", "add", f"2001:db8:{local}::2/64", "dev", "eth0", "nodad")
            node.command("ip", "-6", "route", "add", "default", "via", f"2001:db8:{local}::1")
            counters.append(incoming(gateway, f"2001:db8:{remote}::2",
                                     data="--sport 31000 --dport 31000 -m length --length 900:"))
        start(center, source, target)
        wait_for(lambda: (source.ready(target.target_id) or {}).get("address_family") == "ipv6",
                 "prefer public IPv6 with IPv4 control")
        wait_for(lambda: all(netcheck(node)["public_ipv6"] for node in (source, target)), "IPv6 diagnostics")
        traffic(source, target, family="ipv6")
        packets = [read()["data"] for read in counters]
        check(all(packets), f"IPv4 control with dual-stack peers did not prefer IPv6 UDP: {packets}")
        emit("p2p_dual_stack", control="ipv4", transport="udp", cross_network=True, ipv6_packets=packets)

        # Keep the addresses, policy and center unchanged so only periodic retries can recover.
        def block_direct(action, tool, peer):
            with center.gateways[0].enter():
                run(tool, action, "FORWARD", "-i", "lan", "-d", peer, "-j", "DROP")

        def path():
            route = source.ready(target.target_id) or {}
            return route.get("address_family") or route.get("path")

        v4 = "iptables", target.ip
        v6 = "ip6tables", "2001:db8:2::2"
        # Identical subnets on different LANs start a background upgrade that cannot succeed.
        for node in (source, target):
            node.command("iptables", "-t", "mangle", "-A", "OUTPUT", "-p", "udp",
                         "-d", f"192.168.36.{3 - node.index}", "--dport", "31000")
            node.command("ip", "addr", "add", f"192.168.36.{node.index}/24", "dev", "eth0")

        def trying_lan(node):
            row = node.command("iptables", "-t", "mangle", "-nvxL", "OUTPUT").splitlines()[2]
            return int(row.split()[0]) > 0

        wait_for(lambda: trying_lan(source) and trying_lan(target), "background LAN probe", 20)
        check(path() == "ipv6", "unreachable LAN displaced a working path")
        block_direct("-I", *v6)
        lost = ms()
        wait_for(lambda: path() == "ipv4", "fallback preempts the LAN retry deadline", 10)
        emit("p2p_overlap", recovery_ms=ms() - lost)
        traffic(source, target, family="ipv4")
        block_direct("-I", *v4)
        wait_for(lambda: path() == "relay", "relay after both direct paths failed")
        # Observe two outbound punch rounds, not just a handshake in flight at failover.
        punches = incoming(center.gateways[0], target.ip, udp="--dport 31000 -m length --length 36")
        wait_for(lambda: punches()["udp"] >= 2, "periodic direct attempts while relayed", 30)
        traffic(source, target, relay=relay)
        block_direct("-D", *v4)
        wait_for(lambda: path() == "ipv4", "coordinated retry without a new endpoint", 25)
        traffic(source, target, family="ipv4")
        block_direct("-D", *v6)
        wait_for(lambda: path() == "ipv6", "upgrade working IPv4 after IPv6 recovered", 25)
        traffic(source, target, family="ipv6")
        emit("p2p_retry", unchanged_endpoints=True, paths=["ipv6", "ipv4", "relay", "ipv4", "ipv6"])

        with listen(target.net, WEB) as server, source.tcp(target.address, WEB, 3) as client:
            with server.accept()[0] as stream:
                stream.settimeout(3)
                run("ip", "link", "add", "shared1", "type", "veth", "peer", "name", "shared2")
                for node in (source, target):
                    node.net.interface(f"shared{node.index}", f"192.168.37.{node.index}/24")
                lan = wait_for(lambda: (route := source.ready(target.target_id))
                               and route["direct_kind"] == "lan" and route, "late LAN discovery", 22)
                check(lan["address_family"] == "ipv4", "public IPv6 displaced LAN")
                client.sendall(b"lan")
                check(stream.recv(3, socket.MSG_WAITALL) == b"lan", "LAN upgrade broke a live TCP stream")
        emit("p2p_lan", previous="ipv6", retained_tcp=True)


if __name__ == "__main__":
    dual_nat(sys.argv[1])
    gateway_mapping(sys.argv[1])
    recovery(sys.argv[1])
    dual_stack(sys.argv[1])
