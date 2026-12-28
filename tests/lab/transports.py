"""Check transport selection, WSS identity and live peer isolation in Linux namespaces."""

import json
import socket
import ssl
import subprocess
import sys
import time
from contextlib import ExitStack
from itertools import pairwise

from mesh import (
    Center,
    check,
    denied,
    emit,
    exchange,
    listen,
    ms,
    resource,
    rule,
    run,
    stop,
    wait_for,
)

WEB = 18443
DNS = 18053


def set_protocols(agent, protocols, relay=False):
    center = agent.center
    change = center.api("PUT", f"devices/{agent.id}/posture",
                        {"compliant": True, "tags": ["relay"] if relay else [], "transports": protocols})
    center.confirm(change)


def announce(agent, address):
    with agent.net.enter():
        subprocess.run([*agent.cmd, "announce", address], check=True, stdout=subprocess.DEVNULL)


def check_path(source, target, protocol, path="direct", name="files"):
    def match():
        item = source.ready(name)
        return item and item["transport"] == protocol and item["path"] == path

    wait_for(match, f"{protocol} over {path}")
    scope = source.ready(name)["direct_kind"]
    check(scope in ("lan", "public") if path == "direct" else scope is None, "incorrect direct scope")
    check(exchange(source, target, target.address) == source.address, "source identity changed")
    with listen(target.net, DNS, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
        server.settimeout(2)
        client.settimeout(2)
        client.sendto(b"query", (target.address, DNS))
        query, peer = server.recvfrom(64)
        check(query == b"query" and peer[0] == source.address, "UDP query mismatch")
        server.sendto(b"answer", peer)
        check(client.recv(64) == b"answer", "UDP response mismatch")


def unavailable(source, target, reason):
    wait_for(lambda: source.local("diagnose", resource="files")["status"] == reason, reason)
    with listen(target.net, WEB):
        denied(source, target.address, WEB)
    check(not source.ready("files"), "access still available")


def reorder(source, target):
    source.command("tc", "qdisc", "add", "dev", "wan", "root", "netem",
                   "delay", "50ms", "reorder", "35%")
    try:
        with listen(target.net, DNS, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
            server.settimeout(2)
            for seq in range(96):
                client.sendto(seq.to_bytes(2, "big"), (target.address, DNS))
                time.sleep(0.001)
            received = [int.from_bytes(server.recv(64), "big") for _ in range(96)]
            check(sorted(received) == list(range(96)), "missing or duplicated reordered datagram")
            inversions = sum(b < a for a, b in pairwise(received))
            check(inversions > 0, "network did not reorder datagrams")
            emit("reordering", path=source.ready("files")["path"], received=len(received),
                 adjacent_inversions=inversions)
    finally:
        source.command("tc", "qdisc", "del", "dev", "wan", "root")


def transports(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 4)

        def peer_counts():
            fleet = center.api("GET", "inventory")["telemetry"]["fleet"]
            return fleet["p2p_peers"], fleet["relay_peers"]

        source, target = center.enroll(1), center.enroll(2)
        relay, other = center.enroll(3), center.enroll(4)
        for agent in center.devices.values():
            agent.start()
        services = [("tcp", WEB), ("udp", DNS)]
        center.confirm(center.policy(resource("files", center.net, [target]),
                                     rule("access", center.net, "files", [source], services)))
        check_path(source, target, "udp")
        wait_for(lambda: peer_counts() == (1, 0), "direct peer telemetry")
        reorder(source, target)
        # Drop on arrival so that senders cannot use a local socket error to detect the outage.
        rule_args = ("INPUT", "-p", "udp", "--dport", "31000", "-j", "DROP")
        for fallback in ["tcp", "wss"]:
            if fallback == "wss":
                set_protocols(target, ["udp", "wss"])
                set_protocols(source, ["udp", "wss"])
            check_path(source, target, "udp")
            start = ms()
            for agent in [source, target]:
                agent.command("iptables", "-I", *rule_args)
            check_path(source, target, fallback)
            emit("fallback", blocked="udp", selected=fallback, traffic_restored_ms=ms()-start)
            with listen(target.net, WEB) as listener, source.tcp(target.address, WEB) as client:
                with listener.accept()[0] as peer:
                    peer.settimeout(3)
                    client.sendall(b"a")
                    check(peer.recv(1) == b"a", "missing stream before upgrade")
                    for agent in [source, target]:
                        agent.command("iptables", "-D", *rule_args)
                    wait_for(lambda: (source.ready("files") or {}).get("transport") == "udp",
                             "automatic UDP upgrade", 25)
                    client.sendall(b"b")
                    check(peer.recv(1) == b"b", "upgrade lost the existing TCP session")
            check_path(source, target, "udp")
            emit("upgrade", previous=fallback, selected="udp")
        set_protocols(target, ["tcp"])
        unavailable(source, target, "no_common_transport")
        set_protocols(source, [])
        unavailable(source, target, "no_common_transport")
        check(not source.local("diagnose")["links"], "unexpected link")
        center.api("PUT", f"devices/{source.id}/posture",
                   {"compliant": True, "tags": [], "transports": ["quic"]}, expected=(422,))
        emit("transport_policy", disjoint="denied", empty="denied", unknown="rejected")

        initiator, responder = sorted((source, target), key=lambda node: node.id)
        deny_inbound = ("INPUT", "-p", "tcp", "--dport", "31000", "-j", "DROP")
        responder.command("iptables", "-I", *deny_inbound)
        for protocol in ("tcp", "wss"):
            set_protocols(target, [protocol])
            set_protocols(source, [protocol])
            check_path(source, target, protocol)
            emit("one_way_listener", transport=protocol, reverse_connected=True)
            set_protocols(source, [])
        responder.command("iptables", "-D", *deny_inbound)

        # Force the connection through a valid leaf of the correct CA issued to a different server.
        initiator.command("iptables", "-I", *deny_inbound)
        wrong_name = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        wrong_name.load_cert_chain(center.home / "server.pem", center.home / "server.key")
        with listen(responder.net, 31001) as wrong:
            wrong.settimeout(10)
            announce(responder, responder.ip + ":31001")
            set_protocols(target, ["wss"])
            set_protocols(source, ["wss"])
            conn, _ = wrong.accept()
            with conn:
                conn.settimeout(4)
                try:
                    with wrong_name.wrap_socket(conn, server_side=True):
                        raise AssertionError("wrong WSS certificate accepted")
                except ssl.SSLError as error:
                    check("CERTIFICATE" in error.reason, f"wrong TLS error: {error.reason}")
            unavailable(source, target, "path_unavailable")
        announce(responder, responder.endpoint)
        check_path(source, target, "wss")
        initiator.command("iptables", "-D", *deny_inbound)
        emit("wss_identity", wrong_name="rejected", correct_name="accepted")

        set_protocols(source, ["tcp"])
        set_protocols(relay, ["tcp", "wss"], relay=True)
        center.confirm(center.policy(rule("access", center.net, "files", [source], services, [relay])))
        check_path(source, target, "tcp", "relay")
        wait_for(lambda: peer_counts() == (0, 1), "relay peer telemetry")
        check(relay.local("diagnose")["transports"] == {"tcp": 1, "wss": 1}, "wrong relay transports")
        emit("mixed_relay", first="tcp", second="wss", tcp_business=True, udp_business=True)
        set_protocols(source, ["udp"])
        set_protocols(target, ["udp"])
        set_protocols(relay, ["udp"], relay=True)
        check_path(source, target, "udp", "relay")
        reorder(source, target)
        direct = ("OUTPUT", "-p", "udp", "-d", target.ip, "--dport", "31000", "-j", "DROP")
        source.command("iptables", "-I", *direct)
        optional = rule("access", center.net, "files", [source], services, [relay])
        optional["rule"]["via"]["required"] = False
        center.confirm(center.policy(optional))
        check_path(source, target, "udp", "relay")
        source.command("iptables", "-D", *direct)
        wait_for(lambda: (source.ready("files") or {}).get("path") == "direct",
                 "automatic relay to UDP upgrade", 25)
        check_path(source, target, "udp")
        wait_for(lambda: peer_counts() == (1, 0), "upgraded peer telemetry")
        emit("upgrade", previous="relay", selected="udp")
        center.confirm(center.policy(
            rule("access", center.net, "files", [source], services),
            resource("secondary", center.net, [relay]),
            rule("secondary", center.net, "secondary", [source], services),
            resource("healthy", center.net, [other]),
            rule("healthy", center.net, "healthy", [source], services)))
        check_path(source, target, "udp")
        check_path(source, relay, "udp", name="secondary")
        check_path(source, other, "udp", name="healthy")
        announce(relay, target.endpoint)
        unavailable(source, target, "endpoint_conflict")
        check(not source.ready("secondary"), "second claimant remained connected")
        check_path(source, other, "udp", name="healthy")
        announce(relay, relay.endpoint)
        check_path(source, target, "udp")
        check_path(source, relay, "udp", name="secondary")
        emit("endpoint_conflict", isolated=2, unaffected=1, restored=2)


def nat_streams(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 4, nat=True)
        # The two separate LANs use the same private address and port.
        with center.gateways[1].enter():
            run("ip", "addr", "add", "172.25.1.1/24", "dev", "lan")
        with center.nodes[2].enter():
            run("ip", "addr", "add", "172.25.1.2/24", "dev", "eth0")
            run("ip", "route", "replace", "default", "via", "172.25.1.1",
                "src", "172.25.1.2", "dev", "eth0")
        source, target = center.enroll(1, nat=True), center.enroll(2, nat=True)
        relay = center.enroll(4, relay=True)
        for host in (source, target):
            host.command("iptables", "-I", "OUTPUT", "-o", "eth0", "-p", "udp", "-j", "DROP")
            host.start()
        relay.start(listen="[::]:31000")
        wait_for(lambda: all(host.ready() for host in center.devices.values()), "local announcements")
        set_protocols(source, ["udp", "tcp"])
        set_protocols(target, ["udp", "wss"])
        set_protocols(relay, ["udp", "tcp", "wss"], relay=True)
        center.confirm(center.policy(resource("files", center.net, [target]),
                                     rule("access", center.net, "files", [source],
                                          [("tcp", WEB), ("udp", DNS)], [relay])))
        check_path(source, target, "tcp", "relay")
        check(relay.local("diagnose")["transports"] == {"tcp": 1, "wss": 1}, "NAT stream fallback")
        set_protocols(source, ["tcp"])
        set_protocols(target, ["wss"])
        check_path(source, target, "tcp", "relay")
        emit("nat_streams", udp_blocked_at_start=True, shared_lan_address=True,
             dual_stack_relay=True, path="relay", first="tcp", second="wss")


def automatic_control(exe, ipv6, delayed):
    with ExitStack() as stack:
        domain = "v6.meshtern.test" if ipv6 else "v4.meshtern.test"
        center = Center(stack, exe, domain=domain)
        if ipv6:
            run("ip", "-6", "addr", "add", "2001:db8:42::1/64", "dev", "lab", "nodad")
            stop(center.server)
            center.start("[2001:db8:42::1]:28444")
        source, target = center.enroll(1, nat=True), center.enroll(2, nat=True)
        hosts = center.root / "hosts"
        address = "2001:db8:42::1" if ipv6 else center.addr
        record = f"{address} {domain}\n"
        hosts.write_text("" if delayed else record)
        for agent in (source, target):
            if ipv6:
                agent.command("ip", "-6", "addr", "add", f"2001:db8:42::{agent.index+10}/64",
                              "dev", "wan", "nodad")
            profile = agent.home / "device.json"
            data = json.loads(profile.read_text())
            data["remote"]["grpc"] = f"https://{domain}:28444"
            profile.write_text(json.dumps(data))
            agent.start(hosts)
        if delayed:
            wait_for(lambda: all(a.local()["error"] == "control_unavailable" for a in (source, target)),
                     "agents started before control DNS was available")
            hosts.write_text(record)
        wait_for(lambda: source.ready() and target.ready(), f"automatic control via {address}")
        center.confirm(center.policy(resource("files", center.net, [target]),
                                     rule("access", center.net, "files", [source],
                                          [("tcp", WEB), ("udp", DNS)])))
        set_protocols(target, ["udp", "tcp", "wss"])
        for protocol in ("udp", "tcp", "wss"):
            set_protocols(source, [protocol])
            check_path(source, target, protocol)
            emit("ipv6_control" if ipv6 else "ipv4_control", automatic=True,
                 delayed_dns=delayed, transport=protocol)


if __name__ == "__main__":
    if "--nat" in sys.argv:
        nat_streams(sys.argv[1])
    elif "--ipv6" in sys.argv or "--delayed-dns" in sys.argv:
        automatic_control(sys.argv[1], ipv6="--ipv6" in sys.argv, delayed="--delayed-dns" in sys.argv)
    else:
        transports(sys.argv[1])
