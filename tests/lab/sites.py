"""Isolated campus networks, an unmodified LAN service and two authorized gateways."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import time

from mesh import ROOT, Center, Network, check, denied, emit, exchange, listen, ms, remove, resource, rule, run, stop, wait_for

LAN = "192.168.1.0/24"
NAS = "192.168.1.10"
WEB = 18443


class Site:
    def __init__(self, stack, name, prefix="192.168.1"):
        self.name = name
        self.prefix = prefix
        run("ip", "link", "add", name, "type", "bridge")
        run("ip", "link", "set", name, "up")
        self.net = Network(stack)
        self.attach(self.net, 10)
        with self.net.enter():
            for index in (11, 53, 54):
                run("ip", "addr", "add", f"{prefix}.{index}/24", "dev", "lan")

    def attach(self, net, index):
        port = self.name + str(index)
        run("ip", "link", "add", port, "type", "veth", "peer", "name", "lan")
        net.interface("lan", f"{self.prefix}.{index}/24")
        run("ip", "link", "set", port, "master", self.name)
        run("ip", "link", "set", port, "up")

    def internet(self):
        with self.net.enter():
            for index in (10, 11):
                run("ip", "addr", "add", f"192.0.2.{index}/32", "dev", "lo")

    def gateway(self, center, index, exit_node=False):
        agent = center.enroll(index)
        tag = "exit" if exit_node else "gateway"
        center.api("PUT", f"devices/{agent.id}/posture", {"tags": [tag], "compliant": True})
        self.attach(agent.net, index)
        with agent.net.enter():
            Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
            prefix = "0.0.0.0/0" if exit_node else self.prefix + ".0/24"
            if exit_node:
                run("ip", "route", "add", "default", "via", self.prefix + ".10")
            run("bash", ROOT / "deploy/gateway.sh", "up", "mt0", "lan", prefix)
        return agent


def publication(name, net, nodes, **options):
    return resource(name, net, nodes, kind="subnet", backend=LAN, alias_host=NAS,
                    names=[f"nas.{name}.corp.example"], **options)


def connected(stack, src, dst, addr):
    server = stack.enter_context(listen(dst.net, WEB, host=NAS))
    client = stack.enter_context(src.tcp(addr, WEB, 2))
    remote, peer = server.accept()
    remote.settimeout(2)
    stack.enter_context(remote)
    server.close()
    return client, remote, peer[0]


def throughput(client, remote):
    block = bytes(range(256)) * 256
    begin = time.perf_counter()
    with remote.makefile("rb") as reader:
        for _ in range(32):
            client.sendall(block)
            check(reader.read(len(block)) == block, "transfer mismatch")
            remote.sendall(b"1")
            check(client.recv(1) == b"1", "transfer response")
    return round(len(block) * 32 * 8 / (time.perf_counter() - begin) / 1e6, 2)


def sites(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 4)
        client = center.enroll(1)
        bj = Site(stack, "beijing")
        sh = Site(stack, "shanghai")
        hq = Site(stack, "hq")
        hq.attach(client.net, 100)
        a, b = bj.gateway(center, 2), bj.gateway(center, 3)
        c = sh.gateway(center, 4)
        for node in center.devices.values():
            node.start()
        primary = publication("bj", center.net, [a,b], balance="primary")
        to = lambda host: rule("bj-web", center.net, {"kind": "subnet", "id": "bj"}, [client], [("tcp", WEB)], host=host)
        center.confirm(center.policy(primary, publication("sh", center.net, [c]), to(NAS),
            rule("sh-web", center.net, {"kind": "subnet", "id": "sh"}, [client], [("tcp", WEB)], host=NAS)))
        address = "10.201.1.10"
        other = "10.201.2.10"
        for site, mapped in [("bj", address), ("sh", other)]:
            item = wait_for(lambda: client.ready(site), "mapped gateway " + site)
            check(item["address"] == mapped + "/32", "automatic subnet mapping")
        wait_for(lambda: client.ready("bj").get("healthy_executors") == 2, "both Beijing gateways ready")
        check(exchange(client, bj, address) == "192.168.1.2", "Beijing gateway")
        check(exchange(client, sh, other) == "192.168.1.4", "Shanghai gateway")
        check(exchange(client, hq, NAS) == "192.168.1.100", "HQ LAN was intercepted")
        with listen(bj.net, 18022), listen(bj.net, WEB, host="192.168.1.11"):
            denied(client, address, 18022)
            denied(client, "10.201.1.11", WEB)
        center.api("POST", "policy/preview", {"changes": [to("192.168.2.10")]}, expected=[400])
        op = center.confirm(center.policy(rule("bj-ssh", center.net, {"kind": "subnet", "id": "bj"}, [client], [("tcp", 18022)])))
        wait_for(lambda: client.local()["networks"][0]["revision"] >= op["policy_rev"], "subnet permit")
        check(exchange(client, bj, address, 18022) == "192.168.1.2", "host rule masked subnet SSH")
        check(exchange(client, bj, address, WEB) == "192.168.1.2", "subnet rule masked host service")
        center.confirm(center.policy(remove("bj-ssh")))
        duplicate = publication("sh", center.net, [c], mapped="10.201.1.0/24")
        center.api("POST", "policy/preview", {"changes": [duplicate]}, expected=[409])
        client.command("ip", "addr", "add", "10.201.1.77/24", "dev", "lan")
        wait_for(lambda: client.local("diagnose", resource="bj")["status"] == "address_conflict",
                 "physical interface overlap")
        with listen(bj.net, WEB, host=NAS):
            denied(client, address, WEB)
        with hq.net.enter():
            run("ip", "addr", "add", address + "/24", "dev", "lan")
        check(exchange(client, hq, address) == "10.201.1.77", "conflict captured local LAN traffic")
        with hq.net.enter():
            run("ip", "addr", "del", address + "/24", "dev", "lan")
        check(exchange(client, sh, other) == "192.168.1.4", "unrelated mapping was interrupted")
        client.command("ip", "addr", "del", "10.201.1.77/24", "dev", "lan")
        wait_for(lambda: client.ready("bj"), "mapping conflict cleared")
        check(exchange(client, bj, address) == "192.168.1.2", "mapping not restored")
        emit("sites", conflict_detected=True, conflict_cleared=True, case="T42", result="ok", mapped=[address,other], lan=NAS, original=NAS,
             nat_sources=["192.168.1.2", "192.168.1.4"], other_host=False, other_service=False)

        check(client.local("diagnose", resource="sh")["status"] == "resource_unavailable", "NAS outage")
        check(client.ready("sh"), "a silent NAS withdrew the site")
        c.command("ip", "link", "set", "lan", "down")
        wait_for(lambda: client.local("diagnose", resource="sh")["status"] == "subnet_unavailable",
                 "LAN interruption")
        denied(client, other, WEB)
        c.command("ip", "link", "set", "lan", "up")
        wait_for(lambda: client.ready("sh"), "LAN recovery")
        check(exchange(client, sh, other) == "192.168.1.4", "LAN recovery packet")
        stop(c.proc)
        wait_for(lambda: client.local("diagnose", resource="sh")["status"] == "path_unavailable",
                 "gateway power loss")
        emit("outages", case="T44", result="ok", gateway="path_unavailable", lan="subnet_unavailable",
             service="resource_unavailable", other_site_reachable=bool(client.ready("bj")))

        with ExitStack() as connections:
            first, server, original = connected(connections, client, bj, address)
            check(original == "192.168.1.2", "wrong primary")
            speed = throughput(first, server)
            begin = ms()
            stop(a.proc)
            def standby():
                try:
                    with listen(bj.net, WEB) as listener, client.tcp(address, WEB, .22) as sock:
                        conn, peer = listener.accept()
                        conn.close()
                        return peer[0] == "192.168.1.3"
                except TimeoutError:
                    return False
            wait_for(standby, "standby recovery")
            recovery = ms() - begin
            alive, backup, backup_ip = connected(connections, client, bj, address)
            check(backup_ip == "192.168.1.3", "standby not selected")
            a.start()
            wait_for(lambda: a.ready(), "primary control recovery")
            wait_for(lambda: exchange(client,bj,address) == original, "primary restored")
            alive.sendall(b"keep")
            check(backup.recv(4) == b"keep", "healthy session migrated")
            with listen(bj.net, WEB) as listener:
                first.sendall(b"no")
                server.settimeout(.3)
                try:
                    check(server.recv(2) == b"", "old TCP transparently migrated")
                except (OSError, TimeoutError):
                    pass
        emit("failover", case="T43", result="ok", mode="primary", recovery_ms=recovery,
             affected_tcp=1, healthy_retained=1, single_tcp_mbps=speed)

        for mode in ("client_target", "connection"):
            op = center.confirm(center.policy(publication("bj", center.net,[a,b],balance=mode)))
            wait_for(lambda: client.ready("bj") and client.local()["networks"][0]["revision"] >= op["policy_rev"],
                     "updated gateway group")
            # Both authorized forwarders must have sent health before comparing selection.
            wait_for(lambda: client.ready("bj").get("healthy_executors") == 2, "both gateways ready")
            peers=[exchange(client,bj,address) for _ in range(24)]
            check(len(set(peers)) == (1 if mode=="client_target" else 2), "gateway selection")
            emit("balance", case="T43", result="ok", mode=mode, connections=len(peers),
                 counts={k:peers.count(k) for k in sorted(set(peers))})

        membership = f"networks/{center.net}/members/{c.id}"
        center.api("DELETE", membership, expected=[409])
        pending = center.policy(remove("sh-web"), {"action": "remove_resource", "resource_id": "sh"})
        center.api("DELETE", membership)
        check(center.api("GET", "operations/" + pending["operation_id"])["applied_executors"] == 0,
              "offline gateway was counted as applied")
        c.start()
        withdrawn = center.confirm(pending)
        check(withdrawn["required_executors"] == 1 and withdrawn["targets"][0]["device_id"] == c.id,
              "missing receipt for the removed gateway")
        check(not c.local()["networks"], "gateway acknowledged before removing its network")
        emit("withdrawal", result="ok", applied=withdrawn["applied_executors"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe")
    args = parser.parse_args()
    sites(args.exe)
