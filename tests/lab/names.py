"""Split DNS via the local TCP/UDP resolver and two controlled upstream servers."""

import argparse
from pathlib import Path
import socket
import struct
import subprocess
import threading
from contextlib import ExitStack

from mesh import ROOT, Center, check, denied, emit, exchange, listen, ms, remove, resource, rule, stop, wait_for
from sites import NAS, Site, WEB, publication

LISTENER = ("127.77.0.53", 53)
ZONE = "bj.corp.example"
DYNAMIC = "files." + ZONE
HEADER = struct.Struct("!HHHHHH")
LENGTH = struct.Struct("!H")


def query(host, name, tcp=False, kind=1, rcode=None):
    labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
    message = HEADER.pack(53, 256, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", kind, 1)
    with host.net.socket(socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect(LISTENER)
        if tcp:
            client.sendall(LENGTH.pack(len(message)) + message)
            with client.makefile("rb") as reader:
                raw = reader.read(LENGTH.unpack(reader.read(2))[0])
        if not tcp:
            client.send(message)
            raw = client.recv(4096)
    ident, flags, questions, answers, _, _ = HEADER.unpack_from(raw)
    check(ident == 53 and flags & 0x8000 and questions == 1, "bad DNS response")
    if rcode is not None:
        check(flags & 0xf == rcode, "unauthorized name distinguishable from missing name")
    if not answers:
        return None
    check(answers == 1 and not flags & 0xf and raw[-10:-4] == b"\0\0\0\0\0\4", "cached or malformed A answer")
    return socket.inet_ntoa(raw[-4:])


class Upstream:
    def __init__(self, stack, site, ip):
        self.address = NAS
        self.enabled = True
        self.malformed = False
        self.received = []
        self.socket = stack.enter_context(listen(site.net, 53, False, ip))
        self.socket.settimeout(.2)
        self.stopped = threading.Event()
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()
        stack.callback(self.worker.join)
        stack.callback(self.stopped.set)

    def run(self):
        while not self.stopped.is_set():
            try:
                data, peer = self.socket.recvfrom(4096)
            except TimeoutError:
                continue
            self.received.append(peer[0])
            if not self.enabled:
                continue
            if self.malformed:
                self.socket.sendto(b"bad", peer)
                continue
            question = data[12:data.index(0, 12) + 5]
            if question.startswith((b"\x05alias", b"\x04loop")):
                source = b"\xc0\x0c"
                alias = b"\x03nas\xc0\x12"
                target = b"\x06nas-01\xc0\x12"
                if question.startswith(b"\x04loop"):
                    alias, target = b"\x03nas\xc0\x11", source
                records = [
                    alias + struct.pack("!HHIH", 5, 1, 60, len(target)) + target,
                    source + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias,
                ]
                if question[-4:-2] == struct.pack("!H", 1):
                    header = struct.pack("!HHIH", 1, 1, 60, 4)
                    records.append(b"\x05other\0" + header + socket.inet_aton(NAS))
                    records.append(target + header + socket.inet_aton(self.address))
                response = data[:2] + struct.pack("!HHHHH", 0x8180, 1, len(records), 0, 0) + question
                self.socket.sendto(response + b"".join(records), peer)
                continue
            if question[-4:-2] == struct.pack("!H", 28):
                self.socket.sendto(data[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + question, peer)
                continue
            response = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + question
            record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 3600, 4)
            self.socket.sendto(response + record + socket.inet_aton(self.address), peer)


def system_lookup(client, name):
    # Bind only within the lookup process. The user's resolver stays unchanged.
    with client.net.enter():
        result = subprocess.run([
            "unshare", "--mount", "--propagation", "private", "sh", "-ec",
            'mount --bind "$1" /etc/resolv.conf && exec getent ahostsv4 "$2"',
            "lookup", client.home / "resolv.conf", name,
        ], text=True, stdout=subprocess.PIPE, timeout=6)
    check(result.returncode in (0, 2), "system resolver failed")
    return {line.split()[0] for line in result.stdout.splitlines()}


def names(exe, hops):
    with ExitStack() as stack:
        center = Center(stack, exe, 5 + hops)
        client = center.enroll(1)
        site = Site(stack, "bj")
        gateway = site.gateway(center, 2)
        stranger = center.enroll(3)
        other = Site(stack, "sh")
        east = other.gateway(center, 4)
        resolver = center.enroll(5)
        center.api("PUT", f"devices/{resolver.id}/posture", {"tags": ["gateway"], "compliant": True})
        site.attach(resolver.net, 5)
        with resolver.net.enter():
            Path("/proc/sys/net/ipv4/ip_forward").write_text("0\n")
        relays = [center.enroll(i + 6, relay=True) for i in range(hops)]
        first = Upstream(stack, site, "192.168.1.53")
        second = Upstream(stack, site, "192.168.1.54")
        occupied = stack.enter_context(resolver.net.socket(socket.SOCK_DGRAM))
        occupied.bind(("127.77.0.53", 53))
        for host in center.devices.values():
            host.start()
        check(not resolver.local()["dns_available"] and client.local()["dns_available"],
              "local resolver binding status is incorrect")
        actions = [publication("bj", center.net, [gateway]), publication("sh", center.net, [east]),
                   rule("bj-web", center.net, {"kind": "subnet", "id": "bj"}, [client], [("tcp", WEB)], relays, host=NAS),
                   rule("sh-web", center.net, {"kind": "subnet", "id": "sh"}, [client], [("tcp", WEB)], host=NAS)]
        for i in range(2):
            name = ["primary", "spare"][i]
            actions.append(resource(name, center.net, [gateway if i else resolver], kind="dns", names=[ZONE],
                                    dns_subnets=[] if i else ["bj"],
                                    dns_priority=i, backend=f"192.168.1.{53+i}/32"))
            actions.append(rule(name, center.net, {"kind": "dns", "id": name}, [client], [("udp", 53)], relays))
        center.confirm(center.policy(*actions))
        for name in ["bj", "sh", "primary", "spare"]:
            wait_for(lambda: client.ready(name), name)
        wait_for(lambda: stranger.ready(), "unauthorized agent")
        addr = query(client, "NAS.bj.CORP.example")
        shanghai = query(client, "nas.sh.corp.example", tcp=True)
        check(addr == "10.201.1.10" and shanghai == "10.201.2.10", "wrong split address")
        check(exchange(client, site, addr) == "192.168.1.2", "Beijing DNS destination")
        check(exchange(client, other, shanghai) == "192.168.1.4", "Shanghai DNS destination")
        check(not query(stranger, "nas." + ZONE, rcode=3), "record leaked to unrelated member")
        check(not query(stranger, "nas." + ZONE, kind=28, rcode=3), "private name disclosed")
        check(not query(client, "nas." + ZONE, kind=28, rcode=0), "unexpected AAAA")
        check(not query(client, "public.example"), "unexpected forwarding")
        check(not first.received and not second.received, "private aliases forwarded")
        public = Upstream(stack, client, "127.0.0.54")
        public.address = "203.0.113.71"
        (client.home / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:2 attempts:1\n")
        config = ROOT / "deploy/dnsmasq.conf.example"
        with client.net.enter():
            proxy = subprocess.Popen([
                "dnsmasq", "--no-daemon", "--no-resolv", "--no-hosts", "--bind-interfaces",
                "--listen-address=127.0.0.1", "--server=127.0.0.54", f"--conf-file={config}",
            ])
        stack.callback(stop, proxy)
        wait_for(lambda: system_lookup(client, "public.example") == {public.address}, "public DNS")
        public.received.clear()
        check(system_lookup(client, "nas." + ZONE) == {addr}, "system alias missing")
        check(query(client, DYNAMIC) == addr, "primary lookup")
        check(first.received == ["192.168.1.5"] and not second.received, "wrong resolver")
        check(not query(client, DYNAMIC, kind=28, rcode=0), "IPv4-only name has AAAA records")
        check(query(client, "alias." + ZONE) == addr, "CNAME chain lost the mapped address")
        check(not query(client, "alias." + ZONE, kind=28, rcode=0), "alias lost IPv4-only status")
        first.address = "192.168.1.11"
        check(not query(client, "alias." + ZONE, rcode=3), "unrelated record exposed a hidden alias")
        check(not query(client, DYNAMIC, rcode=3), "unapproved host disclosed by independent DNS")
        check(not query(client, DYNAMIC, kind=28, rcode=3), "empty response exposed a hidden host")
        first.address = NAS
        first.enabled = False
        began = ms()
        check(query(client, DYNAMIC) == addr, "backup lookup")
        switch = ms() - began
        check(second.received == ["192.168.1.2"], "unapproved failover")
        first.enabled = True
        check(not query(client, "loop." + ZONE, rcode=2), "CNAME cycle treated as a valid result")
        first.malformed = True
        check(query(client, DYNAMIC) == addr, "malformed answer prevented failover")
        first.malformed = False
        first.enabled = False
        second.enabled = False
        check(not query(client, DYNAMIC, rcode=2), "unavailable nameservers hid a known zone")
        second.enabled = True
        second.address = "192.168.1.11"
        check(not query(client, DYNAMIC, rcode=3), "unapproved host disclosed")
        second.address = "203.0.113.10"
        check(not query(client, DYNAMIC), "out-of-scope answer accepted")
        second.address = NAS
        first.enabled = True
        change = center.confirm(center.policy(publication("bj", center.net, [gateway], mapped="10.211.1.0/24")))
        wait_for(lambda: client.ready("bj") and client.local()["networks"][0]["revision"] >= change["policy_rev"],
                 "new mapping")
        current = query(client, DYNAMIC, tcp=True)
        check(current == "10.211.1.10", "stale mapping")
        check(system_lookup(client, "nas." + ZONE) == {current}, "system cache kept the old mapping")
        check(exchange(client, site, current) == "192.168.1.2", "new mapping unreachable")
        with listen(site.net, WEB):
            denied(client, addr, WEB)
        op = center.confirm(center.policy(remove("bj-web")))
        check({t["device_id"] for t in op["targets"]} >= {resolver.id, gateway.id}, "incomplete DNS withdrawal")
        withdrawal_receipts = op["applied_executors"]
        wait_for(lambda: client.local()["networks"][0]["revision"] >= op["policy_rev"], "alias withdrawal")
        check(not query(client, "nas." + ZONE), "stale alias")
        check(not query(client, DYNAMIC, rcode=3), "unauthorized upstream result")
        with listen(site.net, WEB):
            denied(client, current, WEB)
        count = len(first.received) + len(second.received)
        op = center.confirm(center.policy(remove("primary"), remove("spare")))
        wait_for(lambda: client.local()["networks"][0]["revision"] >= op["policy_rev"], "resolver withdrawal")
        check(not query(client, DYNAMIC), "stale resolver")
        check(not system_lookup(client, "nas." + ZONE), "system cache kept a revoked alias")
        check(not system_lookup(client, DYNAMIC), "system retained a revoked resolver")
        check(system_lookup(client, "nas.sh.corp.example") == {shanghai}, "system lost another site")
        check(not public.received, "private name leaked to the default resolver")
        check(len(first.received) + len(second.received) == count, "queries sent to revoked resolver")
        check(query(client, "nas.sh.corp.example") == shanghai, "unrelated namespace lost")
        emit("dns", case="T46", result="ok", hops=hops, failover_ms=switch, aliases=[addr,shanghai],
             separate_resolver=True, resolver_ip_forward=False, withdrawal_receipts=withdrawal_receipts,
             ttl=0, remapped=current, unauthorized=False, stale_address=False, unauthorized_queries=0,
             system_lookup=True, private_queries_to_public=len(public.received),
             primary_queries=len(first.received), backup_queries=len(second.received))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe")
    parser.add_argument("--hops", type=int, default=0)
    args = parser.parse_args()
    names(args.exe, args.hops)
