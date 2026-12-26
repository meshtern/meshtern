"""Split DNS via the local TCP/UDP resolver and two controlled upstream servers."""

import argparse
from pathlib import Path
import socket
import struct
import subprocess
import threading
from contextlib import ExitStack

from mesh import Center, check, denied, emit, exchange, listen, ms, remove, resource, rule, stop, wait_for
from sites import NAS, Site, WEB, publication

LISTENER = ("127.77.0.53", 53)
ZONE = "bj.corp.example"
DYNAMIC = "files." + ZONE
HEADER = struct.Struct("!HHHHHH")
LENGTH = struct.Struct("!H")


def query(host, name, tcp=False, kind=1):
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
    if not answers:
        return None
    check(answers == 1 and not flags & 0xf and raw[-10:-4] == b"\0\0\0\0\0\4", "cached or malformed A answer")
    return socket.inet_ntoa(raw[-4:])


class Upstream:
    def __init__(self, stack, site, ip):
        self.address = NAS
        self.enabled = True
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
            question = data[12:data.index(0, 12) + 5]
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
        center = Center(stack, exe, 4 + hops)
        client = center.enroll(1)
        site = Site(stack, "bj")
        gateway = site.gateway(center, 2)
        stranger = center.enroll(3)
        other = Site(stack, "sh")
        east = other.gateway(center, 4)
        relays = [center.enroll(i + 5, relay=True) for i in range(hops)]
        first = Upstream(stack, site, "192.168.1.53")
        second = Upstream(stack, site, "192.168.1.54")
        for host in center.devices.values():
            host.start()
        actions = [publication("bj", center.net, [gateway]), publication("sh", center.net, [east]),
                   rule("bj-web", center.net, "bj", [client], [("tcp", WEB)], relays, host=NAS),
                   rule("sh-web", center.net, "sh", [client], [("tcp", WEB)], host=NAS)]
        for i in range(2):
            name = ["primary", "spare"][i]
            actions.append(resource(name, center.net, [gateway], kind="dns", names=[ZONE],
                                    dns_priority=i, backend=f"192.168.1.{53+i}/32"))
            actions.append(rule(name, center.net, name, [client], [("udp", 53)], relays))
        center.confirm(center.policy(*actions))
        for name in ["bj", "sh", "primary", "spare"]:
            wait_for(lambda: client.ready(name), name)
        wait_for(lambda: stranger.ready(), "unauthorized agent")
        addr = query(client, "NAS.bj.CORP.example")
        shanghai = query(client, "nas.sh.corp.example", tcp=True)
        check(addr == "10.201.1.10" and shanghai == "10.201.2.10", "wrong split address")
        check(exchange(client, site, addr) == "192.168.1.2", "Beijing DNS destination")
        check(exchange(client, other, shanghai) == "192.168.1.4", "Shanghai DNS destination")
        check(not query(stranger, "nas." + ZONE), "record leaked to unrelated member")
        check(not query(client, "nas." + ZONE, kind=28), "unmanaged AAAA")
        check(not query(client, "public.example"), "unexpected forwarding")
        check(not first.received and not second.received, "private aliases forwarded")
        public = Upstream(stack, client, "127.0.0.54")
        public.address = "203.0.113.71"
        (client.home / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:2 attempts:1\n")
        config = Path(__file__).resolve().parents[1] / "deploy" / "dnsmasq.conf.example"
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
        check(first.received == ["192.168.1.2"] and not second.received, "wrong resolver")
        first.enabled = False
        began = ms()
        check(query(client, DYNAMIC) == addr, "backup lookup")
        switch = ms() - began
        check(second.received == ["192.168.1.2"], "unapproved failover")
        second.address = "192.168.1.11"
        check(not query(client, DYNAMIC), "unapproved host disclosed")
        second.address = "203.0.113.10"
        check(not query(client, DYNAMIC), "out-of-scope answer accepted")
        second.address = NAS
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
        wait_for(lambda: client.local()["networks"][0]["revision"] >= op["policy_rev"], "alias withdrawal")
        check(not query(client, "nas." + ZONE), "stale alias")
        check(not query(client, DYNAMIC), "unauthorized upstream result")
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
             ttl=0, remapped=current, unauthorized=False, stale_address=False, unauthorized_queries=0,
             system_lookup=True, private_queries_to_public=len(public.received),
             primary_queries=len(first.received), backup_queries=len(second.received))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe")
    parser.add_argument("--hops", type=int, default=0)
    args = parser.parse_args()
    names(args.exe, args.hops)
