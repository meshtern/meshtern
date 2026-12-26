"""P0 acceptance runner. Each client and service socket belongs to its own node's kernel stack."""

import errno
import json
import select
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from lab import Lab, check, ms, record, run

TCP = socket.SOCK_STREAM
UDP = socket.SOCK_DGRAM
KEEP = 18443
REVOKE = 18022
ECHO = 18053


def service(node, port):
    return dict(src=node.ip, proto=6 if port in (KEEP, REVOKE) else 17, port=port)


def grant(node, port, grade="normal", age=0, grace=0):
    issued = ms() - age
    ttl = {"normal": 300_000, "sensitive": 30_000, "critical": 10_000}[grade]
    return dict(service=service(node, port), grade=grade, issued=issued, until=issued + ttl, grace=grace)


def view(seq, grants=(), base=None, remove=(), operations=()):
    return dict(seq=seq, base=base, grants=grants, remove=remove, operations=operations)


class Echo:
    def __init__(self, stack, client, server, port):
        self.client = client
        self.addr = server.ip, port
        self.udp = port not in (KEEP, REVOKE)
        kind = UDP if self.udp else TCP
        self.listener = stack.enter_context(server.net.socket(kind))
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(self.addr)
        self.sender = stack.enter_context(client.net.socket(kind))
        self.receiver = self.listener
        if not self.udp:
            self.listener.listen()
            self.sender.connect(self.addr)
            conn, peer = self.listener.accept()
            check(peer[0] == client.ip, "TCP source address mismatch")
            self.receiver = stack.enter_context(conn)
            self.receiver.settimeout(1)
        if self.udp:
            self.sender.connect(self.addr)
        self.sport = self.sender.getsockname()[1]

    def echo(self, seq):
        data = seq.to_bytes(4, "big")
        self.sender.sendall(data)
        if self.udp:
            incoming, addr = self.receiver.recvfrom(64)
            check(addr == (self.client.ip, self.sport), "UDP source address mismatch")
            self.receiver.sendto(incoming, addr)
            check(self.sender.recv(64) == data, "unexpected UDP reply")
            return
        incoming = self.receiver.recv(4, socket.MSG_WAITALL)
        check(incoming == data, "unexpected TCP payload")
        self.receiver.sendall(incoming)
        check(self.sender.recv(4, socket.MSG_WAITALL) == data, "unexpected TCP reply")

    def retry(self, stack):
        if self.udp:
            probe = stack.enter_context(self.client.net.socket(UDP))
            probe.sendto(b"new", self.addr)
            return probe.getsockname()[1]
        probe = stack.enter_context(self.client.net.socket(TCP))
        probe.setblocking(False)
        check(probe.connect_ex(self.addr) == errno.EINPROGRESS, "unexpected TCP connect status")
        return probe.getsockname()[1]


def no_input(*sockets, wait=0):
    readable, _, _ = select.select(sockets, [], [], wait)
    check(not readable, f"unexpected delivery to {readable}")


def startup(lab):
    a = lab.a
    for node in lab.nodes:
        node.start()
    old_key = a.key
    a.install(view(1, [grant(lab.b, ECHO)]))
    a.stop()
    a.start()
    state = a.inspect()
    check(a.key != old_key and state["seq"] == 0 and not state["peers"], "unexpected restart state")
    lab.report("T00", restart=state, clean=True, nodes=len(lab.nodes))


def conflict(lab):
    a = lab.a
    before = [node.inspect() for node in lab.nodes]
    with a.net.enter():
        failed = subprocess.run(a.args, capture_output=True, text=True, timeout=3)
    check(failed.returncode != 0 and "bind transport" in failed.stderr, "expected UDP bind failure")
    check(not failed.stdout and [n.inspect() for n in lab.nodes] == before,
          "unready instance announced or unrelated instance affected")
    lab.report("T01", failure=failed.stderr.strip(), survivors=len(lab.nodes), live=before)


def remap(lab):
    """Reproduce the first run's gateway accepting an unsolicited inbound UDP packet."""
    a, b = lab.a, lab.b
    lab.coordinate()
    a.register(b, True)
    b.register(a, False)
    gateway = lab.gateways[1]
    with gateway.enter():
        run("iptables", "-D", "INPUT", "1")
    for left, right in ((a, b), (b, a)):
        left.send("punch", ip=right.ip)
        left.wait("punch", peer=right.ip)
    a.send("dial", ip=b.ip)
    time.sleep(1)
    with gateway.enter():
        table = Path("/proc/net/nf_conntrack").read_text().splitlines()
        rules = run("iptables-save", "-c")
    record(lab.trace, "gateway", rules=rules, sessions=table)
    outbound = [row for row in table if "src=172.25.2.2 dst=198.18.42.11" in row]
    check(len(outbound) == 1, "no peer translation")
    translated = int(outbound[0].rsplit("dport=", 1)[1].split()[0])
    states = [n.inspect() for n in (a, b)]
    check(translated != 31000 and not any(e["event"] == "connected" for n in (a, b) for e in n.events),
          "first gateway failure not reproduced")
    lab.report("T03.remap", advertised=b.endpoint, translated=translated, states=states,
               connected=False, window_ms=1000)


def connectivity(lab):
    a, b, c = lab.nodes
    if lab.gateways:
        lab.coordinate()
    lab.link(a, b)
    lab.link(b, c)
    a.install(view(1))
    b.install(view(1, [grant(a, port) for port in (KEEP, REVOKE, ECHO)]))
    c.install(view(1, [grant(b, ECHO)]))
    states = [n.inspect() for n in lab.nodes]
    check(states[0]["peers"] == [b.ip] and states[0]["endpoints"] == [b.endpoint], "A saw third party")
    check(sorted(states[1]["peers"]) == [a.ip, c.ip] and states[2]["peers"] == [b.ip], "wrong peers")
    routes = a.net.state()["routes"]
    check(c.ip not in routes and b.ip in routes, "A route set leaked C")
    diagnostics = a.log.read_text()
    check(c.ip not in diagnostics and c.endpoint not in diagnostics and
          str(c.key).replace(" ", "") not in diagnostics, "A diagnostics leaked C")
    with c.net.socket(UDP) as target:
        target.bind((c.ip, ECHO))
        with a.net.enter():
            route = subprocess.run(["ip", "route", "get", c.ip],
                                   text=True, capture_output=True)
        check("dev mt0" not in route.stdout, "unexpected route on mt0")
        with a.net.socket(UDP) as sender:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"mt0")
            try:
                sender.sendto(b"forbidden", (c.ip, ECHO))
            except OSError as exc:
                check(exc.errno == errno.ENETUNREACH, f"unexpected send error {exc}")
            no_input(target, wait=0.1)
    record(lab.trace, "unreachable", lookup=route.stdout or route.stderr,
           routes=[n.net.state()["routes"] for n in lab.nodes])
    with ExitStack() as stack:
        one = Echo(stack, a, b, KEEP)
        two = Echo(stack, b, c, ECHO)
        one.echo(1)
        two.echo(1)
        conflict(lab)
        one.echo(2)
        two.echo(2)
    lab.report("T02", views=states, routes_a=routes, delivery=["A->B/TCP", "B->C/UDP"])
    if not lab.gateways:
        lab.report("T03.fixed", discovery=False, endpoints=[n.endpoint for n in lab.nodes])
        return
    translations = []
    for gateway in lab.gateways:
        with gateway.enter():
            rules = run("iptables-save", "-c")
            connections = Path("/proc/net/nf_conntrack").read_text().splitlines()
            active = [s for s in connections if "sport=31000 dport=31000" in s and "[UNREPLIED]" not in s]
            check(active and "MASQUERADE" in rules and "DNAT" not in rules, "missing NAT proof")
            translations.extend(active)
            record(lab.trace, "gateway", rules=rules, sessions=connections)
    lab.report("T03.nat", endpoints=[n.endpoint for n in lab.nodes], translations=translations)


def negative(lab):
    a, b, c = lab.nodes
    with b.net.socket(TCP) as target, c.net.socket(TCP) as foreign:
        target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        target.bind((b.ip, REVOKE))
        target.listen()
        foreign.setblocking(False)
        check(foreign.connect_ex((b.ip, REVOKE)) == errno.EINPROGRESS, "C did not attempt connect")
        refusal = b.wait("denied", src=c.ip, port=REVOKE, syn=True)
        no_input(target, wait=0.2)
    with ExitStack() as stack:
        tcp = Echo(stack, a, b, KEEP)
        udp = Echo(stack, a, b, ECHO)
        tcp.echo(1)
        udp.echo(1)
        b.register(a, True, binding=2)
        retired = b.wait("retired", ip=a.ip, binding=1)
        b.install(view(2, [grant(a, KEEP), grant(a, ECHO)]))
        with a.net.enter():
            before = json.loads(run("ip", "-s", "-j", "link", "show", "wan"))[0]["stats64"]["tx"]
            tcp.sender.sendall(b"old")
            udp.sender.sendall(b"old")
            no_input(tcp.receiver, udp.receiver, wait=0.2)
            after = json.loads(run("ip", "-s", "-j", "link", "show", "wan"))[0]["stats64"]["tx"]
        sent = after["packets"] - before["packets"]
        check(sent >= 2, "no old-link traffic on the wire")
        record(lab.trace, "retired_traffic", retired=retired, tcp=tcp.sport, udp=udp.sport,
               before=before, after=after, delivered=[])
    a.send("dial", ip=b.ip)
    rejected = b.wait("link_error", ip=a.ip)
    check("identity" in rejected["details"]["error"], "old session not rejected by authentication")
    check(not any(e["event"] == "connected" and e["details"]["peer"] == a.ip for e in b.events),
          "stale binding connected")
    with b.net.socket(UDP) as target, a.net.socket(UDP) as sender:
        target.bind((b.ip, ECHO))
        sender.sendto(b"old", (b.ip, ECHO))
        no_input(target, wait=0.2)
    previous = a.key
    a.stop()
    a.start(binding=3)
    check(a.key != previous, "rotation reused old key")
    b.register(a, True, binding=3)
    b.install(view(3, [grant(a, ECHO)]))
    a.register(b, True)
    a.install(view(1))
    a.send("dial", ip=b.ip)
    a.wait("connected", peer=b.ip, binding=1)
    rotated = b.wait("connected", peer=a.ip, binding=3)
    with ExitStack() as stack:
        Echo(stack, a, b, ECHO).echo(2)
    a.register(b, True, binding=2)
    a.install(view(2, [grant(b, ECHO)]))
    b.send("dial", ip=a.ip)
    mismatch = a.wait("link_error", ip=b.ip)
    check("identity" in mismatch["details"]["error"], "reverse binding not rejected by authentication")
    with a.net.socket(UDP) as target, b.net.socket(UDP) as sender:
        target.bind((a.ip, ECHO))
        sender.sendto(b"reverse", (a.ip, ECHO))
        no_input(target, wait=0.2)
    a.send("withdraw", ip=b.ip)
    a.wait("withdrawn", ip=b.ip)
    a.send("punch", ip=b.ip)
    a.wait("unavailable")
    final = a.inspect()
    check(not final["peers"] and not final["endpoints"] and b.ip not in a.net.state()["routes"],
          "last route not removed")
    lab.report("T04", reverse=refusal, old_binding=rejected, retired=retired, sent_packets=sent,
               rotated=rotated, udp_echo=ECHO, reverse_binding=mismatch, after_withdraw=final)


def tick(lab, start, index):
    remaining = start + index * 100 - ms()
    if remaining > 0:
        time.sleep(remaining / 1000)
    lab.pulse()


def revocation(lab):
    a, b = lab.a, lab.b
    a.install(view(2, [grant(b, 18057)]))
    traffic = lab.output / "traffic.jsonl"
    with ExitStack() as stack:
        reverse = Echo(stack, b, a, 18057)
        kept = Echo(stack, a, b, KEEP)
        tcp = Echo(stack, a, b, REVOKE)
        udp = Echo(stack, a, b, ECHO)
        start = ms()
        for i in range(101):
            tick(lab, start, i)
            for channel in (kept, tcp, udp, reverse):
                channel.echo(i)
            record(traffic, "delivered", seq=i, ports=[KEEP, REVOKE, ECHO], reverse=18057)
        change = view(2, base=1, remove=[service(a, REVOKE), service(a, ECHO)], operations=["cut"])
        t0 = record(traffic, "accepted", op="cut", targets=[b.ip])
        installed = b.install(change)
        ack = b.wait("applied", seq=2, id="cut")
        check(b.receive(ack), "unmatched cut receipt")
        t_ack = ms()
        barrier = b.wait("barrier", seq=2)["details"]
        check(barrier["removed"] >= 2, "old flows not removed")
        check(a.inspect()["seq"] == 2, "source changed view")
        first = {}
        for i in range(101, 204):
            tick(lab, start, i)
            kept.echo(i)
            reverse.echo(i)
            for channel in (tcp, udp):
                channel.sender.sendall(i.to_bytes(4, "big"))
            if i == 101:
                for channel in (tcp, udp):
                    port = channel.addr[1]
                    denied = b.wait("denied", seq=2, sport=channel.sport, port=port, src=a.ip, bytes=4)
                    first[port] = denied["ms"]
                    record(traffic, "first_drop", **denied["details"])
            if i % 10 == 1:
                with ExitStack() as retries:
                    for channel in (tcp, udp):
                        port = channel.addr[1]
                        new_sport = channel.retry(retries)
                        check(new_sport != channel.sport, "retry reused port")
                        b.wait("denied", seq=2, src=a.ip, port=port, sport=new_sport)
            udp.receiver.sendto(b"late", (a.ip, udp.sport))
            tcp.receiver.sendall(b"late")
            if i == 101:
                for channel in (tcp, udp):
                    b.wait("reply_denied", seq=2, sport=channel.addr[1], port=channel.sport, bytes=4)
            no_input(tcp.listener, tcp.receiver, udp.receiver, udp.sender, tcp.sender)
            record(traffic, "post_cut", seq=i, echoed=[KEEP], reverse=18057,
                   sent=[REVOKE, ECHO], delayed_replies_received=[])
        no_input(tcp.listener, tcp.receiver, udp.receiver, udp.sender, tcp.sender, wait=0.1)
        upper = {p: t - t0 + 2 for p, t in first.items()}
        observed = ms() - max(first.values())
        check(observed >= 10_000, "insufficient observation")
        check(0 <= min(upper.values()) and max(upper.values()) <= 5000, "5s budget missed")
        check(kept.sender.getsockname()[1] == kept.sport, "retained flow replaced")
        for node in lab.nodes:
            node.check_health()
        lab.report("T05", t0=t0, applied=installed["ms"], receipt=ack["ms"], ack_at=t_ack,
                   removed_flows=barrier["removed"],
                   upper_ms=upper, uncertainty_ms=2, observation_ms=observed,
                   baseline=101, kept=204, retries_per_service=11, unconfirmed=len(b.pending),
                   reverse_kept=204, reverse_sport=reverse.sport,
                   kept_sport=kept.sport, cut_sport=tcp.sport, udp_sport=udp.sport)


def lost_control(lab):
    a, b = lab.a, lab.b
    # Exercise the documented L01 and L02 remaining lifetimes in the same outage.
    with ExitStack() as stack:
        streams = [Echo(stack, a, b, port) for port in (18054, 18055, 18056)]
        grants = [grant(a, 18054, age=280_000), grant(a, 18055, "sensitive", age=22_000),
                  grant(a, 18056, "critical")]
        before = view(3, grants)
        b.install(before)
        for stream in streams:
            stream.echo(1)
        offline = b.disconnect()["ms"]
        limits = [grants[0]["until"], grants[1]["until"], offline]
        last_ok, first_drop = {}, {}
        for i in range(205):
            tick(lab, offline, i)
            for stream, end in zip(streams, limits):
                port = stream.addr[1]
                if ms() < end - 60:
                    stream.echo(i + 2)
                    last_ok[port] = ms()
                    continue
                if ms() < end:
                    continue
                stream.sender.sendall(b"lost")
                if port not in first_drop:
                    first_drop[port] = b.wait("denied", port=port, seq=3)["ms"]
                no_input(stream.receiver)
        expiries = [b.wait("expired", port=s.addr[1], seq=3) for s in streams]
        record(lab.trace, "cutoff_samples", offline=offline, deadlines=limits,
               last_ok=last_ok, first_denial=first_drop)
        for item, end in zip(expiries, limits):
            check(abs(item["details"]["deadline"] - end) <= 2, "expiry budget reset")
        check(len(first_drop) == 3, "missing expiry evidence")
        for stream, end in zip(streams, limits):
            port = stream.addr[1]
            check(0 <= first_drop[port] - end <= 200, "missing denial near cutoff")
            if end > offline:
                check(port in last_ok and 0 <= end - last_ok[port] <= 200,
                      f"missing success near cutoff on {port}")
        b.reconnect()
        b.install(before)
        streams[0].sender.sendall(b"replay")
        b.wait("denied", port=18054, bytes=6)
        no_input(*(s.receiver for s in streams), wait=0.1)
        b.install(view(4, [grant(a, 18056, "critical")]))
        streams[2].echo(500)
        sent = b.probe()
        b.wait("confirmed", sent=sent)
        for second in (1, 2):
            time.sleep(max(0, (sent + second * 1000 - ms()) / 1000))
            b.probe(confirm=False)
            b.send("pulse", sent=sent)
            a.probe()
            lab.c.probe()
            streams[2].echo(500+second)
        missed = b.wait("missed", sent=sent)
        check(3000 <= missed["ms"] - sent <= 3100, "heartbeat boundary")
        check(b.wait("expired", seq=4)["details"]["deadline"] == sent + 3000, "silent deadline moved")
        streams[2].sender.sendall(b"silent")
        b.wait("denied", seq=4, bytes=6)
        no_input(streams[2].receiver, wait=0.1)
        b.install(view(5, [grant(a, 18056, "critical", age=9000, grace=2000)]))
        streams[2].echo(501)
        cut = b.disconnect()["ms"]
        lab.pulse()
        streams[2].echo(502)
        expiry = b.wait("expired", port=18056, seq=5)["details"]["deadline"]
        check(0 < expiry - cut <= 1000, "grace exceeded hard limit")
        streams[2].sender.sendall(b"hard")
        b.wait("denied", seq=5, port=18056)
        no_input(streams[2].receiver, wait=0.1)
        b.reconnect()
        b.send("view", view=view(6, [grant(a, 18056, "critical", grace=2001)]))
        b.wait("invalid", seq=6)
        b.install(view(6, [grant(a, 18056, "critical", age=4000, grace=2000)]))
        cut_early = b.disconnect()["ms"]
        lab.pulse()
        streams[2].echo(503)
        early = b.wait("expired", port=18056, seq=6)["details"]["deadline"]
        check(early - cut_early in range(1998, 2001), "grace applied incorrectly")
        streams[2].sender.sendall(b"late")
        b.wait("denied", seq=6, port=18056)
        no_input(streams[2].receiver, wait=0.1)
        b.reconnect()
        critical = grant(a, 18056, "critical")
        b.install(view(7, [critical]))
        for i in range(100):
            tick(lab, critical["issued"], i)
            streams[2].echo(600+i)
        hard = b.wait("expired", port=18056, seq=7)["details"]["deadline"]
        check(hard == critical["until"], "heartbeats extended the lease")
        streams[2].sender.sendall(b"expired")
        b.wait("denied", seq=7, port=18056)
        no_input(streams[2].receiver, wait=0.1)
        lab.report("T06", offline=offline, deadlines=limits, last_ok=last_ok,
                   first_denial=first_drop, expired=expiries, silent_ms=missed["ms"]-sent,
                   grace_ms=early-cut_early, online_hard_ms=hard-critical["issued"],
                   remaining_hard_ms=expiry-cut, replay_denied=True)


def recovery(lab):
    a, b = lab.a, lab.b
    with ExitStack() as stack:
        keep = Echo(stack, a, b, ECHO)
        other = Echo(stack, a, b, 18054)
        third = Echo(stack, a, b, 18055)
        expired = Echo(stack, a, b, 18056)
        b.disconnect()
        for attempt in ("offline", "reconnect"):
            if attempt == "reconnect":
                b.reconnect()
            expired.sender.sendall(attempt.encode())
            b.wait("denied", seq=7, port=18056, sport=expired.sport)
            no_input(expired.receiver)
        initial = view(8, [grant(a, s.addr[1]) for s in (keep, other, third)])
        b.install(initial)
        for channel in (keep, other, third):
            channel.echo(1)
        b.send("view", view=view(10, base=9, remove=[service(a, 18055)]))
        b.wait("gap", current=8, received=10)
        keep.sender.sendall(b"gap")
        b.wait("denied", seq=8, port=ECHO)
        no_input(keep.receiver)
        b.send("view", view=view(9, base=8, remove=[service(a, 18054)]))
        b.wait("stale", seq=9)
        b.send("view", view=view(9, initial["grants"]))
        b.wait("stale", seq=9)
        keep.sender.sendall(b"gap")
        b.wait("denied", seq=8, port=ECHO)
        no_input(keep.receiver)
        snapshot = view(11, [grant(a, ECHO)], operations=["op9", "op10"])
        b.install(snapshot)
        first = b.wait("applied", id="op9", seq=11)
        lost = b.wait("applied", id="op10", seq=11)
        record(lab.trace, "lost_receipt", frame=lost)
        check(b.receive(first) and not b.receive(first), "duplicate receipt counted")
        check(set(b.pending) == {"op10"}, "missing item counted")
        keep.echo(2)
        b.disconnect()
        keep.echo(3)
        b.reconnect()
        b.install(snapshot)
        keep.echo(4)
        check(not b.receive(lost), "prior control session accepted")
        check(not b.receive(b.wait("applied", id="op9", seq=11)), "completed operation reopened")
        delayed = b.wait("applied", id="op10", seq=11, session=b.session)
        b.wait("barrier", seq=11)
        check(not any(e["event"] == "barrier" and e["details"]["seq"] == 11 for e in b.events),
              "duplicate snapshot reinstalled")
        check(not b.receive(b.install(view(12, snapshot["grants"]))), "cursor settled receipt")
        sent = b.probe()
        check(not b.receive(b.wait("confirmed", sent=sent)), "heartbeat settled receipt")
        missing = sorted(b.pending)
        check(missing == ["op10"], "pending operation lost on resync")
        b.install(view(13, snapshot["grants"], operations=missing))
        check(not b.receive(delayed), "old view accepted after redelivery")
        check(b.receive(b.wait("applied", id="op10", seq=13)), "missing matching receipt")
        check(not b.pending, "unsettled operations")
        b.send("view", view=initial)
        b.wait("stale", seq=8)
        for channel in (other, third, expired):
            channel.sender.sendall(b"old")
            b.wait("denied", port=channel.addr[1], seq=13)
        no_input(other.receiver, third.receiver, expired.receiver, wait=0.1)
        keep.echo(5)
        lab.report("T07", missing_before=missing, missing_after=sorted(b.pending),
                   gap=[8, 10], late=9, superseded=8, final=b.inspect()["seq"])


def main():
    binary, mode, output = sys.argv[1:]
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        lab = Lab(binary, Path(output), tmp, stack, mode != "fixed")
        startup(lab)
        if mode == "remap":
            remap(lab)
        if mode in ("fixed", "nat"):
            connectivity(lab)
        if mode == "fixed":
            negative(lab)
        if mode == "nat":
            revocation(lab)
            lost_control(lab)
            recovery(lab)
        for node in lab.nodes:
            node.stop()
            node.check_health()


if __name__ == "__main__":
    main()
