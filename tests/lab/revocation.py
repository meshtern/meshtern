"""Record real service deliveries and per-executor withdrawal receipts on one boot clock."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import secrets
import select
import selectors
import socket
import struct
import time

from mesh import Center, check, denied, emit, exchange, listen, ms, remove, rule, wait_for

KEEP = 18443
TCP = 18022
UDP = 18053
WIRE = struct.Struct("!I")


class Streams:
    def __init__(self, stack, monitor, sender, target, address, service_net, listen_ip):
        self.stack = stack
        self.monitor = monitor
        self.sender = sender
        self.target = target
        self.addr = address
        self.clients = {}
        self.delivered = defaultdict(list)
        self.replied = defaultdict(list)
        self.buffers = defaultdict(bytes)
        self.udp_peer = None
        self.fresh = None
        self.late = False
        self.late_at = None
        self.late_returned = None
        self.new_attempts = 0
        self.sent = []
        for port in (KEEP, TCP):
            server = stack.enter_context(listen(service_net, port, host=listen_ip))
            client = stack.enter_context(sender.tcp(address, port, 3))
            self.clients[port] = client
            accepted, _ = server.accept()
            stack.enter_context(accepted)
            if port == TCP:
                self.tcp_peer = accepted
            accepted.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.watch(accepted, port, True)
            self.watch(client, port, False)
            self.watch(server, port, None)
        self.udp = stack.enter_context(listen(service_net, UDP, False, listen_ip))
        self.clients[UDP] = stack.enter_context(sender.net.socket(socket.SOCK_DGRAM))
        self.clients[UDP].connect((address, UDP))
        self.watch(self.udp, UDP, True)
        self.watch(self.clients[UDP], UDP, False)
        self.before = target.local("diagnose")

    def watch(self, sock, port, inbound):
        sock.setblocking(False)
        self.monitor.register(sock, selectors.EVENT_READ, (self, port, inbound))

    def process(self, sock, port, inbound):
        if inbound is None:
            rogue, _ = sock.accept()
            rogue.close()
            raise AssertionError(f"new TCP connection on {port}")
        if port == UDP and inbound:
            block, self.udp_peer = sock.recvfrom(4096)
            check(len(block) == WIRE.size, "fresh UDP reached the target")
            sock.sendto(block, self.udp_peer)
        else:
            block = sock.recv(4096)
            check(bool(block), f"stream closed on {port}")
            if inbound:
                sock.sendall(block)
        raw = self.buffers[sock] + block
        while len(raw) >= WIRE.size:
            number = WIRE.unpack_from(raw)[0]
            if number == 0xffffffff:
                self.late_returned = ms()
                raw = raw[WIRE.size:]
                continue
            check(number < 0xffff, "invalid delivery sequence")
            stream = self.delivered if inbound else self.replied
            stream[port].append((number, ms()))
            raw = raw[WIRE.size:]
        self.buffers[sock] = raw

    def send(self, seq, age, confirmed, reciprocal):
        self.sent.append(ms())
        for sock in self.clients.values():
            sock.sendall(WIRE.pack(seq))
        if age < 2000 or not confirmed:
            return
        if age >= 2000 + 2000 * self.new_attempts:
            tcp = self.stack.enter_context(self.sender.net.socket(socket.SOCK_STREAM))
            tcp.setblocking(False)
            check(tcp.connect_ex((self.addr, TCP)) == errno.EINPROGRESS, "new TCP missing")
            self.fresh = self.stack.enter_context(self.sender.net.socket(socket.SOCK_DGRAM))
            self.fresh.sendto(b"fresh UDP", (self.addr, UDP))
            self.new_attempts += 1
        if not self.late:
            check(self.udp_peer, "no UDP baseline")
            self.late_at = ms()
            self.udp.sendto(WIRE.pack(0xffffffff), self.udp_peer)
            if reciprocal:
                self.tcp_peer.sendall(WIRE.pack(0xffffffff))
                with listen(self.sender.net, KEEP, False) as server:
                    server.settimeout(1)
                    self.udp.sendto(b"independent", (self.sender.address, KEEP))
                    check(server.recv(64) == b"independent", "revocation blocked a different UDP flow")
            self.late = True

    def result(self, t0, end, deliveries):
        latest = {}
        for port in (TCP, UDP):
            delivered = self.delivered[port]
            check(delivered and len(delivered) > 85, f"target {self.target.index} received {len(delivered)} messages on {port} during baseline")
            number, last = delivered[-1]
            check(last >= t0 - 500, "premature traffic loss")
            first = max(number + 1, next(i for i, t in enumerate(self.sent) if t >= t0))
            check(end - self.sent[first] >= 10000, "short denial window")
            latest[str(port)] = {"last_seq": number, "last_ms": last-t0, "first_blocked": first,
                                 "bound_ms": self.sent[first]-t0+1, "delivered": len(delivered),
                                 "returned": len(self.replied[port]), "denied_for_ms": end-self.sent[first]}
        expected = list(range(len(self.sent)))
        keep_ok = [v for v, _ in self.replied[KEEP]] == expected
        after = self.target.local("diagnose")
        receipt = next(d for d in deliveries if d["device_id"] == self.target.id)
        return {"target": self.target.index, "streams": latest, "new_attempts": self.new_attempts,
                "late_probe_ms": self.late_at - t0 if self.late else None,
                "late_returned_ms": self.late_returned - t0 if self.late_returned else None,
                "sent": len(expected), "kept": len(self.replied[KEEP]),
                "retained": keep_ok, "retired": after["retired"] - self.before["retired"],
                "rejected": after["denied"] - self.before["denied"], "view_seq": receipt["view_seq"],
                "applied_ms": receipt["applied_ms"]}


def pump(monitor, timeout):
    for key, _ in monitor.select(timeout):
        instance, port, inbound = key.data
        instance.process(key.fileobj, port, inbound)


def run_round(center, sender, targets, changes, label, number, paths=None, before=None):
    body = {"changes": changes}
    base = center.api("POST", "policy/preview", body)["base_policy_rev"]
    with ExitStack() as stack:
        monitor = stack.enter_context(selectors.DefaultSelector())
        if paths is None:
            paths = [(sender, t.address, t.net, "0.0.0.0") for t in targets]
        streams = [Streams(stack, monitor, source, target, addr, net, ip)
                   for target, (source, addr, net, ip) in zip(targets, paths, strict=True)]
        work = stack.enter_context(ThreadPoolExecutor(1))
        sources = {source for source, _, _, _ in paths}
        for source in sources:
            source.freeze()
            stack.callback(source.freeze, False)
        start = ms()
        t0 = None
        submit = None
        confirmed_at = None

        def revoke():
            operation = center.submit(body, base)
            emit("accepted", kind=label, round=number, t0=t0, rev=operation["policy_rev"],
                 accepted_at=operation["accepted_at"], http_ms=ms()-t0)
            return center.confirm(operation)
        seq = 0
        next_tick = start
        while t0 is None or ms() - t0 < 15500 or (confirmed_at and ms() - confirmed_at < 10500):
            now = ms()
            if t0 is None and now - start >= 10100:
                if before:
                    before()
                t0 = ms()
                submit = work.submit(revoke)
            if submit and submit.done() and not confirmed_at:
                operation = submit.result()
                confirmed_at = ms()
                emit("barrier", kind=label, round=number, confirmed=operation["applied_executors"],
                     delay_ms=confirmed_at-t0, rev=operation["policy_rev"])
            if now >= next_tick:
                for stream in streams:
                    stream.send(seq, now - t0 if t0 else -1, confirmed_at is not None, label == "reciprocal")
                seq += 1
                next_tick = start + seq * 100
            pump(monitor, max(0, (next_tick-ms()) / 1000))
        end = ms()
        while ms() < end + 500:
            pump(monitor, 0.02)
        op = submit.result()
        if label == "relay" and len(streams) > 1:
            counters = {}
            for agent in center.devices.values():
                if agent in targets:
                    continue
                state = agent.local("diagnose")
                fields = ("queue_drops", "relay_forwarded", "relay_rejected", "denied", "links")
                counts = {key: state[key] for key in fields}
                with agent.net.enter(), open("/proc/net/snmp") as snmp, open("/proc/net/dev") as interfaces:
                    udp = [line.split() for line in snmp if line.startswith("Udp:")]
                    tun = next(line.split() for line in interfaces if line.strip().startswith("mt0:"))
                counts["udp_overflow"] = int(udp[1][udp[0].index("RcvbufErrors")])
                counts["tun_drops"] = int(tun[12])
                counters[agent.index] = counts
            emit("relay_load", round=number, nodes=counters,
                 min_tcp=min(len(s.delivered[TCP]) for s in streams),
                 min_udp=min(len(s.delivered[UDP]) for s in streams),
                 min_kept=min(len(s.replied[KEEP]) for s in streams))
        rows = [{**d, "applied_ms": d["applied_at"] - op["accepted_at"]} for d in op["targets"]]
        check(len(rows) == op["required_executors"] > 0, "missing barrier")
        results = [s.result(t0, end, rows) for s in streams]
        worst = max(value["bound_ms"] for item in results for value in item["streams"].values())
        ack = max(item["applied_ms"] for item in rows)
        online = any(source.local()["control_online"] for source in sources)
        ids = {agent.id: agent.index for agent in center.devices.values()}
        receipts = [{"executor": ids[d["device_id"]], "seq": d["view_seq"], "ack_ms": d["applied_ms"]} for d in rows]
        emit("withdraw", kind=label, round=number, t0=t0, rev=op["policy_rev"], accepted_at=op["accepted_at"],
             baseline_ms=t0-start, observation_ms=end-t0, interval_ms=100, max_gap_ms=max(
                 b-a for s in streams for a,b in zip(s.sent, s.sent[1:])),
             sender_online=online, receipts=receipts, required=len(rows), confirmed=op["applied_executors"],
             observed_confirmation_ms=confirmed_at-t0 if confirmed_at else None,
             max_ack_ms=ack, max_bound_ms=worst, results=results)
        check(not online, "source applied revocation")
        check(all(s.late and s.late_returned is None for s in streams), "delayed reply after confirmation")
        check(worst <= 5000 and all(x["retained"] and x["retired"] >= 2 for x in results), "withdrawal failure")
    return op


def reverse_traffic(source, destination, phase):
    check(exchange(source, destination, destination.address) == source.address, "reverse TCP origin")
    with listen(destination.net, KEEP, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
        server.settimeout(2)
        client.sendto(b"reverse", (destination.address, KEEP))
        data, peer = server.recvfrom(64)
        check(data == b"reverse" and peer[0] == source.address, "reverse UDP origin")
    emit("reverse_traffic", phase=phase, tcp=True, udp=True)


def overlapping_rules(exe, hops):
    with ExitStack() as stack:
        center = Center(stack, exe, 2 + hops)
        source, target = center.enroll(1), center.enroll(2)
        relays = [center.enroll(3 + i, relay=True) for i in range(hops)]
        for agent in center.devices.values():
            agent.start()
        wait_for(lambda: all(a.ready() for a in center.devices.values()), "control streams")

        def apply(*changes):
            result = center.confirm(center.policy(*changes))
            wait_for(lambda: source.local()["networks"][0]["revision"] >= result["policy_rev"],
                     "source policy revision")

        grants = [rule(key, center.net, target.target(), [source], [("tcp", KEEP)], relays)
                  for key in ("first", "second")]
        expanded = rule("first", center.net, target.target(), [source], [("tcp", KEEP), ("tcp", TCP)], relays)
        apply(expanded)
        wait_for(lambda: source.ready(target.target_id), "initial TCP grants")
        with listen(target.net, KEEP) as server, source.tcp(target.address, KEEP, 3) as client, \
                server.accept()[0] as peer:
            peer.settimeout(2)

            def probe():
                client.sendall(b"a")
                check(peer.recv(1) == b"a", "overlapping grant lost the request")
                peer.sendall(b"b")
                check(client.recv(1) == b"b", "overlapping grant lost the reply")

            probe()
            apply(grants[0])
            probe()
            apply(expanded)
            probe()
            service = expanded["rule"]["services"][1]
            service["last"] = TCP + 3
            apply(expanded)
            check(exchange(source, target, target.address, TCP + 3) == source.address, "range expansion")
            service["last"] = TCP + 1
            apply(expanded)
            probe()
            with listen(target.net, TCP + 3):
                denied(source, target.address, TCP + 3)
            apply(grants[0])
            probe()
            apply(grants[1])
            probe()
            for key, grant in zip(("first", "second"), grants):
                apply(remove(key))
                probe()
                apply(grant)
                probe()
            if relays:
                drop = ("INPUT", "-s", source.ip, "-p", "udp", "--dport", "31000", "-j", "DROP")
                relays[0].command("iptables", "-I", *drop)
            expires = int(time.time() * 1000) + 3500
            apply(rule("second", center.net, target.target(), [source], [("tcp", KEEP)], relays,
                       expires=expires))
            apply(remove("first"))
            if relays:
                peer.sendall(b"c")
                check(not select.select([client], [], [], 0.1)[0], "reply bypassed relay handshake")
                relays[0].command("iptables", "-D", *drop)
                check(client.recv(1) == b"c", "relay handshake retired the reply session")
            wait_for(lambda: source.ready(target.target_id), "expiring path ready", 3)
            probe()
            apply(grants[0])
            check(time.time() * 1000 < expires, "replacement was not installed before expiry")
            wait_for(lambda: time.time() * 1000 >= expires, "second rule expiry")
            probe()
            apply(remove("first"), remove("second"))
            denied(source, target.address, KEEP)
            apply(grants[0])
            wait_for(lambda: source.ready(target.target_id), "regrant")
            client.sendall(b"x")
            peer.settimeout(0.5)
            try:
                check(not peer.recv(1), "regrant revived a revoked TCP connection")
            except TimeoutError:
                pass
        check(exchange(source, target, target.address) == source.address, "fresh TCP after regrant")
        emit("overlapping_rules", hops=hops, deletion=True, expiry=True, old_connection_blocked=True)


def dynamic(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 3)
        source, target = center.enroll(1), center.enroll(2)
        source.start()
        target.start()
        center.confirm(center.policy(rule("personal", center.net, {"kind": "self"}, [source],
                                          [("tcp", KEEP)], bidirectional=True)))
        for client, server in [(source, target), (target, source)]:
            peer = wait_for(lambda: client.ready(server.target_id), "bidirectional personal route")
            check(peer["same_owner"], "personal route lacks ownership")
            check(exchange(client, server, server.address) == client.address, "wrong origin")
        center.confirm(center.api("PUT", f"devices/{target.id}/posture", {"tags": ["tag:nas"]}))
        wait_for(lambda: not source.local()["services"] and not target.local()["services"],
                 "tagged node removed from both personal views")
        center.confirm(center.policy(
            rule("keep", center.net, target.target(), [source], [("tcp", KEEP)]),
            rule("tagged", center.net, {"kind": "tag", "tag": "tag:nas"}, [source],
                 [("tcp", TCP), ("udp", UDP)])))
        wait_for(lambda: len([s for s in source.local()["services"] if s["reachable"]]) == 2,
                 "authorized tag and device routes")
        check(not any(s["same_owner"] for s in source.local()["services"]), "tag inherited ownership")
        check(not target.local()["services"], "unexpected reverse authorization")
        run_round(center, source, [target], [remove("tagged")], "tag", 1)

        center.api("PUT", "groups/staff", {"networks": [center.net]})
        member = center.api("POST", "accounts", {"role": "member", "groups": ["staff"],
                            "login": "operator", "password": secrets.token_urlsafe(24)})
        node = center.enroll(3, key=center.issue([center.net], owner=member["id"]))
        posture = f"devices/{node.id}/posture"
        center.api("PUT", posture, {"tags": ["tag:storage"]})
        center.api("PUT", f"accounts/{member['id']}", {"active": False, "groups": []})
        node.start()
        center.confirm(center.policy(*[
            rule(grade, center.net, {"kind": "tag", "tag": "tag:storage"}, [source],
                 [("tcp", port)], grade=grade) for grade, port in [("ordinary", KEEP), ("sensitive", TCP)]
        ]))
        wait_for(lambda: source.ready(node.target_id), "tagged node after owner deactivation")
        for port in (KEEP, TCP):
            check(exchange(source, node, node.address, port) == source.address, "missing tagged service")
        source.freeze()
        stack.callback(source.freeze, False)
        result = center.confirm(center.api("PUT", posture, {"tags": []}), 5)
        receipt, = result["targets"]
        ack = receipt["applied_at"] - result["accepted_at"]
        check(receipt["device_id"] == node.id and ack <= 5000, "late final withdrawal")
        check(not node.local()["networks"], "removed tag left an active membership")
        for port in (KEEP, TCP):
            with listen(node.net, port):
                denied(source, node.address, port)
        emit("tag_withdrawal", applied_ms=ack, confirmed=result["applied_executors"])


def direct(exe, nodes, singles, batches, hops, transport=None, reciprocal=False):
    with ExitStack() as stack:
        center = Center(stack, exe, max(3, 1 + nodes + hops))
        sender = center.enroll(1)
        key = center.issue([center.net], uses=nodes)
        targets = [center.enroll(i + 2, key=key) for i in range(nodes)]
        relays = [center.enroll(i + nodes + 2, relay=True) for i in range(hops)]
        for agent in center.devices.values():
            if transport:
                center.api("PUT", f"devices/{agent.id}/posture",
                           {"compliant": True, "tags": ["relay"] if agent in relays else [],
                            "transports": [transport]})
            agent.start()
        static = []
        if reciprocal:
            reverse = rule("reverse", center.net, sender.target(), targets, [("tcp", 1), ("udp", 1)], relays[::-1])
            for service in reverse["rule"]["services"]:
                service["last"] = 65535
            static.append(reverse)
        for t in targets:
            static.append(rule(f"keep-{t.index}", center.net, t.target(), [sender], [("tcp", KEEP)], relays))
        center.confirm(center.policy(*static), 45)
        ready_start = ms()
        wait_for(lambda: len([s for s in sender.local()["services"] if s["reachable"]]) == nodes,
                 "all tunnels authenticated", 60)
        path = "relay" if hops else "direct"
        check(all(s["path"] == path for s in sender.local()["services"]), "unexpected path")
        if transport:
            for agent in center.devices.values():
                report = agent.local("diagnose")
                check(report["links"] > 0 and report["transports"] == {transport: report["links"]},
                      f"wrong transport on node {agent.index}")
        emit("paths_ready", targets=nodes, hops=hops, transport=transport, after_confirmation_ms=ms() - ready_start)
        for n in range(singles + batches):
            subset = [targets[n % nodes]] if n < singles else targets
            activate = [rule(f"revoke-{t.index}", center.net, t.target(), [sender],
                             [("tcp", TCP), ("udp", UDP)], relays) for t in subset]
            op = center.confirm(center.policy(*activate), 35)

            def fresh():
                status = sender.local()
                return status["control_online"] and len([s for s in status["services"] if s["reachable"]]) == nodes + len(subset) and (
                    status["networks"][0]["revision"] >= op["policy_rev"])
            try:
                wait_for(fresh, "authorized at sender", 40)
            except TimeoutError:
                status = sender.local()
                emit("precondition_timeout", round=n+1, control_online=status["control_online"],
                     problem=status["error"], expected_rev=op["policy_rev"],
                     current_rev=[network["revision"] for network in status["networks"]],
                     heartbeat_ms=[network["confirmation_age_ms"] for network in status["networks"]],
                     authorized=len(status["services"]), expected=nodes+len(subset),
                     unreachable=[service["id"] for service in status["services"] if not service["reachable"]])
                raise
            label = "relay" if relays else "single" if n < singles else "batch"
            if reciprocal:
                wait_for(lambda: targets[0].ready(sender.target_id), "reverse authorization")
                reverse_traffic(targets[0], sender, "before")
                label = "reciprocal"
            run_round(center, sender, subset, [remove(f"revoke-{t.index}") for t in subset], label, n + 1)
            if reciprocal:
                reverse_traffic(targets[0], sender, "after")
        emit("withdrawal_complete", targets=nodes, singles=singles, batches=batches, hops=hops)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("exe")
    p.add_argument("--targets", type=int, default=1)
    p.add_argument("--single", type=int, default=1)
    p.add_argument("--batch", type=int, default=0)
    p.add_argument("--hops", type=int, default=0)
    p.add_argument("--transport", choices=["udp", "tcp", "wss"])
    p.add_argument("--reciprocal", action="store_true")
    p.add_argument("--overlap", action="store_true")
    p.add_argument("--dynamic", action="store_true")
    args = p.parse_args()
    if args.dynamic:
        dynamic(args.exe)
        raise SystemExit
    if args.overlap:
        overlapping_rules(args.exe, args.hops)
        raise SystemExit
    if args.reciprocal and (args.targets, args.single, args.batch) != (1, 1, 0):
        p.error("--reciprocal requires a single pair and one withdrawal")
    direct(args.exe, args.targets, args.single, args.batch, args.hops, args.transport, args.reciprocal)
