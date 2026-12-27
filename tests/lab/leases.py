"""Exercise expiry at the destination, keeping the authorized sender and transport live."""

import argparse
import errno
import os
import socket
import time
from contextlib import ExitStack

from mesh import Center, check, emit, listen, ms, resource, rule, stop, wait_for

CASES = {
    "L01": ("ordinary", 300, 0, "blackhole"),
    "L02": ("sensitive", 30, 0, "blackhole"),
    "L03": ("critical", 10, 0, "explicit"),
    "L04": ("critical", 10, 0, "blackhole"),
    "L05": ("critical", 10, 2, "explicit"),
    "L06": ("ordinary", 300, 0, "restart"),
    "L07": ("critical", 10, 0, "authority"),
}


def probe(client, server, i):
    message = i.to_bytes(4, "big")
    client.send(message)
    try:
        data, peer = server.recvfrom(64)
    except TimeoutError:
        return False
    check(data == message, "late packet")
    server.sendto(data, peer)
    return True


def scenario(exe, case, relay, fault_ms, heartbeat_only, transport):
    if fault_ms or heartbeat_only:
        os.environ["MESHTERN_LAB_HOLD_RENEWAL"] = "100.72.0.2"
    grade, hard, grace, fault = CASES[case]
    with ExitStack() as stack:
        center = Center(stack, exe)
        a, b = center.enroll(1), center.enroll(2)
        hops = [center.enroll(3, relay=True)] if relay else []
        for agent in center.devices.values():
            if transport:
                center.api("PUT", f"devices/{agent.id}/posture",
                           {"compliant": True, "tags": ["relay"] if agent in hops else [],
                            "transports": [transport]})
            agent.start()
        center.confirm(center.policy(resource("service", center.net, [b]),
            rule("read", center.net, "service", [a], [("udp", 18053)], hops,
                 grade=grade, grace_seconds=grace)))
        wait_for(lambda: a.ready("service") and b.ready(), "initial permission")
        if transport:
            for agent in center.devices.values():
                check(set(agent.local("diagnose")["transports"]) == {transport}, "unexpected transport")
        server = stack.enter_context(listen(b.net, 18053, False))
        server.settimeout(0.07)
        client = stack.enter_context(a.net.socket(socket.SOCK_DGRAM))
        client.connect((b.address, 18053))
        wait_for(lambda: probe(client, server, 0), "initial delivery")
        for i in range(1, 11):
            time.sleep(0.08)
            check(probe(client, server, i), "baseline")
        snapshot = b.local()["networks"][0]
        if fault_ms:
            while True:
                remaining = fault_ms - (time.time_ns() // 1_000_000 - snapshot["issued_ms"])
                if remaining <= 0:
                    break
                time.sleep(min(.25, remaining / 1000))
            check(b.local()["networks"][0]["issued_ms"] == snapshot["issued_ms"],
                  "periodic reissue still enabled, build with --features lab")
            check(probe(client, server, 11), "disconnected before the selected age")
        if heartbeat_only:
            fault = "heartbeats"
        start = ms()
        if fault == "authority":
            (center.home / "authority").rename(center.home / "authority.offline")
        if fault not in ("authority", "heartbeats"):
            b.freeze()
        if fault == "explicit":
            b.command("ss", "-Knt", "dport = :28444")
        if fault == "restart":
            stop(b.proc)
            b.start()
            check(not b.local()["networks"], "offline restart revived permission")
            check(not probe(client, server, 11), "old grant delivered after restart")
            emit("lease", case=case, relay=relay, prior_seq=snapshot["sequence"], recovered=False, result="ok")
            return

        after = wait_for(lambda: b.local()["networks"][0] if not b.local()["control_online"] else None,
                         "control disconnection") if fault not in ("blackhole", "heartbeats") else b.local()["networks"][0]
        measured = ms()
        check(snapshot["issued_ms"] == after["issued_ms"], "renewal overlapped fault")
        last_probe = measured - after["confirmation_age_ms"]
        lost = last_probe + 3000
        if after["disconnected_for_ms"] is not None:
            lost = min(lost, measured - after["disconnected_for_ms"])
        expires = measured - after["snapshot_age_ms"] + hard * 1000
        cutoff = min(expires, lost + grace * 1000) if grade == "critical" and not heartbeat_only else expires
        last, first, attempts, blocked, no_route = start, None, 0, 0, 0
        last_age, first_age = None, None
        while ms() < cutoff + 1500:
            t = ms()
            age = time.time_ns() // 1_000_000 - after["issued_ms"]
            try:
                ok = probe(client, server, 12 + attempts)
            except OSError as exc:
                if fault != "authority" or exc.errno != errno.ENETUNREACH:
                    raise
                no_route += 1
                ok = False
            if ok:
                check(first is None, "old permission revived")
                check(age < hard * 1000, "delivered after signed expiry")
                last = t
                last_age = age
            if not ok:
                blocked += 1
                if first is None:
                    first = t
                    first_age = age
            attempts += 1
            time.sleep(max(0, (t + 100 - ms()) / 1000))
        final = b.local()["networks"][0]
        check(final["issued_ms"] == after["issued_ms"] and final["online"] == heartbeat_only, "unexpected reissue or probe state")
        check(blocked > 5 and last <= cutoff + 5, "service delivered above local deadline")
        check(fault != "authority" or center.server.poll() is None, "authority process stopped")
        emit("lease", case=case, grade=grade, relay=relay, transport=transport, result="ok", fault=fault,
             last_probe_ms=last_probe-start, detected_ms=lost-start, grace_ms=grace*1000, hard_ms=expires-start,
             cutoff_ms=cutoff-start, last_good_ms=last-start, first_denied_ms=first-start,
             age_at_fault_ms=after["snapshot_age_ms"], last_good_age_ms=last_age,
             first_denied_age_ms=first_age, signed_lifetime_ms=hard*1000,
             clock_shift_ms=final["snapshot_age_ms"]-after["snapshot_age_ms"]-(ms()-measured),
             attempts=attempts, denied=blocked, no_route=no_route, renewed=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("exe")
    p.add_argument("--relay", action="store_true")
    p.add_argument("--transport", choices=["udp", "tcp", "wss"])
    p.add_argument("--at-ms", type=int, default=0)
    p.add_argument("--heartbeat-only", action="store_true")
    p.add_argument("cases", nargs="*", default=list(CASES))
    args = p.parse_args()
    for test in args.cases:
        os.unshare(os.CLONE_NEWNET)
        scenario(args.exe, test, args.relay, args.at_ms, args.heartbeat_only, args.transport)
