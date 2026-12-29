"""Switch paths while a sensitive authorization has less than eight seconds left."""

import errno
import os
import socket
import sys
import time
from contextlib import ExitStack

from mesh import Center, check, emit, listen, ms, rule, stop, wait_for
from sites import NAS, Site, publication


def scenario(exe):
    os.environ["MESHTERN_LAB_HOLD_RENEWAL"] = "*"
    with ExitStack() as stack:
        center = Center(stack, exe)
        sender = center.enroll(1)
        site = Site(stack, "office")
        primary, reserve = (site.gateway(center, i) for i in (2, 3))
        nodes = [sender, primary, reserve]
        for node in nodes:
            node.start()
        center.confirm(
            center.policy(
                publication("office", center.net, [primary, reserve], balance="primary"),
                rule(
                    "sensitive", center.net, {"kind": "subnet", "id": "office"}, [sender], [("udp", 18053)], grade="sensitive", host=NAS
                ),
            )
        )
        wait_for(
            lambda: sender.ready("office") and sender.ready("office")["healthy_executors"] == 2,
            "standby availability",
        )
        server = stack.enter_context(listen(site.net, 18053, False, NAS))
        server.settimeout(0.07)
        client = stack.enter_context(sender.net.socket(socket.SOCK_DGRAM))
        target = ("10.201.1.10", 18053)
        # Initial endpoint discovery can replace the first signed view.
        def settled_views():
            views = [node.local()["networks"][0] for node in nodes]
            if min(view["snapshot_age_ms"] for view in views) >= 2000:
                return [view["issued_ms"] for view in views]

        issued = wait_for(settled_views, "stable signed views")

        def age():
            return time.time_ns() // 1_000_000 - issued[0]

        def probe():
            message = ms().to_bytes(8, "big")
            try:
                client.sendto(message, target)
            except OSError as exc:
                if exc.errno != errno.ENETUNREACH:
                    raise
                return None
            try:
                data, peer = server.recvfrom(32)
            except TimeoutError:
                return None
            check(data == message, "late datagram")
            return peer[0]

        check(probe() == "192.168.1.2", "initial primary")
        while age() < 22000:
            time.sleep(min(0.2, max(0, 22000 - age()) / 1000))
        check(
            issued == [node.local()["networks"][0]["issued_ms"] for node in nodes],
            "renewal active, build a debug binary with --features lab",
        )
        check(probe() == "192.168.1.2", "primary before disconnection")
        frozen = age()
        for node in nodes:
            node.freeze()
        wait_for(
            lambda: all(not node.local()["control_online"] for node in nodes),
            "loss of fresh authorization",
            4,
        )
        check(probe() == "192.168.1.2", "primary after control loss")
        failed = age()
        stop(primary.proc)
        first_backup = last_good = denied_at = None
        blocked = 0
        while age() < 32000:
            at = age()
            peer = probe()
            if peer:
                check(peer == "192.168.1.3", "unexpected egress")
                check(at < 30000, "backup extended the original lease")
                first_backup = first_backup or at
                last_good = at
            if first_backup and not peer:
                denied_at = denied_at or at
                blocked += 1
            time.sleep(max(0, (at + 100 - age()) / 1000))
        check(first_backup and blocked >= 10, "missing standby or sustained denial")
        check(
            issued[::2] == [node.local()["networks"][0]["issued_ms"] for node in (sender, reserve)],
            "new lease issued after disconnection",
        )
        emit(
            "lease",
            case="T47-L02",
            result="ok",
            signed_lifetime_ms=30000,
            fault_age_ms=frozen,
            primary_stopped_ms=failed,
            first_backup_age_ms=first_backup,
            last_good_age_ms=last_good,
            first_denied_age_ms=denied_at,
            remaining_at_fault_ms=30000 - frozen,
            denied=blocked,
            issuer_skew_ms=max(issued) - min(issued),
            renewed=False,
        )


if __name__ == "__main__":
    scenario(sys.argv[1])
