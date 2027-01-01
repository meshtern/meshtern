"""Observe route selection, endpoint attribution and revocation on live encrypted paths."""

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack

from mesh import Center, check, denied, emit, exchange, listen, remove, rule, stop, wait_for
from path_withdrawal import cut
from sites import WEB

TAG = b"MeshTern-T41-lab-payload"
PORT = 18444


def paths(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 5)
        source, target = center.enroll(1), center.enroll(2)
        relay, relay2 = center.enroll(3, relay=True), center.enroll(4, relay=True)
        other = center.enroll(5)
        for node in center.devices.values():
            if node == relay:
                os.environ["MESHTERN_LAB_HOLD_QUEUE"] = "1"
            node.start()
            os.environ.pop("MESHTERN_LAB_HOLD_QUEUE", None)

        def access(hops=(), **controls):
            change = rule("service", center.net, target.target(), [source], [("tcp", WEB), ("udp", PORT)], hops)
            if controls:
                change["rule"]["via"].update(controls)
            return change

        def via(path):
            current = wait_for(
                lambda: source.ready(target.target_id) and source.ready(target.target_id)["path"] == path, f"{path} path"
            )
            check(current, f"missing {path}")
            check(exchange(source, target, target.address) == source.address, "wrong original identity")

        def diag(node):
            return node.local("diagnose")

        center.confirm(center.policy(access()))
        via("direct")
        for change, expected in [(access([relay, relay2], max_hops=1), 400), (access([other]), 404)]:
            center.api("POST", "policy/preview", {"changes": [change]}, expected=(expected,))

        cut(source, target)
        cut(target, source)
        via("relay")
        check(any(diag(node)["relay_forwarded"] > 0 for node in (relay, relay2)), "automatic relay not traversed")
        center.confirm(center.policy(access([relay], required=False)))
        via("relay")
        initial = diag(relay)["relay_forwarded"]
        check(initial > 0, "relay not traversed")
        center.confirm(center.policy(access([relay, relay2])))
        via("relay")
        check(diag(relay2)["relay_forwarded"] > 0, "missing second hop")
        center.confirm(center.policy(access([relay], quota_bytes=3500)))
        wait_for(lambda: source.ready(target.target_id), "metered route")
        with listen(target.net, PORT, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
            server.settimeout(0.1)
            payload = b"q" * 350
            for _ in range(30):
                client.sendto(payload, (target.address, PORT))
            received = 0
            while True:
                try:
                    packet, addr = server.recvfrom(512)
                except TimeoutError:
                    break
                check(addr[0] == source.address, "quota source changed")
                received += len(packet)
            check(0 < received < 3500, "byte quota not enforced")
            wait_for(lambda: diag(relay)["relay_rejected"] > 0, "quota rejections")
            time.sleep(1.1)
            # A smaller frame can still fit the remaining byte quota.
            rejected = diag(relay)["relay_rejected"]
            client.sendto(payload, (target.address, PORT))
            wait_for(lambda: diag(relay)["relay_rejected"] > rejected, "quota rejection after rate window")
            try:
                server.recvfrom(64)
                raise AssertionError("quota reset at next rate window")
            except TimeoutError:
                pass
        emit(
            "paths",
            case="T40",
            result="ok",
            direct=True,
            direct_failure=True,
            automatic_relay=True,
            untagged_rejected=True,
            over_hops_rejected=True,
            allowed_hops=[1, 2],
            quota_bytes=3500,
            received_bytes=received,
            rejected=diag(relay)["relay_rejected"],
        )

        keep = rule("other", center.net, target.target(), [other], [("tcp", PORT)], [relay])
        shared = rule("keep", center.net, target.target(), [source], [("tcp", PORT)], [relay])
        center.confirm(center.policy(access([relay]), keep, shared))
        via("relay")
        wait_for(lambda: other.ready(target.target_id), "second source")
        check(exchange(other, target, target.address, PORT) == other.address, "wrong second identity")
        with listen(target.net, WEB):
            denied(other, target.address, WEB)
        with listen(target.net, PORT, False) as server, source.net.socket(socket.SOCK_DGRAM) as client:
            server.settimeout(0.5)
            client.connect((target.address, PORT))
            client.send(TAG)
            data, peer = server.recvfrom(128)
            check(data == TAG and peer[0] == source.address, "endpoint identity")
            server.sendto(TAG, peer)
            client.settimeout(0.6)
            check(client.recv(128) == TAG, "endpoint reply")
            stats = [diag(device)["lab"] for device in (source, relay, target)]
            for endpoint in (stats[0], stats[2]):
                check(
                    endpoint["endpoint_sessions"] > 0 and endpoint["outbound"] and endpoint["inbound"],
                    "missing endpoint plaintext evidence",
                )
            check(
                stats[1]["endpoint_sessions"] == 0
                and not stats[1]["transit"]
                and not stats[1]["inbound"]
                and not stats[1]["outbound"],
                "relay sees business data",
            )
            client.send(TAG.ljust(900, b"."))
            wait_for(lambda: diag(relay)["lab"]["held"] == 1, "in-flight message")
            center.confirm(center.policy(remove("service")))
            wait_for(lambda: diag(relay)["lab"]["retired"] == 1, "retired queue authorization")
            try:
                server.recvfrom(1024)
                raise AssertionError("queued message survived withdrawal")
            except TimeoutError:
                pass
        check(exchange(source, target, target.address, PORT) == source.address, "collateral revocation")
        center.confirm(center.policy(access([relay])))
        via("relay")
        with ExitStack() as old:
            listener = old.enter_context(listen(target.net, WEB))
            client = old.enter_context(source.tcp(target.address, WEB))
            peer, _ = listener.accept()
            old.enter_context(peer)
            peer.settimeout(0.65)
            client.sendall(b"old")
            check(peer.recv(8) == b"old", "pre-rotation flow")
            revision = target.local()["networks"][0]["revision"]
            retired = diag(target)["retired"]
            with source.net.enter():
                binding = json.loads(subprocess.check_output([*source.cmd, "rotate"]))["binding"]
            check(binding == 2, "binding not advanced")
            wait_for(lambda: target.local()["networks"][0]["revision"] > revision
                     and diag(target)["retired"] > retired, "retire sessions for this rotation", 5)
            try:
                client.sendall(b"stale")
            except OSError:
                pass
            try:
                check(not peer.recv(8), "retired binding delivered")
            except (TimeoutError, ConnectionResetError):
                pass
        stop(source.proc)
        source.start()
        via("relay")
        check(diag(relay)["lab"]["transit"] == 0, "plaintext at transit boundary")
        emit(
            "paths",
            case="T41",
            result="ok",
            source=source.address,
            second=other.address,
            other_allowed_on_target_port=False,
            old_binding_delivered=False,
            binding=binding,
            queued_retired=diag(relay)["lab"]["retired"],
            observations=stats,
            authorized_service_retained=True,
            reconnected=True,
        )


if __name__ == "__main__":
    paths(sys.argv[1])
