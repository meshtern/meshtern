"""Check the source observed by a controlled destination, including a usable local path."""

import json
import os
import secrets
import socket
import sys
from contextlib import ExitStack

from mesh import Center, check, denied, emit, exchange, listen, ms, resource, rule, run, stop, wait_for
from sites import WEB, Site

CORP = "192.0.2.10"
OTHER = "192.0.2.11"
V6 = "2001:db8:42::10"
LOCAL = "203.0.113.100"
GLOBAL = "203.0.113.4"


def udp(src, dst, ip, port, expected, v6=False):
    with ExitStack() as stack:
        with dst.net.enter():
            server = stack.enter_context(
                socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
            )
            server.bind((ip, port))
            server.settimeout(0.45)
        with src.net.enter():
            client = stack.enter_context(
                socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
            )
            payload = secrets.token_bytes(24)
            try:
                client.sendto(payload, (ip, port))
            except OSError:
                if expected:
                    raise
        try:
            data, source = server.recvfrom(512)
            check(
                data == payload and source[0] == expected,
                f"wrong UDP source {source[0]}, expected {expected}",
            )
        except TimeoutError:
            check(not expected, f"no UDP delivery via {expected}")


def exits(exe):
    with ExitStack() as stack:
        domain = "center.meshtern.test"
        center = Center(stack, exe, 4, domain=domain)
        group = {"networks": [center.net]}
        center.api("PUT", "groups/road", group)
        member = center.api(
            "POST",
            "accounts",
            {
                "login": "operator",
                "password": secrets.token_urlsafe(24),
                "role": "member",
                "groups": ["road"],
            },
        )
        user = center.enroll(1, key=center.issue([center.net], owner=member["id"]))
        isp = Site(stack, "isp", "203.0.113")
        isp.internet()
        isp.attach(user.net, 100)
        user.command("ip", "route", "add", "192.0.2.0/24", "via", "203.0.113.10")
        user.command("ip", "-6", "addr", "add", "2001:db8:42::100/64", "dev", "lan", "nodad")
        with isp.net.enter():
            run("ip", "-6", "addr", "add", V6 + "/64", "dev", "lan", "nodad")
        primary, reserve, chosen = [isp.gateway(center, i, True) for i in (2, 3, 4)]
        hosts = user.home / "hosts"
        hosts.write_text(f"{center.addr} {domain}\n")
        profile = user.home / "device.json"
        data = json.loads(profile.read_text())
        data["remote"]["grpc"] = f"https://{domain}:28444"
        profile.write_text(json.dumps(data))
        for n in center.devices.values():
            n.start(hosts if n is user else None)
        services = [("tcp", WEB), ("udp", 53)]
        center.confirm(
            center.policy(
                resource("world", center.net, [chosen], kind="exit", mapped="0.0.0.0/0"),
                rule("external", center.net, "world", [user], services),
            )
        )
        wait_for(lambda: user.ready("world"), "selectable exit")
        check(exchange(user, isp, OTHER) == LOCAL, "local baseline")
        udp(user, isp, V6, 53, "2001:db8:42::100", True)
        udp(user, isp, OTHER, 53, LOCAL)
        user.local("exit", resource="world")
        check(exchange(user, isp, OTHER) == GLOBAL, "global egress")
        udp(user, isp, OTHER, 53, GLOBAL)
        for host, address in [(chosen, GLOBAL), (isp, "203.0.113.11")]:
            with listen(host.net, WEB, host=address):
                denied(user, address, WEB)
            udp(user, host, address, 53, None)
        udp(user, isp, V6, 53, None, True)
        with listen(isp.net, 53, False, CORP) as server, user.net.socket(socket.SOCK_DGRAM) as old:
            server.settimeout(2)
            old.connect((CORP, 53))
            old.send(b"before")
            check(server.recvfrom(32)[1][0] == GLOBAL, "before managed rule")
            center.confirm(
                center.policy(
                    resource(
                        "corp",
                        center.net,
                        [primary, reserve],
                        kind="exit",
                        mapped=CORP + "/32",
                        mandatory=True,
                        balance="primary",
                    ),
                    rule("managed", center.net, "corp", [user], services),
                )
            )
            wait_for(
                lambda: user.ready("corp") and user.ready("corp")["healthy_executors"] == 2,
                "two managed exits",
            )
            old.send(b"after")
            check(server.recvfrom(32)[1][0] == "203.0.113.2", "existing flow ignored managed rule")
        check(exchange(user, isp, CORP) == "203.0.113.2", "managed priority")
        center.api("PUT", "groups/road", {**group, "exit": "hidden"})
        wait_for(lambda: user.local()["exit_control"] == "hidden", "personal exit disabled")
        wait_for(lambda: user.local()["exit_status"] == "managed", "personal guard withdrawn")
        check(exchange(user, isp, OTHER) == LOCAL, "hidden selection retained a global guard")
        center.api("PUT", "groups/road", group)
        wait_for(lambda: user.local()["exit_control"] == "choose", "personal exit enabled")
        check(user.local()["selected_exit"] is None, "old personal exit selection resurfaced")
        user.local("exit", resource="world")
        user.local("exit", resource=None)
        check(exchange(user, isp, CORP) == "203.0.113.2", "personal toggle disabled a requirement")
        check(exchange(user, isp, OTHER) == LOCAL, "local restored")
        user.local("exit", resource="world")
        user.command("nft", "delete", "table", "inet", "meshtern_mt0")
        wait_for(lambda: "meshtern_mt0" in user.command("nft", "list", "tables"), "guard recovery", 4)
        check("MeshTern 0.0.0.0/0" in user.command("nft", "list", "table", "inet", "meshtern_mt0"),
              "missing IPv4 exit guard after firewall reload")
        user.command("sysctl", "-qw", "net.ipv4.conf.wan.arp_filter=1")
        chosen.command("ip", "neigh", "flush", "dev", "wan")
        began = ms()
        stop(primary.proc)
        wait_for(
            lambda: user.ready("corp") and user.ready("corp")["healthy_executors"] == 1, "managed standby"
        )
        check(exchange(user, isp, CORP) == "203.0.113.3", "wrong failover")
        failover = ms() - began
        stop(reserve.proc)
        wait_for(lambda: user.local()["managed_unavailable"], "managed outage")
        with listen(isp.net, WEB):
            denied(user, CORP, WEB)
        udp(user, isp, CORP, 53, None)
        check(exchange(user, isp, OTHER) == GLOBAL, "global unaffected by managed outage")
        stop(chosen.proc)
        wait_for(lambda: not user.ready("world"), "personal exit down")
        with listen(isp.net, WEB):
            denied(user, OTHER, WEB)
        udp(user, isp, OTHER, 53, None)
        udp(user, isp, V6, 53, None, True)
        check(user.local()["exit_status"] == "blocked", "outage not visible")
        stop(user.proc)
        for family in ["-4", "-6"]:
            check(not user.command("ip", family, "rule", "show", "pref", "12432"), "residual tunnel rule")
        check(not user.command("ip", "rule", "show", "pref", "12431"), "residual neighbor rule")
        user.command("ip", "link", "set", "lan", "down")
        user.command("ip", "link", "set", "lan", "up")
        user.command("ip", "route", "replace", "192.0.2.0/24", "via", "203.0.113.10")
        user.command("ip", "-6", "addr", "replace", "2001:db8:42::100/64", "dev", "lan", "nodad")
        udp(user, isp, OTHER, 53, None)
        udp(user, isp, V6, 53, None, True)
        hosts.write_text("127.0.0.1 localhost\n")
        user.start(hosts)
        wait_for(lambda: user.ready(), "control bypass")
        check(user.local()["selected_exit"] == "world", "lost selection after restart")
        udp(user, isp, OTHER, 53, None)
        udp(user, isp, V6, 53, None, True)
        center.api("PUT", "groups/road", {**group, "allow_fallback": True})
        wait_for(lambda: user.local()["exit_status"] == "fallback", "approved fallback")
        check(exchange(user, isp, OTHER) == LOCAL, "no local path after approved fallback")
        udp(user, isp, OTHER, 53, LOCAL)
        udp(user, isp, V6, 53, "2001:db8:42::100", True)
        udp(user, isp, CORP, 53, None)
        user.local("exit", resource=None)
        udp(user, isp, CORP, 53, None)
        emit(
            "exit",
            case="T45",
            result="ok",
            failover_ms=failover,
            local=LOCAL,
            global_source=GLOBAL,
            enforced=["203.0.113.2", "203.0.113.3"],
            existing_flow_restricted=True,
            failed_managed_leak=False,
            ipv6_leak=False,
            dns_leak=False,
            protected_restart=True,
            fallback_granted=True,
            control_reconnected=True,
            domain_recovered_without_dns=True,
            local_link_recovered=True,
        )


def shared_routes(exe):
    with ExitStack() as stack:
        center = Center(stack, exe, 4)
        first, second, nas, files = [center.enroll(i) for i in range(1, 5)]
        second.net = first.net
        first.start()
        second.start(tun="mt1", listen="0.0.0.0:31001")
        nas.start()
        files.start()
        center.confirm(center.policy(
            resource("nas", center.net, [nas]), resource("files", center.net, [files]),
            rule("nas-access", center.net, "nas", [first], [("tcp", WEB)]),
            rule("files-access", center.net, "files", [second], [("tcp", WEB)]),
        ))

        def routes():
            return first.command("ip", "route", "show", "table", "53191")

        def rules():
            return first.command("ip", "rule", "show", "pref", "12432")

        wait_for(lambda: "mt0" in routes() and "mt1" in routes(), "both tunnel routes")
        check(rules().count("53191") == 1, "duplicate policy rules")
        stop(first.proc)
        check("mt1" in routes() and "mt0" not in routes() and rules().count("53191") == 1,
              "one agent removed the other agent's route or policy")
        second.local("disconnect")
        wait_for(lambda: not rules(), "release shared policy after disconnect", 3)
        stop(second.proc)
        check(not rules(), "residual policy after exit")
        emit("shared_routes", two_users=True, after_disconnect=0, result="ok")


if __name__ == "__main__":
    exits(sys.argv[1])
    os.unshare(os.CLONE_NEWNET)
    shared_routes(sys.argv[1])
