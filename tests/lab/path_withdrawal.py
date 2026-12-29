"""Keep the same service live on primary and standby while both clients ignore revocation."""

from contextlib import ExitStack
import sys

from mesh import Center, check, emit, resource, rule, remove, wait_for
from revocation import KEEP, TCP, UDP, run_round
from sites import Site, publication


def cut(a, b):
    for protocol in ("udp", "tcp"):
        a.command("iptables", "-I", "OUTPUT", "-p", protocol, "-d", b.ip, "--dport", "31000", "-j", "DROP")


def exercise(exe, exit_node):
    with ExitStack() as stack:
        center = Center(stack, exe, 4)
        left = center.enroll(1)
        right = center.enroll(4)
        site = Site(stack, "site", "203.0.113" if exit_node else "192.168.1")
        if exit_node:
            site.internet()
        a, b = [site.gateway(center, i, exit_node) for i in [2,3]]
        for source, peer in [(left,b),(right,a)]:
            cut(source,peer)
            cut(peer,source)
        for agent in center.devices.values():
            agent.start()
        label = "exit" if exit_node else "gateway"
        prefix = "192.0.2" if exit_node else "10.201.1"
        target = resource("site",center.net,[a,b],kind="exit",mapped="192.0.2.0/24",mandatory=True) if exit_node \
            else publication("site",center.net,[a,b],balance="primary")
        service = {"kind": target["resource"]["kind"], "id": "site"}
        center.confirm(center.policy(target,
            rule("keep",center.net,service,[left,right],[("tcp", KEEP)]),
            rule("withdraw",center.net,service,[left,right],[("tcp", TCP),("udp", UDP)])))
        for sender in [left,right]:
            wait_for(lambda: len([s for s in sender.local()["services"] if s["reachable"]]) == 2, "both grants")
        backend = prefix if exit_node else site.prefix
        paths = [(source, f"{prefix}.{host}", site.net, f"{backend}.{host}")
                 for host, source in enumerate([left,right],10)]
        result = run_round(center,left,[a,b],[remove("withdraw")],label,1,paths)
        check({row["device_id"] for row in result["targets"]} == {a.id,b.id}, "incomplete execution set")
        emit("withdrawal_complete", case="T47", kind=label, senders=2, gateways=2, result="ok")


if __name__=="__main__":
    exercise(sys.argv[1],sys.argv[2]=="exit")
