"""Three real Linux network stacks inside a throwaway user and network namespace."""

import json
import os
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path


def ms():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def record(path, event, **details):
    entry = {"ms": ms(), "event": event, "details": details}
    with path.open("a") as output:
        print(json.dumps(entry), file=output)
    return entry["ms"]


class Network:
    def __init__(self, stack):
        self.proc = subprocess.Popen(
            ["unshare", "--net", "sh", "-c", "echo ready; exec sleep infinity"],
            stdout=subprocess.PIPE,
        )
        stack.callback(self.close)
        check(self.proc.stdout.readline() == b"ready\n", "network namespace failed")
        self.pid = str(self.proc.pid)
        with self.enter():
            run("ip", "link", "set", "lo", "up")

    @contextmanager
    def enter(self):
        with open("/proc/self/ns/net") as current, open(f"/proc/{self.pid}/ns/net") as target:
            os.setns(target.fileno())
            try:
                yield
            finally:
                os.setns(current.fileno())

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=3)
        self.proc.stdout.close()

    def interface(self, name, cidr):
        run("ip", "link", "set", name, "netns", self.pid)
        with self.enter():
            run("ip", "addr", "add", cidr, "dev", name)
            run("ip", "link", "set", name, "up")

    def state(self):
        with self.enter():
            return {
                "links": run("ip", "-br", "link"),
                "routes": run("ip", "-4", "route"),
                "dns": run("sha256sum", "/etc/resolv.conf").split()[0],
            }

    def socket(self, kind):
        with self.enter():
            sock = socket.socket(socket.AF_INET, kind)
            sock.settimeout(1)
            return sock


def topology(stack, nat):
    check([link["ifname"] for link in json.loads(run("ip", "-j", "link"))] == ["lo"],
          "lab needs an empty network namespace")
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "lab", "type", "bridge")
    run("ip", "addr", "add", "198.18.42.1/24", "dev", "lab")
    run("ip", "link", "set", "lab", "up")
    nodes = {}
    gateways = []
    for i in range(1, 4):
        host = Network(stack)
        nodes[i] = host
        wan = host
        if nat:
            wan = Network(stack)
            gateways.append(wan)
            run("ip", "link", "add", "lan", "type", "veth", "peer", "name", "eth0")
            host.interface("eth0", f"172.25.{i}.2/24")
            wan.interface("lan", f"172.25.{i}.1/24")
            with host.enter():
                run("ip", "route", "add", "default", "via", f"172.25.{i}.1")
            with wan.enter():
                Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
                run("iptables", "-A", "INPUT", "-i", "wan", "-p", "udp", "-j", "DROP")
                run("iptables", "-P", "FORWARD", "DROP")
                run("iptables", "-A", "FORWARD", "-i", "lan", "-j", "ACCEPT")
                run("iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate",
                    "ESTABLISHED,RELATED", "-j", "ACCEPT")
                run("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "wan", "-j", "MASQUERADE")
        bridge_port = f"p{i}"
        run("ip", "link", "add", bridge_port, "type", "veth", "peer", "name", "wan")
        wan.interface("wan", f"198.18.42.{10+i}/24")
        run("ip", "link", "set", bridge_port, "master", "lab")
        run("ip", "link", "set", bridge_port, "up")
    return nodes, gateways


class Node:
    def __init__(self, lab, index):
        self.lab = lab
        self.net = lab.networks[index]
        self.ip = f"10.77.0.{index}"
        self.endpoint = f"198.18.42.{10+index}:31000"
        self.path = str(lab.tmp / f"{index}.sock")
        self.pending = {}
        self.completed = set()
        self.log = lab.output / f"node-{index}.jsonl"
        self.events = []
        self.reader = None
        self.control = None
        self.proc = None
        lab.stack.callback(self.close)

    def start(self, binding=1):
        self.args = [self.lab.binary, self.ip, str(binding), self.path]
        self.before = self.net.state()
        with self.net.enter(), self.log.open("a") as log:
            self.proc = subprocess.Popen(self.args, stdout=log)
        if self.reader is None:
            self.reader = self.log.open()
        self.key = self.wait("ready", binding=binding)["details"]["key"]
        self.reconnect()

    def reconnect(self):
        self.control = socket.socket(socket.AF_UNIX)
        self.control.connect(self.path)
        self.session = self.wait("control_open")["details"]["session"]

    def disconnect(self):
        self.control.close()
        self.control = None
        return self.wait("offline")

    def send(self, cmd, **kwargs):
        command = {"cmd": cmd, **kwargs}
        record(self.lab.trace, "command", node=self.ip, frame=command)
        self.control.sendall((json.dumps(command) + "\n").encode())

    def poll(self):
        for line in self.reader:
            self.events.append(json.loads(line))

    def check_health(self):
        self.poll()
        for event in self.events:
            if event["event"] in ("send_drop", "missed"):
                raise AssertionError(f"{self.ip} unexpected event {event}")

    def wait(self, name, **fields):
        deadline = ms() + 4500
        while ms() < deadline:
            self.poll()
            for i, item in enumerate(self.events):
                if item["event"] == name and fields.items() <= item["details"].items():
                    return self.events.pop(i)
            check(self.proc.poll() is None, f"{self.ip} stopped while waiting for {name}")
            time.sleep(0.004)
        raise AssertionError(f"{self.ip} timed out waiting for {name} {fields}, last events {self.events[-3:]}")

    def register(self, remote, initiate, binding=1):
        self.send("peer", peer=dict(ip=remote.ip, endpoint=remote.endpoint,
                                    key=remote.key, binding=binding, initiate=initiate))
        self.wait("peer", ip=remote.ip, binding=binding)

    def install(self, view):
        for op in view["operations"]:
            if op not in self.completed:
                self.pending[op] = (self.session, view["seq"])
        self.send("view", view=view)
        return self.wait("installed", seq=view["seq"], session=self.session)

    def receive(self, event):
        data = event["details"]
        accepted = False
        if event["event"] == "applied":
            op = data["id"]
            delivery = (data["session"], data["seq"])
            if self.session == data["session"] and self.pending.get(op) == delivery:
                del self.pending[op]
                self.completed.add(op)
                accepted = True
        record(self.lab.trace, "receipt", node=self.ip, session=self.session, frame=event,
               accepted=accepted, pending=self.pending)
        return accepted

    def probe(self, confirm=True):
        self.send("probe")
        sent = self.wait("probe")["details"]["sent"]
        if confirm:
            self.send("pulse", sent=sent)
        return sent

    def inspect(self):
        self.send("inspect")
        return self.wait("state")["details"]

    def stop(self):
        self.send("stop")
        check(self.proc.wait(timeout=3) == 0, "failed stop")
        self.control.close()
        self.control = None
        after = self.net.state()
        record(self.lab.trace, "cleanup", node=self.ip, before=self.before, after=after)
        check(after == self.before, f"network residue on {self.ip}")
        with self.net.socket(socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 31000))
        check(not Path(self.path).exists(), "control socket residue")
        record(self.lab.trace, "released", node=self.ip, port=31000)

    def close(self):
        if self.control:
            self.control.close()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        if self.reader:
            self.reader.close()


class Lab:
    def __init__(self, binary, output, tmp, stack, nat):
        self.binary = binary
        self.output = output
        self.output.mkdir()
        self.tmp = tmp
        self.trace = output / "control.jsonl"
        self.stack = stack
        self.networks, self.gateways = topology(stack, nat)
        self.a, self.b, self.c = [Node(self, i) for i in self.networks]
        self.nodes = [self.a, self.b, self.c]
        self.next_pulse = 0

    def report(self, case, **data):
        record(self.output / "results.jsonl", case, **data)
        print(case, json.dumps(data), flush=True)

    def pulse(self):
        if ms() >= self.next_pulse:
            for node in self.nodes:
                if node.control is not None:
                    node.probe()
            self.next_pulse = ms() + 950

    def coordinate(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
            observer.bind(("198.18.42.1", 39000))
            observer.settimeout(2)
            for node in self.nodes:
                node.send("discover", observer="198.18.42.1:39000")
                packet, remote = observer.recvfrom(64)
                check(packet == socket.inet_aton(node.ip), "candidate mismatch")
                node.endpoint = f"{remote[0]}:{remote[1]}"
                record(self.trace, "observed", node=node.ip, endpoint=node.endpoint)

    def link(self, left, right):
        left.register(right, True)
        right.register(left, True)
        if self.gateways:
            left.send("punch", ip=right.ip)
            left.wait("punch", peer=right.ip)
            gateway = self.gateways[self.nodes.index(right)]
            with gateway.enter():
                rules = run("iptables", "-nvxL", "INPUT")
                drops = sum(int(row.split()[0]) for row in rules.splitlines() if "DROP" in row)
            state = right.inspect()
            check(drops > 0 and state["sessions"] == 0, "one-way UDP reached a protected node")
            record(self.trace, "one_way", src=left.ip, dst=right.ip, rules=rules, state=state)
            right.send("punch", ip=left.ip)
            right.wait("punch", peer=left.ip)
        left.send("dial", ip=right.ip)
        left.wait("connected", peer=right.ip)
        right.wait("connected", peer=left.ip)
