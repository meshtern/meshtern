"""Exercise the release CLI and data plane inside disposable Linux namespaces."""

import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "docs/archive/p0"))
from lab import Network, check, ms, run, topology


def emit(event, **data):
    print(json.dumps({"event": event, "ms": ms(), **data}, separators=(",", ":")), flush=True)


def wait_for(fn, label, seconds=15):
    deadline = ms() + seconds * 1000
    while ms() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.05)
    raise TimeoutError(label)


def request(conn, method, path, data, token, expected=(), **headers):
    if token:
        headers["Authorization"] = "Bearer " + token
    headers["Content-Type"] = "application/json"
    headers["Idempotency-Key"] = secrets.token_hex(16)
    conn.request(method, path, json.dumps(data).encode(), headers)
    response = conn.getresponse()
    raw = response.read()
    if expected:
        check(response.status in expected, f"{path} unexpected {response.status}")
        return response.status
    if not 200 <= response.status < 300:
        raise RuntimeError(f"{method} {path}: {response.status} {raw.decode()[:400]}")
    if response.getheader("x-operation-id"):
        return {"operation_id": response.getheader("x-operation-id")}
    return json.loads(raw) if raw else None


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)


class Center:
    def __init__(self, stack, exe, count=3, nat=False, domain=None):
        self.stack = stack
        self.nodes, self.gateways = topology(stack, nat)
        for i in range(4, count + 1):
            host = self.nodes[i] = Network(stack)
            bridge_port = f"p{i}"
            run("ip", "link", "add", bridge_port, "type", "veth", "peer", "name", "wan")
            host.interface("wan", f"198.18.42.{10+i}/24")
            run("ip", "link", "set", bridge_port, "master", "lab")
            run("ip", "link", "set", bridge_port, "up")
        self.exe = str(Path(exe).resolve())
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.home = self.root / "authority"
        self.cmd = [self.exe, "--home", self.home]
        self.addr = "198.18.42.1"
        hosts = f"{self.addr},{domain}" if domain else self.addr
        subprocess.run([*self.cmd, "init", "--hosts", hosts], check=True, stdout=subprocess.DEVNULL)
        self.context = ssl.create_default_context(cafile=str(self.home / "ca.pem"))
        self.start()
        password = secrets.token_urlsafe(24)
        operator = (self.home / "operator.token").read_text().strip()
        self.owner = self.call("POST", "tenants", {"name": "Workshop", "login": "owner",
                                                   "password": password}, operator)
        self.tenant = self.owner["tenant"]
        self.token = self.login("owner", password)
        self.net = self.network("staff", "100.72.0.0/24")
        self.devices = {}

    def start(self, grpc=None):
        self.server = subprocess.Popen([*self.cmd, "serve", "--https", self.addr + ":3001",
                                        "--grpc", grpc or self.addr + ":28444"])
        self.stack.callback(stop, self.server)
        wait_for(self.ready, "control center startup")

    def ready(self):
        try:
            return self.call("GET", "health")["ready"]
        except ConnectionRefusedError:
            return False

    def call(self, method, path, data=None, token=None, expected=(), **headers):
        conn = http.client.HTTPSConnection(self.addr, 3001, timeout=12, context=self.context)
        try:
            return request(conn, method, "/api/v1/" + path, data, token, expected, **headers)
        finally:
            conn.close()

    def login(self, name, password):
        return self.call("POST", "login", {"tenant": self.tenant, "login": name, "password": password})["token"]

    def api(self, method, path, data=None, token=None, expected=(), **headers):
        return self.call(method, f"tenants/{self.tenant}/" + path, data, token or self.token, expected, **headers)

    def network(self, name, cidr):
        return self.api("POST", "networks", {"name": name, "pool": {"cidr": cidr}})["id"]

    def issue(self, networks, uses=1, owner=None, kind="setup"):
        return self.api("POST", "enrollment-keys", {"kind": kind, "uses": uses, "networks": networks,
                        "owner": owner or self.owner["id"], "expires": int(time.time() * 1000) + 3600000})["key"]

    def enroll(self, index, networks=None, relay=False, key=None, nat=False):
        agent = Agent(self, index, key or self.issue(networks or [self.net]), nat)
        self.devices[index] = agent
        if relay:
            self.api("PUT", f"devices/{agent.id}/posture", {"tags": ["relay"], "compliant": True})
        return agent

    def policy(self, *changes):
        body = {"changes": list(changes)}
        preview = self.api("POST", "policy/preview", body)
        return self.submit(body, preview["base_policy_rev"])

    def submit(self, body, rev):
        return self.api("POST", "policy/changes", body, **{"If-Match": str(rev)})

    def confirm(self, operation, seconds=12):
        def progress():
            result = self.api("GET", "operations/" + operation["operation_id"])
            return result if result["applied_executors"] == result["required_executors"] else None
        return wait_for(progress, "execution barrier", seconds)


class Agent:
    def __init__(self, center, index, key, nat):
        self.index = index
        self.center = center
        self.net = center.nodes[index]
        self.home = center.root / f"node{index}"
        self.cmd = [center.exe, "--home", self.home]
        self.ip = f"198.18.42.{index+10}"
        self.endpoint = self.ip + ":31000"
        endpoint = [] if nat else ["--endpoint", self.endpoint]
        with self.net.enter():
            raw = subprocess.check_output([*self.cmd, "enroll", "--tenant", center.tenant,
                "--name", f"workstation-{index}", "--server", "https://" + center.addr + ":3001",
                "--grpc", "https://" + center.addr + ":28444", "--ca", center.home / "ca.pem",
                *endpoint], env={**os.environ, "MESHTERN_ENROLLMENT_KEY": key})
        result = json.loads(raw)
        check(result["status"] == "active", f"device {index} pending")
        self.id = result["device"]
        self.networks = {m["network"]: m["address"] for m in result["memberships"]}
        self.address = next(iter(self.networks.values()))
        self.proc = None
        self.port = None
        self.nat = nat

    def target(self, **options):
        network, = self.networks
        return {"kind": "device", "network": network, "device_id": self.id, **options}

    @property
    def target_id(self):
        network, = self.networks
        return f"device:{network}:{self.id}"

    def start(self, hosts=None, *, listen=None, tun=None, env=None):
        ipc = self.home / "service.json"
        ipc.unlink(missing_ok=True)
        cmd = [*self.cmd, "agent"]
        if tun:
            cmd.extend(["--tun", tun])
        if listen:
            cmd.extend(["--listen", listen])
        if hosts:
            cmd = ["unshare", "--mount", "--propagation", "private", "sh", "-ec",
                   'mount --bind "$1" /etc/hosts && shift && exec "$@"', "agent", hosts, *cmd]
        with self.net.enter():
            self.proc = subprocess.Popen(cmd, env=env)
        self.center.stack.callback(stop, self.proc)
        wait_for(lambda: ipc.exists() or self.proc.poll() is not None, "agent IPC startup")
        check(self.proc.poll() is None, "agent exited")
        self.service = json.loads(ipc.read_text())

    def local(self, action="status", expected=(), **data):
        check(self.proc.poll() is None, f"device {self.index} failed")
        with self.net.enter():
            conn = http.client.HTTPConnection("127.0.0.1", self.service["port"], timeout=5)
            try:
                return request(conn, "POST", "/local/v1", {"action": action, **data},
                               self.service["token"], expected)
            finally:
                conn.close()

    def ready(self, resource=None):
        status = self.local()
        if not status["control_online"]:
            return False
        if resource is None:
            return status
        return next((r for r in status["services"] if r["id"] == resource and r["reachable"]), None)

    def command(self, *args):
        with self.net.enter():
            return run(*args)

    def freeze(self, active=True, reject=False):
        if not reject:
            self.command("iptables", "-I" if active else "-D", "INPUT", "-p", "tcp", "--sport",
                         "28444", "-j", "DROP")
        self.command("iptables", "-I" if active else "-D", "OUTPUT", "-p", "tcp", "--dport",
                     "28444", "-j", "REJECT" if reject else "DROP", *(["--reject-with", "tcp-reset"] if reject else []))

    def tcp(self, addr, port, timeout=1):
        sock = self.net.socket(socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((addr, port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock


def resource(name, network, agents, **options):
    return {"action": "put_resource", "resource": {"id": name, "name": name, "network": network,
            "executors": [node.id for node in agents], **options}}


def rule(name, network, target, sources, services, hops=(), **options):
    spec = {"id": name, "network": network, "target": target, "subjects": {"devices": [s.id for s in sources]},
            "services": [{"protocol": p, "port": n} for p, n in services], **options}
    if hops:
        spec["via"] = {"hops": [h.id for h in hops], "max_hops": len(hops), "bytes_per_second": 8000000,
                       "quota_bytes": 100000000, "required": True}
    return {"action": "put_rule", "rule": spec}


def remove(name):
    return {"action": "remove_rule", "rule_id": name}


def listen(net, port, tcp=True, host="0.0.0.0"):
    sock = net.socket(socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    if tcp:
        sock.listen(256)
    return sock


def exchange(src, dst, ip, port=18443):
    with listen(dst.net, port) as server, src.tcp(ip, port, 2) as client:
        peer, addr = server.accept()
        with peer:
            client.sendall(b"hello")
            check(peer.recv(5) == b"hello", "wrong message")
            peer.sendall(b"reply")
            check(client.recv(5) == b"reply", "response missing")
            return addr[0]


def denied(src, ip, port):
    try:
        with src.tcp(ip, port, 0.4):
            raise AssertionError("unauthorized connection")
    except (TimeoutError, OSError):
        pass


def replay_gap(center, source, target, relays):
    ports = [18444, 18445]
    grants = [rule(f"service-{port}", center.net, target.target(), [source], [("tcp", port)], relays)
              for port in ports]
    added = center.confirm(center.policy(*grants))
    wait_for(lambda: source.local()["networks"][0]["revision"] >= added["policy_rev"], "initial grants")
    for port in ports:
        check(exchange(source, target, target.address, port) == source.address, "baseline missing")
    previous = target.local()["networks"][0]["sequence"]
    isolated = [source, target, *relays]
    for node in isolated:
        node.freeze()
    wait_for(lambda: all(not node.local()["control_online"] for node in isolated), "isolated control")
    operations = [center.policy(remove(f"service-{port}")) for port in ports]
    for operation in operations:
        check(operation["applied_executors"] == 0, "missing receipt counted")

        def offline(change=operation):
            result = center.api("GET", "operations/" + change["operation_id"])
            check(len(result["targets"]) == 1 + len(relays), "missing offline executor")
            return all(entry["state"] == "offline" and entry["last_applied_seq"] > 0
                       and entry["lease_not_after"] > change["accepted_at"] for entry in result["targets"])

        wait_for(offline, "offline executors and prior lease deadlines")
    for port in ports:
        check(exchange(source, target, target.address, port) == source.address, "ordinary lease lost")
    target.freeze(False)
    wait_for(lambda: target.ready() and
             target.local()["networks"][0]["revision"] >= operations[-1]["policy_rev"], "target resync")

    def target_receipt(operation):
        progress = center.api("GET", "operations/" + operation["operation_id"])
        return next((entry for entry in progress["targets"]
                     if entry["device_id"] == target.id and entry["applied_at"] is not None), None)

    receipts = [wait_for(lambda: target_receipt(op), "target receipt") for op in operations]
    seq = receipts[0]["view_seq"]
    check(seq > previous and receipts[1]["view_seq"] == seq, "two withdrawals need one new snapshot")
    restored = ms()

    def retained_ready():
        if not target.local("diagnose")["links"]:
            return False
        services = source.local()["services"]
        active = {service["services"][0]["port"] for service in services if service["reachable"]}
        return 18443 in active

    wait_for(retained_ready, "retained service after target resync")
    data_ready_ms = ms() - restored
    check(exchange(source, target, target.address) == source.address, "retained path missing")
    before = target.local("diagnose")["denied"]
    with listen(target.net, ports[0]), listen(target.net, ports[1]):
        for port in ports:
            denied(source, target.address, port)
    refused = target.local("diagnose")["denied"] - before
    check(refused >= len(ports), "no denials at the receiving endpoint")
    if relays:
        wait_for(lambda: {service["services"][0]["port"] for service in source.local()["services"]
                          if service["reachable"]} == {18443}, "withdrawn relay paths still reachable")
    check(not source.local()["control_online"], "sender updated during recovery")
    for node in relays:
        node.freeze(False)
    completed = [center.confirm(op) for op in operations]
    source.freeze(False)
    wait_for(lambda: source.ready(target.target_id) and len(source.local()["services"]) == 1, "retained path")
    check(exchange(source, target, target.address) == source.address, "unrelated service lost")
    emit("snapshot_gap", case="T07", result="ok", hops=len(relays), old_seq=previous, new_seq=seq,
         withdrawn=ports, rejected=refused, data_ready_ms=data_ready_ms,
         required=[op["required_executors"] for op in completed],
         confirmed=[op["applied_executors"] for op in completed], retained=True)


def recover_service(center, source, target):
    snapshot = center.root / "granted.db"
    run(*center.cmd, "backup", snapshot)
    center.confirm(center.policy(remove("files")))
    wait_for(lambda: not source.ready(target.target_id), "service withdrawal before restore")
    with listen(target.net, 18443):
        denied(source, target.address, 18443)
    stop(center.server)
    recovered = json.loads(run(*center.cmd, "recover", snapshot))
    check(recovered["epoch"] == 2, "recovery epoch")
    password = secrets.token_urlsafe(24)
    subprocess.run([*center.cmd, "recover-admin", center.tenant, "owner"], check=True,
                   env={**os.environ, "MESHTERN_PASSWORD": password}, stdout=subprocess.DEVNULL)
    center.start()
    center.api("GET", "inventory", expected=(401,))
    center.token = center.login("owner", password)
    inventory = center.api("GET", "inventory")
    check(not inventory["rules"], "restored an old rule")
    check(all(d["status"] == "revoked" for d in inventory["devices"]), "old device active")
    for node in (source, target):
        stop(node.proc)
        with node.net.enter():
            attempt = subprocess.run([*node.cmd, "announce", node.endpoint], capture_output=True)
        check(attempt.returncode != 0, "pre-recovery certificate accepted")
        node.start()
    with listen(target.net, 18443):
        for _ in range(8):
            denied(source, target.address, 18443)
            check(not source.local()["networks"] and not target.local()["networks"], "old view restored")
            time.sleep(0.25)
    emit("recovery", case="L08", epoch=recovered["epoch"], rules=len(inventory["rules"]),
         revoked=len(inventory["devices"]), fresh_sessions=0, result="ok")


def smoke(exe, hops=0, nat=False, recovery=False, gap=False, remap=False):
    with ExitStack() as stack:
        center = Center(stack, exe, 3 + hops, nat)
        if remap:
            for index, router in enumerate(center.gateways[:2], 1):
                with router.enter():
                    run("iptables", "-t", "nat", "-I", "POSTROUTING", "-o", "wan", "-p", "udp",
                        "--sport", "31000", "-j", "SNAT", "--to-source", f"198.18.42.{index+10}:{42000+index}")
                    run("iptables", "-t", "mangle", "-A", "PREROUTING", "-i", "wan", "-p", "udp",
                        "--dport", str(42000+index), "-s", f"198.18.42.{13-index}")
        other = center.network("research", "100.75.1.0/24")
        a = center.enroll(1, nat=nat)
        b = center.enroll(2, [other], nat=nat)
        c = center.enroll(3, [center.net, other], nat=nat)
        relays = [center.enroll(i + 4, relay=True) for i in range(hops)]
        for agent in center.devices.values():
            agent.start()
        if nat:
            wait_for(lambda: all(agent.ready() for agent in center.devices.values()), "local announcements")
        started = ms()
        op = center.policy(rule("files", center.net, b.target(names=["nas.work.test"]),
                                [a], [("tcp", 18443)], relays))
        center.confirm(op)
        route = wait_for(lambda: a.ready(b.target_id), "ready path")
        check(route["path"] == ("relay" if hops else "direct"), "wrong path")
        check(route["same_owner"], "personal peer ownership missing")
        check(route["relay_name"] == ("workstation-4" if hops else None), "incorrect relay name")
        if nat:
            check(route["transport"] == "udp", "NAT did not use UDP")
            check(not c.local("diagnose")["links"], "unrelated NAT peer acquired a tunnel")
            direct_packets = []
            if remap:
                for router in center.gateways[:2]:
                    with router.enter():
                        counters = run("iptables", "-t", "mangle", "-nvxL", "PREROUTING")
                        direct_packets.append(int(counters.splitlines()[-1].split()[0]))
                check(all(n == 0 if hops else n > 0 for n in direct_packets), "unexpected NAT peer packets")
            emit("discovery", public_endpoints_supplied=False, local_port=31000,
                 translated_ports=[42001, 42002] if remap else [31000, 31000],
                 direct_packets=direct_packets, establishment_ms=ms()-started,
                 path=route["path"], transport=route["transport"])
        wait_for(lambda: c.ready() and len(c.local()["networks"]) == 2, "two networks")
        check(not c.local()["services"], "unrelated peer disclosed")
        source = exchange(a, b, b.address)
        check(source == a.address, "identity mismatch")
        with listen(a.net, 18443), listen(b.net, 18022):
            denied(b, a.address, 18443)
            denied(a, b.address, 18022)
            denied(c, b.address, 18022)
        check(a.local("diagnose", resource=b.target_id)["status"] == "resource_unavailable", "NAS health")
        check(a.local("diagnose", resource="other")["status"] == "not_authorized", "ungranted health")
        check(a.local("disconnect")["connected"] is False, "disconnect")
        a.local("connect")
        wait_for(lambda: a.ready(b.target_id), "reconnect")
        check(exchange(a, b, b.address) == a.address, "reconnected source")
        with listen(b.net, 18443) as listener:
            kept = stack.enter_context(a.tcp(b.address, 18443, 3))
            receiver = stack.enter_context(listener.accept()[0])
            receiver.settimeout(3)
        kept.sendall(b"a")
        check(receiver.recv(1) == b"a", "missing retained baseline")
        seq = a.local()["networks"][0]["sequence"]
        a.freeze()
        # Online status expires after 3 s. The control stream keeps probing for up to 6 s.
        wait_for(lambda: not a.local()["networks"][0]["online"], "missing control probes", 4)
        check(exchange(a, b, b.address) == a.address, "ordinary lease interrupted during probe grace")
        wait_for(lambda: a.local()["networks"][0]["disconnected_for_ms"] is not None,
                 "stream closed after control deadline", 4)
        check(exchange(a, b, b.address) == a.address, "ordinary lease interrupted")
        start = ms()
        a.freeze(False)
        wait_for(lambda: a.ready(b.target_id) and a.local()["networks"][0]["sequence"] > seq,
                 "fresh snapshot after a silent control link", 10)
        resumed = ms() - start
        kept.sendall(b"b")
        check(receiver.recv(1) == b"b", "control resumption discarded the existing TCP session")
        receiver.sendall(b"c")
        check(kept.recv(1) == b"c", "resumed TCP reply missing")
        check(exchange(a, b, b.address) == a.address, "data path after control resume")
        emit("smoke", resume_ms=resumed, fresh_snapshot=True, retained_tcp=True, result="ok", networks=2, path=route["path"], hops=hops, nat=nat,
             source=source, target=b.address, reverse=False, other_service=False, unrelated=False,
             relay_counters=[r.local("diagnose")["relay_forwarded"] for r in relays])
        if gap:
            replay_gap(center, a, b, relays)
        if recovery:
            recover_service(center, a, b)


if __name__ == "__main__":
    smoke(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0,
          "--nat" in sys.argv or "--nat-remap" in sys.argv, "--recovery" in sys.argv,
          "--gap" in sys.argv, "--nat-remap" in sys.argv)
