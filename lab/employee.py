"""Drive the employee IPC and the CLI against a real controller, agent and service."""

from contextlib import ExitStack, closing
import http.client
import json
import secrets
import signal
import subprocess
import sys

from mesh import Agent, Center, check, emit, exchange, listen, request, resource, rule, stop, wait_for


class Employee(Agent):
    def __init__(self, center):
        self.center = center
        self.index = 1
        self.net = center.nodes[1]
        self.home = center.root / "employee"
        self.ipc = self.home / "ipc"
        self.cmd = [center.exe, "--home", self.ipc]
        self.start()

    def start(self):
        with self.net.enter():
            self.proc = subprocess.Popen([self.center.exe, "--home", self.home, "desktop",
                "--server", f"https://{self.center.addr}:8443", "--grpc", f"https://{self.center.addr}:8444",
                "--ca", self.center.home / "ca.pem", "--name", "intern-laptop"])
        self.center.stack.callback(stop, self.proc)
        path = self.ipc / "service.json"
        wait_for(path.exists, "desktop IPC")
        self.service = json.loads(path.read_text())

    def cli(self, *args):
        with self.net.enter():
            return subprocess.run([*self.cmd, *args], capture_output=True, text=True, timeout=6)


def scenario(exe):
    with ExitStack() as stack:
        center = Center(stack, exe)
        credentials = {name: secrets.token_urlsafe(24) for name in ("lin", "zhou")}
        for name, password in credentials.items():
            center.api("PUT", f"groups/{name}", {"networks": [center.net]})
            center.api("POST", "accounts", {"login": name, "password": password,
                                            "role": "member", "groups": [name]})
        nas = center.enroll(2)
        nas.start()
        user = Employee(center)
        check(user.local() == {"state": "signed_out"}, "profile reused")
        with user.net.enter():
            with closing(http.client.HTTPConnection("127.0.0.1", user.service["port"])) as conn:
                request(conn, "POST", "/local/v1", {"action": "status"}, None, (401,))
                request(conn, "POST", "/local/v1", {"action": "status"}, user.service["token"],
                        (403,), Origin="https://untrusted.invalid")

        def sign_in(name, manual=False):
            choice = user.local("sign_in", login=name, password=credentials[name], tenant=center.tenant)
            check(choice["state"] == "choose" and [n["id"] for n in choice["networks"]] == [center.net],
                  "unexpected scope")
            user.local("join", network="outside", expected=(422,))
            if manual:
                first = user.local("join", network=center.net)
                check(first["state"] == "pending", "manual approval bypass")
                inventory = center.api("GET", "inventory")
                owner = inventory["pending"][0]["owner"]
                credential = next(k for k in inventory["credentials"] if k["owner"] == owner)
                center.api("DELETE", "enrollment-keys/" + credential["id"])
                user.local("join", network=center.net, expected=(422,))
                pending = user.local("join", network=center.net)
                check(pending["state"] == "pending" and pending != first, "stale credential reused")
                center.api("POST", "enrollments/" + pending["request"] + "/approve")
            accepted = user.local("join", network=center.net)
            check(accepted["state"] == "active" and accepted["login"] == name, "registration")
            user.id = accepted["device"]
            return wait_for(user.ready, "employee online")

        initial = sign_in("lin")
        center.confirm(center.policy(resource("nas", center.net, [nas], names=["nas.bj.mesh"]),
                                     rule("share", center.net, "nas", [user], [("tcp", 18443)])))
        wait_for(lambda: user.ready("nas"), "employee authorized")
        exchange(user, nas, nas.address)
        reopened = json.loads(user.cli("status").stdout)
        check(reopened["device"] == initial["device"] and reopened["connected"], "closed client lost session")
        check(reopened["services"][0]["names"][0] == "nas.bj.mesh", "alias missing")
        check(not user.local("disconnect")["connected"], "disconnect")
        user.local("connect")
        wait_for(lambda: user.ready("nas"), "reconnect")
        exchange(user, nas, nas.address)
        emit("employee", case="T30", backend="Linux", device_reused=True, traffic=True, result="ok")
        for permission in ("locked", "hidden"):
            center.api("PUT", "groups/lin", {"networks": [center.net], "exit": permission})
            wait_for(lambda: user.local()["exit_control"] == permission, "group changed")
            user.local("exit", resource=None, expected=(403,))
            cli = user.cli("exit")
            check(cli.returncode != 0 and "403" in cli.stderr, "CLI bypassed group")
            check(user.local()["selected_exit"] is None, "unauthorized selection")
        emit("employee", case="T31", ipc=[403,403], cli=[403,403], result="ok")
        absent = user.local("diagnose", resource="nas")
        check(absent["control_online"] and absent["status"] == "resource_unavailable", "NAS failed")
        check(user.local("diagnose", resource="unknown")["status"] == "not_authorized", "leaked target")
        with listen(nas.net, 18443):
            good = json.loads(user.cli("diagnose", "nas").stdout)
        check(good["status"] == "resource_reachable", "diagnose service")
        check(not any(k in json.dumps(good) for k in ["token", "private", "login", "certificate", nas.id]),
              "sensitive field exported")
        emit("employee", case="T35", results=[absent["status"],good["status"],"not_authorized"], result="ok")
        check(user.local("sign_out") == {"state":"signed_out"}, "logout")
        center.api("PUT", "groups/zhou", {"networks": [center.net], "approval": "manual"})
        second = sign_in("zhou", manual=True)
        check(second["services"] == [] and second["device"] != initial["device"], "old service list")
        diag = user.local("diagnose", resource="nas")
        check(diag["status"]=="not_authorized" and diag["delivered"]==0 and diag["links"]==0, "old stats")
        user.local("auto_connect", enabled=False)
        user.proc.send_signal(signal.SIGINT)
        check(user.proc.wait(timeout=5) == 0, "service stop")
        user.start()
        restored = user.local()
        check(not restored["connected"] and restored["device"] == second["device"], "restart preferences")
        user.local("sign_out")
        check(sign_in("lin")["device"]==initial["device"], "repeat login consumed another key")
        emit("employee", case="T32", isolated=True, preference_restored=True, result="ok")


if __name__=="__main__":
    scenario(sys.argv[1])
