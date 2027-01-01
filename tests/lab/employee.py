"""Drive the employee IPC and the CLI against a real controller, agent and service."""

from contextlib import ExitStack, closing
import http.client
import json
import secrets
import signal
import subprocess
import sys

from mesh import Agent, Center, check, emit, exchange, listen, remove, request, resource, rule, stop, wait_for
from sites import Site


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
                "--server", f"https://{self.center.addr}:3001", "--name", "intern-laptop"])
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
        signed_out = {"state": "signed_out", "server": f"https://{center.addr}:3001",
                      "grpc": f"https://{center.addr}:28444", "configured": True}
        before_login = {**signed_out, "grpc": None}
        check(user.local() == before_login, "server before authentication")
        user.local("fetch_captcha", expected=(502,))
        user.local("sign_in", login="lin", password=credentials["lin"], expected=(502,))
        user.local("start_sso", expected=(502,))
        configured = user.local("configure_server", server=signed_out["server"],
                                ca=(center.home / "ca.pem").read_text())
        check(configured == {**before_login, "organization": "Workshop", "captcha_required": False},
              "server discovery")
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
                credential = next(k for k in inventory["credentials"] if k["owner"] == owner
                                  and not k["disabled"] and k["remaining"] > 0)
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
        center.confirm(center.policy(rule("share", center.net, nas.target(names=["nas.bj.mesh"]),
                                          [user], [("tcp", 18443)])))
        wait_for(lambda: user.ready(nas.target_id), "employee authorized")
        exchange(user, nas, nas.address)
        reopened = json.loads(user.cli("status").stdout)
        check(reopened["device"] == initial["device"] and reopened["connected"], "closed client lost session")
        check("nas.bj.mesh" in reopened["services"][0]["names"], "alias missing")
        before = reopened["services"][0]
        center.api("PUT", f"devices/{nas.id}", {"name": "家庭存储"})
        wait_for(lambda: (user.ready(nas.target_id) or {}).get("name") == "家庭存储", "live display name")
        center.api("PUT", f"devices/{user.id}", {"name": "测试电脑"})
        check(not user.local("disconnect")["connected"], "disconnect")
        user.local("connect")
        after = wait_for(lambda: user.ready(nas.target_id), "reconnect")
        check(after["name"] == "家庭存储" and all(after[key] == before[key] for key in ("id", "names", "address", "services")),
              "rename changed the device destination, DNS or service grant")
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
        absent = user.local("diagnose", resource=nas.target_id)
        check(absent["control_online"] and absent["status"] == "resource_unavailable", "NAS failed")
        check(user.local("diagnose", resource="unknown")["status"] == "not_authorized", "leaked target")
        with listen(nas.net, 18443):
            good = json.loads(user.cli("diagnose", nas.target_id).stdout)
        check(good["status"] == "resource_reachable", "diagnose service")
        check(not any(k in json.dumps(good) for k in ["token", "private", "login", "certificate", nas.id]),
              "sensitive field exported")
        emit("employee", case="T35", results=[absent["status"],good["status"],"not_authorized"], result="ok")
        check(user.local("sign_out") == signed_out, "logout")
        center.api("PUT", "groups/zhou", {"networks": [center.net], "approval": "manual"})
        second = sign_in("zhou", manual=True)
        check(second["services"] == [] and second["device"] != initial["device"], "old service list")
        diag = user.local("diagnose", resource=nas.target_id)
        check(diag["status"]=="not_authorized" and diag["delivered"]==0 and diag["links"]==0, "old stats")
        user.local("auto_connect", enabled=False)
        user.proc.send_signal(signal.SIGINT)
        check(user.proc.wait(timeout=5) == 0, "service stop")
        user.command("ip", "link", "set", "wan", "down")
        user.start()
        restored = user.local()
        check(not restored["connected"] and restored["device"] == second["device"], "restart preferences")
        wait_for(lambda: user.local()["error"] == "control_unavailable", "offline startup")
        user.command("ip", "link", "set", "wan", "up")
        wait_for(user.ready, "control resumed without restarting the service")
        failure = user.ipc / "last-failure.json"
        check(not failure.exists(), "ordinary control outage recorded as a worker exit")
        user.local("sign_out")
        check(sign_in("lin")["device"]==initial["device"], "repeat login consumed another key")
        device = next(d for d in center.api("GET", "inventory")["devices"] if d["id"] == user.id)
        check(device["name"] == "测试电脑" and device["hostname"] == "intern-laptop", "login lost the display name")
        emit("employee", case="T32", isolated=True, preference_restored=True, result="ok")

        center.confirm(center.api("POST", f"devices/{user.id}/revoke"))
        wait_for(lambda: user.local()["error"] == "device_revoked", "explicit revocation")
        user.local("sign_out")
        check(sign_in("lin", manual=True)["device"] != initial["device"], "reused revoked identity")
        center.api("PUT", "groups/lin", {"networks": [center.net], "exit": "choose"})
        share = rule("share", center.net, nas.target(names=["nas.bj.mesh"]), [user], [("tcp", 18443)])
        share["rule"]["subjects"]["compliant"] = True
        center.api("PUT", f"devices/{user.id}/posture", {"tags": [], "compliant": True})
        center.confirm(center.policy(share))
        wait_for(lambda: user.ready(nas.target_id), "new identity received access")
        exchange(user, nas, nas.address)
        emit("employee", case="offline_reapproval", offline_start=True, reapproved=True, traffic=True, result="ok")

        def check_offline_delivery(path, update, kind):
            nas.freeze()
            wait_for(lambda: not nas.local()["control_online"], "NAS disconnected")
            operation = center.api("PUT", path, update)

            def offline():
                result = center.api("GET", "operations/" + operation["operation_id"])
                return next((item for item in result["targets"]
                             if item["device_id"] == nas.id and item["state"] == "offline"), None)

            target = wait_for(offline, "offline " + kind)
            check(target["last_applied_seq"] > 0 and target["lease_not_after"] > operation["accepted_at"],
                  "offline lease information")
            nas.freeze(False)
            applied = center.confirm(operation)["targets"]
            check(all(item["state"] == "applied" for item in applied), "missing receipt")
            emit("employee", case="offline_delivery", kind=kind, offline=True, confirmed=len(applied),
                 lease_bound_ms=target["lease_not_after"] - operation["accepted_at"], result="ok")

        check_offline_delivery(f"devices/{user.id}/posture", {"tags": [], "compliant": False}, "posture")
        center.confirm(center.api("PUT", f"devices/{user.id}/posture", {"tags": [], "compliant": True}))

        isp = Site(stack, "isp", "203.0.113")
        isp.internet()
        isp.attach(user.net, 100)
        user.command("ip", "route", "add", "192.0.2.0/24", "via", "203.0.113.10")
        exit_node = isp.gateway(center, 3, True)
        exit_node.start()
        center.confirm(center.policy(
            resource("world", center.net, [exit_node], kind="exit", mapped="0.0.0.0/0"),
            rule("global", center.net, {"kind": "exit", "id": "world"}, [user], [("tcp", 18443)])))
        wait_for(lambda: user.ready("world"), "personal exit")
        user.local("exit", resource="world")
        check(exchange(user, isp, "192.0.2.10") == "203.0.113.3", "personal exit missing")
        for invalid in ("missing", nas.target_id):
            center.api("PUT", "groups/lin", {"networks": [center.net], "force_exit": invalid},
                       expected=(400,))
        center.api("PUT", "groups/lin", {"networks": [center.net], "force_exit": "world"})
        wait_for(lambda: user.local()["exit_status"] == "managed", "forced exit")
        for change in ({"action": "remove_resource", "resource_id": "world"},
                       resource("world", center.net, [exit_node], kind="subnet", backend="192.168.9.0/24")):
            center.api("POST", "policy/preview", {"changes": [remove("global"), change]},
                       expected=(409,))
        check(user.local()["sign_out_locked"], "service advertised a blocked sign-out")
        before = (user.home / "active.json").read_bytes()
        user.command("ip", "link", "delete", "dev", "MeshTern")
        wait_for(lambda: user.local("status", expected=(200, 503)) == 503, "stopped desktop agent", 3)
        stopped = json.loads(failure.read_text())
        check(set(stopped) == {"at_ms", "worker", "stage", "code", "io_kind", "os_code"}
              and stopped["worker"] == "tunnel" and stopped["stage"] == "tun_read"
              and stopped["code"] == "io" and isinstance(stopped["os_code"], int),
              "missing or unsafe tunnel failure record")
        user.local("sign_out", expected=(503,))
        check((user.home / "active.json").read_bytes() == before, "lost managed selection")
        check("meshtern_MeshTern" in user.command("nft", "list", "tables"), "unguarded agent failure")
        user.local("connect")
        wait_for(lambda: user.ready("world") and user.local()["sign_out_locked"], "managed reconnect")
        check(json.loads(failure.read_text()) == stopped, "reconnect discarded the tunnel error")
        check(exchange(user, isp, "192.0.2.10") == "203.0.113.3", "managed tunnel did not resume")
        user.proc.send_signal(signal.SIGINT)
        check(user.proc.wait(timeout=5) == 0, "managed service stop")
        with listen(user.net, 31000, False):
            user.start()
            user.local("status", expected=(503,))
            startup = json.loads(failure.read_text())
            check(startup["worker"] == "startup" and startup["io_kind"] == "AddrInUse"
                  and startup["at_ms"] >= stopped["at_ms"], "startup error not recorded")
            user.local("connect", expected=(503,))
            check(json.loads(failure.read_text())["worker"] == "restart", "restart error not recorded")
            user.local("sign_out", expected=(503,))
            check((user.home / "active.json").read_bytes() == before, "startup lost managed selection")
        user.local("connect")
        wait_for(lambda: user.ready("world") and user.local()["sign_out_locked"], "startup recovery")
        user.local("sign_out", expected=(403,))
        center.api("PUT", "groups/lin", {"networks": [center.net], "exit": "choose"})
        wait_for(lambda: user.local()["exit_control"] == "choose", "personal exit restored")
        check(not user.local()["sign_out_locked"], "service did not release sign-out")
        second = center.network("second", "10.200.0.0/24")
        center.api("PUT", "groups/lin", {"networks": [center.net, second], "exit": "choose"})
        wait_for(lambda: user.ready("world"), "personal exit available")
        user.local("exit", resource="world")
        check(exchange(user, isp, "192.0.2.10") == "203.0.113.3", "personal exit before switch")
        switched = user.local("switch_network", network=second)
        check(switched["exit_status"] == "local", "old exit still active")
        check(switched["device"] == user.id, "switch changed identity")
        wait_for(lambda: user.ready() and user.local()["networks"][0]["id"] == second, "new network")
        check(not user.local()["sign_out_locked"], "old exit guard")
        check(user.local()["selected_exit"] is None, "old exit selected")
        check("meshtern_" not in user.command("nft", "list", "tables"), "switch left personal guards")
        user.local("disconnect")
        user.local("connect")
        check(user.local()["exit_status"] == "local", "personal exit returned on reconnect")
        user.local("switch_network", network=center.net)
        wait_for(lambda: user.ready(nas.target_id), "original network restored")
        check(user.local()["selected_exit"] is None, "old personal exit restored")
        user.local("switch_network", network=center.net)
        user.local("switch_network", network=second, expected=(429,))
        emit("employee", case="switch_personal_exit", device_reused=True, rate_limited=True, result="ok")
        user.local("sign_out")
        check("meshtern_" not in user.command("nft", "list", "tables"), "sign-out left persistent guards")
        check(exchange(user, isp, "192.0.2.10") == "203.0.113.100", "direct LAN not restored")
        emit("employee", case="managed_signout", managed_blocked=True, personal_released=True, result="ok")
        check_offline_delivery(f"accounts/{initial['owner']}", {"groups": ["lin"], "active": False},
                               "account_disabled")


if __name__=="__main__":
    scenario(sys.argv[1])
