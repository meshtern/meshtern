"""Exercise an installed community executable on loopback without administrator rights."""
import argparse
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    args = argparse.ArgumentParser()
    args.add_argument("executable")
    args.add_argument("--runner", nargs="+", default=[])
    options = args.parse_args()
    exe = [*options.runner, str(Path(options.executable).resolve())]
    work = tempfile.TemporaryDirectory(prefix="meshtern-smoke-")
    root = Path(work.name)
    server, client = root / "center", root / "client"
    env = {k: v for k, v in os.environ.items() if not k.startswith("MESHTERN_")}
    env.update(MESHTERN_URL=f"https://127.0.0.1:{port()}", MESHTERN_GRPC=f"https://127.0.0.1:{port()}",
               MESHTERN_CA=str(server / "ca.pem"), MESHTERN_PASSWORD=secrets.token_urlsafe(24))

    def call(*words, home=server, body=None, fail=False):
        result = subprocess.run([*exe, "--home", home, *words], input=json.dumps(body), capture_output=True,
                                encoding="utf-8", env=env, timeout=40)
        if fail:
            assert result.returncode, "unexpected success"
            return result.stderr
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout or "null")

    def api(method, path, body=None, *, operator=False, fail=False, extra=()):
        args = ["api", method, path, *extra]
        if body is not None:
            args += ["--input", "-"]
        if operator:
            args += ["--token-file", server / "operator.token"]
        return call(*args, body=body, fail=fail)

    @contextmanager
    def serve():
        command = [*exe, "--home", server, "serve", "--https", env["MESHTERN_URL"][8:], "--grpc", env["MESHTERN_GRPC"][8:]]
        proc = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 40
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    if api("GET", "health")["ready"]:
                        yield
                        return
                except RuntimeError:
                    time.sleep(0.1)
            if proc.poll() is None:
                raise TimeoutError("server startup")
            raise RuntimeError(proc.stderr.read().decode())
        finally:
            proc.terminate()
            proc.wait(timeout=10)

    call("init")
    with serve():
        owner = api("POST", "tenants", {"name": "Lab", "login": "owner", "password": env["MESHTERN_PASSWORD"]}, operator=True)
        t = owner["tenant"]
        base = "tenants/" + t
        assert "401" in api("GET", base + "/inventory", operator=True, fail=True)
        call("login", t, "owner")
        net = api("POST", base + "/networks", {"name": "office", "pool": {"cidr": "100.72.0.0/24"}})["id"]
        credential = api("POST", base + "/enrollment-keys", {"kind": "setup", "uses": 1, "owner": owner["id"],
                         "networks": [net], "expires": int(time.time() * 1000) + 120000})
        env["MESHTERN_ENROLLMENT_KEY"] = credential["key"]
        enrollment = call("enroll", "--tenant", t, "--name", "client", "--endpoint", "127.0.0.1:31000", home=client)
        assert enrollment["status"] == "active"
        old = (client / "device.json").read_bytes()
        # The CLI does not start a control stream. A second rotation retires the original slot.
        for binding in (2, 3):
            rotation = call("rotate", home=client)
            assert rotation["binding"] == binding and rotation["memberships"] == enrollment["memberships"]
        previous = root / "old"
        previous.mkdir()
        (previous / "device.json").write_bytes(old)
        call("announce", "127.0.0.1:31001", home=previous, fail=True)
        call("announce", "127.0.0.1:31001", home=client)
        backup = root / "before.db"
        call("backup", backup)
        assert "Stop the running service" in call("recover", backup, fail=True)
        device = enrollment["device"]
        api("POST", f"{base}/devices/{device}/revoke")
        call("announce", "127.0.0.1:31001", home=client, fail=True)
    with serve():
        assert api("GET", base + "/inventory")["devices"][0]["status"] == "revoked"
    assert call("recover", backup)["epoch"] == 2
    env["MESHTERN_PASSWORD"] = secrets.token_urlsafe(24)
    call("recover-admin", t, "owner")
    call("recover-admin", t, "owner", fail=True)
    with serve():
        api("GET", base + "/inventory", fail=True)
        call("login", t, "owner")
        inventory = api("GET", base + "/inventory")
        assert inventory["devices"][0]["status"] == "revoked"
        assert not inventory["rules"]
        call("announce", "127.0.0.1:31001", home=client, fail=True)
        call("enroll", "--tenant", t, "--name", "replacement", home=root / "new", fail=True)
    print(json.dumps({"host": platform.system(), "arch": platform.machine(), "emulated": bool(options.runner),
                      "checks": ["init", "login", "enroll", "rotate", "old_cert", "restart", "offline_recovery", "revoked_after_restore"],
                      "result": "ok"}))
    work.cleanup()


if __name__ == "__main__":
    main()
