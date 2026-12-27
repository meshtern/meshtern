"""Exercise native Windows employee IPC, manual admission and packaged window lifecycle on loopback."""
import ctypes
from ctypes import wintypes
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from lifecycle import port


def until(condition):
    end = time.monotonic() + 20
    while not condition():
        if time.monotonic() > end:
            raise TimeoutError(condition.__name__)
        time.sleep(.1)


def launch(stack, argv, env, cwd):
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)

    stack.callback(stop)
    return proc


def exercise_window(stack, exe, env):
    user = ctypes.windll.user32
    user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user.IsWindowVisible.argtypes = [wintypes.HWND]
    user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    gui = launch(stack, [exe], env, exe.parent)
    matches = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def inspect(hwnd, _):
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid))
        if pid.value == gui.pid and user.IsWindowVisible(hwnd):
            text = ctypes.create_unicode_buffer(50)
            user.GetWindowTextW(hwnd, text, len(text))
            if text.value == "MeshTern":
                matches.append(hwnd)
        return True

    def visible():
        matches.clear()
        user.EnumWindows(inspect, 0)
        return bool(matches)

    until(visible)
    user.PostMessageW(matches[0], 0x0010, 0, 0)
    until(lambda: not visible())
    assert gui.poll() is None
    other = launch(stack, [exe], env, exe.parent)
    assert other.wait(timeout=8) == 0
    until(visible)
    assert gui.poll() is None


def main():
    exe = Path(sys.argv[1]).resolve()
    source = Path(__file__).resolve().parents[2] / "apps/desktop"
    with tempfile.TemporaryDirectory(prefix="meshtern-gui-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        app = root / "client"
        server = root / "center"
        ipc = root / "MeshTern" / "ipc"
        env = {k: v for k, v in os.environ.items() if not k.startswith("MESHTERN_")}
        env.update(MESHTERN_URL=f"https://127.0.0.1:{port()}", MESHTERN_GRPC=f"https://127.0.0.1:{port()}",
                   MESHTERN_CA=str(server / "ca.pem"), MESHTERN_PASSWORD=secrets.token_urlsafe(24))
        employee = secrets.token_urlsafe(20)

        def cli(*args, home=server, body=None):
            result = subprocess.run([exe, "--home", home, *args], env=env, capture_output=True, timeout=15,
                                    encoding="utf-8", input=json.dumps(body))
            if result.returncode:
                raise RuntimeError(result.stderr)
            return json.loads(result.stdout or "null")

        def api(method, path, body=None, operator=False):
            args = ["--input", "-"] if body else []
            if operator:
                args.extend(["--token-file", server / "operator.token"])
            return cli("api", method, path, *args, body=body)

        def ready():
            try:
                return api("GET", "health")["ready"]
            except RuntimeError:
                return False

        cli("init")
        launch(stack, [exe, "--home", server, "serve", "--https", env["MESHTERN_URL"][8:],
                       "--grpc", env["MESHTERN_GRPC"][8:]], env, root)
        until(ready)
        tenant = api("POST", "tenants", {"name": "Lab", "login": "owner", "password": env["MESHTERN_PASSWORD"]}, True)["tenant"]
        cli("login", tenant, "owner")
        base = "tenants/" + tenant
        net = api("POST", base + "/networks", {"name": "Office", "pool": {"cidr": "100.72.0.0/24"}})["id"]
        api("PUT", base + "/groups/team", {"networks": [net], "approval": "manual"})
        api("POST", base + "/accounts", {"role": "member", "groups": ["team"], "login": "employee", "password": employee})
        launch(stack, [exe, "--home", root / "service", "desktop", "--ipc", ipc], env, root)
        until((ipc / "service.json").exists)
        assert cli("status", home=ipc)["state"] == "signed_out"

        shutil.copytree(source, app, ignore=shutil.ignore_patterns(".nsh", "target", "*.test.tsx", "tests"))
        manifest = app / "nsh.json"
        config = json.loads(manifest.read_text(encoding="utf-8"))
        config["id"] = "org.meshtern.ui.smoke"
        config["capabilities"]["fs"]["read"] = [ipc.as_posix()]
        manifest.write_text(json.dumps(config), encoding="utf-8")
        env["PROGRAMDATA"] = str(root)
        spec = """
import { test, open } from "nsh/test";
test("native employee service", async () => {
  const app = await open("./ENTRY", { network: "live" });
  await app.waitFor("登录组织");
  await app.type("id:账号", "employee");
  await app.type("id:密码", "PASSWORD");
  await app.press("label:登录");
  await app.waitFor("Office");
  await app.press("加入");
  await app.waitFor("查看审批结果");
});
"""
        live = spec.replace("ENTRY", config["entry"]).replace("PASSWORD", employee)
        (app / "Live.test.tsx").write_text(live, encoding="utf-8")
        subprocess.run(["nsh", "test", "--target", "windows", "Live.test.tsx"], cwd=app, env=env, check=True, timeout=90)
        assert cli("status", home=ipc)["state"] == "choose"
        assert len(api("GET", base + "/inventory")["pending"]) == 1
        subprocess.run(["nsh", "package", "--target", "windows"], cwd=app, check=True, timeout=120)
        exercise_window(stack, app / ".nsh/out/MeshTern/MeshTern.exe", env)
        assert cli("status", home=ipc)["state"] == "choose"
        print(json.dumps(dict(native_login=True, manual_request=True, hide=True, single_instance_reopen=True, tun=False)))


if __name__ == "__main__":
    main()
