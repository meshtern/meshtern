# MeshTern for Windows

The NSH window and tray control a long-running MeshTern service. The service owns the identity, verified control connection and tunnel. Closing the window hides it. Signing out clears the displayed account and disconnects the service. An enforced exit or an existing guard whose policy is still unknown blocks sign-out until the service can verify that the administrator released the restriction.

To change the management server, sign out and open **Server settings**. Enter the HTTPS origin or paste a `meshtern://connect` link from the console’s Devices page. Use **Advanced options** for a gRPC override or a self-signed server’s public CA in PEM format. **Save and connect** checks the organization and stores the discovered configuration in `remote.json` in the private service home. Subsequent service starts use this configuration before the installation defaults.

After device revocation, sign in again and choose the network to request a new device identity. The organization's admission rules apply again. If network protection blocks sign-out, the client directs the employee to the administrator for re-registration. Resource details show the protocol for the local hop, including the first hop of a relayed connection. Diagnostics distinguish incompatible tunnel settings, duplicate endpoints and local subnet conflicts.

If a tunnel worker stops, use **Reconnect** to restart it with the selected profile. The service keeps the active account and existing exit protection until it can check policy again.

## Build and check

Use NSH 0.10.0 on Windows. Run in `apps/desktop/` with `nsh` on PATH. [nsh.json](nsh.json) selects [src/app/App.tsx](src/app/App.tsx) as the entry. NSH searches for tests under the entry directory by default, so pass the test file explicitly. See the [desktop design](../../docs/design/desktop.md) for window and tray behavior.

```powershell
nsh check
nsh build
nsh test tests/App.test.tsx
nsh test --target windows tests/App.test.tsx
nsh package --target windows
```

The portable package is `.nsh/out/MeshTern.zip`. The package can use the prebuilt NSH runner. The optional Inno Setup installer requires Inno Setup 6. NSH tests exercise the native UI and headless rendering against controlled service responses. For the live service check, run from the repository root.

```powershell
python tests/lab/windows.py target/x86_64-pc-windows-gnu/debug/meshtern.exe
```

The live check creates a temporary control center and foreground desktop service on loopback, submits a real manual enrollment, and checks single-instance behavior with the packaged app. The test stops before creating a tunnel. The Linux namespace test `tests/lab/employee.py` exercises traffic through the corresponding service.

## Install on a new machine

Build the Windows agent with the engine enabled, obtain the correct architecture of the Wintun DLL and copy the public CA from the control center. Choose the Windows account that can control this deployment. From an elevated PowerShell window, run the following from the repository root with your own paths and origins.

```powershell
.\deploy\install-service.ps1 -Agent .\service\meshtern.exe -Wintun .\wintun.dll -Ca .\ca.pem -Server https://vpn.example.org:3001 -Grpc https://vpn.example.org:28444 -Employee 'CONTOSO\employee'
```

The script refuses an existing deployment and supports `-WhatIf`. It creates an automatic Windows service, protects service data under `%ProgramData%\MeshTern\service`, and grants the employee read access to the local IPC descriptor. Keep the desktop ZIP in a **separate directory** from the service executable. The filenames differ only by case.

If Windows stores ProgramData outside `C:\ProgramData`, extract the desktop package before installation. By default the installer uses the bundle's `desktop` directory. Pass `-Desktop D:\Apps\MeshTern` to select a different extracted desktop directory. The installer updates the packaged NSH file permission to read only the local `MeshTern\ipc` directory.

Extract the entire ZIP. Run `MeshTern.exe` under the employee account, sign in with your account and password or single sign-on, then choose a network. An approval request can be checked again from the same window. For OIDC, paste the short-lived code from the browser into the app.

To inspect the same instance from the command line, run the following as the employee.

```powershell
& "$env:ProgramFiles\MeshTern\meshtern.exe" --home "$env:ProgramData\MeshTern\ipc" status
```

The CLI and desktop use the same local API. Exit restrictions are enforced by the service. Diagnostic copy uses an allowlist of status fields and counters.
