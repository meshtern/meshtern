# MeshTern for Windows

Home shows the current network, connection state, local IP and accessible devices. Open a device to see its addresses, route, protocol, ports and latency. A display name change follows the same device across refreshes. Diagnostics show session and packet counters, including historical denials.

Select the network name on Home to switch to another assigned network. Switching requires a connection to the center and is disabled while managed exit protection locks the account. **Copy diagnostics** includes status codes and counts. Endpoint addresses, DNS queries and target details stay on the local diagnostics screen.

The NSH window and tray control a long-running MeshTern service. The service owns the identity, verified control connection and tunnel. Closing the window hides it. Signing out clears the displayed account and disconnects the service. An enforced exit or an existing guard whose policy is still unknown blocks sign-out until the service can verify that the administrator released the restriction.

To change the management server, sign out and open **Server settings**. Enter the HTTPS origin or paste a `meshtern://connect` link from the console’s Devices page. Use **Advanced options** for a gRPC override or a self-signed server’s public CA in PEM format. **Save and connect** checks the organization and stores the discovered configuration in `remote.json` in the private service home. Subsequent service starts use this configuration before the installation defaults.

After device revocation, sign in again and choose the network to request a new device identity. The organization's admission rules apply again. If network protection blocks sign-out, the client directs the employee to the administrator for re-registration. Diagnostics distinguish incompatible tunnel settings, duplicate endpoints and local subnet conflicts.

If a tunnel worker stops, use **Reconnect** to restart it with the selected profile. The service keeps the active account and existing exit protection until it can check policy again.

## Build and check

Use NSH 0.12.0 on Windows. Run in `apps/desktop/` with `nsh` on PATH. [nsh.json](nsh.json) selects [src/app/App.tsx](src/app/App.tsx) as the entry. Packaging embeds [the tray logo](src/ui/tern.svg) in the executable and produces `nsh/icon.ico` for Inno Setup. The Start menu and desktop shortcuts use the executable icon. Pass the test file explicitly because NSH looks under the entry directory by default. See the [desktop design](../../docs/design/desktop.md) for window and tray behavior.

```powershell
nsh check
nsh build
nsh test tests/App.test.tsx
nsh test --target windows tests/App.test.tsx
nsh package --target windows
```

On first use, `nsh package` downloads the Windows linker to omit unused runtime features. The portable package is `.nsh/out/MeshTern.zip`. Keep `MeshTern.exe` and its adjacent `nsh/` directory together. The [combined installer](../../deploy/windows/meshtern.iss) uses Inno Setup 6 and the release workflow’s staged Windows bundle.

NSH tests exercise the native UI and headless rendering against controlled service responses. For the live service check, run from the repository root.

```powershell
python tests/lab/windows.py target/x86_64-pc-windows-gnu/debug/meshtern.exe
```

The live check creates a temporary control center and foreground desktop service on loopback, submits a real manual enrollment, and checks single-instance behavior with the packaged app. The test stops before creating a tunnel. The Linux namespace test `tests/lab/employee.py` exercises traffic through the corresponding service.

## Install on a new machine

Run `MeshTern-<tag>-Windows-x64-Setup.exe`, approve elevation and choose **Launch MeshTern**. The installer places the app in `%ProgramFiles%\MeshTern\desktop` and the automatic service and official Wintun 0.14.1 DLL in `%ProgramFiles%\MeshTern\service`. The license is in `third-party\Wintun\LICENSE.txt`. Enter the HTTPS management URL on first launch. After password verification, enter a six-digit code if prompted.

Upgrades stop and update the service in place. The installer grants the interactive Windows account read access to the IPC descriptor. Only SYSTEM and administrators have access to the private service home. Uninstall stops and deletes the service and preserves configuration and device identities in `%ProgramData%\MeshTern`.

## Portable ZIP and unattended service installation

Extract the full Windows ZIP. In an elevated PowerShell window in the extracted folder, choose the Windows account allowed to control the service. The first example leaves server setup to the GUI. The second supplies installation defaults for IT deployment.

```powershell
.\deploy\install-service.ps1 -Employee 'CONTOSO\employee'
.\deploy\install-service.ps1 -Employee 'CONTOSO\employee' -Server https://vpn.example.org:3001 -Grpc https://vpn.example.org:28444 -Ca .\ca.pem
```

Use `-Agent`, `-Wintun` or `-Desktop` for custom source paths. The script supports `-WhatIf` and reinstalls. It adjusts the NSH IPC read permission for relocated ProgramData. Keep the desktop separate from the service executable because their names differ only by case. Launch `desktop\MeshTern.exe` under the employee account. To unregister a ZIP installation, run `.\deploy\install-service.ps1 -Operation Uninstall` as administrator.

Home groups authorized destinations under **My devices**, **Other devices** and **Subnet routes**. Only personal devices confirmed to belong to your account appear in **My devices**. Search by name, domain, address or allowed service. Select a result to see its allowed ports and run diagnostics. Direct paths show LAN or public connectivity and the transport when known. A relayed path shows the first edge node and the protocol used to reach it when available.

Copy an IP address, subnet or internal domain on Home. Check latency in device details. A copied diagnostic report can include public endpoints, internal DNS names and target IP addresses. Review the report and redact these details before sharing it.

A Windows device with subnet routing enabled can proxy authorized TCP, UDP and DNS traffic over a physical route without enabling system-wide forwarding. Exit nodes remain Linux-only.

To inspect the same instance from the command line, run the following as the employee.

```powershell
& "$env:ProgramFiles\MeshTern\service\meshtern.exe" --home "$env:ProgramData\MeshTern\ipc" status
```

The CLI and desktop use the same local API. Exit restrictions are enforced by the service. Diagnostic copy uses an allowlist of status fields and counters.
