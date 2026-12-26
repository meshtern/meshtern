# MeshTern for Windows

The NSH window and tray control a long-running MeshTern service. The service owns the identity, verified control connection and tunnel. Closing the window hides it. Signing out clears the displayed account and disconnects the service.

## Build and check

Use NSH 0.10.0 on Windows. Run in this directory with `nsh` on PATH.

```powershell
nsh check
nsh build
nsh test
nsh test --target windows
nsh package --target windows
```

The portable package is `.nsh/out/MeshTern.zip`. The package can use the prebuilt NSH runner. The optional Inno Setup installer requires Inno Setup 6. NSH tests exercise the native UI and headless rendering against controlled service responses. For the live service check, run from the repository root.

```powershell
python lab/windows.py target/x86_64-pc-windows-gnu/debug/meshtern.exe
```

The live check creates a temporary control center and foreground desktop service on loopback, submits a real manual enrollment, and checks single-instance behavior with the packaged app. The test stops before creating a tunnel. The Linux namespace test `lab/employee.py` exercises traffic through the corresponding service.

## Install on a new machine

Build the Windows agent with the engine enabled, obtain the correct architecture of the Wintun DLL and copy the public CA from the control center. Choose the Windows account that can control this deployment. From an elevated PowerShell window, run the following from the repository root with your own paths and origins.

```powershell
.\deploy\install-service.ps1 -Agent .\service\meshtern.exe -Wintun .\wintun.dll -Ca .\ca.pem -Server https://vpn.example.org:8443 -Grpc https://vpn.example.org:8444 -Employee 'CONTOSO\employee'
```

The script refuses an existing deployment and supports `-WhatIf`. It creates an automatic Windows service, protects service data under `C:\ProgramData\MeshTern\service`, and grants the employee read access to the local IPC descriptor. Keep the desktop ZIP in a **separate directory** from the service executable. The filenames differ only by case.

Extract the entire ZIP. Run `MeshTern.exe` under the employee account, sign in using the organization ID, then choose a network. An approval request can be checked again from the same window. For OIDC, paste the short-lived code from the browser into the app.

To inspect the same instance from the command line, run the following as the employee.

```powershell
& "$env:ProgramFiles\MeshTern\meshtern.exe" --home "$env:ProgramData\MeshTern\ipc" status
```

The CLI and desktop use the same local API. Exit restrictions are enforced by the service. Diagnostic copy uses an allowlist of status fields and counters.
