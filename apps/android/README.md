# MeshTern for Android

The Android client connects one account to one network. It runs the Rust engine in a foreground Android VPN service. The Compose app supports English and Simplified Chinese on Android 8.0 (API 26) and later.

## Build the native library

Use Linux or WSL2, Rust, a JDK 17 or 21, Gradle 8.13 and an Android SDK with platform 35, build tools 35.0.0, platform tools and NDK 27.2.12479018. The [Cargo wrapper](../../tools/cargo.sh) supplies the pinned Cargo and protoc. The license step reads `/usr/share/common-licenses/GPL-3` on Debian or Ubuntu. From the repository root run the following with your SDK path.

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
rustup target add aarch64-linux-android x86_64-linux-android
bash apps/android/scripts/build-jni.sh arm64-v8a x86_64
```

The [JNI build script](scripts/build-jni.sh) defaults to `arm64-v8a`. Include `x86_64` for an Intel or AMD emulator. In WSL2 you can also point `ANDROID_NDK_HOME` at a mounted Windows NDK and install Linux Clang, LLD and llvm-ar of the matching LLVM major. Gradle running in Linux still needs Linux SDK build tools.

[meshtern-android](../../crates/meshtern-android/Cargo.toml) enables only the MeshTern engine. The build places each `release-lite` library in `out/android/jniLibs/<abi>/libmeshtern_android.so` and copies licenses into `out/android/assets/licenses/`. Rebuild the native libraries after Rust changes. Gradle requires ARM64 and includes x86-64 when its JNI library is present. The APK supports 64-bit devices only.

## Build, test and install

```bash
bash tools/cargo.sh test --locked -p meshtern-android
cd apps/android
gradle :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.meshtern.android/.MainActivity
```

Use `adb -s SERIAL` if several devices are connected. The debug APK is signed with the local Android debug key. The Gradle project uses Kotlin DSL and expects Gradle on the path.

## Release signing

Every Android release requires all four GitHub Actions secrets.

| Secret | Value |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Single-line Base64 of the release keystore, e.g. the output of `base64 -w0 release.keystore` on Linux |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Release key alias |
| `ANDROID_KEY_PASSWORD` | Password for that key |

Missing or invalid signing credentials fail the release. There is no debug fallback. CI decodes the keystore into the runner's temporary directory, sets `ANDROID_KEYSTORE_PATH` and runs `:app:assembleRelease`. The signed `MeshTern-$TAG-Android.apk` must pass signature, ZIP and ELF alignment checks before publication.

For a local signed build, export `ANDROID_KEYSTORE_PATH` as the absolute keystore path and set the three password and alias variables above. Run `gradle :app:assembleRelease` in this directory. Keep the same signing key across upgrades. A debug APK signed with a different key must be uninstalled before installing the release.

## Connect

1. Enter the center's HTTPS origin (for example `https://vpn.example.org`) or scan the **Connect client** QR on the console’s Devices page. A scan starts discovery automatically. An initialized center returns its public CA only over TLS or a trusted HTTPS proxy. Discovery uses the advertised gRPC origin or port 28444 on the same host. For a self-signed HTTPS server, import the public CA (PEM, up to 16 KiB) under **Advanced options**. You can also override the gRPC origin there.
2. Choose **Continue** and confirm the organization. For password sign-in, solve the locally rendered image challenge if shown and enter your six-digit authenticator code if prompted. For single sign-on, tap **Sign in with SSO**, finish in the browser and paste the one-time authorization code into MeshTern. Include your authenticator code if enabled. **Cancel** returns to the same organization.
3. Choose an assigned network. For a manual approval, wait for the administrator and tap **Check approval** for the same network.
4. Choose **Connect**, allow notifications and approve the Android VPN prompt. Home shows connection state, network and local IP. Select an accessible device or subnet to copy its address or domain. **Details** shows the path, protocol, ports and latency. **Diagnostics** shows DNS status, links, sessions and packet counters. Earlier denials do not change the current connection state.
5. Tap the network name on Home to switch to another assigned network without signing out. You can also switch while disconnected if the list is available. After restarting the app, connect to load the list.
6. Choose a personal exit if policy allows. A managed exit can lock network switching, exit selection, disconnect and sign-out. An unavailable protected route stays in the VPN while the service is active. **Disconnect** stops the service. **Sign out** clears the active account selection. The device profile remains in the app's private, backup-excluded storage for re-enrollment.

## VPN and network changes

[MeshTernVpnService](app/src/main/java/com/meshtern/android/MeshTernVpnService.kt) applies the engine's addresses, granted and protected routes, DNS and MTU. Android's [system-exempted foreground service rules](https://developer.android.com/develop/background-work/services/fgs/service-types#system-exempted) cover user-approved VPNs. The service transfers the detached TUN descriptor to [the JNI bridge](../../crates/meshtern-android/src/native.rs) exactly once. Rust owns and closes it on replacement or shutdown. The app excludes its own UID from the VPN so the underlying control and transport sockets can reach the physical network.

The service tracks link addresses and DNS servers across Wi-Fi and cellular changes. The engine reconnects, checks subnet conflicts and refreshes paths. MeshTern resolves authorized private names inside the tunnel. Public A and AAAA queries use the system resolver unless its address is inside a protected route. In that case the normal packet policy applies. This build starts on user request and does not register for Android always-on VPN.

For an emulator with a center listening on the development machine, `adb reverse tcp:3001 tcp:3001` and `adb reverse tcp:28444 tcp:28444` can expose the two TCP listeners on device loopback. Use a matching certificate name. Peer data still needs a reachable peer or authorized relay. A useful smoke check is to open a granted TCP service before and after a network switch, revoke the grant at the center, verify removal on the phone, then disconnect and check that Android removes the VPN.
