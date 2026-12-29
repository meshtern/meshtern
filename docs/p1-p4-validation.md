# MeshTern Community P1–P4 development validation

**2026-12-26 UTC · 0.2.0 · development builds.** The Linux namespace runs exercise real endpoints, relays, gateways, service traffic and the SQLite authority. The thousand-client test exercises control sessions in a single test process. The two datasets answer different questions. Windows coverage includes the client, foreground service and CLI. The privileged Windows network path still needs a physical lab. This report records engineering results for independent review. P5 remains deferred and release qualification is separate.

## Targeted checks after the T48 and T49 baseline

These development runs used the console-enabled binary and isolated Linux namespaces in WSL2. Timings are single-run observations. The Windows console tests ran against the rebuilt Windows x64 service binary.

| Scenario | Observed result |
| --- | --- |
| R09, two NATs | Neither client enrolled with a public endpoint. Both listened on UDP 31000. Two independent routers translated that port to 42001 and 42002. The direct service became reachable in 400 ms from policy submission. Both routers counted direct traffic. An unrelated device had no link. |
| R09, mandatory relay | The same mapping fixture established the required path in 821 ms. Neither router counted any direct peer packets. After control stream loss, both routing scenarios received a fresh signed snapshot and kept the established TCP session. |
| T49, blocked UDP | With UDP blocked before startup on both NAT clients, a public relay accepted TCP on one hop and WSS on the other. TCP and UDP application traffic passed. The separate fixed-address fixture recovered from blocking active UDP tunnels in 7,443 ms over TCP and 7,603 ms over WSS. |
| T46, independent DNS | The dedicated resolver ran with IPv4 forwarding disabled. Two sites shared a private address. The resolver only mapped the authorized host for its site. Failover took 655 ms directly and 658 ms through one relay. Subnet withdrawal received two and three executor receipts respectively. No private queries reached the public resolver. |
| ED-02, Community limit | A suspended organization occupied its slot. A platform operator had to supply the exact name to delete it. The old ID and creation request could not restore access. A new organization could reuse the slot and name. Historical audit entries remained. |

The targeted Rust tests covered the library, control, management and policy suites. The two console cases covered ED-02 and T46. Windows x64 and emulated Linux ARM64 ran CLI startup checks. These runs did not exercise arbitrary Internet NATs, privileged Windows networking, native ARM64 hardware or a sustained fleet load.

## Community validation baseline with T48 and T49

These measurements and binary hashes describe the T48/T49 build based on `69822ef`, before the subsequent policy, control, routing and desktop fixes. They do not certify later builds. Use the SHA256SUMS file distributed with each bundle for the current archive hashes. The [earlier baseline](#baseline-test-boundary) below retains the previous measurements, build method and historical failures. Reproduction commands at the end use the current sources.

### Builds and platforms

The [engine revision](https://github.com/meshtern/easytier/tree/4a2eb158abc4cd9096dc6f7efc23c7dd3ac8a2c4) preserves 1,248 upstream commits through `f7186de7` and adds three commits for UDP source filtering, rlib packaging and receive capacity. The main workspace and lockfile pin the same revision. The Linux clean build used a separate source directory, fresh Cargo Git cache and existing registry cache. Git fetched the private dependency, the lockfile stayed byte-identical and all eight lifecycle checks completed. The same check completed after the desktop IPC change and again with the current heartbeat timer. The last rebuild compared the crates, protocol, embedded assets, build wrapper and lockfile with the working tree. Builds used huacnlee/cargo `0.103.0-6`.

| Target or fixture | SHA-256 |
| --- | --- |
| Linux AMD64 console | `0442c7e343e958ab3196ebc0024eaafb9d1ce3cdf9ddf575b97c82e7ac55d694` |
| Linux ARM64 console | `23a2791ff2c5b88c9896b1de3bd183d0417c24669169ea22a454d8913bc35d12` |
| Windows x64 console | `2a503458d0772ff644b890527f67716b62a0d09e27aca05ea1330769ce3e1a6f` |
| Linux AMD64 diagnostic | `d9a871be260fd6db76d23f78fdfea5fbafeb91293c6c6a239440f58fb44f0f26` |
| Linux AMD64 before the timer change | `08cdef30f7ee06e3a3069291d5d2ca19b8e3314e1eb446d73ce170c5b8f38765` |
| Linux ARM64 before the timer change | `4bc1c7ccb8471f41528846fb6587ebbdb4a2cf0900ee884a69f0a082bbe39c08` |
| Windows x64 before the timer change | `fb117e4411839a923028c195337570db181d1dfd193e9975f63ce61ff715164d` |
| NSH runner | `9ad4c96b18bbfe4dc448058571c50c206bbdcc363d5cf4ec6f1cc9af295663d0` |
| NSH bytecode | `fc39afc019117daf2e317028d7c8ec38abbd7ecd067213c0fc6103cd28849fc5` |
| Linux network tests before the IPC change | `584c2c525506c3cda66d3ed7bb9eebaca216763ae5792d6702f2a1fffc80d336` |
| Corresponding Linux diagnostic build | `ed75c1bbb97ab06cf7830047dac0518902cf9e938a927e724d5888473fb0bdac` |

The console builds include the Web assets. T40–T41, pre-aged lease runs, heartbeat-only renewal checks and gateway lease failover use the separate diagnostic variant. No evaluation archive includes the diagnostic binary.

[Current platform records](archive/evidence/p4-candidate-platform.jsonl) include all 21 Rust tests, 9 Edge tests against the embedded console, the 8 lifecycle checks on each target and on the isolated Linux rebuild, Docker replacement and recovery, and the Windows employee service. The last check used the portable NSH runner and `tun: false`. Linux ARM64 ran under QEMU. The Windows, Linux AMD64 and Linux ARM64 binaries embed the same console assets.

### Control load with the current heartbeat timer

The [600-second run](archive/evidence/p4-scale.jsonl) maintained all 1,000 primary sessions and one comparison session in a different tenant with the same address. No session became unavailable, no snapshot expired and the comparison session received no grants. Each of the 61 samples reconciled the probe counters. The last sample counted 603,263 probes including the ramp, 603,262 confirmations and one probe still in flight. No probe went unanswered.

The combined server and client process averaged 74.8% of one logical CPU, with 212.2 MiB peak sampled RSS and a zero-byte change in the process write counter during steady state. After the timed window, 100 replacement sessions were ready in 1,077 ms. The broad policy change matched all 1,000 views in 306 ms after local policy work. The one required executor acknowledged 413 ms after acceptance. The [earlier measurements](#control-sessions-reconnection-and-isolation) describe the two timing origins and resource counters.

### Network tests with the current heartbeat timer

The [network observations](archive/evidence/p4-candidate-network.jsonl) cover direct links, port-preserving NAT, one and two relays, employee access, protected exits, private DNS, site overlaps and gateway selection. Existing TCP traffic survived control resumption on all four paths. The two missed withdrawals each received 1, 2 and 3 acknowledgements for the direct, single-relay and two-relay cases respectively.

- The primary gateway failed over in 2,479 ms and the managed exit in 2,296 ms. The test observed no IPv4, IPv6 or DNS leak on exit failure. The private resolver failed over in 654 ms direct and 656 ms via a relay. Neither case sent a private query to the public resolver.
- Withdrawal at both gateways and both exits took at most 202 ms and 502 ms respectively by the conservative rule. All 1,024 retained replies arrived. After the control link failed at signed age 22,005 ms the backup gateway answered at 29,376 ms and stopped between 29,979 and 30,079 ms. It did not renew the 30-second lease.
- For an ordinary 300-second lease, the last good and first denied probes fell at ages 299,925–300,026 ms direct and 299,906–300,005 ms via relay. On both paths the guest wall clock advanced 18,994 ms relative to the boot clock during the test.
- Dropping UDP at both receivers restored traffic over TCP in 7,434 ms and over WSS with TCP disabled in 7,375 ms. The five-second limit applies to withdrawal. The agent rejected mismatched WSS identities, disjoint and empty protocol sets. Both TCP and WSS worked with only one listener reachable. A required relay used TCP and WSS on different hops. All 96 datagrams arrived once on each reordered path with 15 and 16 adjacent inversions.

Each protocol ran an ordinary withdrawal and a withdrawal with reciprocal authorization on both the direct and single-relay paths. All 18 receipts arrived across the 12 trials. Fresh reverse connections succeeded before and after withdrawal. No delayed reply on a withdrawn flow arrived.

| Allowed tunnel | Maximum conservative bound, ordinary / reciprocal | Retained replies |
| --- | ---: | ---: |
| UDP | 205 / 204 ms | 1,024 / 1,024 |
| TCP | 202 / 202 ms | 1,025 / 1,025 |
| WSS | 202 / 202 ms | 1,025 / 1,025 |

On TCP direct L02, a guest wall-clock adjustment of 1,477 ms separated two probes that were 100 ms apart on the boot clock. They bracketed the 30,000 ms signed cutoff at 29,587 and 31,163 ms. A separate run bracketed it at 29,900 and 30,000 ms. Both samples are included. In the diagnostic L01 cases the first two invocations hit the test runner's 95-second timeout before the intended fault at age 280 seconds. Those records count as interrupted attempts. Both paths used a 415-second runner limit for the full observation, without changing the lease or the fault time.

The [60 single-target withdrawal rounds](archive/evidence/p4-candidate-withdrawals.jsonl) used 30 targets on each path. Direct and single-relay conservative P50 / P95 / P99 / maximum bounds were 202 / 204 / 302 / 302 ms and 202 / 203 / 203 / 203 ms. The corresponding receipt delays were 14 / 20 / 90 / 90 ms and 10 / 12 / 15 / 15 ms. All 90 receipts and 15,368 retained replies arrived. The shortest observation after the conservative bound was 15,198 ms. The [100-target batches](#withdrawal-series-before-the-timer-change) used the preceding build. Those batches were not repeated after the timer change.

### Earlier P4 measurements

The desktop IPC change made the service's existing sign-out restriction visible to the desktop. Before the timer change, lifecycle checks, container tests, employee flows, reciprocal withdrawals, both 100-target runs and UI checks used that IPC build. Other network measurements and the support polling trial used the preceding build.

[Platform records](archive/evidence/p4-platform.jsonl) cover 21 Rust tests, 9 Edge tests with the embedded console, 7 headless and 7 Windows NSH tests, the live foreground service, the non-root Docker center and eight lifecycle checks per target. Native hosts were Linux AMD64 under WSL2 and Windows x64. Linux ARM64 ran in QEMU. Windows used `tun: false` and the portable prebuilt NSH runner. See [remaining qualification](#remaining-qualification) for privileged and physical checks.

#### Isolation, recovery and employee access

- The Rust tests exercise multi-group enrollment constraints for delegated actors, pool restrictions, address cooling including schema upgrade, restoration without a usable live database, independent network receipts, clock skew and reordered datagrams.
- The [path records](archive/evidence/p4-paths.jsonl) cover direct, port-preserving NAT, one relay and two relays. An established TCP connection survived control reconnection on all four paths. With two missed withdrawals on the direct, one-hop and two-hop paths, each operation received its own 1, 2 or 3 required acknowledgements. The unrelated service remained usable.
- Offline startup, new enrollment after revocation, managed sign-out refusal and subsequent release ran through the employee service. A disconnected NAS retained a visible sequence and prior lease bound for both noncompliance and account disablement. After reconnection the operations received 1 of 1 and 2 of 2 acknowledgements.
- A delegated support operator issued 361 inventory requests over 900 seconds. All seven audit checkpoints showed one first-use entry and the same policy update at the top. The next inventory request after revocation returned HTTP 404.
- T42–T47 include overlapping sites, a real local subnet conflict, gateway selection, enforced exit, private DNS and withdrawal at both gateways and both exits. The largest conservative bound for those two withdrawals was 204 ms. All 1,024 retained replies arrived. The backup gateway answered at lease age 27,265 ms and stopped between 29,970 and 30,070 ms.
- [Lease observations](archive/evidence/p4-leases.jsonl) include L01–L07 direct and via one relay, ten diagnostic cases and L02/L04 on both additional transports and paths. On L01, WSL wall time advanced about 17.6 seconds relative to the boot clock. The last successful and first denied probes bracketed signed age 300,000 ms at 299,933–300,033 ms direct and 299,996–300,096 ms via relay. The test made no changes to host clocks.

#### Tunnel protocol results

[Transport records](archive/evidence/p4-transports.jsonl) distinguish the outer tunnel from the application protocol. Each test withdrew TCP 18022 and UDP 18053 while retaining TCP 18443. Each row includes direct and one-relay trials. The reciprocal trials also allowed the target to initiate TCP and UDP to every port on the source. Fresh reverse connections worked before and after withdrawal. Delayed replies sent from the old TCP and UDP sockets after confirmation did not arrive.

| Allowed tunnel | Maximum conservative bound, ordinary / reciprocal | Receipts | Retained replies |
| --- | ---: | ---: | ---: |
| UDP | 302 / 205 ms | 6 / 6 | 1,026 / 1,026 |
| TCP | 205 / 302 ms | 6 / 6 | 1,024 / 1,024 |
| WSS | 402 / 203 ms | 6 / 6 | 1,024 / 1,024 |

Dropping outer UDP at both receivers restored application traffic in 7,226 ms over TCP and 7,385 ms over WSS with TCP disabled. These are path recovery times. The five-second requirement concerns withdrawal. An empty or disjoint protocol selection prevented a tunnel and reported `no_common_transport`. The API rejected an unknown protocol. Only one TCP listener needed to be reachable for either stream protocol. The WSS identity check rejected an incorrect device name. A mandatory relay carried TCP on its first hop and WSS on its second. The two peers sharing a conflicting endpoint lost connectivity while a third peer remained usable.

With Linux netem delaying and reordering packets, all 96 numbered datagrams arrived once on each of the direct and relayed paths. The receiver observed 14 and 16 adjacent inversions respectively. This lab isolates reordering from sustained loss.

#### Withdrawal series before the timer change

[Per-target observations](archive/evidence/p4-withdrawals.jsonl) use the [same conservative timing rule](#how-the-withdrawal-times-were-measured) as the baseline. Each distribution shows nearest-rank P50 / P95 / P99 / maximum in milliseconds. The control path was blocked only at each sender. The 100-target tests used separate runs with 101 and 102 agents, plus the authority. Both used tmpfs. The historical batch figures include a different storage setup, so timings cannot be attributed to one code change.

| Path | Rounds | Observations | Receipts | Conservative bound | Receipt delay | Retained replies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct, single | 30 | 30 | 30 | 202 / 302 / 311 / 311 | 17 / 23 / 38 / 38 | 7,683 |
| One relay, single | 30 | 30 | 60 | 202 / 302 / 302 / 302 | 10 / 13 / 15 / 15 | 7,683 |
| Direct, batch | 10 | 1,000 | 1,000 | 333 / 445 / 445 / 445 | 67 / 79 / 82 / 83 | 256,300 |
| One relay, batch | 10 | 1,000 | 1,010 | 336 / 392 / 392 / 392 | 77 / 97 / 100 / 102 | 256,000 |

All 2,100 required receipts arrived. No target missed the five-second cutoff. The shortest remaining observation after a conservative bound was 15,055 ms. All 527,666 retained replies arrived in sequence. None of the delayed UDP responses returned. After initial confirmation, the 100-target paths became ready in 724 ms direct and 5,894 ms through the shared relay. The smallest withdrawn-stream baseline counts on the relay were 98 TCP and 98 UDP. At the last sample the sender and relay recorded zero outgoing queue drops, TUN transmit drops and UDP receive buffer overflows. These counters cover only this namespace run.

### Failures retained separately

The [heartbeat trials](archive/evidence/p4-scale-trials.jsonl) include a 600-second run with 1,000 online sessions and 118 unanswered probes. The initial join and the first periodic tick could send two probes in the same millisecond. Both responses arrived, but the second did not advance the confirmed tick. A 300-session diagnostic run counted 33 such pairs before reconnect and four during reconnect. The steady-state check rejected exactly 33. Starting the periodic timer one interval after the first welcome reduced both counts to zero on a second 300-session run. The client still sends the immediate join probe and requires a strictly newer tick for each confirmation.

The [interrupted trials](archive/evidence/p4-counterexamples.jsonl) also retain two lab precondition failures. An early snapshot-gap trial did not observe the required target-side denials. The repeat first checked that the retained service could actually exchange traffic after resynchronization. A site trial used a different gateway while the pair was still coming up. The repeat required both gateways healthy before checking the preferred source address. Both assertions remain in the harness.

An earlier build lost routes during L01 and fourth-round withdrawals on both paths and during a direct WSS lease run. The pre-aged L01 checks also stopped. WSL clock corrections coincided with these failures. A separate deterministic test reproduced a 2,000 ms double deduction when the same forward correction was visible to a center probe and the local clock. The updated lease clock keeps the greatest projected server offset, charges the correction once and prevents backward corrections from extending the lease. Early one-way TCP setup also timed out when only the initial dialer's listener was reachable. The peer can now initiate a connection in the opposite direction. These attempts are excluded from completed series.

## Baseline test boundary

- The project [roadmap](roadmap.md) defines the case IDs. The [P0 report](p0-validation.md), source and evidence remain unchanged. The independent review recorded there covers P0. No independent P1–P4 sign-off is claimed here.
- The baseline used EasyTier `f7186de73ef4fbd63f1c0b778fbd56919977058a`, the [managed UDP patch](archive/p0/managed-udp.patch) and the build wrapper at `69822ef`. That wrapper built the Rust library and adjusted the receive ring for multiplexed UDP traffic. It pinned huacnlee/cargo `0.103.0-6`. Rust was `1.100.1`. The full builds use the default engine and `console`. Engine instrumentation needs a debug build with `lab` and is excluded from the evaluation packages.
- Linux ran on one AMD Ryzen 7 7700 host with Ubuntu 24.04.5 under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`, 16 logical CPUs, about 15.2 GiB of guest RAM and Python 3.12.3. Each network scenario used a disposable user/network namespace, distinct agent processes, Linux TUN, veth links, a bridge and local TCP and UDP listeners. The NAT fixture preserves the UDP port. No WAN rate limit, geographic latency or physical NIC speed was imposed.
- A second tenant in the isolation load uses the same device name, address pool and first assigned address. It remains outside the tested tenant's session count. The authority, subscribers and load generator share one host, so resource figures include both sides. A device count in these runs is a process or protocol count. There were no 1,000-machine or 1,000-tunnel hardware trials.
- Source landmarks include `d96f063` for renewal persistence, `9f655ef` for subnet conflicts, `0841408` for silent-stream recovery, `59f4fd8` for the first cross-platform candidate, `a9ecb60` for host resolver checks, `4289665` for the comparison tenant and `25bf9fc` for missed withdrawals. `d2bdcdd` prioritizes live relay paths and increases the capacity of the shared uplink queues. `486016b` reuses reserved sequences on source-only changes. The final functional runs `qa12`, `paths12` and `t47e` used that change. Earlier runs are identified separately below. Trace labels are stable within a run. Numbers for local agents replace device IDs. Only test names, counters, synthetic configuration and sanitized outcomes are retained.

### Evaluated binaries

These SHA-256 digests identify individual files inside the local evaluation packages. The separate `SHA256SUMS` file covers the archives. Both service builds for Linux and the Windows service contain the same five Web assets.

| File | SHA-256 |
| --- | --- |
| Linux AMD64 service and CLI | `a6a100c5f2ff0dc752461f70b66eecc0894ce632b3190346e78ce0717f93f39d` |
| Linux ARM64 service and CLI | `c653181a8f085ae46b372d782e6d87a73e7e1f340613c618a1f417cc62ccd848` |
| Windows x64 service and CLI | `64a342c2e530c8bbfe1b7a270ef416852c9c09ac04d957b0915585d98c29b984` |
| Windows x64 NSH runner | `9ad4c96b18bbfe4dc448058571c50c206bbdcc363d5cf4ec6f1cc9af295663d0` |
| Windows NSH application bundle | `004ded1549bdd2345c773c7c78a1d10e249f327c9e42a13446b0b692ae21d2bc` |

## P1 and P2 functional checks

| Cases | Exercise and outcome |
| --- | --- |
| T10 | Two memberships share an authenticated stream. A delayed receipt in one network leaves the other usable. The control tests reject stale scopes, preserve independent network sequences and cover duplicate and missing receipts. |
| T11–T13 | Replayed enrollment preserves the assigned address. Contending requests for the last address, cooling, approved migration, approval exceptions, concurrent device limits and rotation of both key pairs are covered. A new identity cannot transfer an old address by retry alone. |
| T14 | A source on `100.72.0.1` reached one permitted service on `100.75.1.1`. The reverse direction, a different service and an unrelated device failed. Direct, port-preserving NAT, one relay and two relays all ran. |
| T15, L08 | Eight lifecycle checks per target covered initialization, login, enrollment, rotation, retired certificate, restart, offline restore and rejection after restore. Linux x86-64 and Windows x64 ran natively. Linux ARM64 ran under QEMU. A non-root, read-only Docker center with no network and a persistent volume passed six checks. Recovery from a pre-withdrawal backup advanced the epoch to 2, kept zero rules and zero fresh sessions, and revoked the three old identities on direct and four with a relay. |
| T20–T21 | Tests exercised local MFA replay, a local OIDC issuer with PKCE and nonce checks, trusted groups, closing local password access after SSO, setup keys, group-based admission, approval overrides, limits and rollback on failed transactions. External enterprise identity providers remain unqualified. |
| T22–T23 | The Lin/Zhou policy, scoped edits, preview and service limits exercise cross-network policy compilation. The sparse fixture checks five outgoing grants for one subject and zero for another. The separate comparison tenant gets no incoming, outgoing or transit grants. T46 covers application lookups. Audit export belongs to P5. |
| T24, T05–T07 | Data-plane service withdrawals, leases, missed snapshots and restoration are detailed below. The original active flows, attempted new connections and delayed UDP response are checked independently of the control receipts. |
| T25, ED-01–02 | Concurrent requests cannot exceed the three-tenant Community limit. A suspended tenant continues to occupy a slot. API enforcement and the operator console both exercise this boundary. |

Relevant code and results are in [Rust integration tests](../crates/meshtern/tests), [platform cases](archive/evidence/platform.jsonl) and [agent events](archive/evidence/agent.jsonl).

## P3 employee experience and administration

- T30 and T32 cover sign-in, enrollment, reconnect, switching accounts, hiding and reopening the UI, and isolation of diagnostic state. The Windows live check used the actual local HTTPS center, a foreground service, a manual access request and the packaged single-instance app. Linux additionally exercised traffic and reuse of the enrolled device.
- T31 and T35 cover hidden and locked exits, independent CLI and local API refusals, and diagnostics that distinguish a missing grant, an unavailable service and a reachable service. With a restricted employee, both forbidden exit operations returned 403 from each interface.
- T33 and T34 cover scoped batch edits, a changed preview, read-only auditing, time-bounded support and revocation of a live support session. The Web tests drive a seeded temporary center with the embedded console. The inspector, policy list and graph share the current access rules.
- All 18 ordinary Rust tests, 8 Edge tests, 5 native NSH tests and the same 5 headless NSH tests completed successfully. The longer control load is opt-in and runs separately. The controlled NSH fixtures do not require a privileged tunnel. The live Windows case records `tun: false`. The portable Windows app used the prebuilt NSH runner because NSH did not find a native Rust toolchain. Inno Setup 6 was unavailable, so the package is a ZIP without an installer. It does not contain Wintun.
- Edge CDP modeled 1366 × 768 physical pixels at 100%, 125%, 150% and 200% in Chinese and English. Checks cover navigation overlap, horizontal overflow and a visible first policy. Separate narrow-screen checks include 320 and 390 CSS pixels. In the compact layout the policy path remains legible and details reflow. The NSH scale checks cover the same four factors, including access to the last resource and its diagnostic action. The Windows host used 125% system DPI. Other factors were emulated or applied inside NSH. There was no physical multi-monitor DPI switch.

## Control sessions, reconnection and isolation

The [scale exercise](../crates/meshtern/tests/scale.rs) enrolls distinct identities and starts a separate authenticated control stream for each one. After the initial ramp it checks the live view and session about every 250 ms, with a [process sample](archive/evidence/scale.jsonl) every 10 seconds. The same-name, same-address comparison client is checked independently during steady state and after policy propagation. The harness requires that its only network belong to its own tenant and that it receive zero incoming, outgoing or transit grants.

| Run | Main + other | Seconds | Minimum online in main | Probes sent / confirmed | CPU | Peak sampled RSS | Written bytes | Reconnect 100 | Full view propagation |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scale100h` | 100 + 1 | 60 | 100 | 6,109 / 6,109 | 11.5% | 62.8 MiB | 8,192 | 1,855 ms | 282 ms |
| `scale1kg` | 1,000 + 0 | 1,800 | 1,000 | 1,803,186 / 1,803,186 | 86.0% | 201.1 MiB | 253,952 | 1,751 ms | 2,814 ms |
| `scale10m2` | 1,000 + 1 | 600 | 1,000 | 603,271 / 603,271 | 78.8% | 211.7 MiB | 81,920 | 1,592 ms | 282 ms |

All three series had zero unavailable observations, zero snapshot expiry observations and zero unanswered probes at the end. The probe counters include the ramp. A final in-flight probe is excluded from the unanswered count. The 30-minute single-tenant test predates the comparison client. The requested 10-minute run repeats the workload with 1,000 main sessions **plus** one isolated session. These separate runs do not demonstrate a 30-minute two-tenant result.

CPU is the mean percentage of one logical core using 100 ticks per second. RSS uses 4,096-byte pages. CPU and `/proc/self/io` write deltas use the first and last steady samples, excluding enrollment, reconnect and the dense change. These are whole-process numbers for the server and clients together. Written bytes include all attributed process writes. `snapshots` sums last sequence numbers, which can skip reserved values. It cannot be used as a count of network frames.

After steady state the harness cancels the first 100 streams, starts replacements and measures the wait for online views in session 2. It changes one service to a broad rule and compares every main-tenant view to a new compilation. The propagation timer starts after the local submission and compilation work. In `scale10m2` the final check also requires all 1,000 matching views to be online, a live comparison client and the mandatory executor receipt. The center recorded the receipt 388 ms after acceptance. The earlier measurements ended at view equality. This is separate from request-to-confirmation latency in the withdrawal tests.

| Run | Sparse compile | Sparse bytes | Broad compile | Broad bytes | Preview and transaction work, sparse / broad |
| --- | ---: | ---: | ---: | ---: | ---: |
| `scale100h` | 840 µs | 49,160 | 10,615 µs | 172,046 | 11 / 26 ms |
| `scale1kg` | 6,734 µs | 435,830 | 19,343 µs | 1,687,886 | 48 / 156 ms |
| `scale10m2` | 7,591 µs | 435,830 | 12,319 µs | 1,687,886 | 49 / 123 ms |

The compile timer includes reading policy and compiling it. The wider transaction timer includes preview, submit, additional policy loads, compilation and serialization. The byte counts sum JSON-serialized views. Network framing, compression, peak on-wire bandwidth, per-device wire sizes and SQLite-only resource consumption were not measured.

## How the withdrawal times were measured

[The service harness](../tests/lab/revocation.py) sends a numbered message to each of three sockets per target every 100 ms. It keeps an established TCP stream to 18443 and withdraws both TCP 18022 and UDP 18053. The initial traffic window is at least 10.1 s. Each sender loses only its gRPC control path before that window. The old rule stays active at that sender under the ordinary lease. This prevents a cooperative source from making a withdrawal look successful. The receiving executors stay connected to the authority. Treat the sender blackout as an intentional fault. Other tests separately cover fully disconnected executors.

The observer uses one Linux `CLOCK_BOOTTIME` axis. It records `t0` just before submitting the HTTP request, including scheduling, request transit and policy processing. The last target delivery and the subsequent uninterrupted denial window determine the first blocked request sequence. The raw `bound_ms` field uses the send timestamp for that request minus `t0` plus 1 ms for clock quantization. The first request after `t0` can be lost while older requests remain in flight. For example, in `relay100h` round 1, target 2 recorded a first blocked send offset of 1 ms, yet a previously sent request arrived at 58 ms.

**Use the conservative bound for comparison with 5 seconds.** For each target we take the later of the last TCP or UDP delivery and the time when the observer saw the complete set of receipts. We then add that round's longest observed interval between consecutive sends and 1 ms. This allows a full probe interval after the last delivery and acknowledgement. Each reported observation includes at least another 10 seconds of continuous denial after that bound. A first missing packet on a busy link cannot by itself establish the enforcement time.

The observer checks each withdrawn service for at least 10 seconds of continuous denial and follows the operation for at least 15.5 seconds. It tracks fresh TCP attempts, UDP sockets with new source ports, a delayed reply after acknowledgement, and every expected response on the retained connection. It records retired flows and target-side rejection counters. A relay may reject traffic before it reaches the target. Each executor receipt identifies the local executor number, applied view sequence and center elapsed milliseconds from acceptance. The observer also records its own later polling time from `t0`. Packet delivery and receipt counters have separate meanings.

### Completed series

Values in the percentile columns use nearest ranks P50 / P95 / P99 / maximum, in milliseconds. The service statistic takes the worse of the two streams for each target in each round. A series with 100 targets reuses the same set over 10 distinct transactions. The 30-target series visits a different target in each round. The 100-target direct test uses 101 agents, the relayed test 102, with one center in addition.

| Path and run | Rounds | Target observations | Receipts | Conservative bound | Receipt delay | Last delivery max | Kept replies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct, single A `sfinal3` | 30 | 30 | 30 | 202 / 402 / 702 / 702 | 19 / 241 / 486 / 486 | 201 | 7,685 |
| Direct, single B `singles5` | 30 | 30 | 30 | 203 / 302 / 304 / 304 | 19 / 39 / 40 / 40 | 3 | 7,682 |
| Direct, batch `bfinal` | 10 | 1,000 | 1,000 | 522 / 826 / 826 / 826 | 251 / 470 / 505 / 521 | 416 | 256,100 |
| One relay, single `relay30h` | 30 | 30 | 60 | 203 / 303 / 304 / 304 | 11 / 16 / 18 / 18 | 5 | 7,683 |
| One relay, batch `relay100h` | 10 | 1,000 | 1,010 | 360 / 420 / 420 / 420 | 86 / 131 / 139 / 142 | 123 | 256,000 |

Across the 110 completed operations above, the harness counted 2,090 target observations and 2,130 required receipts. The slowest conservative bound was 826 ms. No receipt was missing, no completed round timed out and no retained TCP message was missing from the 535,150 expected replies. There were 14,630 fresh TCP/UDP attempt pairs and 4,180 retired flows. No deliberately delayed UDP reply returned. Every round isolated its sender from control traffic. The harness verifies that it was still offline at the end. It checks all required receipts but does not continuously record each executor's transport status. An exact count of transient executor disconnects is unavailable.

The relay with 100 targets became ready 6,178 ms after initial confirmation. The smallest delivery counts for any withdrawn stream were 96 TCP and 90 UDP. At the last sample the sender and relay reported a cumulative 1,510 outgoing queue drops, 4,347 TUN transmit drops and 0 UDP receive buffer overflows between them. These are device counters for the entire exercise and include traffic outside the measured services. The retained TCP stream delivered every numbered response. This leaves a measurable burst-loss issue on a busy shared link. The withdrawal results do not establish lossless forwarding.

After the source sequence change, one additional 100-target transaction ran on each path. These two runs are outside the totals above. `checkbatch12` returned all 100 receipts and 25,700 retained replies, with a 436 ms conservative bound. `checkrelay12` returned all 101 receipts and 25,600 retained replies, with a 381 ms bound. The latter recorded 293 outgoing queue drops and 46 TUN transmit drops. Neither run returned a delayed reply.

The [single](archive/evidence/single.jsonl), [direct batch](archive/evidence/batch.jsonl), [relay](archive/evidence/relay.jsonl), [earlier baseline](archive/evidence/baseline.jsonl) and [path](archive/evidence/paths-withdrawal.jsonl) files keep the per-target records. The earlier baseline predates the current receipt timing fields. Partial series and unsuccessful attempts are indexed separately under counterexamples. The completed series do not establish an overall success rate across all attempts.

### Missing snapshots and hard expiry

The [gap exercise](../tests/lab/mesh.py) isolates the source, destination and any relay from the center. It withdraws TCP 18444 and 18445 while both remain usable under their prior ordinary lease. Neither operation has a receipt at this point. Only the destination reconnects. One fresh snapshot covers both changes, and each operation gets its own receipt. Traffic to the withdrawn ports is denied while the source is still on the previous view. The unrelated service remains authorized. In `gap70` and `gap71` the target sequence advanced from 257 to 641 and both operations finished with all 1 or 2 receipts respectively. After observing the receipts, path readiness took 2,610 ms direct and 3,246 ms on one relay before the retained-service exchange. In the final `qa12` repeats, readiness took 2,823 and 6,183 ms respectively. This measures return to service after a control outage, independently of online withdrawal. A snapshot acknowledgement alone cannot establish end-to-end availability.

The [lease events](archive/evidence/leases.jsonl) include last confirmed probe time, detected loss, grace, hard deadline, last successful probe and first denied probe. The age columns below refer to milliseconds after issuance. Each pair brackets the transition at 100 ms sampling resolution. `agedend0` and `agedend1` use the diagnostic build to suppress reissue while preparing a specified age. The normal runs use the uninstrumented agent.

| Scenario | Direct last good / first denied | One relay last good / first denied |
| --- | ---: | ---: |
| L01, disconnect at about 280 s of 300 s | 299,923 / 300,023 | 299,931 / 300,031 |
| L02, disconnect at about 22 s of 30 s | 29,920 / 30,019 | 29,918 / 30,018 |
| L05, disconnect at about 4 s, 2 s grace | 5,918 / 6,017 | 5,915 / 6,014 |
| L05, disconnect at about 9 s, 10 s hard deadline | 9,922 / 10,022 | 9,917 / 10,016 |
| L05, continuing heartbeats without reissue | 9,992 / 10,093 | 9,918 / 10,019 |

In `finallease0` and `finallease1` explicit critical disconnects (L03) were detected at 7 and 13 ms with no further grace. The silent drops (L04) took 2,978 and 2,605 ms from injection to the calculated threshold, exactly 3 seconds from the last confirmed probe's send time. L06 exercises an offline process restart, with separate Rust tests for replay and clock changes. L07 removes the authority file while the process stays live. Route withdrawal is counted separately from silent non-delivery. In some early runs the WSL wall clock advanced relative to its boot clock, including 18,801 ms in a long L01 run. The repeats `final11lease0` and `final11lease1` show a 16,731 ms difference for L01. On the relayed repeat the recorded lease age jumped from 299,943 to 301,888 ms across adjacent probes. The report uses the separately aged runs for precise boundary comparisons. No host clock was changed by the test.

The final uninstrumented repeats `final12lease0` and `final12lease1` completed L01–L07 on each path. In L01, the wall clock advanced by 14,784 ms relative to the boot clock on both paths. Direct traffic stopped between lease ages 299,912 and 300,013 ms, and relayed traffic between 299,976 and 300,075 ms. The last successful L02 probes were at ages 29,916 and 29,983 ms. Both L03 disconnects were detected in 7 ms. L04 reached the threshold 2,859 and 2,447 ms after injection, 3 seconds after the last confirmed probe was sent in both cases.

In T47-L02 (`paths12`), the last issued gateway lease was 22,004 ms old at control failure. The primary stopped at 24,553 ms. The first response from the backup arrived at age 26,717 ms. The last success was at 29,925 ms and the first denial at 30,025 ms. Twenty consecutive probes were denied. Failover did not refresh the lease.

## P4 network path results

| Cases | What ran |
| --- | --- |
| T40 | Traffic used the authorized direct, one-hop or two-hop path. Direct failure with no approved alternative did not create an implicit relay. A missing relay role and an excess hop were rejected. A quota of 3,500 bytes yielded 2,100 bytes of test payload with 26 rejected attempts in `paths12`. |
| T41 | Two sources shared a relay. Only `100.72.0.1` reached the selected service. The controlled marker appeared at both endpoints and did not appear in the transit observation. The relay held zero endpoint sessions. An old queued item was retired, an old binding no longer delivered and the independent service remained usable. This checks the processing boundary for the tested packets. |
| T42 | Beijing and Shanghai both used `192.168.1.10`. They appeared as `10.201.1.10` and `10.201.2.10`. Host and port exclusions held. A conflicting local subnet made its mapping unavailable and removing that conflict restored the mapping. |
| T43 | In `qa12` one affected TCP flow required reconnection while another remained usable. A new connection recovered after 2,209 ms. A single test stream measured 15.21 Mbit/s in the debug build. Client/target affinity kept 24 of 24 connections on one gateway. Per-connection scheduling split the same number of connections 13 to 11. |
| T44 | Stopping a gateway, cutting the site LAN and stopping only the test resource reported path, subnet and resource unavailability respectively. Another site stayed reachable. |
| T45 | The enforced exit recovered via an approved alternate in 2,255 ms in `qa12`. Existing-flow restrictions, local recovery, reconnection after restart, personal selection and explicitly permitted fallback were exercised. No direct IPv4, IPv6 or DNS fallback appeared in the managed outage probes. This traffic ran on Linux. |
| T46 | The direct and single-hop tests used UDP and TCP DNS, local aliases, dynamic records, TTL zero, remapping to `10.211.1.10` and withdrawal of the last permission. Isolated dnsmasq and `getent` used a private mount for resolver configuration. Failover took 655 and 657 ms in `qa12`. Neither run sent a private query to the default resolver. |
| T47 | Two clients were pinned to opposite gateways to exercise both holders at withdrawal. Both needed receipts. After the control update, `t47e` recorded conservative bounds of 201 ms direct, 204 ms via relay, 202 ms via gateway and 202 ms via exit. The corresponding first blocked send offsets including quantization were 100, 101, 101 and 101 ms. All seven required receipts arrived, all 1,537 retained probes returned and no delayed reply returned. L02 on the backup is recorded above. |

The [agent](archive/evidence/agent.jsonl), [lease](archive/evidence/leases.jsonl) and [four-path](archive/evidence/paths-withdrawal.jsonl) records distinguish each execution. Gateway balancing results are connection counts. They do not establish seamless migration of an existing TCP connection or aggregate site bandwidth.

## Counterexamples and changes during testing

The [exception index](archive/evidence/counterexamples.jsonl) retains completed rounds preceding errors, observed operations without a complete verdict and short exception descriptions. The [load history](archive/evidence/scale-history.jsonl) contains previous observations, including stopped runs. The [relay diagnostics](archive/evidence/relay-before.jsonl) keep two shorter comparisons. These are separate attempts with different revisions, fixtures or host load. Their incomplete rounds have no passing verdict.

- In `single30` the early probe logic could send a delayed return before the complete receipt set. `single30b` had too short a continuous denial window. The harness now waits for confirmation before the delayed reply and extends the observation window. `batch100` stopped after eight records and `batch100b` during setup with TLS timeouts. `sfinal` had one completed round followed by an authorization readiness timeout and slow center shutdown. `sfinal2` recorded acceptance and then an unexpected TLS EOF. The completed series above used new centers. An incomplete operation cannot be counted as successful.
- The early lease fixtures `lease1` and `lease3` reused a populated namespace. The current fixture starts each case in a fresh one. `critical0` and `critical1` encountered route removal. The current observer records an unreachable route separately. `sites2` failed a transfer comparison and `backup1` assumed an initial primary without fixing affinity. The exit series `exit1` through `exit4` includes timeouts during development of uplink bypass, forwarding and filtering. The last of those timeouts has no established cause. `names60`, `names61` and `dnsdbg` used an invalid external DNS fixture response. `gap61` encountered a timeout after policy confirmation. The current exercise measures actual path readiness separately.
- In the earlier 1,000-client runs `scale1k` stopped early, `scale1kb` reached a minimum of 7 online with 9,462 unanswered probes and `scale1kc` reached 0 with 40 unanswered. `scale1kd` ran successfully with memory-backed state. `scale1ke` ended before completion. `scale1kf` reached 0 online with 1,370 unanswered. Persistence changes in `d96f063` coalesced durable writes and reserved sequence numbers in blocks of 128. A separate disk-backed run then completed for 1,800 seconds. These results show sensitivity to host load.
- A later comparison tenant went offline after the 530-second sample in `scale1kh`. The concurrent `lease60` and `lease61` runs encountered unreachable routes. `relay30` finished 19 rounds and timed out during the next round. High WSL I/O pressure was observed around these attempts. It does not establish a single cause. `scale1ki` was stopped to apply the requested 600-second duration from a fresh start. Its observations contribute no time to the completed run.
- The first 600-second isolation run (`scale10m`) recorded 1,000 online and zero expired snapshots at all 61 printed samples. It then reached the broad change after reconnecting 100 sessions, but the full view comparison timed out after 45 seconds. This run failed. Its old harness emitted final counters only on success, so it has no final missed-probe count or reconnect latency. With progress reporting enabled, `dense11` reproduced a probe timeout 2,315 ms into propagation, with 588 matching clients and two stopped tasks. No extra timeout allowance was introduced.
- The original center allocated a new range and persisted an acknowledgement even for source-only policy changes. Under a broad change this serialized writes for almost every subscriber. The revised center can spend a sequence number from an acknowledged session's previously committed range when no delivery is outstanding and the incoming and transit grants are identical. A changed executor view, a pending receipt, a new session or an exhausted range still uses the transactional path. `dense12` repeated the short experiment with all 1,000 views matched in 304 ms and zero stopped streams. Both short experiments used a 5-second steady period. The final 600-second retest separately requires online clients and a persisted executor receipt.
- The initial shared-relay run `relay100` missed the 60-second readiness deadline. A limit on simultaneous handshakes let `relay100b` reach readiness, but the TCP baseline was insufficient. `relay100c` completed one round with outgoing queue drops and kernel receive buffer overflows. Larger socket buffers, bounded queues and a larger receive ring still left insufficient UDP deliveries on `relay100d` through `relay100f`. The sender TUN showed drops. `ring128` isolated the effect of increasing the Linux interface queue to 2,048 packets in a single trial. The TUN builder's queue-setting operation failed under the user namespace in `relay100g` and `relay30g`. The final build configures the managed interface through `ip link` and prioritizes heartbeats over new handshakes. The acceptance threshold remained more than 85 deliveries per withdrawn stream and exact delivery of all retained TCP messages.

## Reproduction

Follow the [build prerequisites](../README.md). The Linux exercises need Python 3.12, `/dev/net/tun`, iproute2 including `ss`, iptables and ip6tables, nftables, dnsmasq, `getent`, a usable user namespace and private mounts. Docker is needed for the container case only. Run from the checkout root. Each data-path case starts in a fresh network namespace. Preserve each program's output and its process exit status. The code below places build variants at different paths because Cargo invocations with different feature sets can replace `target/debug/meshtern`.

```bash
set -euo pipefail
npm ci --prefix apps/web
npm run build --prefix apps/web
bash tools/cargo.sh fmt -p meshtern -- --check
bash tools/cargo.sh clippy --locked --features console,lab --tests --no-deps -- -D warnings
bash tools/cargo.sh test --locked --tests --features console
mkdir -p out
bash tools/cargo.sh build --locked --features console
install -m 755 target/debug/meshtern out/meshtern
bash tools/cargo.sh build --locked --features console,lab
install -m 755 target/debug/meshtern out/meshtern-lab
device=$PWD/out/meshtern
instrumented=$PWD/out/meshtern-lab
python3 tests/lab/lifecycle.py "$device"
bash tests/lab/container.sh "$device"
```

Use the host default temporary directory for disk measurements. In the current series the single direct run used disk, the single relay run and both 100-target runs used tmpfs. The open file limit was 10,240. The protocol exercise needs `tc` with netem.

```bash
ulimit -n 10240
unshare -Urn -- python3 tests/lab/revocation.py "$device" --dynamic
unshare -Urn -- python3 tests/lab/transports.py "$device"
unshare -Urn -- python3 tests/lab/transports.py "$device" --nat
unshare -Urn -- python3 tests/lab/mesh.py "$device" 0 --nat-remap
unshare -Urn -- python3 tests/lab/mesh.py "$device" 1 --nat-remap
for hops in 0 1
do
    unshare -Urn -- python3 tests/lab/mesh.py "$device" "$hops" --gap --recovery
    unshare -Urn -- python3 tests/lab/names.py "$device" --hops "$hops"
    for protocol in udp tcp wss
    do
        unshare -Urn -- python3 tests/lab/revocation.py "$device" --hops "$hops" --transport "$protocol"
        unshare -Urn -- python3 tests/lab/revocation.py "$device" --hops "$hops" --transport "$protocol" --reciprocal
    done
    temp=${TMPDIR:-/tmp}
    if [[ $hops == 1 ]]; then temp=/dev/shm; fi
    TMPDIR="$temp" unshare -Urn -- python3 tests/lab/revocation.py "$device" --hops "$hops" --targets 30 --single 30
    TMPDIR=/dev/shm unshare -Urn -- python3 tests/lab/revocation.py "$device" --hops "$hops" --targets 100 --single 0 --batch 10
done
unshare -Urn -- python3 tests/lab/mesh.py "$device" 2 --gap
unshare -Urn -- python3 tests/lab/mesh.py "$device" 0 --nat
for scenario in employee sites exits
do
    unshare -Urn -- python3 "tests/lab/$scenario.py" "$device"
done
for path in gateway exit
do
    unshare -Urn -- python3 tests/lab/path_withdrawal.py "$device" "$path"
done
unshare -Urn -- python3 tests/lab/paths.py "$instrumented"
unshare -Urn -- python3 tests/lab/lease_failover.py "$instrumented"
for path in direct relay
do
    flags=()
    if [[ $path == relay ]]; then flags=(--relay); fi
    unshare -Urn -- python3 tests/lab/leases.py "$device" "${flags[@]}"
    for protocol in tcp wss
    do
        unshare -Urn -- python3 tests/lab/leases.py "$device" L02 L04 --transport "$protocol" "${flags[@]}"
    done
    unshare -Urn -- python3 tests/lab/leases.py "$instrumented" L01 --at-ms 280000 "${flags[@]}"
    unshare -Urn -- python3 tests/lab/leases.py "$instrumented" L02 --at-ms 22000 "${flags[@]}"
    unshare -Urn -- python3 tests/lab/leases.py "$instrumented" L05 --at-ms 4000 "${flags[@]}"
    unshare -Urn -- python3 tests/lab/leases.py "$instrumented" L05 --at-ms 9000 "${flags[@]}"
    unshare -Urn -- python3 tests/lab/leases.py "$instrumented" L05 --heartbeat-only "${flags[@]}"
done
```

For the support polling trial, use a temporary center as in [the management tests](../crates/meshtern/tests/management.rs). Enroll two devices and delegate one network to the platform operator for 30 minutes. Fetch its inventory with the delegation header at time zero, then every 2.5 seconds through 900 seconds. After the first request have the tenant administrator grant a service between the two devices. Every 60 requests, check the administrator's audit feed for exactly one `delegation.used` entry and the same `policy.changed` operation at the top. Revoke the delegation and repeat the inventory request with its original credentials.

The scale test uses real mTLS control streams. The current harness uses four Tokio worker threads and advances the comparison tenant's revision every second. The earlier 600-second run used six workers and an idle comparison tenant. For each sample, subtract `confirmations` and `in_flight` from `probes` to recover the number of unanswered probes. Use the steady-state result before the deliberate reconnect for the acceptance check. Keep cross-compilation out of its timed window. For the original 30-minute recipe set `MESHTERN_SECONDS=1800`. For the smaller comparison use 100 nodes and 60 seconds. The earlier 30-minute run in `scale1kg` used the harness from before the extra tenant was added.

```bash
MESHTERN_NODES=1000 MESHTERN_SECONDS=600 bash tools/cargo.sh test --locked \
    --no-default-features --test scale -- --ignored --nocapture
```

For the cross builds, install the Windows GNU and Linux AArch64 Rust targets, their GCC, G++ and linker toolchains, and the AArch64 runtime. Set `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc` and `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc`. Supply the target sysroot to QEMU using `QEMU_LD_PREFIX`. This run used `$HOME/.cache/meshtern-dev/cross/usr/aarch64-linux-gnu`. Use the root containing `lib/ld-linux-aarch64.so.1` on the current machine. The `arch` property in emulated lifecycle records is the Python host architecture. The `binary` field is the program target.

```bash
bash tools/cargo.sh build --locked --features console --target x86_64-pc-windows-gnu
bash tools/cargo.sh build --locked --features console --target aarch64-unknown-linux-gnu
export QEMU_LD_PREFIX="$HOME/.cache/meshtern-dev/cross/usr/aarch64-linux-gnu"
python3 tests/lab/lifecycle.py \
    target/aarch64-unknown-linux-gnu/debug/meshtern --runner qemu-aarch64-static
```

With Edge and NSH 0.10.0 available, run the Windows checks in PowerShell from the repository root. Use the [desktop guide](../apps/desktop/README.md) for packaging.

```powershell
$agent = "target/x86_64-pc-windows-gnu/debug/meshtern.exe"
python tests/lab/lifecycle.py $agent
python tests/lab/windows.py $agent
$env:MESHTERN_EMBEDDED = "1"
npm run test --prefix apps/web -- --reporter=line
Set-Location apps/desktop
nsh check
nsh build
nsh test tests/App.test.tsx
nsh test --target windows tests/App.test.tsx
```

## Remaining qualification

- Run elevated Windows service installation, Wintun traffic, persistent Windows Filtering Platform enforcement, NRPT changes, restart, real sleep/wake, and changes between physical networks and DPI settings on a dedicated machine. The local tests left the host VPN, DNS, firewall and service configuration untouched.
- Verify a native ARM64 host and additional NATs, packet loss patterns and WAN latencies. Repeat the scale and withdrawal tests on a dedicated machine with separate load generators before deriving a production capacity figure.
- Independent review and release qualification are outstanding. The packages are unsigned engineering builds. P5 operations, the commercial engine and public distribution remain outside this milestone.
