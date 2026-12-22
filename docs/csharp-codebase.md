# C# codebase guide

`src/probe.Core/` is the implementation of the probes and diagnostics. `probeEngine.psm1` exposes selected methods to PowerShell; the root `probe.Core.dll` is a build artifact loaded by that module. This guide describes the C# implementation. See [defensive diagnostics](defensive-recipes.md) and [security checks](offensive-recipes.md) for C# recipes, [the walkthrough](../walkthrough.md) for script and cmdlet usage, [network reconnaissance](network-reconnaissance.md) for firewalking, and [the architecture map](../architecture_map.md) for design history and future work.

## How a probe runs

1. A caller chooses a [`TlsProfile`](../src/probe.Core/TlsProfile.cs) or supplies a custom one. The profile controls offered versions, ciphers, groups, signatures, ALPN, SNI, extension order, GREASE, and padding.
2. [`TlsEngine.BuildClientHello`](../src/probe.Core/TlsEngine.cs) serializes the profile with the registered [extension serializers](../src/probe.Core/TlsExtensionSerialization.cs). The [source generator](../src/probe.Generators/TlsPacketGenerator.cs) supplies span-based binary readers and writers at compile time.
3. `TlsEngine.PerformProbe` sends a ClientHello and observes the initial ServerHello, HelloRetryRequest, or alert. `TlsProbeResult.Success` means a non-HRR ServerHello was parsed; it does **not** mean the handshake completed. An HRR sets `IsHelloRetryRequest = true` and `Success = false`.
4. `TlsEngine.PerformHandshake` keeps the connection open, handles HRR with a second ClientHello when needed, derives keys, decrypts the server flight, verifies Finished, and sends the client flight. [`Tls12Engine`](../src/probe.Core/Tls12Engine.cs) provides a separate, narrower TLS 1.2 ECDHE/AES-GCM path and an open session for post-handshake checks. Inspect `FinishedVerified` and `ErrorMessage` on the respective result, not only `Success`.

The raw engine uses its own TCP connection and TLS records. [`SslStreamDiagnostics`](../src/probe.Core/SslStreamDiagnostics.cs) is a separate platform TLS path for protocol/ALPN matrices, exceptions, raw exchanges, and HTTP. [`WebRequestDiagnostics`](../src/probe.Core/WebRequestDiagnostics.cs) covers higher-level web requests, proxies, and certificate artifacts. These paths answer different questions and have different handshake behavior.

A minimal C# caller can construct a record without network access, then choose the observation level it needs:

```csharp
using probe.Core;

TlsProfile profile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile("example.com");
byte[] clientHello = TlsEngine.BuildClientHello(profile);

// Initial response only; an HRR is a retry signal even though Success is false.
TlsProbeResult probe = TlsEngine.PerformProbe("example.com", 443, clientHello);
if (probe.IsHelloRetryRequest) { /* inspect the requested group */ }

// Separate connection and full TLS 1.3 handshake, including HRR continuation.
TlsHandshakeResult handshake = TlsEngine.PerformHandshake("example.com", 443, profile);
bool verified = handshake.Success && handshake.FinishedVerified;
```

## Implementation map

| Area | Main code | What it provides |
| --- | --- | --- |
| TLS messages and sessions | [`TlsEngine`](../src/probe.Core/TlsEngine.cs), [`Tls12Engine`](../src/probe.Core/Tls12Engine.cs), [`TlsProfile`](../src/probe.Core/TlsProfile.cs) | ClientHello construction, response parsing, TLS 1.3 and supported TLS 1.2 handshakes, HRR continuation, cipher sweep, server random collection, resumption and early-data probes. |
| Cryptography and certificates | [`Crypto/`](../src/probe.Core/Crypto) | X25519 and NIST key shares, HKDF/HPKE, TLS 1.2/1.3 key schedules and record protection, transcript parsing, tickets, DER certificates, OCSP, and ECDSA nonce analysis. |
| ECH | [`Ech/`](../src/probe.Core/Ech) | ECHConfig parsing, encrypted ClientHello construction, and acceptance-confirmation probing. The single-probe ECH path reports an HRR as indeterminate; it does not continue that ECH exchange. |
| Reconnaissance | [`Reconnaissance/`](../src/probe.Core/Reconnaissance) | JA3/JA4, cross-profile ServerHello differences, server random entropy, timing statistics, server-stack hints, and firewalking. See [network reconnaissance](network-reconnaissance.md). |
| Security checks | [`Offensive/`](../src/probe.Core/Offensive) | Focused checks for heartbeat bounds, downgrade, renegotiation, compression, 0-RTT replay, CCS injection, RSA/CBC oracles, ALPACA preconditions, certificate issues, and ECDSA nonce reuse; also raw IP encapsulation/fuzzing and JSON/SARIF reports. A finding is evidence from that check, not a general proof of exploitability. |
| Raw packet layer | [`RawIp/`](../src/probe.Core/RawIp) | IPv4/IPv6, TCP/UDP/ICMP and Ethernet builders/parsers, checksums, raw socket send/ICMP receive, protocol probe construction, and optional Npcap frame injection. |
| Plaintext upgrades | [`StartTlsNegotiator`](../src/probe.Core/Transport/StartTlsNegotiator.cs) | SMTP, IMAP, POP3, FTP, LDAP, XMPP, and PostgreSQL upgrade exchanges, followed by a raw TLS probe on the upgraded stream. |
| Policy and classification | [`Policy/`](../src/probe.Core/Policy), [`Data/`](../src/probe.Core/Data) | JSON condition rules, cipher metadata, and marker-based server-stack candidates. The built-in stack signatures are small, hand-coded heuristics; a product name is a hint rather than confirmed identification. |
| Scan orchestration | [`Scanning/`](../src/probe.Core/Scanning) | Selected `TlsTestKind` checks across targets with concurrency, delay, optional allowlist, and audit log. The controller runs the tests in its enum/switch, not every checker in `Offensive/`. |
| Custom message flows | [`Workflow/`](../src/probe.Core/Workflow) | Send, receive, mutate, and expect-alert actions over a TLS connection; useful for protocol behavior tests without changing the full handshake engine. |

## Lower-level building blocks

These public types support the higher-level entry points. They are useful when building a custom test or interpreting a result:

| Task | Classes |
| --- | --- |
| Construct and customize TLS offers | [`TlsProfileCustomExtension`](../src/probe.Core/TlsProfile.cs), [`TlsExtension`](../src/probe.Core/TlsEngine.cs), [extension serializers](../src/probe.Core/TlsExtensionSerialization.cs), [`TlsKeyShareGenerator`](../src/probe.Core/Crypto/TlsKeyShare.cs) |
| Derive and protect records | [`Tls12Crypto`](../src/probe.Core/Crypto/Tls12Crypto.cs), [`Tls12Cbc`](../src/probe.Core/Crypto/Tls12Cbc.cs), [`Tls13KeySchedule`](../src/probe.Core/Crypto/Tls13KeySchedule.cs), [`Tls13RecordProtection`](../src/probe.Core/Crypto/Tls13RecordProtection.cs), [`Hkdf`](../src/probe.Core/Crypto/Hkdf.cs), [`Hpke`](../src/probe.Core/Crypto/Hpke.cs) |
| Parse handshakes and resumption | [`Tls13HandshakeParser`](../src/probe.Core/Crypto/Tls13HandshakeParser.cs), [`Tls13NewSessionTicketParser`](../src/probe.Core/Crypto/Tls13NewSessionTicket.cs), [`Tls13ResumptionClientHelloBuilder`](../src/probe.Core/Crypto/Tls13ResumptionClientHello.cs) |
| Analyze certificates and signatures | [`CertificateParser`](../src/probe.Core/Crypto/CertificateParser.cs), [`OcspParser`](../src/probe.Core/Crypto/OcspParser.cs), [`EcdsaSignatureParser`](../src/probe.Core/Crypto/EcdsaNonceReuse.cs), [`EcdsaLatticeAttack`](../src/probe.Core/Crypto/EcdsaLatticeAttack.cs) |
| Build network and workflow records | [`AddressResolution`](../src/probe.Core/RawIp/AddressResolution.cs), [`IpProtocolNames`](../src/probe.Core/RawIp/IpProtocolNames.cs), [`TlsRecord`](../src/probe.Core/Workflow/TlsByteMutation.cs), [`TlsByteMutations`](../src/probe.Core/Workflow/TlsByteMutation.cs) |

## Find the capability in C#

| Investigation | C# entry point | PowerShell bridge |
| --- | --- | --- |
| Initial TLS negotiation or full handshake | `TlsEngine.PerformProbe`, `TlsEngine.PerformHandshake`, `Tls12Engine.PerformHandshake` | `Invoke-TlsEngineProbe`, `Invoke-TlsHandshake`, `Invoke-Tls12Handshake` |
| ClientHello response differences | `TlsDiagnosticsEngine.RunDiagnostics`, `ExtensionDiffer.Probe` | `Invoke-TlsExtensionDiff` and the engine diagnostics scripts |
| TLS policy and server-stack hints | `TlsPolicyEngine.Analyze`, `TlsStackFingerprinter.Fingerprint` | `Invoke-TlsPolicyAnalyze`, `Invoke-TlsStackFingerprint` |
| ECH offer and response | `EchProbe.Probe` | `Invoke-TlsEchProbe` |
| STARTTLS upgrade and initial TLS response | `StartTlsNegotiator.Negotiate`, `TlsEngine.PerformStartTlsProbe` | `Invoke-TlsStartTlsProbe` |
| Gateway route and port behavior | `FirewalkChecker.Trace`, `FirewalkPortSweep`, `Firewalk`, `TraceEncapsulated` | `Invoke-TlsFirewalk`, `Invoke-TlsFirewalkPortSweep`, `Invoke-TlsFirewalkAcl`, `Invoke-TlsEncapsulatedFirewalk` |
| Source-specific routes and IP protocols | `FirewalkChecker.SpeculateRoutes`, `ProtocolSweep` | `Invoke-TlsSpeculativeRoute`, `Invoke-TlsProtocolSweep` |
| Encapsulation, IP mutations, spoofed frames | `EncapsulationProber`, `ProtocolFuzzer`, `SpoofedSender` | `Invoke-TlsEncapsulationProbe`, `Invoke-TlsProtocolFuzz`, `Invoke-TlsSpoofProbe` |
| Multi-target run | `TlsScanController.ScanAsync` | `Invoke-TlsScan` |

The [PowerShell module](../probeEngine.psm1) is the authoritative mapping for arguments and exported commands. Some C# methods have no direct cmdlet; C# callers can use the public classes directly.

## Focused security checkers

The classes under [`Offensive/`](../src/probe.Core/Offensive) run specific experiments and return typed results with findings, measurements, or error fields. They are separate from the smaller set of tests selected by `TlsScanController`.

See [security checks and C# recipes](offensive-recipes.md) for a checker-to-cmdlet catalog, suggested investigation sequences, multi-target scan orchestration, and direct C# examples.

| Checkers | Question they investigate |
| --- | --- |
| `HeartbeatBoundsChecker`, `SessionTicketBoundaryChecker` | Heartbeat over-read and session-ticket boundary behavior. |
| `DowngradeChecker`, `RenegotiationChecker`, `CompressionChecker`, `ZeroRttReplayChecker` | Version fallback, renegotiation, compression, and early-data replay behavior. |
| `CcsInjectionChecker`, `RsaPaddingOracleChecker`, `CbcPaddingOracleChecker` | Responses to malformed CCS, RSA key-exchange, and CBC records. |
| `CrossProtocolConfusionChecker` | Whether a TLS ClientHello receives a TLS response, reflection, or a non-TLS banner. |
| `NonceReuseChecker` | Repeated server ECDSA signatures and duplicate nonce evidence; the result may include a recovered private key. Treat that output as sensitive. |
| `CertificateValidator`, `VulnerabilityMapper`, `ReportWriter` | Certificate evaluation, mapping collected signals to findings, and JSON/SARIF serialization. |
| `EncapsulationProber`, `ProtocolFuzzer` | Raw IP packet construction and optional active sending; see [network reconnaissance](network-reconnaissance.md). |

## Interpreting results

- **Handshake stage matters.** A ServerHello-only probe, a completed TLS handshake, and a platform `SslStream` handshake are distinct observations. An HRR is a retry signal even though `TlsProbeResult.Success` is false.
- **Finished verification is not certificate authentication.** The raw TLS 1.3 path checks Finished and records certificate weaknesses, but it does not verify the server's CertificateVerify signature or establish OS trust. See [authentication and certificate limits](defensive-recipes.md#authentication-and-certificate-limits).
- **A missing reply is inconclusive.** Network silence can result from filtering, routing, ICMP rate limits, host behavior, or timeout. See the firewalk-specific limits in [network reconnaissance](network-reconnaissance.md#interpretation-limits).
- **Differential probes narrow a cause.** [`ExtensionDiffer`](../src/probe.Core/Reconnaissance/ExtensionDiffer.cs) sends Chrome and single-field variants (without GREASE, padding, or ALPN), plus Firefox, Legacy, and no-SNI profiles. The named browser profiles are configured approximations, and endpoint behavior can change between connections.
- **Fingerprint scores are heuristics.** [`ServerStackCorpus`](../src/probe.Core/Data/ServerStackCorpus.cs) defines a small in-code set of marker signatures; [`TlsStackFingerprinter`](../src/probe.Core/Reconnaissance/TlsStackFingerprinter.cs) ranks matches by marker count. It is not a measured, independently validated product fingerprint dataset.
- **Some checks require privileges or dependencies.** Raw IPv4 send and ICMP receive require elevated raw sockets on Windows. Spoofed Ethernet injection additionally needs Npcap. Packet builders and many parsing checks work offline.

## Build and checks

`src/probe.Core/probe.Core.csproj` targets .NET 8 and references the `probe.Generators` analyzer. Run `pwsh -File ./build.ps1` to compile and copy the DLL used by the module. Run `dotnet run --project tests/probe.Core.Checks -c Release` for the executable check suite. The suite includes crypto vectors, parsers, constructed packets, and local loopback cases; raw-socket and Npcap cases skip when unavailable. Loopback checks do not establish behavior through a real gateway.
