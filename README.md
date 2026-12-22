# probe

<p align="center">
  <img src="assets/probe.svg" alt="probe repository card" width="960">
</p>

A C# toolkit for building TLS handshakes and raw IP probes, with a PowerShell module for diagnostics, reconnaissance, and security testing. The core combines a programmable TLS client, platform TLS comparisons, focused security checks, packet experiments, and multi-target scan orchestration.

## What the C# core does

| Area | Capabilities |
| --- | --- |
| Raw TLS engine | Build custom ClientHello profiles and extensions; run TLS 1.3 handshakes with HRR continuation, key derivation, encrypted record parsing, session tickets, and 0-RTT probes; run supported TLS 1.2 ECDHE/AES-GCM handshakes and custom message workflows. |
| Platform and certificate diagnostics | Compare raw results with `SslStream` protocol and ALPN probes; inspect certificates, OCSP, web requests, policy rules, ECH, and STARTTLS upgrades. See [defensive diagnostic recipes](docs/defensive-recipes.md). |
| Security checks | Sweep ciphers and test heartbeat bounds, downgrade, renegotiation, compression, CCS injection, 0-RTT replay, RSA/CBC oracle behavior, ticket boundaries, cross-protocol responses, and ECDSA nonce reuse. See [security check recipes](docs/offensive-recipes.md). |
| Network reconnaissance | Trace IPv4 routes; run [firewalking and gateway port sweeps](docs/network-reconnaissance.md), IP protocol sweeps, IP-in-IP/GRE probes, packet mutations, and optional Npcap frame injection with a selected source address. |
| Analysis and orchestration | Compute JA3/JA4 fingerprints, compare ClientHello responses, analyze timing and server randoms, rank server-stack candidates, and run selected checks across targets with concurrency, allowlists, audit logs, and JSON/SARIF reports. |

The [C# codebase guide](docs/csharp-codebase.md) maps these capabilities to their classes, result types, and PowerShell commands.

## Requirements

- .NET 8 SDK to build and run the C# checks.
- PowerShell 7+ (`pwsh`). Windows PowerShell 5.1 cannot load the `net8.0` `probe.Core.dll`.

## Quickstart

```powershell
# Build the managed DLL at the repo root.
pwsh -File .\build.ps1

# Run the check suite (offline crypto vectors + live loopback tests).
dotnet run --project tests\probe.Core.Checks -c Release

# Use the module.
pwsh
Import-Module .\probeEngine.psm1 -Force
New-TlsProfile -Preset Chrome -Sni example.com
Invoke-TlsSslHandshakeProbe -TargetHost example.com -AllowedProtocols Tls13
Invoke-TlsCipherSweep -TargetHost example.com
Invoke-TlsVulnerabilityScan -TargetHost example.com -IncludeCertificates
```

## Documentation

- [`docs/csharp-codebase.md`](docs/csharp-codebase.md) — implementation map and entry points for the C# library.
- [`docs/defensive-recipes.md`](docs/defensive-recipes.md) — platform TLS, certificate, policy, ECH, and STARTTLS diagnostics with C# examples.
- [`docs/offensive-recipes.md`](docs/offensive-recipes.md) — security checker catalog, scan orchestration, and C# examples.
- [`docs/network-reconnaissance.md`](docs/network-reconnaissance.md) — firewalking, protocol sweeps, encapsulated probes, and packet construction.
- [`walkthrough.md`](walkthrough.md) — user guide: the module's exported commands and the standalone PowerShell scripts.
- [`architecture_map.md`](architecture_map.md) — the living roadmap (sections 12–17), distinguishing implemented code from future design blueprints.

## License

`probe` is available under the [probe Public License 1.0](LICENSE.txt), adapted from the Glyphshell.Numerics Public License 1.0. It grants the uses specified in that license, including government functions, education, research, noncommercial activity, and a limited internal company evaluation. Other commercial uses require a separate written license.

## Layout

- `docs/` — C# implementation and network reconnaissance guides.
- `src/probe.Core/` — the implementation surface (`Crypto/`, `Offensive/`, `Reconnaissance/`, `Policy/`, `Scanning/`, `Ech/`, `RawIp/`, `Transport/`, `Data/`, `Workflow/`, `Heuristics/`).
- `src/probe.Generators/` — Roslyn source generator.
- `tests/probe.Core.Checks/` — the `dotnet run` check suite.
- Root `.ps1` scripts — standalone operator entrypoints (native `SslStream` diagnostics, raw HTTP, cert artifacts, route/PMTU tracing).
