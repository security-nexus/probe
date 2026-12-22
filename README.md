# probe

<p align="center">
  <img src="assets/probe.svg" alt="probe repository card" width="960">
</p>

A C# TLS diagnostics, reconnaissance, and security-testing library (`src/probe.Core`) with a PowerShell wrapper (`probeEngine.psm1`). Its raw TLS engine uses `TcpClient` for TLS 1.3 and supported TLS 1.2 handshakes, key derivation, record parsing, and certificate inspection. Separate `SslStream` diagnostics show how the platform TLS client handles the same endpoint.

## What the C# core does

| Area | Capabilities |
| --- | --- |
| TLS and certificates | Custom ClientHello profiles, TLS 1.3 and supported TLS 1.2 handshakes, HRR, key derivation, record parsing, certificate and OCSP inspection, ECH, STARTTLS upgrades, and [defensive diagnostic recipes](docs/defensive-recipes.md). |
| Diagnostics and security checks | Cipher and protocol checks, JA3/JA4, cross-profile response differences, policy rules, server-stack hints, timing, entropy, [focused security checkers and C# recipes](docs/offensive-recipes.md), and controlled multi-target scans. |
| Network reconnaissance | IPv4 route tracing, [firewalking and gateway port sweeps](docs/network-reconnaissance.md), IP protocol sweeps, encapsulated probes, packet mutations, and optional Npcap frame injection. Gateway ACL labels are provisional; see the [interpretation limits](docs/network-reconnaissance.md#interpretation-limits). |

The [C# codebase guide](docs/csharp-codebase.md) maps these capabilities to their classes, result types, and PowerShell commands.

Results describe what each probe observed. A raw ServerHello is not a completed handshake, raw Finished verification is not certificate trust validation, and a timeout does not prove filtering. The guides explain these limits beside the relevant checks.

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
- [`docs/network-reconnaissance.md`](docs/network-reconnaissance.md) — firewalking, raw packet capabilities, and interpretation limits.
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
