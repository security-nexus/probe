# probe

<p align="center">
  <img src="assets/probe.svg" alt="probe repository card" width="960">
</p>

A C# reconnaissance / offensive TLS library (`src/probe.Core`) plus a PowerShell wrapper (`probeEngine.psm1`). It speaks raw TLS 1.3 and TLS 1.2 over `TcpClient` (no `SslStream`), with a full handshake, key schedule, record layer, direct ASN.1 certificate parsing, and recon/offensive checkers on top.

## Requirements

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
Invoke-TlsCipherSweep -TargetHost example.com
Invoke-TlsVulnerabilityScan -TargetHost example.com -IncludeCertificates
```

## Documentation

- [`walkthrough.md`](walkthrough.md) — user guide: the module's exported commands and the standalone PowerShell scripts.
- [`architecture_map.md`](architecture_map.md) — the living roadmap (sections 12–17), distinguishing implemented code from future design blueprints.

## License

`probe` is available under the [probe Public License 1.0](LICENSE.txt), adapted from the Glyphshell.Numerics Public License 1.0. It grants the uses specified in that license, including government functions, education, research, noncommercial activity, and a limited internal company evaluation. Other commercial uses require a separate written license.

## Layout

- `src/probe.Core/` — the implementation surface (`Crypto/`, `Offensive/`, `Reconnaissance/`, `Policy/`, `Scanning/`, `Ech/`, `RawIp/`, `Transport/`, `Data/`, `Workflow/`, `Heuristics/`).
- `src/probe.Generators/` — Roslyn source generator.
- `tests/probe.Core.Checks/` — the `dotnet run` check suite.
- Root `.ps1` scripts — standalone operator entrypoints (native `SslStream` diagnostics, raw HTTP, cert artifacts, route/PMTU tracing).
