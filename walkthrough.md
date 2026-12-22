# Walkthrough - TLS Scripts and Core Library

This repo now uses a split model:

- PowerShell scripts are user-facing entrypoints and compatibility wrappers.
- `probeEngine.psm1` is the shared PowerShell bridge.
- `src/probe.Core/` is the real implementation surface.

The scripts below are still useful, but most TLS and certificate logic now lives in the C# core instead of being duplicated inside each script.

For the implementation behind these commands, start with the [C# codebase guide](docs/csharp-codebase.md). The [defensive diagnostics](docs/defensive-recipes.md) and [security check recipes](docs/offensive-recipes.md) show C# orchestration and examples. The [network reconnaissance guide](docs/network-reconnaissance.md) covers the firewalking and raw IP classes, including limits on their gateway ACL verdicts.

Runtime requirement:

- Use `pwsh` / PowerShell 7+ for the module-backed scripts. Windows PowerShell 5.1 cannot load the `net8.0` `probe.Core.dll`.

Raw probes stop after observing a ServerHello or Alert in the first TLS record. A raw probe's `Success` means a non-HRR ServerHello was observed, not that a TLS handshake completed. An HRR returns `Success = false` with `IsHelloRetryRequest = true`. The raw probe (`Invoke-TlsEngineProbe`) stops at the HRR; the full handshake (`Invoke-TlsHandshake`) follows the HRR through to completion (verified by the HRR-continuation tests).

## Build

Use `build.ps1` when you need to rebuild the managed DLL used by the scripts and module.

```powershell
pwsh -File .\build.ps1
```

Run the full check suite (offline crypto vectors plus live loopback tests) with `dotnet run --project tests/probe.Core.Checks -c Release`.

Use cases:

- Rebuild `probe.Core.dll` after changing anything under `src/probe.Core/`.
- Refresh the root DLL used by `probeEngine.psm1`.

## Shared Module

`probeEngine.psm1` exposes the reusable commands behind the scripts.

Example:

```powershell
pwsh
Import-Module .\probeEngine.psm1 -Force
New-TlsProfile -Preset Chrome -Sni example.com
New-TlsProfile -Preset Firefox -Sni example.com -CustomExtension @{ type = 160; data = @(1,2,3) }
Invoke-TlsCipherSweep -TargetHost example.com
```

Exported commands (47):

- `ConvertTo-TlsReport`
- `Get-TlsEchConfig`
- `Get-TlsPolicyRules`
- `Invoke-Tls12Handshake`
- `Invoke-TlsAlpacaCheck`
- `Invoke-TlsCbcPaddingOracleCheck`
- `Invoke-TlsCcsInjectionCheck`
- `Invoke-TlsCertValidate`
- `Invoke-TlsCipherSweep`
- `Invoke-TlsCompressionCheck`
- `Invoke-TlsDowngradeCheck`
- `Invoke-TlsEchProbe`
- `Invoke-TlsEncapsulatedFirewalk`
- `Invoke-TlsEncapsulationProbe`
- `Invoke-TlsEngineProbe`
- `Invoke-TlsEntropyCheck`
- `Invoke-TlsExtensionDiff`
- `Invoke-TlsFirewalk`
- `Invoke-TlsFirewalkAcl`
- `Invoke-TlsFirewalkPortSweep`
- `Invoke-TlsHandshake`
- `Invoke-TlsHeartbleedCheck`
- `Invoke-TlsJa3Fingerprint`
- `Invoke-TlsJa4Fingerprint`
- `Invoke-TlsNonceReuseCheck`
- `Invoke-TlsPolicyAnalyze`
- `Invoke-TlsProtocolFuzz`
- `Invoke-TlsProtocolSweep`
- `Invoke-TlsRawExchange`
- `Invoke-TlsRawHttp`
- `Invoke-TlsRenegotiationCheck`
- `Invoke-TlsRobotMarvinCheck`
- `Invoke-TlsScan`
- `Invoke-TlsSpeculativeRoute`
- `Invoke-TlsSpoofProbe`
- `Invoke-TlsSslAlpnDiagnostics`
- `Invoke-TlsSslHandshakeProbe`
- `Invoke-TlsSslProtocolMatrix`
- `Invoke-TlsStackFingerprint`
- `Invoke-TlsStartTlsProbe`
- `Invoke-TlsTicketbleedCheck`
- `Invoke-TlsTimingCheck`
- `Invoke-TlsVulnerabilityScan`
- `Invoke-TlsWebRequest`
- `Invoke-TlsZeroRttCheck`
- `New-TlsProfile`
- `Save-TlsCertificateArtifacts`

Custom extension helper usage:

```powershell
$profile = New-TlsProfile -Preset Firefox -Sni example.com -CustomExtension @(
    @{ type = 160; data = @(1,2,3) }
    @{ type = 5; data = @(255); mode = 'AppendAdditional' }
)

Invoke-TlsEngineProbe -TargetHost example.com -Profile $profile
Invoke-TlsEngineProbe -TargetHost example.com -Profile (New-TlsProfile -Preset Firefox -Sni example.com) -CustomExtension @{ type = 5; data = @(255); mode = 'ReplaceExisting' }
```

`-CustomExtension` accepts:

- `TlsExtension` objects for simple replace-by-type payloads
- `TlsProfileCustomExtension` objects for explicit `Mode`
- hashtables or PSCustomObjects with `type`, `data`, and optional `mode`

## Script Reference

### `Test-EngineDiagnostics.ps1`

Purpose:

- Runs the raw ClientHello probing pipeline.
- Best when you want endpoint-policy inference from custom packet fingerprints rather than native `SslStream` behavior.

Example commands:

```powershell
pwsh -File .\Test-EngineDiagnostics.ps1 -TargetHost google.com
pwsh -File .\Test-EngineDiagnostics.ps1 -TargetHost google.com -Port 443 -TimeoutMs 8000
pwsh -File .\Test-EngineDiagnostics.ps1 -TargetHost google.com -ProfileConfig '{"enablegrease":false,"supportedversions":[771]}'
pwsh -File .\Test-EngineDiagnostics.ps1 -TargetHost google.com -ProfileConfig '{"customextensions":[{"type":160,"data":[1,2,3]}]}'
```

What it does:

- Runs the adaptive `Chrome -> Firefox -> Legacy` raw-probe fallback flow.
- Detects plaintext-on-443 before probing.
- Supports one-off custom profile overrides through `-ProfileConfig`.
- Surfaces probe timing columns for TCP connect, first response byte, and total probe duration.

Simple custom extension path:

- For one-off payload injection, set `TlsProfile.CustomExtensions` directly or pass `customextensions` through `-ProfileConfig`.
- `TlsProfile.CustomExtensions` is the legacy simple path and always replaces by extension type.
- `TlsProfile.CustomExtensionEntries` is the richer path. Each item carries `{ type, data, mode }`, where `mode` can be `ReplaceExisting` or `AppendAdditional`.
- In `-ProfileConfig`, `customextensions` now accepts an optional `mode` field with the same values.
- Use `TlsEngine.RegisterSerializer(...)` only when you need reusable logic instead of a fixed payload.

Use this when:

- You want to test GREASE, padding, SNI, version-offer, or extension-order effects.
- You care about server reaction to a crafted ClientHello rather than OS TLS negotiation behavior.

### `exceptionchain.ps1`

Purpose:

- Runs native `SslStream` protocol-isolation diagnostics and preserves the older output shape.

Example commands:

```powershell
.\exceptionchain.ps1
Test-TlsEndpoint -Uri "https://example.com/"
Test-TlsEndpoint -Uri "https://example.com/" -Insecure -TimeoutMs 12000
```

What it does:

- Checks for plaintext-on-443.
- Attempts TLS 1.3 only, TLS 1.2 only, TLS 1.2 or 1.3, and no-SNI TLS 1.2 or 1.3.
- Returns negotiated TLS properties on success.
- Returns structured exception chains on failure.

Use this when:

- You want to see native stack failures and exception chains.
- You want to compare protocol-restricted `SslStream` outcomes without ALPN permutations.

### `tlstesting.ps1`

Purpose:

- Protocol-isolation wrapper over the C# `SslStream` matrix path.

Example commands:

```powershell
. .\tlstesting.ps1
Test-Tls443 -Uri "https://example.com/"
Test-Tls443 -Uri "https://1.2.3.4/" -Sni "example.com"
Test-Tls443 -Uri "https://example.com/" -Insecure
```

What it does:

- Runs the plaintext probe.
- Runs native TLS handshake attempts for:
  - `TLS13_Only`
  - `TLS12_Only`
  - `TLS12or13`
  - `TLS12or13_NoSNI`
- Returns a compatibility object for older callers.

Use this when:

- You want quick native TLS protocol diagnostics.
- You do not need ALPN-specific variation or Schannel event correlation.

### `test-tls443diag.ps1`

Purpose:

- ALPN, SNI, protocol-version, and Schannel-correlation diagnostics.

Example commands:

```powershell
. .\test-tls443diag.ps1
Test-Tls443Diag -Uri "https://example.com/"
Test-Tls443Diag -Uri "https://example.com/" -Insecure -SchannelLookbackSeconds 180
Test-Tls443Diag -Uri "https://1.2.3.4/" -Sni "example.com"
```

What it does:

- Runs the plaintext probe first.
- Performs native `SslStream` handshake attempts with:
  - no ALPN
  - `http/1.1`
  - `h2,http/1.1`
  - TLS 1.2 with `http/1.1`
  - TLS 1.3 with `h2,http/1.1`
  - no-SNI fallback
- Captures recent Schannel events before and after the probe set.

Use this when:

- You suspect ALPN policy issues such as `h2` versus `http/1.1`.
- You want Schannel event-log correlation for native TLS failures.
- You are debugging CDN, edge, proxy, or gateway-specific handshake behavior.

### `InvokeRawTLS.ps1`

Purpose:

- Performs a real HTTP request over a native TLS session and prints negotiated TLS properties.

Example commands:

```powershell
.\InvokeRawTLS.ps1
Invoke-RawTlsHttp -HostName "example.com" -Path "/" -Method GET
Invoke-RawTlsHttp -HostName "httpbin.org" -Path "/post" -Method POST -Body '{"hello":"world"}' -Headers @{ Accept = "application/json" }
Invoke-RawTlsHttp -HostName "1.2.3.4" -Sni "example.com" -Path "/"
```

What it does:

- Establishes a native `SslStream` connection.
- Prints negotiated protocol, cipher, certificate subject, issuer, and expiration.
- Sends a raw HTTP/1.1 request across that TLS session.
- Returns the raw response text.

Use this when:

- A handshake succeeds, and you want to confirm the application request path also works.
- You need direct request/response visibility without switching to `HttpClient`.

### `get-certinfo.ps1`

Purpose:

- Downloads the certificate chain and writes `.p7b`, per-cert `.cer`, and policy-error artifacts.

Example commands:

```powershell
.\get-certinfo.ps1 -url "https://example.com/"
.\get-certinfo.ps1 -url "https://example.com/" -certPath "$PWD\\Certinfo.p7b" -ErrPath "$PWD\\PolicyErrors.txt"
.\get-certinfo.ps1 -url "https://example.com/" -useProxy -proxyURI "http://proxy:8080" -authProxy
```

What it does:

- Performs a web request through the C# web/certificate path.
- Captures the server chain.
- Saves:
  - `Certinfo.p7b`
  - `Certinfo_*.cer`
  - `PolicyErrors.txt`

Use this when:

- You want artifacts you can inspect or import elsewhere.
- You need proxy-aware certificate collection.

### `test-webrequest.ps1`

Purpose:

- Proxy-aware web request wrapper with optional certificate capture.

Example commands:

```powershell
.\test-webrequest.ps1 -url "https://example.com/"
.\test-webrequest.ps1 -url "https://example.com/" -getcerts
.\test-webrequest.ps1 -url "https://example.com/" -useProxy -proxyURI "http://proxy:8080" -authProxy
```

What it does:

- Sends a web request through the migrated C# web request path.
- Optionally captures certificates and writes `.p7b`, `.cer`, and policy-error files.
- Emits the response body for both simple fetch and cert-capture workflows.

Use this when:

- You want a higher-level request path than `InvokeRawTLS.ps1`.
- You need proxy auth and optional certificate harvesting in one command.

### `Trace-RouteBreak.ps1`

Purpose:

- Collects route, traceroute, PMTU, Nmap, Nping, protocol-sweep, and firewalking diagnostics.
- The C# firewalk API also exposes TTL tracing, gateway port sweeps, encapsulated probes, and source-route comparisons independently of this script; see [network reconnaissance](docs/network-reconnaissance.md).

Example commands:

```powershell
.\Trace-RouteBreak.ps1 -Target 203.0.113.10 -RunLabel offvpn
.\Trace-RouteBreak.ps1 -Target 203.0.113.10 -RunLabel offvpn -Deep
.\Trace-RouteBreak.ps1 -Target 1.2.3.4 -RunLabel offvpn -Deep -UseNmap -UseNping -ProtocolSweep -Firewalk -TcpPorts 443,80,179,3389
```

What it does:

- Creates a per-run output folder.
- Collects route and interface metadata.
- Runs `Test-NetConnection`, `tracert`, ICMP TTL tracing, optional PMTU probing, optional `pathping`, optional Nmap/Nping probes, protocol sweeps, and firewalk-like checks.

Use this when:

- The problem is network path or firewall behavior rather than TLS semantics.
- You need off-VPN/on-VPN comparison artifacts.

## Which Script To Use

- Use `Test-EngineDiagnostics.ps1` for raw ClientHello fingerprinting and endpoint TLS policy inference.
- Use `tlstesting.ps1` or `exceptionchain.ps1` for native `SslStream` protocol-isolation diagnostics.
- Use `test-tls443diag.ps1` when ALPN and Schannel correlation matter.
- Use `InvokeRawTLS.ps1` when you need a real HTTP exchange over an already-negotiated TLS session.
- Use `test-webrequest.ps1` or `get-certinfo.ps1` for proxy-aware web fetch and certificate artifact workflows.
- Use `Trace-RouteBreak.ps1` for route/path/firewall troubleshooting outside the TLS domain.

## Notes

- Raw-probe scripts and native `SslStream` scripts answer different questions. A raw custom ClientHello can fail while a native OS TLS session succeeds, or vice versa.
- Scripts now delegate to the C# core where possible. The scripts remain stable operator entrypoints; the core remains the implementation layer.
- If a script depends on the latest code under `src/probe.Core`, rebuild with `.\build.ps1` first.
