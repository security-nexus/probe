# Security checks and C# recipes

The C# checkers in [`src/probe.Core/Offensive/`](../src/probe.Core/Offensive) send targeted TLS or raw IP probes and return typed results. Their purpose is to collect evidence about a specific behavior. A `VulnerabilityFinding` reports what a checker observed or inferred; review its `Evidence`, the result's `ErrorMessage`, and any prerequisite fields before treating it as a confirmed issue. This guide maps the implemented checks and shows how to orchestrate them from C#. For general architecture see the [C# codebase guide](csharp-codebase.md); for firewalking, encapsulation, and IP fuzzing see [network reconnaissance](network-reconnaissance.md).

## Capability and entry-point list

| Area | C# entry point | PowerShell bridge | Main observation |
| --- | --- | --- | --- |
| Cipher and certificate findings | `TlsEngine.RunCipherSweep` + `VulnerabilityMapper.MapCipherSweep`; `VulnerabilityMapper.MapCertificates` | `Invoke-TlsCipherSweep`, `Invoke-TlsVulnerabilityScan` | Accepted weak ciphers and parsed certificate weaknesses. A mapped CVE is based on the observed configuration. |
| Heartbeat bounds | `HeartbeatBoundsChecker.Check` | `Invoke-TlsHeartbleedCheck` | TLS heartbeat response length and possible over-read. |
| Downgrade, renegotiation, compression | `DowngradeChecker.RunDowngradeCheck`; `RenegotiationChecker.Check`; `CompressionChecker.Check` | Matching `Invoke-Tls*Check` commands | Version fallback and TLS 1.2 feature behavior. |
| Early-data replay | `ZeroRttReplayChecker.Run` | `Invoke-TlsZeroRttCheck` | Whether a 0-RTT flight and replay are accepted. |
| CCS injection | `CcsInjectionChecker.Check` | `Invoke-TlsCcsInjectionCheck` | Server response to a misplaced ChangeCipherSpec message. |
| RSA oracle | `RsaPaddingOracleChecker.Check` | `Invoke-TlsRobotMarvinCheck` | Alert and timing differences for RSA PKCS#1 v1.5 inputs; relevant only when static RSA key exchange is available. |
| CBC oracle | `CbcPaddingOracleChecker.Check` | `Invoke-TlsCbcPaddingOracleCheck` | Alert differences for valid versus invalid CBC padding after a supported TLS 1.2 CBC handshake. |
| Session-ticket boundary | `SessionTicketBoundaryChecker.Check` | `Invoke-TlsTicketbleedCheck` | Session ID behavior after a short ticket offer; a candidate Ticketbleed signal. |
| Cross-protocol response | `CrossProtocolConfusionChecker.Check` | `Invoke-TlsAlpacaCheck` | TLS ServerHello, reflection, or plaintext service banner after a ClientHello. |
| ECDSA nonce reuse | `NonceReuseChecker.Check` | `Invoke-TlsNonceReuseCheck` | Repeated CertificateVerify signatures and duplicate `r`; the result may include a recovered private key. |
| Offline ECDSA analysis | [`EcdsaNonceReuse`](../src/probe.Core/Crypto/EcdsaNonceReuse.cs), [`EcdsaLatticeAttack.RecoverKeyFromSmallNonces`](../src/probe.Core/Crypto/EcdsaLatticeAttack.cs) | No direct cmdlet for lattice recovery | Key recovery from supplied signatures with repeated or sufficiently small nonces. The lattice routine is an offline primitive; the live nonce checker does not run it. |
| Timing | `TimingSideChannelChecker.Check` | `Invoke-TlsTimingCheck` | Response-time differences across selected TLS offers; statistical signals need repeat measurements. |
| Certificate validation | `CertificateValidator.Validate` | `Invoke-TlsCertValidate` | Hostname, chain, and certificate-related evaluation. |
| Raw packet experiments | `EncapsulationProber`, `ProtocolFuzzer`, `SpoofedSender` | `Invoke-TlsEncapsulationProbe`, `Invoke-TlsProtocolFuzz`, `Invoke-TlsSpoofProbe` | Packet construction and optional live responses; see [network reconnaissance](network-reconnaissance.md). |

`ReportWriter.ToJson` and `ReportWriter.ToSarif` serialize a collection of findings; PowerShell exposes this through `ConvertTo-TlsReport`. [`Workflow/`](../src/probe.Core/Workflow) provides lower-level send, receive, mutate, and alert steps for experiments that do not fit one checker.

For certificate trust, platform TLS behavior, policy diagnostics, and STARTTLS examples see [defensive diagnostics](defensive-recipes.md). These paths complement the active checks here.

## Suggested investigation sequences

These are *sequences of observations*, not a single all-inclusive scan. Each step should be chosen for the question being investigated.

1. **Establish the baseline.** Start with `TlsEngine.PerformProbe` to see the initial response, then use `TlsEngine.PerformHandshake` when a completed TLS 1.3 exchange and `FinishedVerified` matter. For TLS 1.2, use `Tls12Engine.PerformHandshake`. Record any `ErrorMessage` and whether the first response was an HRR.
2. **Map configuration before focused checks.** Run a cipher sweep and map accepted suites with `VulnerabilityMapper`. Use `TlsPolicyEngine.Analyze` or `ExtensionDiffer.Probe` when SNI, ALPN, GREASE, padding, or version offers may explain a difference.
3. **Select a matching checker.** For example, run the RSA oracle checker only if a static RSA key exchange can be reached, or the CBC checker only if its TLS 1.2 CBC cipher is negotiated. The checker result exposes whether its prerequisite was reached.
4. **Corroborate and report.** Compare the control and altered responses, inspect sample counts and errors, then serialize only the findings you intend to retain. A timeout or an empty `Findings` list alone does not prove the endpoint is safe.

### Recipe: bounded multi-target configuration scan

[`TlsScanController`](../src/probe.Core/Scanning/TlsScanController.cs) accepts a selection of [`TlsTestKind`](../src/probe.Core/Scanning/TlsScanModel.cs) flags, a target allowlist, concurrency, delays, timeout, and an optional JSON audit path. Its `ScanAsync` method returns per-target entries and findings. The controller implements **Handshake, VulnerabilityScan, DowngradeCheck, RenegotiationCheck, CompressionCheck, ZeroRttReplay, HeartbeatBounds, and ServerEntropy**. It does not automatically run the RSA/CBC oracles, CCS, Ticketbleed, nonce-reuse, cross-protocol, or raw IP checkers.

```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using probe.Core.Offensive;
using probe.Core.Scanning;

var options = new TlsScanOptions
{
    Tests = TlsTestKind.Handshake | TlsTestKind.VulnerabilityScan | TlsTestKind.DowngradeCheck,
    TargetAllowlist = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "127.0.0.1" },
    MaxConcurrency = 1,
    MinIntervalPerTarget = TimeSpan.FromMilliseconds(250),
    TimeoutMs = 5000,
    AuditLogPath = "scan-audit.json"
};

var scanner = new TlsScanController(options);
var results = await scanner.ScanAsync(new[] { new TlsScanTarget { Host = "127.0.0.1", Port = 8443 } });
var findings = results.SelectMany(result => result.Findings).ToList();
string json = ReportWriter.ToJson(findings);
string sarif = ReportWriter.ToSarif(findings, target: "127.0.0.1:8443");
```

The example is for a local test endpoint. `AuditLogPath` writes the controller's audit JSON after the scan. `ReportWriter` returns strings; the caller decides where to store them. Inspect `results[*].Entries` as well as `Findings`: a checker can finish without a finding, and the controller's `completed` label is not a substitute for reviewing each checker result.

### Recipe: a focused checker after the baseline

Use a direct checker when its behavior is outside `TlsTestKind`. Keep its typed result alongside the baseline and check errors before interpreting a finding:

```csharp
using probe.Core;
using probe.Core.Offensive;

var profile = TlsProfilePresets.GetLegacy("localhost");
profile.CipherSuites = new ushort[] { 0xc02f }; // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
Tls12HandshakeResult baseline = Tls12Engine.PerformHandshake("127.0.0.1", 8443, profile);

if (baseline.Success && baseline.FinishedVerified)
{
    CcsInjectionResult check = CcsInjectionChecker.Check("127.0.0.1", 8443);
    if (check.ErrorMessage.Length == 0)
    {
        string report = ReportWriter.ToJson(check.Findings);
        // Store the report and the check's other response fields for review.
    }
}
```

The CCS checker exercises a TLS 1.2 exchange, so the example uses a TLS 1.2 baseline. Other checkers have different prerequisites: an ECDHE baseline does not establish that a static RSA handshake is available, for example. The initial `PerformProbe` result alone is not a completed-handshake baseline.

### Recipe: a minimal custom TLS workflow

[`TlsWorkflowEngine`](../src/probe.Core/Workflow/TlsWorkflowEngine.cs) runs [`TlsAction`](../src/probe.Core/Workflow/TlsAction.cs) steps over one connection. This example sends an ordinary ClientHello and reads through the initial server response; custom mutations can be introduced with `TlsAction.MutateAndSend` and [`TlsByteMutations`](../src/probe.Core/Workflow/TlsByteMutation.cs) when a focused checker does not cover the desired field.

```csharp
using probe.Core;
using probe.Core.Workflow;

byte[] hello = TlsEngine.BuildClientHello(
    TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"));
TlsAction[] actions =
{
    TlsAction.SendBytes(hello, "ClientHello"),
    TlsAction.ReceiveUntilServerHello("initial response")
};

TlsWorkflowResult flow = TlsWorkflowEngine.Run("127.0.0.1", 8443, actions);
if (flow.Completed)
{
    TlsProbeResult? response = flow.State.ServerHello;
    // An HRR is a retry signal; inspect IsHelloRetryRequest before Success.
}
```

## Result and data handling

- Most specialized checkers return a result with `Findings` and `ErrorMessage`, plus check-specific evidence such as sample counts, alerts, timing, or negotiated cipher. Inspect those fields before comparing targets.
- `TlsScanController` covers only its eight `TlsTestKind` cases. Direct checkers need explicit calls and their findings need explicit aggregation. `TlsScanOptions.Tests = TlsTestKind.All` means all **controller** cases.
- Timing differences, single alerts, and network silence can have causes other than the named vulnerability. Retain the control observation and the raw result fields when reviewing a candidate.
- The 0-RTT replay checker calls an early-data extension accepted on both connections a replay signal. It does not show whether the application processed either HTTP request or whether a state change was repeated.
- `NonceReuseResult.RecoveredPrivateKey` and a nonce-reuse finding's `Evidence` can contain private-key material. `ReportWriter` serializes supplied evidence verbatim, so review or remove that field before producing a shareable report.
