# Defensive diagnostics and C# recipes

The C# library is primarily a **client-side diagnostic tool**. It observes TLS negotiation, certificates, service upgrades, policy signals, and network responses; it does not configure or enforce a server's TLS policy. Start with the [C# codebase guide](csharp-codebase.md) for architecture and [security check recipes](offensive-recipes.md) for active vulnerability tests.

## Capability inventory

| Question | C# entry point | What to inspect |
| --- | --- | --- |
| Is this port serving plaintext? | [`PlaintextChecker.CheckPlaintext`](../src/probe.Core/NetworkTools.cs) | `IsPlaintext`, `Note`, and response snippet. A timeout is not proof the port speaks TLS. |
| What did a custom ClientHello elicit? | [`TlsEngine.PerformProbe`](../src/probe.Core/TlsEngine.cs), [`TlsProfile`](../src/probe.Core/TlsProfile.cs) | ServerHello version/cipher/extensions, alert, or `IsHelloRetryRequest`. `Success` only means a non-HRR ServerHello was parsed. |
| Can this library complete a handshake? | `TlsEngine.PerformHandshake`, [`Tls12Engine.PerformHandshake`](../src/probe.Core/Tls12Engine.cs) | `Success`, `ErrorMessage`, `FinishedVerified`, decrypted server flight, certificate fields, HRR, tickets, and client-auth flags. See [authentication limits](#authentication-and-certificate-limits). |
| Does the platform TLS client behave differently? | [`SslStreamDiagnostics.ProbeHandshake`, `RunProtocolMatrix`, `RunAlpnDiagnostics`](../src/probe.Core/SslStreamDiagnostics.cs) | Negotiated protocol/cipher/ALPN, certificate summary, exception chain, and on Windows any captured platform TLS events. This path uses `SslStream`, unlike the raw engine. |
| Is behavior sensitive to ClientHello fields? | [`TlsDiagnosticsEngine.RunDiagnostics`](../src/probe.Core/TlsDiagnosticsEngine.cs), [`ExtensionDiffer.Probe`](../src/probe.Core/Reconnaissance/ExtensionDiffer.cs) | Paired GREASE, padding, ALPN, SNI, version, and profile results. They are diagnostic leads across separate connections. |
| Which policy rules match? | [`TlsPolicyEngine.Analyze`](../src/probe.Core/Policy/TlsPolicyEngine.cs), [`PolicyRuleEngine`](../src/probe.Core/Policy/PolicyRuleEngine.cs) | Collected facts and JSON-rule inferences. Rule matches inherit the limits of the probes that produced the facts. |
| What do certificates say? | [`CertificateParser`](../src/probe.Core/Crypto/CertificateParser.cs), [`OcspParser`](../src/probe.Core/Crypto/OcspParser.cs), [`CertificateValidator.Validate`](../src/probe.Core/Offensive/CertificateValidator.cs) | Parsed DER fields, hostname and chain-string checks, embedded SCTs, optional OCSP response, and findings. These do not replace platform trust validation. |
| Can I capture a chain or web response? | [`CertChainDownloader`](../src/probe.Core/NetworkTools.cs), [`WebRequestDiagnostics.Send`](../src/probe.Core/WebRequestDiagnostics.cs), [`SslStreamDiagnostics.ExchangeRaw` and `SendHttpRequest`](../src/probe.Core/SslStreamDiagnostics.cs) | Chain bytes, proxy/request result, certificate policy errors, raw exchange, HTTP response, or TLS exception chain. See the defaults below. |
| Does a plaintext service upgrade to TLS? | [`StartTlsNegotiator.Negotiate`](../src/probe.Core/Transport/StartTlsNegotiator.cs), `TlsEngine.PerformStartTlsProbe` | Upgrade transcript and the first raw TLS response for SMTP, IMAP, POP3, FTP, LDAP, XMPP, or PostgreSQL. |
| Is ECH offered and confirmed? | [`EchConfigCodec`](../src/probe.Core/Ech/EchConfig.cs), [`EchClient`](../src/probe.Core/Ech/EchClient.cs), [`EchProbe.Probe`](../src/probe.Core/Ech/EchProbe.cs) | ECHConfig, ClientHelloOuter, and `EchAccepted`. ECH HRR is reported as indeterminate by this single-probe path. |
| Are there session or random anomalies? | `TlsHandshakeResult.ParsedNewSessionTickets`, [`ServerEntropyAnalyzer.Analyze`](../src/probe.Core/Reconnaissance/ServerEntropyAnalyzer.cs), [`TimingAnalyzer`](../src/probe.Core/Reconnaissance/TimingAnalyzer.cs) | Ticket parsing, repeated/all-zero randoms and sample statistics, or timing distributions. These are signals requiring context. |
| What client/server fingerprint was observed? | [`Ja3Fingerprinter`](../src/probe.Core/Reconnaissance/Ja3Fingerprinter.cs), [`Ja4Fingerprinter`](../src/probe.Core/Reconnaissance/Ja4Fingerprinter.cs), [`TlsStackFingerprinter`](../src/probe.Core/Reconnaissance/TlsStackFingerprinter.cs) | ClientHello hashes and marker-ranked server-stack candidates. Built-in product labels are heuristic, not confirmed software identification. |
| How are results controlled and recorded? | [`TlsScanController`](../src/probe.Core/Scanning/TlsScanController.cs), [`TlsScanOptions`](../src/probe.Core/Scanning/TlsScanModel.cs), [`TlsAuditLog`](../src/probe.Core/Scanning/TlsAuditLog.cs), [`ReportWriter`](../src/probe.Core/Offensive/ReportWriter.cs) | Selected checks, target allowlist, concurrency/delay, per-target entries, audit JSON, and JSON/SARIF findings. The controller runs only its eight `TlsTestKind` cases. |

[`CipherSuiteRegistry`](../src/probe.Core/Data/CipherSuiteRegistry.cs) supplies static IANA names and grades for known suites. A grade describes the suite, not whether the target accepted it; combine it with an observed cipher sweep. [`FallbackHeuristicsEngine`](../src/probe.Core/Heuristics/FallbackHeuristicsEngine.cs) is an older, coarser profile fallback analyzer; `TlsDiagnosticsEngine` provides the more detailed adaptive path. [`LegacyCompatibility`](../src/probe.Core/LegacyCompatibility.cs) preserves the older `probe` namespace surface for callers using those names.

## Suggested diagnostic sequence

1. **Classify the endpoint.** Check for plaintext, then send a raw ClientHello. If the result is HRR, treat it as a retry signal and use the full handshake path if the rest of the exchange matters.
2. **Compare clients.** Run a platform `SslStream` handshake with certificate errors enforced, then compare it with the raw profile result. If outcomes differ, inspect SNI, ALPN, version, cipher, and the exception chain. Use `ExtensionDiffer` to narrow a field-specific response.
3. **Inspect identity and policy.** Parse the presented certificate and evaluate hostname/chain signals, then use the platform result for trust validation. Apply `TlsPolicyEngine` rules to the same target and keep the raw facts beside each inference.
4. **Choose service-specific checks.** For non-HTTPS services, negotiate STARTTLS before interpreting the TLS response. For ECH, supply a supported ECHConfig and inspect the acceptance confirmation; an HRR needs further continuation.
5. **Record the observation.** Preserve result fields and errors alongside generated findings. Use the scan controller for its selected checks and audit trail, and call other checkers explicitly as described in [security check recipes](offensive-recipes.md).

### Recipe: compare raw and platform TLS

This example asks two different questions on a local endpoint. The raw path reports an initial ServerHello, HRR, or alert. The platform path performs its own handshake and, with `ignoreCertificateErrors: false`, enforces platform certificate policy.

```csharp
using System.Security.Authentication;
using probe.Core;

var profile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost");
TlsProbeResult raw = TlsEngine.PerformProbe(
    "127.0.0.1", 8443, TlsEngine.BuildClientHello(profile));

SslHandshakeProbeResult platform = SslStreamDiagnostics.ProbeHandshake(
    "127.0.0.1", 8443, "localhost", SslProtocols.Tls12 | SslProtocols.Tls13,
    ignoreCertificateErrors: false);

// Compare raw.IsHelloRetryRequest, raw.AlertCode, platform.Success,
// platform.NegotiatedProtocol, and platform.ErrorChain.
```

The two calls open separate connections. A different outcome can reflect ClientHello differences or changing server/network state; it is not, by itself, evidence of a specific filter.

### Recipe: collect a web response without bypassing certificate errors

[`WebTlsRequest`](../src/probe.Core/WebRequestDiagnostics.cs) defaults to `IgnoreCertificateErrors = true` and `AllowedProtocols = Tls12`. Set both explicitly when using it for a defensive trust or protocol check:

```csharp
using System.Security.Authentication;
using probe.Core;

WebTlsResponse response = WebRequestDiagnostics.Send(new WebTlsRequest
{
    Url = "https://localhost:8443/",
    CaptureCertificates = true,
    IgnoreCertificateErrors = false,
    AllowedProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
});

// Review response.Success, response.PolicyErrors, response.ErrorChain,
// response.CertificateChain, and response.StatusCode.
```

`CertChainDownloader.GetServerCertificates` deliberately accepts certificate errors to collect chain bytes. Use it for evidence capture, not as a trusted-connection verdict. `WebRequestDiagnostics.SaveCertificateArtifacts` can write the captured chain and policy errors when artifact paths are supplied.

### Recipe: upgrade a plaintext service before probing TLS

`StartTlsNegotiator` implements the protocol-specific plaintext exchange. `TlsEngine.PerformStartTlsProbe` uses the upgraded connection for the initial TLS response:

```csharp
using probe.Core;
using probe.Core.Transport;

byte[] hello = TlsEngine.BuildClientHello(
    TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"));
StartTlsProbeResult result = TlsEngine.PerformStartTlsProbe(
    "127.0.0.1", 587, StartTlsProtocol.Smtp, hello);

// Review result.StartTlsSucceeded, result.Conversation, result.TlsResult,
// and result.ErrorMessage.
```

## Authentication and certificate limits

- A raw `TlsProbeResult.Success` means a non-HRR ServerHello was parsed. It does not establish a completed or authenticated connection.
- `TlsHandshakeResult.FinishedVerified` checks the TLS 1.3 server Finished MAC. The raw handshake path parses the server CertificateVerify ECDSA signature for nonce analysis, but does not verify that signature or build a trusted OS certificate chain. Its hostname and chain checks record weaknesses; use the platform TLS path when a trust-policy verdict is needed.
- `CertificateValidator.Validate` compares parsed issuer/subject strings and hostname data and can parse an OCSP response **when one is supplied**. Its `No OCSP stapling` finding can also mean the caller did not provide a stapled response. An absent embedded SCT does not, alone, establish that a certificate lacks all Certificate Transparency evidence.
- On a TLS 1.3 `CertificateRequest`, the raw client may generate a self-signed client certificate with [`TlsClientCertificateGenerator`](../src/probe.Core/Crypto/TlsClientCertificate.cs). `CertificateRequested` and `ClientCertificateSent` describe that exchange; they do not establish that the server accepted the certificate as a trusted client identity.
- `TlsHandshakeResult.ParsedNewSessionTickets` and the 0-RTT APIs expose resumption behavior. The built-in early-data flight sends an HTTP request; inspect `PskAccepted` and `EarlyDataAccepted` separately. A ticket or 0-RTT response is not a general session-security verdict.
- `TlsHandshakeResult` can contain the ECDH shared secret, handshake/application traffic keys, and the resumption master secret. Redact these fields before logging or sharing a whole result object.
- `TlsStackFingerprinter` uses a small marker corpus and ranks candidates by matches. `ServerEntropyAnalyzer` and timing tests use finite samples. Treat their names and statistical flags as leads for corroboration.
