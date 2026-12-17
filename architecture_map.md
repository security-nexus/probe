# Architecture Map - TLS Probing & Diagnostics Library

This document outlines the architecture, entry points, DTO symbols, data flows, and future extensibility pathways of the C# TLS Probing Library and its PowerShell wrapper module.

> [!IMPORTANT]
> This file distinguishes between implemented code, behavior inferred from current probes, and future design blueprints. Items described as future, planned, or hypothetical are not available as callable runtime features today.

---

## Architecture Overview

The library operates on a layered model, separating raw byte construction and network operations from high-level orchestration and user interfaces.

```mermaid
flowchart TD
    SCRIPT["Test-EngineDiagnostics.ps1"] --> MODULE["probeEngine.psm1"]
    COMMANDS["Exported PowerShell commands"] --> MODULE
    MODULE --> ENGINE["TlsEngine"]
    MODULE --> DIAGNOSTICS["TlsDiagnosticsEngine"]
    MODULE --> CERTS["CertChainDownloader"]
    DIAGNOSTICS --> PLAINTEXT["PlaintextChecker"]
    DIAGNOSTICS --> ENGINE
    PRESETS["TlsProfilePresets"] --> PROFILE["TlsProfile"]
    PROFILE --> ENGINE
    ENGINE --> PROBE["TlsProbeResult"]
    DIAGNOSTICS --> REPORT["TlsDiagnosticReport"]
```

---

## 1. The Reusable TLS Probing Engine

The probing engine performs low-level TCP socket operations, transmits constructed ClientHello byte streams, and parses ServerHello or TLS Alert records returned by the endpoint.

### Capabilities
- Raw socket connection management with milliseconds-level timeout handling.
- Blocks on stream reads until a complete TLS record header is loaded, ensuring boundary alignment.
- Assembles records until a complete ServerHello, HelloRetryRequest, or Alert is observed (bounded by a record-count limit). Handshake messages split across records are not reassembled.
- Maps negotiated parameters and Alert descriptions to human-readable strings.

### Key Symbols & Entry Points
* **`probe.TlsEngine.PerformProbe(string ipOrHost, int port, byte[] clientHello, int timeoutMs)`**
  * *Entry Point*: Main low-level interface to execute a single socket probe.
  * *Input*: Remote IP/Host string, TCP port, raw ClientHello byte array, and timeout in ms.
  * *Returns*: `TlsProbeResult`
* **`probe.TlsEngine.ParseResponse(byte[] buffer, int length)`**
  * *Entry Point*: Internal parser to dissect received byte arrays.
  * *Returns*: `TlsProbeResult`

### Output DTO: `TlsProbeResult`
Stores the parsing result from the endpoint's response:
- `Success` (bool): True when a non-HRR ServerHello was observed; it does not establish a completed or authenticated handshake.
- `IsHelloRetryRequest` (bool): True when the HRR random was recognized. HRR sets `Success = false`, so callers must check this flag before classifying the probe as failed.
- `RecordType` (string): Record type seen (Handshake, Alert, or Unknown).
- `HandshakeType` (string): Handshake type (ServerHello or Handshake_X).
- `NegotiatedVersion` (ushort): Raw version code negotiated.
- `NegotiatedVersionName` (string): String representation (e.g., TLSv1.3, TLSv1.2).
- `NegotiatedCipher` (ushort): Raw cipher suite code negotiated.
- `NegotiatedCipherName` (string): Standard IANA name.
- `AlertLevel`/`AlertDescription` (string): Human-readable Alert level and name.
- `AlertCode` (byte): Raw Alert description code.
- `Extensions` (List<TlsExtensionInfo>): Parsed ServerHello extensions.

### Parents & Dependents
- **Parents (Callers)**:
  - `probeEngine.psm1` (`Invoke-TlsEngineProbe` cmdlet)
  - `TlsDiagnosticsEngine` (C# state machine)
- **Dependents (Callees)**:
  - System sockets (`System.Net.Sockets.TcpClient`)
  - `TlsEngine.ParseResponse` (C# byte dissecting parser)

---

## 2. The Handshake Builder Library

A serialization library dedicated to building RFC-compliant ClientHello structures without OS SslStream restrictions.

### Capabilities
- Serializes ClientHello bodies containing Random values, Session IDs, Ciphers, Compressions, and Extensions in network byte order (Big-Endian).
- Implements dynamic ClientHello padding (Chrome-style padding to 512 bytes).
- Implements randomized GREASE generation for version lists, group lists, ciphers, and extensions.

### Key Symbols & Entry Points
* **`probe.TlsEngine.BuildClientHello(TlsProfile profile)`**
  * *Entry Point*: Main serialization compiler.
  * *Input*: `TlsProfile`
  * *Returns*: `byte[]` containing the raw TLS Record handshake payload.
* **`probe.TlsProfile`**
  * *DTO*: Holds the blueprint (CipherSuites, SupportedVersions, SupportedGroups, SignatureAlgorithms, Alpn, EnableGrease, PaddingTargetSize, Sni).
* **`probe.TlsProfilePresets`**
  * *Presets*: Returns standard profiles: `CreateGreasedPaddedBrowserProfile()`, `CreateUngreasedX25519FirstBrowserProfile()`, `CreateUngreasedP256FirstBrowserProfile()`, and `GetLegacy()`.

### How to Hook for Reuse
Any C# program or module can construct and serialize a ClientHello in two lines:
```csharp
TlsProfile profile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile("example.com");
byte[] packetBytes = TlsEngine.BuildClientHello(profile);
```

### How to Extend
To add new cipher presets or algorithms, update the preset dictionaries or lists inside **`TlsProfilePresets`**. To add brand new TLS extensions, see the Extension Factory section.

---

## 3. Dynamic Diagnostics Service (Listener Client/Server)

This service sits in the middle layer, accepting dynamic configurations (from JSON or PowerShell hashtables) and executing targeted, adaptive diagnostic workflows on endpoints.

### Capabilities
- Parses incoming JSON or hashtable configuration parameters, overriding standard profile fields.
- Performs plaintext port detection to quickly catch misconfigured servers (e.g. plaintext HTTP on 443).
- Implements the multi-probe adaptive diagnostic state machine to identify GREASE intolerance, SNI requirements, and TLS 1.3/1.2 limits.
- Exports a complete diagnostic report with inferred policies.

### Key Symbols & Entry Points
* **`probe.Core.TlsDiagnosticsEngine.RunDiagnostics(string host, int port, int timeoutMs)`**
  * *Entry Point*: Runs the full adaptive diagnostic state machine (Chrome → Firefox → Legacy with plaintext check).
  * *Returns*: `TlsDiagnosticReport` DTO.
* **`probe.Core.Heuristics.FallbackHeuristicsEngine.Analyze(string host, int port)`**
  * *Entry Point*: Lightweight heuristic alternative; available for callers that want a simpler analysis path.
  * *Returns*: `TlsDiagnosticReport` DTO.
* **`probe.Core.PlaintextChecker.CheckPlaintext(string host, int port, int timeoutMs)`**
  * *Entry Point*: Sends a plaintext HTTP request to diagnose Wrong-Listener errors.
  * *Returns*: `PlaintextCheckResult` DTO.
* **`probe.Core.CertChainDownloader.GetServerCertificates(string host, int port, int timeoutMs)`**
  * *Entry Point*: Fetches and packages the complete Server SSL Certificate chain as PKCS7.
  * *Returns*: `ServerCertChainResult` DTO.
* **`probe.Core.TlsEngine.RunCipherSweep(string host, int port, int timeoutMs)`**
  * *Entry Point*: Performs one-cipher-at-a-time sweeps.
  * *Returns*: `List<CipherSweepItem>`.

---

## 4. The TLS Handshake Construction Extension Factory

The extension factory consists of serialization helper methods in `TlsEngine` that build specific RFC extensions.

### Extension Methods & Capabilities

| Extension Type | Hex Code | C# Method | Payload Layout / Capability |
| :--- | :--- | :--- | :--- |
| **SNI** | `0x0000` | `CreateSniExtension(host)` | `ListLen(2)` + `NameType(1)` + `NameLen(2)` + `NameBytes(N)` |
| **Supported Groups** | `0x000a` | `CreateSupportedGroupsExtension(groups)` | `ListLen(2)` + `Groups(2*G)` |
| **Signature Algorithms** | `0x000d` | `CreateSignatureAlgorithmsExtension(sigs)` | `ListLen(2)` + `Sigs(2*S)` |
| **ALPN** | `0x0010` | `CreateAlpnExtension(protocols)` | `ListLen(2)` + Loop:`[ProtoLen(1) + ProtoBytes(P)]` |
| **Padding** | `0x0015` | Computed in `BuildClientHello` | Zero-byte padding (`0x00` bytes) to target size. |
| **EC Point Formats** | `0x000b` | `CreateEcPointFormatsExtension()` | `Len(1)` + `UncompressedFormat(1, 0x00)` |
| **Supported Versions** | `0x002b` | `CreateSupportedVersionsExtension(vers)` | `ListLen(1)` + `Versions(2*V)` |
| **Key Share** | `0x0033` | `CreateKeyShareExtension(TlsKeyShareEntry[])` | `ShareListLen(2)` + `Group(2)` + `KeyLen(2)` + `PubKey(X25519 or P-256)` |
| **PSK Key Exchange Modes**| `0x002d` | `CreatePskKeyExchangeModesExtension(modes)` | `ListLen(1)` + `Modes(M)` |
| **Status Request** | `0x0005` | `CreateStatusRequestExtension()` | `OCSPStatus(1, 0x01)` + `ResponderIDList(2, 0)` + `ReqExts(2, 0)` |

### How to Add New Extensions
To support a new extension (e.g. Session Ticket `0x0023` or Encrypted Client Hello):
1. Write a new C# factory helper method:
   ```csharp
   public static TlsExtension CreateNewExtension(byte[] parameterData) {
       // Serialize extension payload
       return new TlsExtension { Type = 0x00XX, Data = payload };
   }
   ```
2. Call it in `TlsEngine.BuildClientHello(...)` and add it to the `extensions` list.
3. If it requires custom configuration, expand the `TlsProfile` class properties and map them.

---

## 5. Adding & Correcting TLS Extensions to Improve Acceptance

To ensure test packets are not rejected by firewalls, CDNs, or load balancers, the engine enforces RFC compliance and mimics authentic browser layouts.

### Supported Versions Correction (`0x002b`)
- **TLS 1.3 requirement**: The legacy protocol version in the ClientHello record and handshake header must be set to `0x0303` (TLS 1.2) for middlebox compatibility. 
- The actual negotiation of TLS 1.3 (`0x0304`) is defined exclusively in the `supported_versions` extension payload. The extension payload format contains a 1-byte list length prefix followed by the array of 2-byte supported version codes.

### Key Share Extension Correctness (`0x0033`)
- **Key Share Payload format**:
  - `ShareListLength` (2 bytes)
  - `NamedGroup` (2 bytes)
  - `KeyExchangeLength` (2 bytes)
  - `KeyExchangeBytes` (variable bytes)
- **Formatting elliptic curve keys**:
  - **`X25519` (group `0x001d`)**: Requires exactly 32 bytes of raw key exchange bytes.
  - **`P-256` (group `0x0017`)**: Requires 65 bytes. The first byte must be `0x04` to declare an uncompressed curve coordinate representation, followed by 64 bytes of coordinate shares (X and Y coordinates, 32 bytes each).
  - Failing to provide the correct key share format or size results in immediate socket drop or Alert 47 (`illegal_parameter`).

### PSK Key Exchange Modes (`0x002d`)
- Necessary when advertising TLS 1.3 Key Shares. The extension lists exchange mechanisms supported by the client. We offer `psk_dhe_ke` (value `0x01`), indicating standard Diffie-Hellman key generation is combined with pre-shared keys.

### GREASE Insertion & Layout Anomaly Detection
To test GREASE tolerance, the engine generates random GREASE IDs from the standard array `[0x0A0A, 0x1A1A, ..., 0xFAFA]` and inserts them dynamically:
- **GREASE Ciphers**: Prefixes the ClientHello cipher list.
- **GREASE Extensions**: Injected with an empty byte payload (`Data = new byte[0]`).
- **GREASE Groups / Versions**: Prefixes the lists inside their respective extension payloads.
- **Symmetric Layout**: GREASE values are selected with `RandomNumberGenerator.GetInt32` for each serialization pass.

---

## 6. TLS 1.3 Handshake Semantics

TLS 1.3 handshakes introduce a major change in structural semantics compared to TLS 1.2.

### Crafting TLS 1.3 Handshakes
To negotiate TLS 1.3, the engine crafts a hybridized ClientHello packet containing:
1. **Legacy Compatibility Elements**:
   - Record version: `0x0301` (TLS 1.0)
   - Handshake body version: `0x0303` (TLS 1.2)
   - Session ID: 32 random bytes (simulates session resumption to pass older firewalls).
2. **Supported Versions Extension (`0x002b`)**: Declares `0x0304` (TLS 1.3) and `0x0303` (TLS 1.2) support.
3. **Key Share Extension (`0x0033`)**: Transmits client public keys ahead of time. This allows the server to generate keys in 1-RTT.

### Negotiated Version Parsing (The Override Rule)
During ServerHello parsing, the engine checks:
1. If the server returned `supported_versions` (`0x002b`) in the ServerHello extensions.
2. If present, the engine **overrides** the negotiated version with the version code inside this extension (e.g. `0x0304`).
3. If absent, the engine falls back to the legacy version field in the ServerHello body (e.g. `0x0303`).

### Extending to Full Handshakes
Although the engine only probes up to ServerHello, the code can be extended to support full handshakes by:
- ✅ Storing the client private key generated during key share construction (retained in `TlsKeyShareMaterial`).
- ✅ Extracting the server public key from the ServerHello `key_share` extension (captured in `TlsProbeResult.ServerKeyShare`).
- Executing a Diffie-Hellman exchange (`ECDH` over Curve25519 or P-256) to derive handshake secrets and decrypt subsequent records.

---

## 7. Adaptive Retry Logic & State Machine

The adaptive diagnostic state machine in `TlsDiagnosticsEngine` handles endpoint failures by running a sequence of probes to determine the boundary limits of the endpoint.

```mermaid
stateDiagram-v2
    [*] --> PlaintextCheck
    PlaintextCheck --> PlaintextFound : Plaintext HTTP returned
    PlaintextFound --> [*] : Report Plaintext misconfiguration
    PlaintextCheck --> ChromeProbe : Plaintext check clean
    ChromeProbe --> SuccessNoSni : ServerHello observed
    SuccessNoSni --> [*] : Record SNI inference
    ChromeProbe --> HrrContinuation : HelloRetryRequest
    HrrContinuation --> [*] : Record handshake outcome
    ChromeProbe --> AlertNoSni : Alert 112
    AlertNoSni --> [*] : Record SNI inference
    ChromeProbe --> IsolationFirefox : Alert 40, reset, close, or timeout
    IsolationFirefox --> PairedProbes : ServerHello observed
    PairedProbes --> [*] : Compare no-GREASE and no-padding probes
    IsolationFirefox --> IsolationLegacy : No ServerHello
    IsolationLegacy --> [*] : ServerHello observed
    IsolationLegacy --> LegacyNoSniProbe : No ServerHello
    LegacyNoSniProbe --> [*] : Record fallback outcome
    ChromeProbe --> VersionLegacy : Alert 70
    VersionLegacy --> [*] : Record version inference
    ChromeProbe --> GenericFirefox : Other failure
    GenericFirefox --> GenericLegacy : Always probe Legacy
    GenericLegacy --> [*] : Record both outcomes
```

### Transition & Fallback Logics

1. **SNI Isolation (Alert 112 - unrecognized_name)**:
   - If the server rejects the Chrome probe with Alert 112, the engine automatically retries without SNI (`profile.Sni = ""`).
   - If this retry succeeds, the policy is inferred: *"Endpoint rejects standard host SNI or demands specific virtual host; succeeded without SNI."*

2. **GREASE & Padding Isolation (Alert 40 or Connection Drop)**:
   - Alert 40 or sudden socket drops are often caused by legacy load balancers choking on GREASE ciphers, grease extensions, or large padding payloads (BIG-IP padding bugs).
   - The engine retries with the **Firefox Preset** (GREASE = `$false`, Padding = `0`).
   - If this succeeds, the engine probes Chrome variants without GREASE and without padding to narrow the possible cause.

3. **Protocol Isolation (Alert 70 - protocol_version)**:
   - If the server explicitly returns Alert 70, it rejects our TLS 1.3 offering.
   - The engine retries with the **Legacy Preset** (TLS 1.2 only, no GREASE, no padding).
   - If this succeeds, the engine reports TLS 1.2-only support as a possible explanation.

4. **Ultimate Fallback**:
   - If the Legacy Preset fails, the engine retries Legacy without SNI. If that fails, it logs a total network or cipher suite block.
   - The fallback results support qualified inferences; a preset changes several fields at once.

---

## 8. Profile-Driven ClientHello Construction

The current engine exposes a profile-driven configuration surface through `TlsProfile`, `TlsProfilePresets`, and `TlsEngine.BuildClientHello`. Callers can vary fields, ciphers, extensions, and padding bytes to approximate browser fingerprints or test boundary cases. This is implemented through direct profile data plus a registry-backed extension serializer pipeline.

### 8.1 Classes & Symbols Directory

The current profile surface resides within the namespace `probe` and spans the following classes and symbols:

| Class | Symbol / Method | Type | Visibility | Input Parameters | Return Value | Description |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`TlsProfile`** | `CipherSuites` | Property | `public` | `ushort[]` | N/A | Ordered array of TLS cipher suites to advertise. |
| | `ExtensionOrder` | Property | `public` | `ushort[]` | N/A | Ordered array of TLS extension codes, where `0x0A0A` is a GREASE placeholder. |
| | `CustomExtensions` | Property | `public` | `TlsExtension[]` | N/A | Per-profile explicit extension payloads. Matching built-in types override the default serializer for that profile only. |
| | `CustomExtensionEntries` | Property | `public` | `TlsProfileCustomExtension[]` | N/A | Per-profile extension entries with explicit `ReplaceExisting` or `AppendAdditional` semantics. |
| | `PaddingTargetSize` | Property | `public` | `int` | N/A | Target length (in bytes) of the ClientHello handshake payload. |
| | `EnableGrease` | Property | `public` | `bool` | N/A | Flag toggling insertion of randomized GREASE values in lists/extensions. |
| **`TlsProfilePresets`**| `CreateGreasedPaddedBrowserProfile(string)` | Method | `public static` | `string sni` | `TlsProfile` | Generates a preset matching modern Chrome fingerprints. |
| | `CreateUngreasedX25519FirstBrowserProfile(string)` | Method | `public static` | `string sni` | `TlsProfile` | Generates a preset matching Firefox fingerprints (no padding, no GREASE). |
| | `CreateUngreasedP256FirstBrowserProfile(string)` | Method | `public static` | `string sni` | `TlsProfile` | Generates a preset matching Safari fingerprints. |
| | `GetLegacy(string)` | Method | `public static` | `string sni` | `TlsProfile` | Generates a preset matching TLS 1.2 legacy clients. |
| **`TlsEngine`** | `BuildClientHello` | Method | `public static` | `TlsProfile profile` | `byte[]` | Entry point for ClientHello construction & record wrapping. |
| | `SerializeClientHelloPass` | Method | `private static` | `TlsProfile, Span<byte>, int` | `int` | Internal helper: compiles ClientHello header, session ID, ciphers, and extensions into a span buffer. Not part of public API. |
| | `GetRandomGrease` | Method | `private static` | *(none)* | `ushort` | Internal: selects a random GREASE code from `0x0A0A` ... `0xFAFA`. Not part of public API. |
| **`TlsExtensionInfo`** | `Type` | Property | `public` | `ushort` | N/A | The IANA-assigned extension type code (e.g. `0x0015` for padding). |
| | `Data` | Property | `public` | `byte[]` | N/A | The raw payload of the extension. |

### 8.2 Elicited Server Responses & Diagnostic Mechanics

By manipulating the ClientHello payload structure, the engine can test specific server compatibility boundaries and security policies:

```mermaid
flowchart TD
    PROFILE["Vary ciphers, extensions, SNI, or padding"] --> BUILD["TlsEngine.BuildClientHello"]
    BUILD --> PROBE["TlsEngine.PerformProbe"]
    PROBE --> RESPONSE{"Observed response"}
    RESPONSE --> HELLO["ServerHello and negotiated parameters"]
    RESPONSE --> ALERT["TLS alert code"]
    RESPONSE --> DROP["TCP close, reset, or timeout"]
    HELLO --> COMPARE["Compare controlled profile variants"]
    ALERT --> COMPARE
    DROP --> COMPARE
    COMPARE --> INFERENCE["Record possible compatibility or policy inference"]
```

1. **Cipher Ordering Adjustments**:
   - **Mechanism**: The engine compiles `TlsProfile.CipherSuites` in the exact array index order. If `EnableGrease` is true, a randomized GREASE cipher is injected at index 0.
   - **Elicited Response**:
     - *Cipher Acceptance*: Server selects the preferred cipher (e.g., `TLS_AES_256_GCM_SHA384` for TLS 1.3) and returns it in the ServerHello.
     - *Alert 40 (handshake_failure)*: Server has no common ciphers or explicitly rejects the offered ciphers (e.g., weak ciphers).
     - *Alert 70 (protocol_version)*: Server rejects the ciphers because they require a higher TLS version than the server supports, or vice versa.

2. **Extension Ordering Adjustments (Fingerprint Elicitation)**:
   - **Mechanism**: Modern WAFs and CDNs use JA3/JA4 fingerprinting to match extension sequences against known browser signatures. The engine uses `TlsProfile.ExtensionOrder` to align the compiled extensions into the target order. Any extension matching `(type & 0x0F0F) == 0x0A0A` is recognized as the GREASE placeholder and placed in the designated slot. Unordered extensions are appended to the end.
   - **Elicited Response**:
     - *Handshake Success*: Indicates the endpoint accepted the offered extension ordering.
     - *TCP Reset / Drops*: Can indicate fingerprint mismatch or a block on unfamiliar/non-browser extension orders.
     - *Alert 110 (unsupported_extension)*: Server fails to parse or explicitly rejects non-critical client extensions.

3. **Padding Behavior & Size Adjustments**:
   - **Mechanism**: Legacy middleboxes (e.g., F5 BIG-IP) fail if the ClientHello is between 256 and 511 bytes. The engine calculates the handshake size, and if a `PaddingTargetSize` (typically 512) is configured, it appends a padding extension (`0x0015`) containing the exact amount of null bytes needed to reach the target size.
   - **Elicited Response**:
     - *Connection Reset / Hang*: The target server or load balancer is intolerant to the padding extension itself or chokes on large TLS payloads.
     - *Handshake Success (when padded)*: Bypasses the 256-511 byte length bug on legacy hardware.
     - *Handshake Success (when unpadded)*: Confirms modern endpoint configuration or padding intolerance.

---

### 8.3 Data Flow & Call Graph

The following call graph outlines the execution path from the PowerShell wrapper down to raw socket transmission, showing where inputs are transformed:

```
[Invoke-TlsEngineProbe Cmdlet] 
       │ (TlsProfile Preset passed in)
       ▼
[TlsEngine.BuildClientHello(TlsProfile)]
       │
       ├─► 1. Copy ciphers & inject GREASE at index 0 if EnableGrease
       ├─► 2. Initialize extensions (SNI, SupportedVersions, KeyShare, ALPN, etc.)
       ├─► 3. Inject randomized GREASE extensions/versions/groups if EnableGrease
       │
       ├─► 4. Sort Extensions matching TlsProfile.ExtensionOrder
       │      │
       │      └─► (Dynamic Match: '0x0A0A' matches random GREASE extension types)
       │
       ├─► 5. Serialize ClientHello Body (without padding) via SerializeClientHello()
       │
       ├─► 6. Calculate Padding:
       │      │ Length = targetSize - currentSize - 4
       │      └─► If length >= 0, append Padding Extension (0x0015) to list & re-serialize
       │
       ├─► 7. Prepend TLS Handshake Header (Type 0x01, Length)
       └─► 8. Prepend TLS Record Layer Header (Type 0x16, Version 0x0301, Length)
       │
       ▼ (Returns final byte[])
[TlsEngine.PerformProbe(IP, Port, PacketBytes, Timeout)]
       │
       ├─► Connect raw TCP socket (BeginConnect/EndConnect)
       ├─► Transmit ClientHello byte array
       ├─► Read 5-byte Record Header (blocks on NetworkStream.Read)
       ├─► Read remaining record bytes matching header length
       └─► Parse response via TlsEngine.ParseResponse()
       │
       ▼ (Returns TlsProbeResult)
[Invoke-TlsEngineProbe Cmdlet]
       │
       └─► Outputs PSCustomObject representing negotiated cipher/version or Alert code
```

---

### 8.4 Detailed Data Flow Trace (Chrome Preset Walkthrough)

To illustrate the transformation of data, here is a step-by-step walkthrough of the Chrome preset flow:

1. **Preset Generation**:
   `TlsProfilePresets.CreateGreasedPaddedBrowserProfile("example.com")` creates a `TlsProfile` configured with:
   - `CipherSuites`: `[0x1301, 0x1302, 0x1303, 0xc02b, ...]`
   - `ExtensionOrder`: `[0x0A0A, 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002d, 0x002b, 0x000b, 0x0005, 0x0015]`
   - `PaddingTargetSize`: `512`
   - `EnableGrease`: `true`

2. **GREASE Cipher Injection**:
   In `BuildClientHello`, `GetRandomGrease(rand)` selects a cipher value (e.g., `0x7A7A`) and prepends it to the cipher suite array: `[0x7A7A, 0x1301, 0x1302, 0x1303, ...]`

3. **Extension Generation & GREASE Injection**:
   The engine builds individual extension instances:
   - A random GREASE extension is generated: Type `0xCACA`, payload `[]` (0 bytes).
   - SNI: Type `0x0000`, payload contains UTF-8 bytes for `"example.com"`.
   - Supported Versions: Type `0x002b`, prepends a random GREASE version `0x4A4A` and lists `0x0304` (TLS 1.3) and `0x0303` (TLS 1.2).
   - Key Share: Type `0x0033`, generates a real ephemeral X25519 keypair (32-byte public key) and a real P-256 uncompressed point (`0x04` + 64 bytes); the private keys are retained in the returned `TlsKeyShareMaterial`.

4. **Extension Sorting**:
   The engine sorts the compiled list matching `ExtensionOrder`:
   - `0x0A0A` matches the GREASE extension `0xCACA` -> Placed at index 0.
   - `0x0000` matches the SNI extension -> Placed at index 1.
   - `0x000a` matches Supported Groups -> Placed at index 2.
   - This ordering loop continues down the list, ensuring the resulting payload layout mimics Chrome's JA4 fingerprint.

5. **First Pass Serialization**:
   `SerializeClientHello` executes. The resulting handshake bytes are measured. Suppose the current length is `328` bytes.

6. **Padding Calculation**:
   - The engine evaluates the padding requirement:
     `neededPaddingBytes = 512 - 328 - 4 = 180` bytes.
   - It instantiates a padding extension: Type `0x0015`, payload = `new byte[180]` (all zeroed).
   - It appends this extension to the sorted list and runs `SerializeClientHello` a second time, producing a handshake body of exactly `512` bytes.

7. **Record Wrapping & Transmission**:
   - Prepend record header: `[0x16]` (Handshake), `[0x03, 0x01]` (TLS 1.0 wrapping version), and `[0x02, 0x00]` (512 in big-endian).
   - The final `517` bytes are transmitted over the raw TCP socket.

---

## 9. ClientHello Abstraction & Response Classification

The library abstracts the complexities of raw TCP networking and binary TLS parsing, offering a structured interface to configure arbitrary payloads and classify responses.

### 9.1 Handshake & Network Abstraction Layer

The process of constructing and sending a custom ClientHello is abstracted across two main components:
1. **Structural Configuration (`TlsProfile`)**:
   Represents a declarative blueprint. The caller does not deal with binary offsets, byte ordering, or protocol-specific length prefixes. Instead, they define properties like `CipherSuites`, `SupportedGroups`, and `PaddingTargetSize`.
2. **Network Execution (`TlsEngine.PerformProbe`)**:
   Manages socket setup and raw binary transmission. It abstracts:
   - **Connection Isolation**: Connects to the host/port asynchronously, enforcing a strict timeout. If the socket fails to establish connection within the specified limit, it returns a failed `TlsProbeResult` with an error message without throwing unhandled exceptions.
   - **Stream-Bound Boundaries**: Since TLS records can arrive fragmented or in multiple chunks, the engine reads a strict 5-byte header to identify the expected payload length, then blocks until the complete record payload is buffered.

### 9.2 Binary Response Classification

The class `TlsEngine.ParseResponse` parses the raw bytes received from the endpoint and translates them into a semantic `TlsProbeResult` DTO. It classifies responses into four main categories:

```mermaid
classDiagram
    class TlsProbeResult {
        +bool Success
        +string RecordType
        +string HandshakeType
        +ushort NegotiatedVersion
        +string NegotiatedVersionName
        +ushort NegotiatedCipher
        +string NegotiatedCipherName
        +string AlertLevel
        +string AlertDescription
        +byte AlertCode
        +string ErrorMessage
        +List~TlsExtensionInfo~ Extensions
    }

    class TlsEngine {
        +ParseResponse(ReadOnlySpan~byte~ buffer) TlsProbeResult
        +GetAlertDescriptionName(byte code) string
        +GetExtensionName(ushort type) string
        +GetCipherSuiteName(ushort value) string
        +GetTlsVersionName(ushort value) string
    }

    TlsEngine ..> TlsProbeResult : returns
```

1. **TCP-Level Disconnects**:
   - *Classification*: If the stream read returns `0` bytes before the record header (5 bytes) or the record payload is complete, the engine classifies this as a socket drop (`Success = false`, `RecordType = "Unknown"`).
   - *Context*: Usually indicates that the server reset the connection because of a WAF block, bad SNI, or cipher mismatch.
2. **TLS Alert Records (`0x15`)**:
   - *Classification*: The first byte of the record is `0x15`. The engine reads the 2-byte payload:
     - Byte 1: Alert Level (`1` = warning, `2` = fatal).
     - Byte 2: Alert Description Code.
   - *Translation*: The code is matched using `GetAlertDescriptionName()` (e.g., `40` maps to `handshake_failure`, `70` to `protocol_version`, `112` to `unrecognized_name`).
3. **TLS ServerHello Handshake Records (`0x16`, Handshake Type `0x02`)**:
   - *Classification*: The first byte is `0x16`, and the handshake type (first byte of handshake payload) is `0x02`.
   - *Parameter Extraction*: The parser extracts:
     - **Negotiated Version**: Read from the ServerHello version bytes (`shIndex`).
     - **Server Random**: 32 bytes representing the server's ephemeral random.
     - **Session ID**: Variable-length field representing session state.
     - **Negotiated Cipher Suite**: 2 bytes mapped to IANA names via `GetCipherSuiteName()` (e.g. `0x1301` maps to `TLS_AES_128_GCM_SHA256`).
     - **Negotiated Extensions**: Parsed sequentially from the extensions block.
4. **TLS 1.3 Version Negotiation Override**:
   - *Classification*: In TLS 1.3, the ServerHello body version is hardcoded to `0x0303` (TLS 1.2) for compatibility. The actual version negotiation occurs in the `supported_versions` extension (`0x002b`).
   - *Logic*: If the parser encounters extension type `43` (`0x002b`) inside the ServerHello, it reads the selected version and overrides `NegotiatedVersion` (e.g. mapping `0x0304` to `TLSv1.3`).

---

## 10. Handshake Customization for Fingerprint Evading & Browser Simulation

To ensure scanning traffic is not flagged or discarded by Web Application Firewalls (WAFs) or Intrusion Detection Systems (IDS), the library implements several customizable options to align its ClientHello fingerprints with authentic web browsers.

### 10.1 GREASE Insertion (RFC 8701)

Generate Random Extensions And Sustain Extensibility (GREASE) prevents servers from hardcoding assumptions about TLS fields. Authenticating browsers randomly select GREASE values and inject them into the ClientHello. The library supports this via the `TlsProfile.EnableGrease` boolean:

- **GREASE Ciphers**: The library selects a random GREASE code from the array `[0x0A0A, 0x1A1A, ..., 0xFAFA]` and prepends it to the ClientHello cipher suite list:
  `[GREASE_VAL, Cipher_1, Cipher_2, ...]`
- **GREASE Extensions**: Injects a standalone extension of a random GREASE type with an empty (`0-byte`) payload.
- **GREASE Versions & Groups**: Injects a random GREASE code at index 0 of both the `supported_versions` and `supported_groups` extension payloads.
- **Dynamic Randomization**: Uses `RandomNumberGenerator.GetInt32` to select GREASE values during ClientHello serialization.

### 10.2 Dynamic Extension Ordering

Security filters frequently block clients that present extensions in unusual or static sequences. The library uses `TlsProfile.ExtensionOrder` to custom-sort the extensions:
- **Placeholder Mapping**: WAF detectors look for GREASE values. Since the GREASE extension type is randomized on each connection, the sorting logic treats the type `0x0A0A` as a placeholder. Any extension matching `(e.Type & 0x0F0F) == 0x0A0A` is matched against the placeholder slot.
- **Standard Preservation**: Extensions not defined in the ordering array are appended to the end in their default creation order, preserving RFC-mandated parameters.

### 10.3 Chrome-Style Handshake Padding (RFC 7685)

Some middleboxes reject ClientHellos if their size falls between 256 and 511 bytes. Chrome mitigates this by padding the handshake payload to exactly 512 bytes.
- **Two-Pass Serialization**:
  1. The library serializes the entire ClientHello *without* padding.
  2. If `PaddingTargetSize > 0` and the current size is less than the target, it calculates:
     `neededPaddingBytes = PaddingTargetSize - currentSize - 4` (where 4 bytes represents the padding extension header: 2 bytes type `0x0015` + 2 bytes length).
  3. If `neededPaddingBytes >= 0`, it appends a padding extension populated with `neededPaddingBytes` of null bytes (`0x00`) and serializes the ClientHello again.

### 10.4 Session ID Simulation

To bypass middleboxes that inspect ClientHellos for legacy session resumption compatibility, the library simulates session resumption:
- Instead of an empty Session ID field, the engine generates a 32-byte randomized payload and sets the Session ID length to `0x20` (32 bytes).
- This mirrors authentic browser ClientHellos, which maintain a dummy session ID to ensure compatibility with older middleboxes that expect legacy handshake shapes.

### 10.5 Cryptographic Key Share Realism

The engine generates **real, cryptographically valid** ephemeral key shares rather than structurally plausible random bytes:
- **X25519 Share** (`0x001d`): A genuine RFC 7748 keypair — 32 random private bytes (clamped) whose public key is computed via scalar multiplication against the base point.
- **P-256 / P-384 Share** (`0x0017` / `0x0018`): A genuine NIST keypair via `ECDiffieHellman`; the public key is the uncompressed point (`0x04` + X + Y, 65 or 97 bytes).
- **Private Key Retention**: The private scalars are retained in `TlsKeyShareMaterial` (via `BuildClientHello(profile, out material)`), enabling later ECDH shared-secret derivation.

---

## 11. Dynamic Handshake Correctness & Completeness Refinement

To guarantee highest acceptance rates across heterogeneous endpoints, the library dynamically corrects and completes the constructed ClientHello. This refinement process abstracts away RFC-specific dependencies and coordinate formatting, adjusting fields dynamically based on context and profile parameters.

### 11.1 Dynamic Completeness: Dependency Injection

A common cause of custom handshake failure is offering an extension without its mandatory companion components. The builder dynamically enforces these relationships in `TlsEngine.BuildClientHello`:

1. **TLS 1.3 Key Share & PSK Mode Bindings**:
   - *Requirement*: Under RFC 8446, advertising TLS 1.3 support (`0x0304`) inside the `supported_versions` extension requires the presence of a `key_share` extension (`0x0033`) and a `psk_key_exchange_modes` extension (`0x002d`).
   - *Abstraction*: The engine automatically extracts groups from `SupportedGroups` that match known curves (`0x001d` for X25519 and `0x0017` for P-256) and dynamically compiles their keys into the `key_share` extension. It also automatically inserts a `psk_key_exchange_modes` extension containing `psk_dhe_ke` (`0x01`).
2. **Elliptic Curve Support & Formats**:
   - *Requirement*: Offering EC-based cipher suites or supported groups requires specifying the client's supported EC point formats (`0x000b`).
   - *Abstraction*: The builder automatically appends the `ec_point_formats` extension declaring support for the `uncompressed` (`0x00`) format, ensuring compatibility with the generated public coordinates.

### 11.2 Dynamic Correctness: RFC Compliance Guards

The engine enforces RFC guidelines dynamically to prevent the ClientHello from being malformed:

```mermaid
flowchart TD
    A["BuildClientHello(profile)"] --> B["Generate key share material"]
    B --> C["Serialize first ClientHello pass"]
    C --> D{"PaddingTargetSize > 0?"}
    D -->|No| H["Return TLS record bytes"]
    D -->|Yes| E["Compute target minus handshake size minus 4"]
    E --> F{"Padding length >= 0?"}
    F -->|Yes| G["Serialize again with padding extension"]
    F -->|No| H
    G --> H
```

1. **IP Address SNI Filtering (RFC 6066 Guard)**:
   - *Logic*: Per RFC 6066, literal IP addresses (IPv4 or IPv6) are prohibited in the Server Name Indication (SNI) extension. Many modern WAFs and TLS stacks reject ClientHellos that violate this rule.
   - *Implementation*: Inside `BuildClientHello`, the builder parses the SNI string:
     ```csharp
     IPAddress dummy;
     if (IPAddress.TryParse(sniName, out dummy))
     {
         sniName = ""; // Omitted from SNI block
     }
     ```
     This dynamically filters out IP addresses, protecting the client from sending malformed SNIs when scanning subnet ranges.
2. **Cryptographic Key Coordinate Correctness**:
   - *Logic*: Ephemeral public keys must match the exact coordinate size and structure of the corresponding curve:
     - **`X25519` (`0x001d`)**: Requires exactly 32 bytes (the raw u-coordinate of the public key).
     - **`P-256` (`0x0017`)**: Requires exactly 65 bytes: a single prefix byte `0x04` (denoting uncompressed format) followed by 64 bytes of coordinate bytes.
     - **`P-384` (`0x0018`)**: Requires exactly 97 bytes: prefix byte `0x04` followed by 96 bytes of coordinates.
   - *Abstraction*: The helper `CreateKeyShareExtension` dynamically checks each group type and constructs the byte array format accordingly. This prevents the server from dropping the connection with Alert 47 (`illegal_parameter`) due to size mismatches.
3. **Outer vs. Inner Version Alignment (Middlebox Compatibility)**:
   - *Logic*: In TLS 1.3, intermediate routers often drop packets containing unknown version numbers.
   - *Abstraction*: The engine preserves correctness by writing a legacy Record Layer wrapper version of `0x0301` (TLS 1.0) and a Handshake Body legacy version of `0x0303` (TLS 1.2), while negotiating the true target version list (`0x0304`, `0x0303`) within the `supported_versions` extension payload.

### 11.3 Abstraction of Handshake Sizing (Two-Pass Padding)

The variable lengths of dynamic components (like SNI hostnames, ALPN list size, and randomized GREASE extension types) make it impossible to predict the exact ClientHello handshake size ahead of time.
- **Abstraction**: The library abstracts this complexity by performing a **two-pass serialization**:
  - *Pass 1*: Assembles and serializes the complete, correct ClientHello containing all structural ciphers, groups, and sorted extensions.
  - *Measurement*: Measures the raw bytes length of the generated body.
  - *Pass 2*: Computes the precise remainder needed to satisfy `TlsProfile.PaddingTargetSize`, dynamically generates a padding extension (`0x0015`) of the calculated size, appends it to the sorted list, and re-serializes.
  This two-pass design guarantees that WAF fingerprint metrics see a perfect, browser-compliant payload boundary (e.g. exactly 512 bytes) regardless of the hostname length or ciphers offered.

---

## 12. ServerHello Parsing & Future Enhancements

The engine abstracts binary deserialization of TLS response streams, ensuring correct classification under network fragmentation while offering a roadmap to extend capabilities to a full TLS handshake.

### 12.1 Correctness & Abstraction in ServerHello Parsing

The library ensures parsing correctness under a variety of network conditions through the following design patterns:

1. **TCP Framing Alignment (Strict Header Reading)**:
   - *Logic*: TLS records are sent over TCP streams, which do not preserve message boundaries. A server response might arrive in fragments or contain multiple concatenated records (e.g. ServerHello followed by Certificate).
   - *Implementation*: Inside `PerformProbe`, the socket reader reads each 5-byte TLS Record Header and its declared payload in turn, appending records to a buffer until a ServerHello, HelloRetryRequest, or Alert record is observed (or a record-count limit is reached). `ParseResponse` then scans the assembled records. This prevents parsing alignment offsets when a record arrives fragmented or is preceded by another record.
2. **Sequential Multi-Record Parsing**:
   - *Logic*: The server may prepend or append warning records.
   - *Implementation*: `ParseResponse` loops through the buffer (`while (index + 5 <= length)`). If it encounters an Alert record (`0x15`), it processes it immediately and halts. If it encounters a Handshake record (`0x16`), it processes the Handshake header and continues parsing the ServerHello, ignoring trailing data once ServerHello is resolved.
3. **Deep Safe-Bounds Checks**:
   - *Logic*: Malformed packets or active network tampering could report large internal sizes to trigger buffer overflows or exceptions.
   - *Implementation*: The parser checks bounds at every offset transition:
     - Session ID length validation: `shIndex + 34 > recordDataStart + recordLen`
     - Cipher suite boundary validation: `shIndex + 3 > recordDataStart + recordLen`
     - Extensions block length validation: `shIndex + 2 <= recordDataStart + recordLen`
     - Individual extension bounds: `shIndex + extLen > extensionsEnd`
     If any length parameter points outside the record size, parsing fails gracefully rather than throwing an unhandled exception.
4. **Negotiated Version Correctness (supported_versions Extension)**:
   - *Logic*: TLS 1.3 servers write `0x0303` (TLS 1.2) to the legacy ServerHello version field to avoid breaking older middleboxes.
   - *Implementation*: The parser automatically scans ServerHello extensions. If it finds type `43` (`0x002b`), it overrides the legacy version parameter with the version negotiated in the extension (e.g. `0x0304` for TLS 1.3).

---

### 12.2 Implemented Handshake Path

The current engine has a full handshake path beyond the initial ServerHello parser:

```mermaid
flowchart TD
    RECORD["Read framed TLS records"] --> PARSE["TlsEngine.ParseResponse"]
    PARSE --> HRR{"HelloRetryRequest?"}
    HRR -->|Yes| RETRY["Validate HRR and send ClientHello2 on same connection"]
    HRR -->|No| SERVER["Use ServerHello key share"]
    RETRY --> SERVER
    SERVER --> ECDH["Derive shared secret and traffic keys"]
    ECDH --> DECRYPT["Decrypt TLS 1.3 handshake records"]
    DECRYPT --> HANDSHAKE["Parse encrypted extensions and Certificate message"]
    HANDSHAKE --> CERT["Parse certificate DER"]
```

1. **HelloRetryRequest (HRR) Isolation & Handshake Re-entry**:
   - *Mechanism*: If the server demands a different key share group, it sends a ServerHello with a special, hardcoded SHA-256 random hash:
     `CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C`
   - *Implemented*: The parser recognizes the HRR random and returns `HandshakeType = "HelloRetryRequest"`, `IsHelloRetryRequest = true`, and `Success = false`. This path has synthetic parser coverage but has not been observed against a live HRR emitter.
   - *Implemented*: `TlsEngine.PerformHandshake` continues on the same connection with a conforming ClientHello2. It reuses ClientHello1's random and `legacy_session_id`, replaces `key_share` with one share for the requested group, and echoes any HRR `cookie`. It validates the HRR (session-id echo, cipher, requested group, version) and rejects a second HRR.
2. **Key Share Parsing for Ephemeral Key Extraction**:
   - *Mechanism*: Add a sub-parser for ServerHello extension `0x0033` (Key Share).
   - *Implemented*: The parser extracts the server's public key and group into `TlsProbeResult.ServerKeyShare` / `ServerKeyShareGroup`.
3. **ECDH Key Derivation & Handshake Decryption (TLS 1.3 Continuation)**:
   - *Implemented*: `PerformHandshake` retains the client key for the selected share, derives the raw ECDH secret (`TlsHandshakeResult.EcdhSecret`), and rejects an all-zero X25519 result. The PowerShell wrapper exposes this via `Invoke-TlsHandshake`.
   - *Implemented*: `PerformHandshake` derives handshake traffic keys with HKDF, decrypts record type `0x17` (AES-GCM), parses EncryptedExtensions/Certificate/CertificateVerify/Finished, and verifies the server `Finished` verify_data against the computed transcript HMAC.
4. **Direct Handshake Certificate Parsing (`0x0b`)**:
   - *Mechanism*: In the decrypted handshake stream, identify record type `0x0b` (Certificate).
   - *Implemented*: `CertificateParser` parses the certificate chain (ASN.1 DER) directly in C# via `System.Formats.Asn1`, independent of `X509Certificate2`/`SslStream`. It extracts subject/issuer/SAN/validity/public-key/signature, and flags weak keys/signatures, hostname mismatch, and chain breaks.
   - *Certificate Transparency SCTs*: `CertificateParser.ParseScts` decodes the `signed_certificate_timestamp` extension (OID `1.3.6.1.4.1.11129.2.4.2`) into `SctInfo` (version, log id, timestamp, hash/signature algorithms).
   - *OCSP stapling*: `OcspParser.Parse` decodes a stapled `BasicOCSPResponse` (RFC 6960) into `OcspResponseInfo` (response status, responder id, produced-at, and the leaf's good/revoked/unknown status). `Offensive/CertificateValidator.Validate` composes chain + hostname + SCT + OCSP checks into `VulnerabilityFinding`s; exposed live via `Invoke-TlsCertValidate`.

---

## 13. Policy Inference & Signal Enrichment

The library implements an adaptive diagnostic loop that translates raw network artifacts—such as socket closes and TLS alert codes—into semantic endpoint policy inferences.

### 13.1 Inference Based on Subtle Alert Differences

Rather than treating connection failures as generic errors, the class `TlsDiagnosticsEngine` classifies failures by identifying specific codes and behaviors returned by the endpoint:

```mermaid
flowchart TD
    OUTCOME["Chrome probe result"] --> ALERT{"Result kind"}
    ALERT -->|Alert 112| NOSNI["Probe without SNI"]
    ALERT -->|Alert 40 or transport failure| FIREFOX["Probe Firefox preset"]
    FIREFOX -->|Success| PAIRS["Probe Chrome without GREASE and without padding"]
    FIREFOX -->|Failure| LEGACY["Probe Legacy preset"]
    ALERT -->|Alert 70| LEGACY
    ALERT -->|Other failure| FALLBACK["Probe Firefox and Legacy presets"]
    NOSNI --> REPORT["Record observed result and qualified inference"]
    PAIRS --> REPORT
    LEGACY --> REPORT
    FALLBACK --> REPORT
```

1. **Host Identification Isolation (Alert 112 - unrecognized_name)**:
   - *Logic*: The server accepted the connection but rejected the SNI domain name.
   - *Inference*: The endpoint utilizes SNI-based virtual hosting and requires either a specific host format or a different domain name. The engine automatically retries without SNI; if the second probe succeeds, it infers the policy: *"Endpoint demands specific virtual host; succeeded without SNI."*
2. **Structural Anomaly Isolation (Alert 40 - handshake_failure / Socket Reset)**:
   - *Logic*: The server rejected the Chrome preset. The engine switches to the Firefox preset (GREASE = `$false`, Padding = `0`).
   - *Inference*: If the Firefox probe succeeds, the server or intermediate firewall is GREASE-intolerant or padding-intolerant.
3. **Protocol Boundary Isolation (Alert 70 - protocol_version)**:
   - *Logic*: The server rejected the TLS 1.3 ClientHello.
   - *Inference*: If a subsequent Legacy probe (TLS 1.2-only) succeeds, the server only supports TLS 1.2 and actively blocks TLS 1.3 ClientHello envelopes.

### 13.2 Declarative Policy Scaling (Future Enhancements)

To scale the policy inference engine beyond hardcoded C# switches, the following improvements are planned:
- **JSON-based Signature Mapping** *(implemented)*: `probe.Core.Policy.PolicyRuleEngine` is a declarative rule engine — rules are JSON (`{ fact, op, value }` preconditions mapped to a name/severity/description) evaluated against a fact dictionary. `TlsPolicyEngine` collects probe facts (plaintext, Chrome/No-SNI/Firefox/Legacy outcomes, alert codes) and evaluates the default rule set (`DefaultRulesJson`), which can be overridden without recompiling via `Invoke-TlsPolicyAnalyze -RulesJson` / `Get-TlsPolicyRules`. Operators: `==`, `!=`, `>`, `<`, `>=`, `<=`, `contains`, `in`.
- **ALPN Conflict Diagnostics** *(implemented)*: the default rules include Alert 120 (`no_application_protocol`) → `alpn-conflict`.
- **Fallback Protection Verification** *(implemented)*: the default rules include Alert 86 (`inappropriate_fallback`) → `downgrade-protection`.

---

### 13.3 Signal Enrichment — Future Roadmap

> [!NOTE]
> All three items are now **implemented**: Extension Diffing (1), Server Software Fingerprinting (2, corpus-backed), and Timing (3). The parser records all ServerHello extensions in `TlsProbeResult.Extensions`; the fingerprint corpus is data-driven (JSON) and can grow without recompiling.

1. **Extension Diffing** *(implemented)*:
   - The engine parses and captures all extensions returned in the ServerHello into `TlsProbeResult.Extensions`.
   - `Reconnaissance.ExtensionDiffer` probes a target with Chrome plus single-variable variants (Chrome-NoGrease, Chrome-NoPadding, Chrome-NoAlpn), Firefox, Legacy, and Chrome-NoSNI, and diffs the ServerHello responses — outcome, negotiated version/cipher, key-share group, alert, and the returned extension set. Single-variable paired probes isolate GREASE / padding / ALPN intolerance precisely; a Chrome-fails/Firefox-succeeds fallback is reported as an unconfirmed lead. Exposed via `Invoke-TlsExtensionDiff`.
2. **Server Software Fingerprinting** *(implemented — corpus-backed)*:
   - The specific combination of negotiated cipher suite, selected extension order, and returned alert descriptions forms a server fingerprint.
   - `Reconnaissance.TlsStackFingerprinter` extracts signal markers (ChaCha20 preference, SCT/OCSP presence, GREASE intolerance, Alert 47, TLS 1.3 support) and scores them against a labeled `Data/ServerStackCorpus` (Cloudflare, Google Frontend, F5 BIG-IP, IIS/Schannel, Apache), serializable to/from JSON so operators can grow the corpus with freshly captured fingerprints. Exposed via `Invoke-TlsStackFingerprint`. Low-confidence by design; a larger real-world corpus remains future data work.
3. **Side-Channel Timing Analysis** *(implemented)*:
   - `TlsProbeResult` captures `TcpConnectMilliseconds`, `FirstResponseByteMilliseconds`, and `TotalProbeMilliseconds`.
   - `Reconnaissance.TimingAnalyzer` (`TlsProbeTimingSample`, `TimingStatistics`, `Analyze`) computes per-metric mean / stddev / min / max (Bessel-corrected) over probe samples, plus non-parametric hypothesis tests — `MannWhitneyU` (Wilcoxon rank-sum, normal approximation with tie correction) and `WilcoxonSignedRank` — cross-checked against a Python reference for sub-millisecond timing-oracle detection.
   - `Offensive.TimingSideChannelChecker` probes a target repeatedly (default 8 probes per cipher) and flags two heuristics: (a) high first-response-byte variance — consistent with a load-balanced / anycast endpoint — and (b) cross-cipher / cross-version mean handshake-time differences beyond 3σ, a *weak* side-channel signal framed as informational rather than a definitive attack. Exposed as `Invoke-TlsTimingCheck`.

---

## 14. Heuristic Classification Surface

The current library implements a concrete adaptive decision tree in `TlsDiagnosticsEngine` plus a smaller `FallbackHeuristicsEngine`. It does not implement a generalized heuristic fan-out framework or backend server software fingerprinting registry. The matrix below should be read as a mix of current inference patterns and plausible future enrichments based on signals the engine already captures.

### 14.1 Heuristic Inference Matrix

> [!NOTE]
> Rows that depend on ALPN-specific alert isolation, malformed-stack detection across extension sets, or backend product identification are analytical guidance, not dedicated code paths in the current implementation.

The table below details the clustering heuristics utilized to map composite response signals to server capabilities:

| Client Hello Input | Server Alert / Event | ServerHello negotiated | Elicited Server Extensions | Inferred Capability / Target Policy |
| :--- | :--- | :--- | :--- | :--- |
| **Chrome (with ALPN)** | `Alert 120` or `Alert 40` | N/A | N/A | Server's application gateway has a strict ALPN policy and rejects unknown ALPN profiles. |
| **Chrome (with GREASE)** | `Alert 47` or `Alert 40` | N/A | N/A | Endpoint uses a strict TLS parser that fails on unassigned (GREASE) extension types. |
| **Chrome (with GREASE)** | Connection Reset / Drop | N/A | N/A | Intermediate firewall or WAF blocks random extension types or Chrome-style padding sizes. |
| **Legacy (TLS 1.2-only)** | `Alert 70` (protocol_ver) | N/A | N/A | Endpoint actively blocks TLS 1.2 handshake formats (demands TLS 1.3 only). |
| **Chrome (TLS 1.3)** | Success | `0x0303` (TLS 1.2) | `0x0033` (Key Share) | **Malformed Stack**: Server negotiated TLS 1.2 but returned a TLS 1.3-only `key_share` extension. |
| **Chrome (No SNI)** | Success | `0x0304` (TLS 1.3) | Any | **Default Routing**: Server supports default virtual hosting (does not require SNI to resolve routes). |
| **Chrome (No SNI)** | `Alert 112` (unrecognized) | N/A | N/A | **Strict V-Host Routing**: Server requires a specific, valid SNI hostname to bind to backend services. |

### 14.2 Future Roadmap: Heuristic Fan-out Engine

> [!NOTE]
> The `TlsHeuristicsEvaluator` described below is **not yet implemented**. The current `TlsDiagnosticsEngine` uses an imperative state machine with hardcoded branching. The evaluator is the planned declarative replacement.

Future versions will encapsulate classification in a **`TlsHeuristicsEvaluator`**:
- **Data Input**: Accepts a `List<TlsDiagnosticRun>` representing the historical runs of the adaptive state machine.
- **Rule Evaluator**: Executes a cartesian comparison of run parameters:
  - *If* `Run("Chrome").Success == false` and `Run("Firefox").Success == true`, *then* cluster as `GREASE_INTOLERANT` or `PADDING_INTOLERANT`.
  - *If* `Run("Chrome").Alert == 112` and `Run("Chrome No-SNI").Success == true`, *then* cluster as `SNI_REQUIRED_FOR_ROUTING`.
  - *If* `Run("Legacy").Success == true` but `NegotiatedCipher` is mapped to legacy 3DES or RC4, *then* cluster as `INSECURE_CIPHERS_ACTIVE`.
- **Fan-out Logic**: If a general diagnostic rule fires, the evaluator "fans out" additional, more targeted checks (e.g. running a single-cipher sweep of weak ciphers only if the server is clustered as legacy TLS 1.2-only).

---

## 15. Handshake Viability & Probing Power Diagnostics

Handshake viability defines the engine's ability to successfully establish raw record communication, and probing power defines its resolution to extract diagnostic information.

### 15.1 Current Viability & Probing Power Features

The current implementation directly maximizes probing power through several key architectural features:

1. **Bypassing OS Native Handshake Constraints**:
   Standard Windows `SslStream` restricts ClientHello generation (e.g. you cannot manually order extension bytes, add GREASE, or customize padding). By using raw TCP socket writes (`TcpClient.GetStream().Write`) and manually serializing byte buffers, the library gains 100% control over the outer packet.
2. **Plaintext Wrong-Port Detection**:
   Many ports configured for HTTPS (443) accidentally run plaintext HTTP listeners. Standard TLS handshakes against these ports hang or time out. The integration of `PlaintextChecker` sends a raw HTTP GET first, instantly identifying Wrong-Listener errors and avoiding unnecessary TLS timeout delays.
3. **Multi-Probe Fallback Engine**:
   The diagnostic engine's automatic preset escalation (Chrome -> Firefox -> Legacy) ensures that even if an endpoint has restrictive firewall policies or bugged load balancers, the engine adapts its packet shape to complete the ServerHello loop.
4. **Single-Cipher Sweep Isolation**:
   The `RunCipherSweep` API isolates cipher support by sending exactly one cipher suite at a time. This prevents servers from selecting their preferred cipher and forces them to explicitly negotiate or reject the specific cipher under test, exposing the server's exact cipher compatibility matrix.
5. **STARTTLS Service Coverage** *(implemented)*:
   `Transport/StartTlsNegotiator` upgrades plaintext protocols (SMTP, IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL) to TLS before the ClientHello, and `TlsEngine.PerformStartTlsProbe` runs a raw probe over the upgraded stream — extending coverage to mail/submission, directory, and database TLS endpoints. Exposed via `Invoke-TlsStartTlsProbe`.

---

### 15.2 Implemented Capability Map

```mermaid
flowchart LR
    PROFILE["TlsProfile presets"] --> RAW["Raw ClientHello serialization"]
    RAW --> HRR["HelloRetryRequest continuation"]
    HRR --> DECRYPT["TLS 1.3 handshake decryption"]
    DECRYPT --> CERT["Direct certificate parsing"]
    PROFILE --> FINGERPRINT["JA3 and JA4 fingerprinting"]
    RAW --> ECH["ECH ClientHelloOuter probe"]
    RAW --> EARLY["0-RTT replay check"]
```

1. **HelloRetryRequest (HRR) Auto-Negotiation** *(implemented)*:
   - *Issue*: Some TLS 1.3 servers require a curve group that the client did not offer in its initial key share. The server sends an HRR asking the client to send a new ClientHello with the selected curve.
   - *Upgrade*: Retain ClientHello1 state and continue the same connection with a conforming ClientHello2: reuse random and session ID, replace the key share with the requested group, echo any cookie, and validate HRR fields and the resulting ServerHello.
2. **Encrypted ClientHello (ECH) & ESNI Testing** *(implemented — ECH)*:
   - *Issue*: Modern CDNs support Encrypted ClientHello (`0xfe0d`) to encrypt the SNI extension and block eavesdropping.
   - *Implemented*: `Crypto/Hpke` (RFC 9180 base mode — DHKEM(X25519, HKDF-SHA256) plus AES-GCM / ChaCha20-Poly1305, verified against the RFC 9180 Appendix A vectors), `Ech/EchConfigCodec` (ECHConfig / ECHConfigList parse + serialize per RFC 9849 section 4, with a base64 wrapper for DNS SVCB/HTTPS delivery), `Ech/EchClient` (builds the ClientHelloOuter with the `0xfe0d` `encrypted_client_hello` extension, encrypting the real ClientHelloInner under HPKE and placing only the `public_name` in the outer SNI), and `Ech/EchProbe` (checks the `accept_confirmation` in ServerHello.random to report whether the endpoint accepts secure SNI routing or drops the encrypted SNI). Exposed via `Invoke-TlsEchProbe` and `Get-TlsEchConfig`. (ESNI, the earlier draft, is superseded by ECH.)
3. **Comprehensive JA3/JA4 Spoofing Profiles** *(implemented)*:
   - *Upgrade*: Expand `TlsProfilePresets` to support spoofing non-browser clients (`curl`, `python-requests`, `Java/Netty`, `Go-http-client`, and mobile app HTTP stacks) so diagnostics can verify whether WAFs detect spoofed user-agent signatures.
   - *Implemented*: `Ja3Fingerprinter` computes the JA3 hash by parsing a built ClientHello (version, ciphers, extensions, curves, point formats), and `Ja4Fingerprinter` computes JA4 (readable prefix + two truncated SHA-256 hashes over the sorted cipher and extension lists, GREASE-stripped; verified against the Rust reference vector). `TlsProfilePresets` exposes Chrome / Firefox / Safari / Edge / Legacy / Curl / Go / Python / Java / OpenSSL / Schannel / Android (via `New-TlsProfile -Preset` and `Invoke-TlsJa3Fingerprint`/`Invoke-TlsJa4Fingerprint`).
   - *Cipher registry*: `Data/CipherSuiteRegistry` maps cipher IDs to IANA/OpenSSL names, KEX/Auth/Cipher/MAC, PFS/AEAD flags, and a testssl.sh-style grade (Secure / Legacy / Weak / Insecure), powering weak-cipher enumeration and the fingerprint corpus.
4. **Direct ASN.1 Certificate Record Parser (`0x0b`)** *(implemented)*:
   - *Upgrade*: Decrypt Handshake records in TLS 1.3 to parse the Certificate record (`0x0b`) directly from TCP socket streams. This will allow complete chain downloads even when native Windows SSL stacks reject the endpoint's certificates.
5. **0-RTT Replay Attack Verification** *(implemented)*:
   - *Upgrade*: Generate TLS 1.3 `pre_shared_key` (PSK) and `early_data` extensions, compute the PSK binder over the truncated ClientHello, and transmit early application data. Verifies whether an endpoint accepts 0-RTT early data and whether it accepts a byte-identical replay (RFC 8446 §8 anti-replay). See `ZeroRttReplayChecker` (`src/probe.Core/Offensive/ZeroRttReplayChecker.cs`) and `Invoke-TlsZeroRttCheck`.

---

## 16. Pluggable Handshake Profile Interfaces & Extension Framework

> [!NOTE]
> The profile-provider interface in section 16.1 is a future blueprint. The extension-serializer interface and registry in section 16.2 are implemented.

The current implementation exposes an extension-serializer registry. A separate profile-provider registry remains a design blueprint.

### 16.1 Future Interface Blueprint

Currently, profiles are modeled via the [TlsProfile](src/probe.Core/TlsProfile.cs#L18) configuration class, which abstracts properties like cipher suites, groups, and extensions. Standard presets are grouped in the static class [TlsProfilePresets](src/probe.Core/TlsProfile.cs#L88).

To transition this to a fully pluggable design, the following interface abstraction is planned (not yet implemented):

```csharp
namespace probe
{
    /// <summary>
    /// Represents a pluggable provider that yields a configured TLS profile.
    /// </summary>
    public interface ITlsProfileProvider
    {
        string ProviderName { get; }
        TlsProfile GetProfile(string sni);
    }
}
```

By implementing `ITlsProfileProvider`, any custom class or external assembly can feed profiles directly into the network engine. For example, a custom library can load profiles dynamically from a configuration file:

```csharp
public class JsonProfileProvider : ITlsProfileProvider
{
    public string ProviderName => "JsonConfigurationLoader";
    private readonly string _jsonPath;

    public JsonProfileProvider(string jsonPath)
    {
        _jsonPath = jsonPath;
    }

    public TlsProfile GetProfile(string sni)
    {
        // Reads JSON configuration and deserializes to TlsProfile,
        // dynamically injecting the target SNI parameter.
        string json = System.IO.File.ReadAllText(_jsonPath);
        TlsProfile profile = Newtonsoft.Json.JsonConvert.DeserializeObject<TlsProfile>(json);
        profile.Sni = sni;
        return profile;
    }
}
```

---

### 16.2 Extending the Extension Serialization Engine

> [!NOTE]
> The extension serializer registry is now implemented. `TlsEngine` keeps built-in serializers for the existing extension set and allows callers to register custom serializers that either override a built-in extension type or append a new type to the ClientHello assembly pipeline.

To plug in custom TLS extensions without modifying the core `TlsEngine.BuildClientHello` method, use the following serializer interface:

```csharp
namespace probe.Core
{
    public interface ITlsExtensionSerializer
    {
        ushort ExtensionType { get; }
        bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context);
        TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context);
    }
}
```

The registry-backed assembly shape is:

```mermaid
classDiagram
    class ITlsExtensionSerializer {
        <<interface>>
        +ushort ExtensionType
        +ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) bool
        +Serialize(TlsProfile profile, TlsExtensionSerializationContext context) TlsExtension
    }
    class TlsExtensionSerializationContext {
        +TlsProfile Profile
        +string SanitizedSni
        +ushort GreaseValue
        +int PaddingSize
        +TlsKeyShareMaterial KeyShareMaterial
    }
    class FixedPayloadExtensionSerializer {
        +ushort ExtensionType
        +Serialize(TlsProfile profile, TlsExtensionSerializationContext context) TlsExtension
    }
    class TlsEngine {
        +IReadOnlyList~ITlsExtensionSerializer~ RegisteredSerializers
        +RegisterSerializer(ITlsExtensionSerializer serializer)
        +UnregisterSerializer(ushort extensionType) bool
        +ResetSerializers()
        +BuildClientHello(TlsProfile profile) byte[]
    }
    ITlsExtensionSerializer <|.. FixedPayloadExtensionSerializer
    TlsEngine o--> ITlsExtensionSerializer : registered serializers
    TlsEngine ..> TlsExtensionSerializationContext : builds context
```

1. **Serializer Registration**:
   `TlsEngine.RegisterSerializer(serializer)` registers a caller-defined `ITlsExtensionSerializer`. If the extension type matches a built-in serializer, the custom serializer overrides that built-in behavior. If the type is new, it is appended to the effective serializer set.
2. **Dynamic Assembly**:
   `BuildClientHello` builds an effective serializer snapshot, filters it with `ShouldSerialize(...)`, applies `TlsProfile.ExtensionOrder` where possible, and writes each returned `TlsExtension` into the outgoing ClientHello.
3. **Pluggable Fingerprinting (JA4 Spoofing)**:
   This decoupling lets developers write targeted extensions or override built-in serialization details without editing `TlsEngine` itself.
4. **Simple Per-Profile Overrides**:
   For fixed payloads, callers can skip custom classes and populate `TlsProfile.CustomExtensions` directly. Those payloads are folded into the same ordering pipeline and take precedence over built-in serializers for matching extension types on that one profile.
5. **Explicit Append Semantics**:
   `TlsProfile.CustomExtensionEntries` extends the simple override path with a `Mode` field. `ReplaceExisting` swaps out a matching built-in or registered serializer for that profile. `AppendAdditional` keeps the built-in behavior and injects an additional extension instance of the same or a new type.

---

## 17. Security Hardening & Attack Testing Roadmap

> [!NOTE]
> These are the next-phase goals agreed after the raw TLS 1.3 stack (handshake → HKDF → record decryption → direct certificate parsing) was completed. They span two themes: making the engine *scalable and safe* to operate, and *hardening + extending* it for deeper offensive coverage. None are implemented yet.

### 17.1 Concurrent Scanning & Rate Limiting

- **Goal**: Scan `host[] × port[]` with bounded concurrency, per-target rate limiting, explicit test selection, an auditable run log, and an optional target allowlist — instead of the current single-target path.
- **Current state**: *(implemented)*. `TlsScanController` (`src/probe.Core/Scanning/`) fans out across targets with a `SemaphoreSlim`-bounded concurrency, a per-target minimum interval, and a configurable global `ScanDelay` (intentional slowdown to avoid sandboxing or observe keepalive/session lifetime). It supports `TlsTestKind` test selection, an optional `TargetAllowlist` (unlisted targets are audited as `blocked`), and a thread-safe `TlsAuditLog` (timestamped target → action → outcome → findings, serialized to JSON via `AuditLogPath`). Exposed as `Invoke-TlsScan`.
- **Work**:
  - CIDR range expansion (currently only explicit host/port lists).
  - An explicit authorization-confirmation prompt/flag (the "I am authorized to test these targets" gate).

### 17.2 Wycheproof & DER Fuzz Corpora

- **Goal**: Import Google Wycheproof edge-case vectors and a malformed-DER corpus to lock down the crypto primitives and the certificate parser.
- **Current state**: *(complete)*. The critical edge cases are asserted inline: X25519 low-order points (u=0 / u=1 → all-zero shared secret), NIST off-curve points (rejected by `DeriveSharedSecret`), ECDSA `r=0`/`s=0` rejection (CVE-2022-21449), HKDF (RFC 5869), AES-GCM (RFC 8448 record), and a deterministic DER fuzzer (truncation at every length, periodic bit flips, bare garbage, BER indefinite length, trailing data) fed to `CertificateParser`.
- **Work**:
  - An optional harness to consume the full Wycheproof JSON corpus from a local `tests/vectors/` directory (the inline vectors already cover the crypto-relevant edge cases; CVE-2022-0778 composite-modulus vectors do not apply because the parser performs no RSA modular arithmetic).

### 17.3 Constant-Time X25519

- **Goal**: Replace the `BigInteger`-based X25519 with constant-time field arithmetic, removing the value-size-dependent timing side-channel.
- **Current state**: *(implemented)*. `X25519.ScalarMult` now uses fixed-size 16-bit limbs (TweetNaCl-style `car25519`/`pack25519`), a constant-time conditional swap, and the full 255-step Montgomery ladder, validated against the existing RFC 7748 vectors, the ECDH symmetry check, and the live handshake.
- **Work**: a dedicated timing-leakage self-check (e.g. repeated timing samples against a reference), and constant-time field inversion via a fixed exponentiation chain rather than the variable-length loop.

### 17.4 Nonce-Reuse Lattice (ECDSA `r` reuse)

- **Goal**: Recover a server's private key when it reuses an ECDSA nonce or leaks nonce bits, via the ladderleak/Minerva class of attack.
- **Current state**: *(implemented)*. `EcdsaSignatureParser` parses the DER-encoded `(r, s)` from the server `CertificateVerify` (RFC 8446 4.2.3) and computes the signed message hash `z` (RFC 8446 4.4.3); the result is exposed on `TlsHandshakeResult.ServerEcdsaSignature`. `EcdsaNonceReuse.RecoverPrivateKey` recovers the key from two signatures sharing `r` (direct nonce reuse), and `NonceReuseChecker` (`Invoke-TlsNonceReuseCheck`) collects signatures across N handshakes and detects reuse. `EcdsaLatticeAttack.RecoverKeyFromSmallNonces` recovers the key from many signatures with small (biased) nonces via an exact-arithmetic LLL lattice reduction of the Hidden Number Problem (the Minerva class of attack), verified by an offline test.
- **Work**:
  - A live Minerva demonstration (a server that leaks LSBs, plus a finer-grained LSB-bias lattice).

### 17.5 Mutual TLS (mTLS)

- **Goal**: Send a client Certificate + CertificateVerify + Finished using the client handshake traffic key, so the server processes client-supplied certificate cryptography.
- **Current state**: *(implemented)*. `PerformHandshake` detects a server `CertificateRequest` (`CertificateRequested`), generates a self-signed ECDSA P-256 client certificate, and sends the client Certificate + CertificateVerify + Finished. The CertificateRequest's `signature_algorithms` and `certificate_authorities` are parsed into `DecryptedHandshake`.
- **Work**:
  - Serialize and encrypt the client's second flight (Certificate, CertificateVerify, Finished) on the same connection.
  - This is the enabler for triggering server-side client-cert deserialization/UAF paths and for testing client-auth policies.

### 17.6 Raw IP, Firewalking, Encapsulation & Protocol Fuzzing

> [!NOTE]
> *(implemented)*. The raw packet layer, firewalk classifier + protocol sweep, encapsulation prober, protocol fuzzer, Npcap source-spoofing layer, and the `Trace-RouteBreak.ps1` native engine all now exist. Live probing and frame injection require elevation; Npcap injection additionally requires the Npcap driver.

- **Goal**: Add a network-layer primitive *below* the TLS core — crafted IPv4/TCP/UDP/ICMP packets over Windows raw sockets — and build three capabilities on it: TTL-gate firewalking + raw IP-protocol sweep (migrating `Trace-RouteBreak.ps1`'s nmap/nping firewalk and `-sO` protocol sweep into the library), encapsulation-overload probing (IP-in-IP / GRE / IPv6-in-IPv4), deterministic protocol-parameter fuzzing (bad checksums, reserved bits, fragment overlap, TTL/ID/flags sweeps), and Npcap-based source-address spoofing.
- **Current state**: *(implemented)*. `RawIp/` holds `Checksum` (RFC 1071), `Ipv4Header` / `Ipv6Header` / `TcpHeader` / `UdpHeader` / `IcmpHeader` (build + parse + checksums, verified against the classic IPv4 0xb861 vector and a Python reference for TCP/UDP/ICMP), `EthernetFrame` (Ethernet II), `RawIpSocket` (raw IPv4 `IP_HDRINCL` send + raw ICMP receive), `PacketCaptureInjection` (P/Invoke to `wpcap.dll`: `pcap_lib_version`/`pcap_findalldevs`/`pcap_open_live`/`pcap_sendpacket`), `SpoofedSender` (Ethernet frame + spoofed-source injection with graceful degradation), `IpProtocolNames`, and `AddressResolution`. `Reconnaissance/FirewalkChecker` does TTL-stepped traceroute (`Trace`), raw IP-protocol sweep (`ProtocolSweep`, nmap `-sO` equivalent), **encapsulated firewalk** (`TraceEncapsulated`: TTL-gated inner ICMP wrapped in IP-in-IP / GRE to test inner-vs-outer header handling), and **firewalking** — both the auto-detect port-ACL sweep (`FirewalkPortSweep`: trace to find the gateway, then probe each port at the gateway's hop distance) and the explicit-gateway traditional firewalk (`Firewalk(gateway, target, ports)`: trace the gateway's distance or accept a `gatewayDistance` override, then probe the target through it) — where time-exceeded ⇒ "forwarded"/allowed and silence ⇒ "blocked", plus **speculative routing** (`SpeculateRoutes`: trace the per-source egress path — with `maxHops` 1 for a first-hop liveness check or more for the full path — plus `CompareSpeculatedPaths` to flag multi-homing / split-tunnel divergence), each with an offline-testable classifier. `Offensive/EncapsulationProber` builds IP-in-IP / GRE / IPv6-in-IPv4 and now sends them live (`Probe`); `Offensive/ProtocolFuzzer` generates deterministic header mutations and now sends them live (`Fuzz`). Exposed via `Invoke-TlsFirewalk`, `Invoke-TlsEncapsulatedFirewalk`, `Invoke-TlsFirewalkPortSweep`, `Invoke-TlsFirewalkAcl`, `Invoke-TlsSpeculativeRoute`, `Invoke-TlsProtocolSweep`, `Invoke-TlsProtocolFuzz` (`-Send`), `Invoke-TlsEncapsulationProbe` (`-Send`), and `Invoke-TlsSpoofProbe`. `Trace-RouteBreak.ps1` gained a `-UseNativeEngine` switch that drives the native firewalk/protocol-sweep instead of `nmap`/`nping`.
- **Platform caveats (Windows)**: raw sockets require elevation and cannot spoof source addresses; TTL is set via `Socket.Ttl` rather than the crafted header. Npcap frame injection permits source-IP/MAC spoofing but requires the Npcap driver and elevation; the layer reports a clear status (e.g. `OpenFailed`) when unavailable rather than throwing. The firewalk port-ACL sweep is a heuristic: a gateway that decrements TTL before its ACL check (rather than after) will report every port "forwarded", so `forwarded`/`blocked` should be treated as best-effort ACL inference, not proof.
- **Tests**: offline header build→parse round-trips and checksum vectors, encapsulation nesting round-trips, deterministic fuzz output, firewalk + protocol-sweep classification, firewalk ACL classification + gateway detection, speculative route-divergence comparison, encapsulated-firewalk probe build, Ethernet/spoofed-frame round-trip, Npcap detection + graceful non-elevated degradation, and three live loopback raw-socket tests (crafted UDP delivered to a local socket; the encapsulation `Probe` send loop; the traditional firewalk send loop) that skip cleanly when not elevated.

### 17.7 Composable TLS Workflow Engine

> [!NOTE]
> *(implemented)*. The declarative workflow substrate for TLS-Attacker/tlsfuzzer-style scripting.

- **Goal**: Model a handshake/probe as an ordered list of declarative steps over `TlsEngine.TlsConnection`, with a mutable session state and a record-level byte-mutation hook, so stateful attacks (CCS injection, record mutation, alert expectations) can be scripted without touching `TlsEngine.PerformHandshake`.
- **Current state**: *(implemented)*. `Workflow/` holds `TlsAction` (steps: `SendBytes`, `MutateAndSend`, `ReceiveRecord`, `ReceiveUntilServerHello`, `ExpectAlert`), a `TlsByteMutation` delegate with built-in mutations (`OverrideRecordVersion` / `OverrideRecordLength` / `OverrideHandshakeLength` / `OverrideBytes` / `ZeroBytes` / `Truncate` / `InjectBytes`), a `TlsRecord` wrapper (+ dummy `ChangeCipherSpec`), and `TlsWorkflowEngine.Run` executing the list over a `TlsConnection` and accumulating a `TlsSessionState` (sent bytes, received records, parsed ServerHello, last alert). An `ExpectAlert` mismatch aborts the workflow and reports the failing step.
- **Tests**: offline byte-mutation round-trips and a live workflow test (happy path, record-version mutation, alert expectation, and alert-mismatch failure).

### 17.8 Stateful TLS Attacks (Phase 2)

- **CCS Injection (CVE-2014-0224)** *(implemented)* — `Offensive/CcsInjectionChecker` scripts an early `ChangeCipherSpec` (before the ClientKeyExchange) via `TlsWorkflowEngine` (using the timeout-tolerant `ReceiveRecordOrTimeout` step) and flags servers that do not abort. Exposed via `Invoke-TlsCcsInjectionCheck`; tested against patched (Alert 10) and vulnerable local servers.
- **ROBOT / Marvin** *(implemented)* — `Offensive/RsaPaddingOracleChecker` performs an RSA static-key TLS 1.2 handshake, sends valid- and invalid-padding PKCS#1 v1.5 premaster secrets, and detects the Bleichenbacher oracle via the alert difference (`bad_record_mac` vs `decrypt_error`) plus a `MannWhitneyU` timing comparison. Exposed via `Invoke-TlsRobotMarvinCheck`; tested against patched and vulnerable local RSA servers.
- **Ticketbleed (CVE-2016-9244)** *(implemented)* — `Offensive/SessionTicketBoundaryChecker` sends a 1-byte session ticket and flags a 32-byte ServerHello session ID (the F5 BIG-IP session-ticket over-read). Exposed via `Invoke-TlsTicketbleedCheck`; tested against patched and vulnerable local servers.
- **POODLE (CBC padding oracle)** *(implemented)* — `Offensive/CbcPaddingOracleChecker` completes an ECDHE CBC (0xc013) handshake via `Tls12Engine` (now CBC-capable through `Tls12Cbc` and a CBC key block with MAC keys) and sends valid- vs invalid-padding application-data records, flagging a differing alert response. Exposed via `Invoke-TlsCbcPaddingOracleCheck`; tested against patched and vulnerable local CBC servers. The SSLv3 downgrade half of POODLE is covered by `DowngradeChecker`.
- **ALPACA** *(implemented)* — `Offensive/CrossProtocolConfusionChecker` sends a real ClientHello (SNI + ALPN) and classifies the reply: a TLS ServerHello (handshake type 0x02), a reflected ClientHello (handshake type 0x01 — the active ALPACA confusion), or a non-TLS banner (FTP/SMTP `220`, IMAP `* OK`, POP3 `+OK`, SSH, HTTP). Exposed via `Invoke-TlsAlpacaCheck`; tested against TLS, SMTP, and reflecting local servers.
- **cert-chain / OCSP / SCT validation** *(implemented)* — `CertificateParser.ParseScts` decodes embedded CT SCTs (RFC 6962); `Crypto/OcspParser` parses a stapled `BasicOCSPResponse`; `Offensive/CertificateValidator` composes chain/hostname/SCT/OCSP checks into findings. Exposed via `Invoke-TlsCertValidate`.
- **SARIF / JSON reporting** *(implemented)* — `Offensive/ReportWriter` serializes `VulnerabilityFinding` collections to indented camelCase JSON or SARIF 2.1.0 (AOT-safe, written via `Utf8JsonWriter`). Exposed via `ConvertTo-TlsReport`.

