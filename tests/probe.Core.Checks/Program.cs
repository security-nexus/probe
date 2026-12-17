using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using probe.Core;
using probe.Core.Data;
using probe.Core.Ech;
using probe.Core.Heuristics;
using probe.Core.Offensive;
using probe.Core.RawIp;
using probe.Core.Transport;
using probe.Core.Workflow;
using probe.Core.Policy;
using probe.Core.Reconnaissance;
using probe.Core.Scanning;

var checks = new (string Name, Action Run)[]
{
    ("RFC 7748 X25519 public key and shared secret", CheckRfc7748Vector),
    ("ECDH symmetry for offered groups", CheckEcdhSymmetry),
    ("ClientHello builder retains key material through the out overload", CheckBuilderMaterial),
    ("HRR random and parser result semantics", CheckHelloRetryRequest),
    ("Live HRR continuation and ECDH secret", CheckLiveHelloRetryContinuation),
    ("Live mTLS client certificate flight", CheckLiveMtls),
    ("Live Heartbleed over-read detection", CheckLiveHeartbeatBounds),
    ("TLS 1.2 PRF / master secret", CheckTls12Prf),
    ("Scan guardrails (selection, audit log, allowlist)", CheckScanGuardrails),
    ("X25519 low-order point rejection (Wycheproof)", CheckX25519LowOrderPoints),
    ("Certificate DER fuzzing (malformed input rejection)", CheckCertificateFuzzing),
    ("NIST invalid-curve point rejection (Wycheproof)", CheckNistInvalidCurvePoint),
    ("ECDSA r=0/s=0 rejection (CVE-2022-21449)", CheckEcdsaZeroSignatureRejection),
    ("JA3 fingerprinting (non-browser spoofing presets)", CheckJa3Fingerprinting),
    ("JA4 fingerprinting (Rust reference vector)", CheckJa4Fingerprint),
    ("JSON policy rule engine (declarative inference)", CheckPolicyRuleEngine),
    ("ECDSA nonce-reuse private key recovery", CheckEcdsaNonceReuseRecovery),
    ("ECDSA nonce-bias lattice recovery (LLL)", CheckEcdsaLatticeRecovery),
    ("Server random entropy analyzer", CheckServerEntropyAnalyzer),
    ("Timing statistics (mean / stddev)", CheckTimingStatistics),
    ("Live timing side-channel (cross-cipher)", CheckLiveTimingSideChannel),
    ("HPKE (RFC 9180 base mode)", CheckHpkeRfc9180),
    ("ECHConfig parse / serialize round-trip", CheckEchConfigRoundTrip),
    ("ECH ClientHelloInner encryption round-trip", CheckEchClientRoundTrip),
    ("ECH accept_confirmation (Python reference)", CheckEchAcceptConfirmation),
    ("Live ECH probe (accept + reject)", CheckLiveEchProbe),
    ("Raw IP checksums (IPv4/TCP/UDP/ICMP)", CheckRawIpChecksums),
    ("IPv4 / IPv6 header round-trip", CheckIpHeaderRoundTrip),
    ("Encapsulation overload (IP-in-IP / GRE / 6in4)", CheckEncapsulationRoundTrip),
    ("Protocol parameter fuzzing (deterministic)", CheckProtocolFuzzer),
    ("Firewalk response classification", CheckFirewalkClassification),
    ("Firewalk ACL classification + gateway detection", CheckFirewalkAcl),
    ("Speculative route divergence comparison", CheckRouteDivergence),
    ("Encapsulated firewalk probe build", CheckEncapsulatedFirewalkBuild),
    ("Live raw-socket loopback (skips if not elevated)", CheckLiveRawIpSocket),
    ("Live encapsulation send (skips if not elevated)", CheckLiveEncapsulationProbe),
    ("Live traditional firewalk (skips if not elevated)", CheckLiveFirewalk),
    ("Extension diff (cross-run comparison)", CheckExtensionDiffCompare),
    ("Live extension diff (cross-profile)", CheckLiveExtensionDiff),
    ("IP protocol sweep classification", CheckProtocolSweepClassification),
    ("Ethernet frame + spoofed packet build", CheckSpoofedFrame),
    ("Npcap detection (skips if not installed)", CheckPacketCaptureDetection),
    ("STARTTLS negotiation (7 protocols)", CheckStartTlsNegotiation),
    ("Live STARTTLS + TLS probe (SMTP)", CheckStartTlsProbe),
    ("Cipher suite registry (metadata + grades)", CheckCipherSuiteRegistry),
    ("Client simulation presets (Edge/OpenSSL/Schannel/Android)", CheckClientPresets),
    ("TLS record byte mutations", CheckTlsByteMutations),
    ("Live TLS workflow engine (actions + mutation + alert)", CheckTlsWorkflowEngine),
    ("Server-stack fingerprint corpus", CheckServerStackFingerprint),
    ("Live CCS Injection (CVE-2014-0224)", CheckLiveCcsInjection),
    ("Mann-Whitney U / Wilcoxon signed-rank", CheckMannWhitney),
    ("Live ROBOT / Marvin (Bleichenbacher oracle)", CheckLiveRsaPaddingOracle),
    ("Live Ticketbleed (CVE-2016-9244)", CheckLiveSessionTicketBoundary),
    ("Live CBC padding oracle (Lucky 13 / POODLE)", CheckLiveCbcPaddingOracle),
    ("Live ALPACA (cross-protocol confusion)", CheckLiveCrossProtocolConfusion),
    ("HKDF (RFC 5869)", CheckHkdf),
    ("TLS 1.3 resumption secret derivation (RFC 8448)", CheckResumptionSecrets),
    ("TLS 1.3 early/binder secret derivation (RFC 8448)", CheckResumptionEarlyKeys),
    ("NewSessionTicket parsing (RFC 8448)", CheckNewSessionTicket),
    ("TLS 1.3 record split and certificate parsing", CheckRecordParsing),
    ("X.509 certificate field parsing", CheckCertificateInfoParsing),
    ("Certificate Transparency SCT parsing", CheckCertificateScts),
    ("OCSP stapled response parsing", CheckOcspResponseParsing),
    ("Certificate chain / OCSP / SCT validation", CheckCertificateValidator),
    ("SARIF / JSON finding serialization", CheckReportSerialization),
    ("Vulnerability mapping (cipher sweep to CVE)", CheckVulnerabilityMapper)
};

foreach (var (name, run) in checks)
{
    run();
    Console.WriteLine($"PASS {name}");
}

static void CheckRfc7748Vector()
{
    // RFC 7748, section 6.1: Alice's private key, Bob's public key, and their shared secret.
    byte[] alicePrivate = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    byte[] bobPublic = Convert.FromHexString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    byte[] expectedPublic = Convert.FromHexString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    byte[] expectedSecret = Convert.FromHexString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    Check(X25519.GetPublicKey(alicePrivate).AsSpan().SequenceEqual(expectedPublic), "X25519 public key differs from RFC 7748");
    Check(X25519.ScalarMult(alicePrivate, bobPublic).AsSpan().SequenceEqual(expectedSecret), "X25519 shared secret differs from RFC 7748");
}

static void CheckEcdhSymmetry()
{
    foreach (ushort group in new ushort[] { 0x001d, 0x0017, 0x0018 })
    {
        TlsKeyShareEntry alice = TlsKeyShareGenerator.Generate(new[] { group }).Entries.Single();
        TlsKeyShareEntry bob = TlsKeyShareGenerator.Generate(new[] { group }).Entries.Single();
        byte[]? aliceSecret = alice.DeriveSharedSecret(bob.PublicKey);
        byte[]? bobSecret = bob.DeriveSharedSecret(alice.PublicKey);

        Check(aliceSecret is not null && bobSecret is not null, $"Group 0x{group:X4} did not derive a secret");
        Check(aliceSecret.AsSpan().SequenceEqual(bobSecret), $"Group 0x{group:X4} produced different secrets");
    }
}

static void CheckBuilderMaterial()
{
    byte[] hello = TlsEngine.BuildClientHello(TlsProfilePresets.CreateGreasedPaddedBrowserProfile("example.com"), out TlsKeyShareMaterial material);
    Check(hello.Length > 5 && hello[0] == 0x16, "Builder did not return a TLS handshake record");
    Check(material.Entries.Select(entry => entry.Group).SequenceEqual(new ushort[] { 0x001d, 0x0017, 0x0018 }),
        "Builder did not retain all offered key-share groups");
    TlsKeyShareEntry x25519 = material.Find(0x001d)!;
    Check(x25519.PrivateKey.Length == 32, "Builder did not retain the X25519 private key");
    Check(X25519.GetPublicKey(x25519.PrivateKey).AsSpan().SequenceEqual(x25519.PublicKey),
        "Retained X25519 keypair is inconsistent");
}

static void CheckHelloRetryRequest()
{
    byte[] expectedRandom = SHA256.HashData(Encoding.ASCII.GetBytes("HelloRetryRequest"));
    Check(TlsEngine.HelloRetryRequestRandom.AsSpan().SequenceEqual(expectedRandom), "HRR random constant differs from SHA-256 hash");

    byte[] record = BuildSyntheticHelloRetryRequest(0x0017);
    TlsProbeResult result = TlsEngine.ParseResponse(record);
    Check(result.IsHelloRetryRequest, "HRR was not recognized");
    Check(!result.Success, "HRR must not be reported as a completed ServerHello probe");
    Check(result.HandshakeType == "HelloRetryRequest", "HRR handshake type is wrong");
    Check(result.ServerKeyShareGroup == 0x0017, "HRR requested group was not parsed");
    Check(result.ServerKeyShare.Length == 0, "HRR must not contain a server public key");

    record[11] ^= 1; // First byte of ServerHello.random, after record and handshake headers.
    TlsProbeResult ordinaryHello = TlsEngine.ParseResponse(record);
    Check(!ordinaryHello.IsHelloRetryRequest && ordinaryHello.Success, "Non-HRR ServerHello classification is wrong");
}

static byte[] BuildSyntheticHelloRetryRequest(ushort requestedGroup)
{
    var extensions = new List<byte>
    {
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
        0x00, 0x33, 0x00, 0x02, (byte)(requestedGroup >> 8), (byte)requestedGroup
    };
    var body = new List<byte> { 0x03, 0x03 }; // legacy_version
    body.AddRange(TlsEngine.HelloRetryRequestRandom);
    body.Add(32); // legacy_session_id_echo length
    body.AddRange(Enumerable.Range(0, 32).Select(i => (byte)i));
    body.AddRange(new byte[] { 0x13, 0x01, 0x00 }); // cipher suite and compression method
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);

    int handshakeLength = 4 + body.Count;
    var record = new List<byte>
    {
        0x16, 0x03, 0x03, (byte)(handshakeLength >> 8), (byte)handshakeLength,
        0x02, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count
    };
    record.AddRange(body);
    return record.ToArray();
}

static void CheckLiveHelloRetryContinuation()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;

    Exception? serverError = null;
    byte[] cookie = { 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe };

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            byte[] clientHello1 = ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            byte[] sessionId = ExtractClientHelloSessionId(clientHello1);

            stream.Write(BuildHrr(0x001d, sessionId, cookie));

            byte[] clientHello2 = ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            if (clientHello2.Length == 0)
            {
                throw new InvalidOperationException("ClientHello2 was empty.");
            }

            stream.Write(BuildServerHelloWithKeyShare(0x001d));
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    TlsHandshakeResult result = TlsEngine.PerformHandshake(
        "127.0.0.1", port, TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"), 5000);

    bool serverFinished = serverTask.Wait(5000);
    listener.Stop();

    Check(serverFinished, "HRR test server did not finish.");
    Check(serverError is null, $"HRR test server failed: {serverError}");
    Check(result.HelloRetryRequestOccurred, "HRR was not detected in the live handshake.");
    Check(result.Success, $"Handshake did not succeed: {result.ErrorMessage}");
    Check(result.EcdhSecret is { Length: 32 }, "ECDH secret was not derived (expected 32 bytes).");
    Check(result.ServerHello is { ServerKeyShareGroup: 0x001d }, "Final ServerHello group is not X25519.");
    Check(result.ClientHello1.Length > 0, "ClientHello1 was not produced.");
    Check(result.ClientHello2.Length > 0, "ClientHello2 was not produced.");
    Check(ContainsBytes(result.ClientHello2, cookie), "ClientHello2 did not echo the HRR cookie.");
}

static void CheckLiveHeartbeatBounds()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;

    Exception? serverError = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            const ushort cipher = 0xc02f;
            HashAlgorithmName hash = HashAlgorithmName.SHA256;

            // Read ClientHello.
            byte[] clientHello = StripRecordHeader(ReadTlsRecord(stream));
            byte[] clientRandom = clientHello.AsSpan(6, 32).ToArray();

            // Server P-256 ephemeral key + random.
            TlsKeyShareMaterial serverKeys = TlsKeyShareGenerator.Generate(new ushort[] { 0x0017 });
            TlsKeyShareEntry serverEntry = serverKeys.Entries[0];
            byte[] serverRandom = new byte[32];
            RandomNumberGenerator.Fill(serverRandom);

            byte[] serverHello = BuildTls12ServerHello(serverRandom);
            byte[] certificate = BuildTls12DummyCertificate();
            byte[] serverKeyExchange = BuildTls12ServerKeyExchange(serverEntry.PublicKey);
            byte[] serverHelloDone = BuildTls12ServerHelloDone();

            stream.Write(WrapRecord(serverHello));
            stream.Write(WrapRecord(certificate));
            stream.Write(WrapRecord(serverKeyExchange));
            stream.Write(WrapRecord(serverHelloDone));

            // Read ClientKeyExchange.
            byte[] clientKeyExchange = StripRecordHeader(ReadTlsRecord(stream));
            byte[] clientPublic = clientKeyExchange.AsSpan(5, clientKeyExchange[4]).ToArray();

            // ECDH + master secret + key block.
            byte[] premaster = serverEntry.DeriveSharedSecret(clientPublic)
                ?? throw new InvalidOperationException("Server ECDH failed.");
            byte[] masterSecret = Tls12Crypto.DeriveMasterSecret(hash, premaster, clientRandom, serverRandom);
            byte[] seed = new byte[serverRandom.Length + clientRandom.Length];
            serverRandom.CopyTo(seed, 0);
            clientRandom.CopyTo(seed, serverRandom.Length);
            byte[] keyBlock = Tls12Crypto.Prf(hash, masterSecret, "key expansion", seed, 40);
            byte[] clientKey = keyBlock.AsSpan(0, 16).ToArray();
            byte[] serverKey = keyBlock.AsSpan(16, 16).ToArray();
            byte[] clientIv = keyBlock.AsSpan(32, 4).ToArray();
            byte[] serverIv = keyBlock.AsSpan(36, 4).ToArray();

            // Read CCS + client Finished (encrypted with the client key).
            ReadTlsRecord(stream); // ChangeCipherSpec
            byte[] clientFinishedRecord = ReadTlsRecord(stream);
            byte[] clientFinishedPlain = Tls12Crypto.DecryptAesGcm(
                clientKey, clientIv, 0, clientFinishedRecord.AsSpan(0, 5).ToArray(), clientFinishedRecord.AsSpan(5).ToArray());

            // Server Finished: transcript = CH || SH || Cert || SKE || SHD || CKE || client Finished.
            byte[] serverFinishedHash = SHA256.HashData(Concat(
                clientHello, serverHello, certificate, serverKeyExchange, serverHelloDone, clientKeyExchange, clientFinishedPlain));
            byte[] serverVerifyData = Tls12Crypto.DeriveFinished(hash, masterSecret, "server finished", serverFinishedHash);
            byte[] serverFinished = BuildFinished(serverVerifyData);

            // Send CCS + server Finished (encrypted with the server key).
            stream.Write(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 });
            byte[] explicitNonce = new byte[8];
            stream.Write(Tls12Crypto.EncryptAesGcm(serverKey, serverIv, explicitNonce, 0, 0x16, serverFinished));

            // Read the heartbeat request (record type 24).
            byte[] heartbeatRecord = ReadTlsRecord(stream);
            if (heartbeatRecord[0] != 0x18)
            {
                throw new InvalidOperationException($"Expected heartbeat record, got 0x{heartbeatRecord[0]:X2}.");
            }

            // Vulnerable over-read: echo 16384 bytes of "memory".
            byte[] response = new byte[1 + 2 + 16384 + 16];
            response[0] = 0x02; // heartbeat_response
            response[1] = 0x40;
            response[2] = 0x00;
            for (int i = 3; i < response.Length; i++)
            {
                response[i] = 0x42;
            }

            byte[] heartbeatResponseRecord = new byte[5 + response.Length];
            heartbeatResponseRecord[0] = 0x18;
            heartbeatResponseRecord[1] = 0x03;
            heartbeatResponseRecord[2] = 0x03;
            heartbeatResponseRecord[3] = (byte)(response.Length >> 8);
            heartbeatResponseRecord[4] = (byte)response.Length;
            response.CopyTo(heartbeatResponseRecord, 5);
            stream.Write(heartbeatResponseRecord);
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    HeartbeatBoundsResult result = HeartbeatBoundsChecker.Check("127.0.0.1", port, 15000);

    bool serverDone = serverTask.Wait(5000);
    listener.Stop();

    Check(serverDone, "Heartbleed test server did not finish.");
    Check(serverError is null, $"Heartbleed test server failed: {serverError}");
    Check(result.HandshakeCompleted, $"TLS 1.2 handshake did not complete: {result.ErrorMessage}");
    Check(result.ServerResponded, "Server heartbeat response was not received.");
    Check(result.Vulnerable, "Heartbleed over-read was not detected.");
}

static byte[] BuildTls12ServerHello(byte[] serverRandom)
{
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(serverRandom);
    body.Add(0); // session id length 0
    body.AddRange(new byte[] { 0xc0, 0x2f, 0x00 }); // cipher 0xc02f + null compression
    body.AddRange(new byte[] { 0x00, 0x00 }); // no extensions
    return WrapHandshakeMessage(0x02, body);
}

static byte[] BuildTls12DummyCertificate()
{
    var body = new List<byte>();
    byte[] cert = new byte[32];
    RandomNumberGenerator.Fill(cert);
    body.AddRange(new byte[] { 0x00, 0x00, (byte)(3 + cert.Length) }); // certificate_list length
    body.AddRange(new byte[] { 0x00, 0x00, (byte)cert.Length }); // cert length
    body.AddRange(cert);
    return WrapHandshakeMessage(0x0b, body);
}

static byte[] BuildTls12ServerKeyExchange(byte[] serverPublic)
{
    var body = new List<byte> { 0x03, 0x00, 0x17 }; // curve_type=named_curve, namedcurve=P-256
    body.Add((byte)serverPublic.Length); // point length
    body.AddRange(serverPublic);
    body.AddRange(new byte[] { 0x04, 0x01 }); // signature_algorithm = rsa_pkcs1_sha256
    body.AddRange(new byte[] { 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8 }); // dummy signature
    return WrapHandshakeMessage(0x0c, body);
}

static byte[] BuildTls12ServerHelloDone() => WrapHandshakeMessage(0x0e, new List<byte>());

static byte[] WrapRecord(byte[] message)
{
    byte[] record = new byte[5 + message.Length];
    record[0] = 0x16;
    record[1] = 0x03;
    record[2] = 0x03;
    record[3] = (byte)(message.Length >> 8);
    record[4] = (byte)message.Length;
    message.CopyTo(record, 5);
    return record;
}

static byte[] BuildFinished(byte[] verifyData)
{
    var body = new List<byte>(verifyData);
    return WrapHandshakeMessage(0x14, body);
}

static byte[] Concat(params byte[][] arrays)
{
    int total = 0;
    foreach (byte[] a in arrays)
    {
        total += a.Length;
    }

    var result = new byte[total];
    int offset = 0;
    foreach (byte[] a in arrays)
    {
        a.CopyTo(result, offset);
        offset += a.Length;
    }

    return result;
}

static void CheckX25519LowOrderPoints()
{
    // Wycheproof x25519_test.json "low order public keys": u = 0 and u = 1 both
    // produce an all-zero shared secret, which the library must reject (RFC 7748 6.1).
    byte[] scalar = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");

    byte[] zeroPoint = new byte[32];          // u-coordinate 0
    byte[] onePoint = new byte[32];           // u-coordinate 1
    onePoint[0] = 0x01;

    byte[] zeroSecret = X25519.ScalarMult(scalar, zeroPoint);
    byte[] oneSecret = X25519.ScalarMult(scalar, onePoint);

    Check(zeroSecret.All(b => b == 0), "X25519 u=0 did not produce an all-zero shared secret.");
    Check(oneSecret.All(b => b == 0), "X25519 u=1 did not produce an all-zero shared secret.");
}

static void CheckEcdsaNonceReuseRecovery()
{
    // Generate a P-256 key, then produce two signatures over different messages with a reused
    // nonce k (duplicate r), and verify the private key is recovered. The recovery is pure
    // algebra over the ECDSA equations, so a random r (not a real point x-coordinate) suffices.
    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    ECParameters keyParams = ecdsa.ExportParameters(includePrivateParameters: true);
    BigInteger d = new BigInteger(keyParams.D!, isUnsigned: true, isBigEndian: true);
    BigInteger n = EcdsaSignatureParser.GetCurveOrder(0x0403);

    byte[] random = new byte[32];
    RandomNumberGenerator.Fill(random);
    BigInteger k = (new BigInteger(random, isUnsigned: true, isBigEndian: true) % (n - 1)) + 1;

    // Random r and two distinct message hashes.
    RandomNumberGenerator.Fill(random);
    BigInteger r = (new BigInteger(random, isUnsigned: true, isBigEndian: true) % (n - 1)) + 1;
    byte[] z1Bytes = new byte[32];
    byte[] z2Bytes = new byte[32];
    RandomNumberGenerator.Fill(z1Bytes);
    RandomNumberGenerator.Fill(z2Bytes);
    BigInteger z1 = new BigInteger(z1Bytes, isUnsigned: true, isBigEndian: true);
    BigInteger z2 = new BigInteger(z2Bytes, isUnsigned: true, isBigEndian: true);

    // s = k^-1 (z + r*d) mod n
    BigInteger kInv = BigInteger.ModPow(k, n - 2, n);
    BigInteger s1 = Mod((z1 + r * d) * kInv, n);
    BigInteger s2 = Mod((z2 + r * d) * kInv, n);

    var sig1 = new EcdsaSignature { Algorithm = 0x0403, R = Pad(r, 32), S = Pad(s1, 32), MessageHash = Pad(z1, 32) };
    var sig2 = new EcdsaSignature { Algorithm = 0x0403, R = Pad(r, 32), S = Pad(s2, 32), MessageHash = Pad(z2, 32) };

    // An unrelated third signature with a different r (different nonce) — must not be a false positive.
    RandomNumberGenerator.Fill(random);
    BigInteger r3 = (new BigInteger(random, isUnsigned: true, isBigEndian: true) % (n - 1)) + 1;
    BigInteger s3 = Mod((z1 + r3 * d) * kInv, n);
    var unrelated = new EcdsaSignature { Algorithm = 0x0403, R = Pad(r3, 32), S = Pad(s3, 32), MessageHash = Pad(z1, 32) };

    byte[]? recovered = EcdsaNonceReuse.RecoverPrivateKey(sig1, sig2);
    Check(recovered is not null, "Nonce-reuse recovery returned null.");
    BigInteger recoveredD = new BigInteger(recovered!, isUnsigned: true, isBigEndian: true);
    Check(recoveredD == d, "Recovered private key does not match the actual key.");

    // DetectNonceReuse should find the reused pair among an unrelated third signature.
    byte[]? detected = EcdsaNonceReuse.DetectNonceReuse(new[] { sig2, unrelated, sig1 });
    Check(detected is not null, "DetectNonceReuse did not find the reused nonce.");
    Check(new BigInteger(detected!, isUnsigned: true, isBigEndian: true) == d, "DetectNonceReuse recovered the wrong key.");
}

static void CheckEcdsaLatticeRecovery()
{
    // Generate P-256 signatures whose nonces are small (< 2^nonceBits) and recover the key via
    // the Hidden Number Problem lattice (LLL). A random r is used because the attack is pure
    // algebra over k_i = (h_i + r_i * d) * s_i^-1 mod n.
    const int nonceBits = 64;
    const int signatureCount = 6;

    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    ECParameters keyParams = ecdsa.ExportParameters(includePrivateParameters: true);
    BigInteger d = new BigInteger(keyParams.D!, isUnsigned: true, isBigEndian: true);
    BigInteger n = EcdsaSignatureParser.GetCurveOrder(0x0403);
    BigInteger bound = BigInteger.One << nonceBits;

    var signatures = new List<EcdsaSignature>();
    byte[] random = new byte[32];
    for (int i = 0; i < signatureCount; i++)
    {
        RandomNumberGenerator.Fill(random);
        BigInteger k = (new BigInteger(random, isUnsigned: true, isBigEndian: true) % (bound - 1)) + 1;

        RandomNumberGenerator.Fill(random);
        BigInteger r = (new BigInteger(random, isUnsigned: true, isBigEndian: true) % (n - 1)) + 1;
        RandomNumberGenerator.Fill(random);
        BigInteger h = new BigInteger(random, isUnsigned: true, isBigEndian: true) % n;

        BigInteger s = Mod((h + r * d) * BigInteger.ModPow(k, n - 2, n), n);

        signatures.Add(new EcdsaSignature { Algorithm = 0x0403, R = Pad(r, 32), S = Pad(s, 32), MessageHash = Pad(h, 32) });
    }

    byte[]? recovered = EcdsaLatticeAttack.RecoverKeyFromSmallNonces(signatures, nonceBits);
    Check(recovered is not null, "Lattice attack did not recover the private key.");
    BigInteger recoveredD = new BigInteger(recovered!, isUnsigned: true, isBigEndian: true);
    Check(recoveredD == d, $"Lattice attack recovered the wrong key (got {recoveredD}, expected {d}).");
}

static BigInteger Mod(BigInteger value, BigInteger n)
{
    value %= n;
    return value.Sign < 0 ? value + n : value;
}

static byte[] Pad(BigInteger value, int length)
{
    byte[] be = value.ToByteArray(isUnsigned: true, isBigEndian: true);
    byte[] result = new byte[length];
    int offset = length - be.Length;
    if (offset < 0)
    {
        Array.Copy(be, be.Length - length, result, 0, length);
    }
    else
    {
        Array.Copy(be, 0, result, offset, be.Length);
    }

    return result;
}

static void CheckCertificateFuzzing()
{
    // A valid self-signed certificate parses cleanly.
    byte[] baseCert = TlsClientCertificateGenerator.Generate("fuzz-target").Der;
    TlsCertificateInfo valid = CertificateParser.Parse(baseCert);
    Check(valid.Subject.Length > 0, "Valid certificate did not parse a subject.");
    Check(!valid.Weaknesses.Any(w => w.StartsWith("parse error", StringComparison.Ordinal)),
        "Valid certificate reported a parse error.");

    // Truncation at every length must always be rejected (structural break).
    int truncationRejected = 0;
    for (int len = 0; len < baseCert.Length; len++)
    {
        TlsCertificateInfo info = CertificateParser.Parse(baseCert.AsSpan(0, len).ToArray());
        if (info.Weaknesses.Any(w => w.StartsWith("parse error", StringComparison.Ordinal)))
        {
            truncationRejected++;
        }
    }

    Check(truncationRejected == baseCert.Length,
        $"Only {truncationRejected}/{baseCert.Length} truncations were rejected.");

    // Deterministic bit flips must never throw. Flips in the unparsed signature tail or in
    // string values may legitimately still parse, so we only assert graceful handling here.
    int flipTotal = 0;
    for (int i = 0; i < baseCert.Length; i += 3)
    {
        byte[] mutated = baseCert.ToArray();
        mutated[i] ^= 0x01;
        CertificateParser.Parse(mutated);
        flipTotal++;
    }

    Check(flipTotal > 100, $"Fuzzer produced too few bit-flip cases ({flipTotal}).");

    // Bare garbage must be rejected without throwing.
    foreach (byte[] garbage in new[]
    {
        Array.Empty<byte>(),
        new byte[] { 0x30 },
        new byte[] { 0xFF, 0xFF, 0xFF },
        new byte[] { 0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00 }, // BER indefinite length (non-DER)
        new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01, 0x05, 0x00 }, // trailing data after the sequence
    })
    {
        TlsCertificateInfo info = CertificateParser.Parse(garbage);
        Check(info.Weaknesses.Any(w => w.StartsWith("parse error", StringComparison.Ordinal)),
            "Garbage DER was not rejected.");
    }
}

static void CheckJa3Fingerprinting()
{
    (string Name, TlsProfile Profile)[] nonBrowser =
    {
        ("curl", TlsProfilePresets.CreateCommandLineClientProfile("example.com")),
        ("go", TlsProfilePresets.CreateCompiledRuntimeClientProfile("example.com")),
        ("python", TlsProfilePresets.CreateScriptingRuntimeClientProfile("example.com")),
        ("java", TlsProfilePresets.CreateManagedRuntimeClientProfile("example.com")),
    };

    var hashes = new HashSet<string>();
    foreach ((string name, TlsProfile profile) in nonBrowser)
    {
        Ja3Fingerprint first = Ja3Fingerprinter.Compute(profile);
        Ja3Fingerprint second = Ja3Fingerprinter.Compute(profile);
        Check(first.Hash.Length == 32, $"{name} JA3 hash is missing.");
        Check(first.Hash == second.Hash, $"{name} JA3 hash is not deterministic.");
        Check(!string.IsNullOrEmpty(first.FullString), $"{name} JA3 string is empty.");
        hashes.Add(first.Hash);
    }

    // curl and Python both use OpenSSL's default cipher/curve set, so they legitimately share a
    // fingerprint; Go and Java differ. Requiring at least three distinct hashes is sufficient.
    Check(hashes.Count >= 3, "Non-browser presets did not produce distinct JA3 hashes.");
}

static void CheckJa4Fingerprint()
{
    // The Rust ja4 crate example: a single-cipher ClientHello with ALPN "h2", sig_algs [0x0403],
    // supported_versions [0x0304], no SNI, legacy_version 0x0303.
    var record = new List<byte> { 0x16, 0x03, 0x01, 0x00, 0x47 };
    record.AddRange(new byte[] { 0x01, 0x00, 0x00, 0x43 });          // ClientHello, 67-byte body
    record.AddRange(new byte[] { 0x03, 0x03 });                      // legacy_version
    record.AddRange(new byte[32]);                                   // random
    record.Add(0x00);                                                // empty session id
    record.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 });          // one cipher suite
    record.AddRange(new byte[] { 0x01, 0x00 });                      // null compression
    record.AddRange(new byte[] { 0x00, 0x18 });                      // extensions length 24
    record.AddRange(new byte[] { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, (byte)'h', (byte)'2' }); // ALPN "h2"
    record.AddRange(new byte[] { 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 });                // signature_algorithms
    record.AddRange(new byte[] { 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });                      // supported_versions

    Ja4Fingerprint fp = Ja4Fingerprinter.Compute(record.ToArray());
    Check(fp.Hash == "t13i0103h2_0f2cb44170f4_3953dc75acc4", $"JA4 fingerprint mismatch: got {fp.Hash}");

    // A non-browser preset must produce a deterministic JA4 (GREASE disabled).
    Ja4Fingerprint go1 = Ja4Fingerprinter.Compute(TlsProfilePresets.CreateCompiledRuntimeClientProfile("example.com"));
    Ja4Fingerprint go2 = Ja4Fingerprinter.Compute(TlsProfilePresets.CreateCompiledRuntimeClientProfile("example.com"));
    Check(go1.Hash == go2.Hash, "Go JA4 fingerprint is not deterministic.");
}

static void CheckPolicyRuleEngine()
{
    List<PolicyRule> rules = PolicyRuleEngine.LoadRules(TlsPolicyEngine.DefaultRulesJson);
    Check(rules.Count >= 8, "Default policy rules did not load.");

    var facts = new Dictionary<string, object>
    {
        ["chrome.success"] = false,
        ["chrome.alert"] = 40,
        ["firefox.success"] = true,
    };
    List<PolicyInference> inferences = PolicyRuleEngine.Evaluate(facts, rules);
    Check(inferences.Any(i => i.Name == "grease-padding-intolerant"), "GREASE/padding rule did not match.");

    var facts2 = new Dictionary<string, object>
    {
        ["chrome.success"] = false,
        ["chrome.alert"] = 70,
        ["legacy.success"] = true,
    };
    Check(PolicyRuleEngine.Evaluate(facts2, rules).Any(i => i.Name == "tls12-only"), "TLS 1.2-only rule did not match.");

    // The ALPN-conflict (Alert 120) rule is new — the old hardcoded engine did not cover it.
    var facts3 = new Dictionary<string, object> { ["chrome.alert"] = 120 };
    Check(PolicyRuleEngine.Evaluate(facts3, rules).Any(i => i.Name == "alpn-conflict"), "ALPN-conflict rule did not match.");

    // The fallback-protection (Alert 86) rule.
    var facts4 = new Dictionary<string, object> { ["chrome.alert"] = 86 };
    Check(PolicyRuleEngine.Evaluate(facts4, rules).Any(i => i.Name == "downgrade-protection"), "Downgrade-protection rule did not match.");

    // The "in" operator against an array of values.
    var inRules = PolicyRuleEngine.LoadRules("""[ { "name": "x", "conditions": [ { "fact": "chrome.alert", "op": "in", "value": [112, 113] } ] } ]""");
    var facts5 = new Dictionary<string, object> { ["chrome.alert"] = 112 };
    Check(PolicyRuleEngine.Evaluate(facts5, inRules).Any(i => i.Name == "x"), "The in operator did not match.");
}

static void CheckNistInvalidCurvePoint()
{
    // The P-256 point (1, 1) is not on the curve; ECDH derivation must reject it.
    TlsKeyShareEntry entry = TlsKeyShareGenerator.Generate(new ushort[] { 0x0017 }).Entries[0];
    byte[] offCurve = new byte[65];
    offCurve[0] = 0x04;
    offCurve[32] = 1; // X = 1
    offCurve[64] = 1; // Y = 1

    byte[]? secret = entry.DeriveSharedSecret(offCurve);
    Check(secret is null, "Off-curve point was not rejected by ECDH derivation.");
}

static void CheckEcdsaZeroSignatureRejection()
{
    // CVE-2022-21449: r = 0, s = 0 must be rejected (trivially forgeable).
    // CertificateVerify: 0x0F || length(3) || 0x0403 || sig_len(2) || DER(SEQUENCE{INTEGER 0, INTEGER 0}).
    byte[] derZero = { 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 };
    byte[] certificateVerify = new byte[8 + derZero.Length];
    certificateVerify[0] = 0x0f;
    certificateVerify[1] = 0x00;
    certificateVerify[2] = 0x00;
    certificateVerify[3] = 0x0c; // body length = 2 + 2 + 8
    certificateVerify[4] = 0x04;
    certificateVerify[5] = 0x03; // ecdsa_secp256r1_sha256
    certificateVerify[6] = 0x00;
    certificateVerify[7] = (byte)derZero.Length;
    derZero.CopyTo(certificateVerify, 8);

    EcdsaSignature? signature = EcdsaSignatureParser.ParseServerCertificateVerify(certificateVerify, new byte[32]);
    Check(signature is null, "r=0/s=0 signature was not rejected.");
}

static void CheckScanGuardrails()
{
    // Test selection expansion.
    IReadOnlyList<TlsTestKind> tests = TlsScanController.ExpandTests(TlsTestKind.HeartbeatBounds | TlsTestKind.DowngradeCheck);
    Check(tests.Count == 2 && tests.Contains(TlsTestKind.HeartbeatBounds) && tests.Contains(TlsTestKind.DowngradeCheck),
        "ExpandTests did not return exactly the selected tests.");

    // Audit log recording + snapshot.
    var audit = new TlsAuditLog();
    var finding = new VulnerabilityFinding { Name = "Test", Severity = "Low", Description = "d", Evidence = "e" };
    audit.Record("example.com:443", "heartbleed", "completed", "no over-read", new[] { finding });
    audit.Record("example.com:443", "allowlist", "blocked", "not in allowlist");
    Check(audit.Count == 2, "Audit log did not record both entries.");
    Check(audit.Entries[0].Action == "heartbleed" && audit.Entries[0].Findings.Count == 1, "Audit entry did not capture findings.");

    // JSON save.
    string path = Path.Combine(Path.GetTempPath(), "tls-audit-test.json");
    audit.SaveJson(path);
    Check(File.Exists(path), "Audit log JSON was not written.");
    File.Delete(path);

    // Allowlist blocking (no network I/O: the target is rejected before any probe runs).
    var controller = new TlsScanController(new TlsScanOptions
    {
        Tests = TlsTestKind.HeartbeatBounds,
        TargetAllowlist = new HashSet<string> { "allowed.example.com" },
    });
    IReadOnlyList<TlsScanTargetResult> results = controller
        .ScanAsync(new[] { new TlsScanTarget { Host = "blocked.example.com", Port = 443 } })
        .GetAwaiter().GetResult();
    Check(results.Count == 1 && results[0].Blocked, "Allowlisted scan did not block the unlisted target.");
    Check(controller.Audit.Entries.Any(e => e.Outcome == "blocked"), "Blocked target was not audited.");
}

static void CheckTls12Prf()
{
    // TLS 1.2 master secret for premaster=0xAB*32, client_random=0x01*32, server_random=0x02*32.
    // Verified independently against Python's hmac/hashlib P_hash implementation.
    byte[] premaster = new byte[32];
    Array.Fill(premaster, (byte)0xAB);
    byte[] clientRandom = new byte[32];
    Array.Fill(clientRandom, (byte)0x01);
    byte[] serverRandom = new byte[32];
    Array.Fill(serverRandom, (byte)0x02);

    byte[] masterSecret = Tls12Crypto.DeriveMasterSecret(HashAlgorithmName.SHA256, premaster, clientRandom, serverRandom);
    Check(Convert.ToHexString(masterSecret).Equals(
            "31BD613CD6EDCC2A459458C0EC52B9BE4330576500F52AE5BFAE9A946B774887273E429EBA88F9B530686479E475A55F",
            StringComparison.OrdinalIgnoreCase),
        "TLS 1.2 master secret differs from the reference P_hash computation.");
}

static byte[] ReadTlsRecord(NetworkStream stream)
{
    byte[] header = new byte[5];
    ReadExact(stream, header);
    int length = (header[3] << 8) | header[4];
    byte[] payload = new byte[length];
    ReadExact(stream, payload);

    var record = new byte[5 + length];
    header.CopyTo(record, 0);
    payload.CopyTo(record, 5);
    return record;
}

static void CheckLiveMtls()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;

    Exception? serverError = null;
    bool serverVerifiedClientFinished = false;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            const ushort cipher = 0x1301;
            HashAlgorithmName hash = HashAlgorithmName.SHA256;

            byte[] serverPrivate = X25519.GeneratePrivateKey();
            byte[] serverPublic = X25519.GetPublicKey(serverPrivate);

            byte[] clientHelloRecord = ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            byte[] clientHello = StripRecordHeader(clientHelloRecord);
            byte[] clientPublic = ExtractClientKeyShare(clientHello);

            byte[] serverHelloRecord = BuildServerHelloWithRealKeyShare(serverPublic);
            byte[] serverHello = StripRecordHeader(serverHelloRecord);

            byte[] ecdh = X25519.ScalarMult(serverPrivate, clientPublic);
            byte[] shTranscript = Hkdf.TranscriptHash(hash, clientHello, serverHello);
            Tls13HandshakeKeys keys = Tls13KeySchedule.DeriveHandshakeKeys(cipher, ecdh, shTranscript);

            byte[] ee = WrapHandshakeMessage(0x08, new List<byte> { 0x00, 0x00 });
            byte[] certDer = TlsClientCertificateGenerator.Generate("test-server").Der;
            byte[] serverCert = TlsClientCertificateGenerator.BuildCertificateMessage(certDer);
            byte[] certRequest = BuildCertificateRequest();
            byte[] certVerify = BuildDummyCertificateVerify();
            byte[] serverFinished = BuildServerFinished(cipher, keys.ServerTrafficSecret,
                clientHello, serverHello, ee, certRequest, serverCert, certVerify);

            var flight = new List<byte>();
            flight.AddRange(ee);
            flight.AddRange(serverCert);
            flight.AddRange(certRequest);
            flight.AddRange(certVerify);
            flight.AddRange(serverFinished);
            byte[] inner = Tls13RecordProtection.BuildInnerPlaintext(flight.ToArray(), 0x16);
            byte[] encryptedFlight = Tls13RecordProtection.EncryptAesGcm(keys.ServerKey, keys.ServerIv, 0, inner);

            stream.Write(serverHelloRecord);
            stream.Write(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }); // ChangeCipherSpec
            stream.Write(encryptedFlight);

            // Read the client's flight (CCS + Certificate + CertificateVerify + Finished).
            SkipChangeCipherSpec(stream);
            var clientFragments = new List<byte[]>();
            ulong clientSequence = 0;
            for (int i = 0; i < 4; i++)
            {
                byte[] header = new byte[5];
                int read = 0;
                while (read < 5)
                {
                    int n = stream.Read(header, read, 5 - read);
                    if (n <= 0) break;
                    read += n;
                }

                if (read < 5) break;

                int length = (header[3] << 8) | header[4];
                byte[] payload = new byte[length];
                read = 0;
                while (read < length)
                {
                    int n = stream.Read(payload, read, length - read);
                    if (n <= 0) break;
                    read += n;
                }

                if (header[0] == 0x14) continue;
                if (header[0] == 0x17)
                {
                    byte[] plaintext = Tls13RecordProtection.DecryptAesGcm(
                        keys.ClientKey, keys.ClientIv, clientSequence++, header, payload);
                    (byte innerType, byte[] content) = Tls13RecordProtection.SplitInnerPlaintext(plaintext);
                    if (innerType == 0x16) clientFragments.Add(content);
                }
            }

            Tls13DecryptedHandshake clientDh = Tls13HandshakeParser.Parse(clientFragments);
            if (clientDh.Finished is not { Length: > 4 } clientFinished) return;
            byte[] clientCert = clientDh.CertificateMessage ?? throw new InvalidOperationException("Client Certificate message missing.");
            byte[] clientCertVerify = clientDh.CertificateVerify ?? throw new InvalidOperationException("Client CertificateVerify message missing.");

            var clientMessages = new List<byte[]>
            {
                clientHello, serverHello, ee, certRequest, serverCert, certVerify, serverFinished,
                clientCert, clientCertVerify
            };
            byte[] clientTranscript = Hkdf.TranscriptHash(hash, clientMessages.ToArray());
            byte[] clientFinishedKey = Tls13KeySchedule.DeriveFinishedKey(cipher, keys.ClientTrafficSecret);
            byte[] expected = Hkdf.Hmac(hash, clientFinishedKey, clientTranscript);
            serverVerifiedClientFinished = expected.AsSpan().SequenceEqual(clientFinished.AsSpan(4));
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    TlsHandshakeResult result = TlsEngine.PerformHandshake(
        "127.0.0.1", port, TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"), 5000);

    bool serverDone = serverTask.Wait(5000);
    listener.Stop();

    Check(serverDone, "mTLS test server did not finish.");
    Check(serverError is null, $"mTLS test server failed: {serverError}");
    Check(result.CertificateRequested, "CertificateRequest was not detected by the client.");
    Check(result.ClientCertificateSent, "Client certificate flight was not sent.");
    Check(result.FinishedVerified, $"Server Finished was not verified by the client: {result.ErrorMessage}");
    Check(serverVerifiedClientFinished, "Server did not verify the client Finished (mTLS transcript mismatch).");
}

static byte[] StripRecordHeader(byte[] record) => record.Length > 5 ? record.AsSpan(5).ToArray() : Array.Empty<byte>();

static byte[] WrapHandshakeMessage(byte handshakeType, List<byte> body)
{
    var message = new List<byte>
    {
        handshakeType, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count
    };
    message.AddRange(body);
    return message.ToArray();
}

static byte[] BuildServerHelloWithRealKeyShare(byte[] serverPublic)
{
    var extensions = new List<byte>
    {
        0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20
    };
    extensions.AddRange(serverPublic);
    extensions.AddRange(new byte[] { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 });

    var body = new List<byte> { 0x03, 0x03 };
    byte[] random = new byte[32];
    RandomNumberGenerator.Fill(random);
    body.AddRange(random);
    body.Add(0);
    body.AddRange(new byte[] { 0x13, 0x01, 0x00 });
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);

    return WrapHandshakeRecord(0x02, body);
}

static byte[] BuildCertificateRequest()
{
    var extensions = new List<byte>
    {
        0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04 // signature_algorithms: ecdsa_secp256r1_sha256 + rsa_pss_rsae_sha256
    };
    var body = new List<byte> { 0x00 }; // certificate_request_context length 0
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);
    return WrapHandshakeMessage(0x0d, body);
}

static byte[] BuildDummyCertificateVerify()
{
    var body = new List<byte> { 0x04, 0x03 }; // ecdsa_secp256r1_sha256
    body.AddRange(new byte[] { 0x00, 0x40 }); // signature length 64
    body.AddRange(new byte[64]); // dummy signature
    return WrapHandshakeMessage(0x0f, body);
}

static byte[] BuildServerFinished(ushort cipher, byte[] serverTrafficSecret, params byte[][] messages)
{
    HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
    byte[] transcript = Hkdf.TranscriptHash(hash, messages);
    byte[] finishedKey = Tls13KeySchedule.DeriveFinishedKey(cipher, serverTrafficSecret);
    byte[] verifyData = Hkdf.Hmac(hash, finishedKey, transcript);
    return WrapHandshakeMessage(0x14, new List<byte>(verifyData));
}

static byte[] ExtractClientKeyShare(byte[] clientHello)
{
    int offset = 4 + 2 + 32;
    int sessionIdLength = clientHello[offset];
    offset += 1 + sessionIdLength;
    int cipherLength = (clientHello[offset] << 8) | clientHello[offset + 1];
    offset += 2 + cipherLength;
    int compressionLength = clientHello[offset];
    offset += 1 + compressionLength;
    int extensionsLength = (clientHello[offset] << 8) | clientHello[offset + 1];
    offset += 2;
    int end = offset + extensionsLength;

    while (offset + 4 <= end)
    {
        ushort type = (ushort)((clientHello[offset] << 8) | clientHello[offset + 1]);
        ushort length = (ushort)((clientHello[offset + 2] << 8) | clientHello[offset + 3]);
        int dataStart = offset + 4;
        if (type == 0x0033) // key_share
        {
            int listLength = (clientHello[dataStart] << 8) | clientHello[dataStart + 1];
            int k = dataStart + 2;
            int kEnd = k + listLength;
            while (k + 4 <= kEnd)
            {
                ushort group = (ushort)((clientHello[k] << 8) | clientHello[k + 1]);
                ushort keyLength = (ushort)((clientHello[k + 2] << 8) | clientHello[k + 3]);
                if (group == 0x001d)
                {
                    return clientHello.AsSpan(k + 4, keyLength).ToArray();
                }

                k += 4 + keyLength;
            }
        }

        offset = dataStart + length;
    }

    throw new InvalidOperationException("x25519 key_share not found.");
}

static void ReadExact(NetworkStream stream, byte[] buffer)
{
    int read = 0;
    while (read < buffer.Length)
    {
        int n = stream.Read(buffer, read, buffer.Length - read);
        if (n <= 0)
        {
            throw new IOException("Connection closed during test read.");
        }

        read += n;
    }
}

static void SkipChangeCipherSpec(NetworkStream stream)
{
    byte[] header = new byte[5];
    ReadExact(stream, header);
    if (header[0] != 0x14)
    {
        throw new InvalidOperationException($"Expected ChangeCipherSpec, got record type 0x{header[0]:X2}.");
    }

    int length = (header[3] << 8) | header[4];
    ReadExact(stream, new byte[length]);
}

static byte[] ExtractClientHelloSessionId(byte[] clientHello)
{
    // record header (5) + handshake header (4) + client_version (2) + random (32) + session_id_len (1)
    int sessionIdLengthOffset = 5 + 4 + 2 + 32;
    byte sessionIdLength = clientHello[sessionIdLengthOffset];
    return clientHello.AsSpan(sessionIdLengthOffset + 1, sessionIdLength).ToArray();
}

static byte[] BuildHrr(ushort requestedGroup, byte[] sessionIdEcho, byte[]? cookie = null)
{
    var extensions = new List<byte>
    {
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
        0x00, 0x33, 0x00, 0x02, (byte)(requestedGroup >> 8), (byte)requestedGroup // key_share = requested group only
    };
    if (cookie is { Length: > 0 })
    {
        extensions.AddRange(new byte[] { 0x00, 0x2c, (byte)(cookie.Length >> 8), (byte)cookie.Length }); // cookie
        extensions.AddRange(cookie);
    }
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(TlsEngine.HelloRetryRequestRandom);
    body.Add((byte)sessionIdEcho.Length);
    body.AddRange(sessionIdEcho);
    body.AddRange(new byte[] { 0x13, 0x01, 0x00 }); // cipher suite + compression method
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);

    return WrapHandshakeRecord(0x02, body);
}

static byte[] BuildServerHelloWithKeyShare(ushort group)
{
    byte[] keyShare = new byte[32];
    RandomNumberGenerator.Fill(keyShare);

    var extensions = new List<byte>
    {
        0x00, 0x33, 0x00, 0x24, (byte)(group >> 8), (byte)group, 0x00, 0x20
    };
    extensions.AddRange(keyShare);
    extensions.AddRange(new byte[] { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 }); // supported_versions = TLS 1.3

    var body = new List<byte> { 0x03, 0x03 };
    byte[] random = new byte[32];
    RandomNumberGenerator.Fill(random);
    body.AddRange(random);
    body.Add(0); // session id length 0
    body.AddRange(new byte[] { 0x13, 0x01, 0x00 }); // cipher suite + compression method
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);

    return WrapHandshakeRecord(0x02, body);
}

static void CheckServerEntropyAnalyzer()
{
    // Distinct randoms -> no weakness flagged.
    byte[][] distinct = Enumerable.Range(0, 8).Select(i =>
    {
        var r = new byte[32];
        for (int j = 0; j < 32; j++)
        {
            r[j] = (byte)(i * 37 + j * 13);
        }

        return r;
    }).ToArray();

    ServerEntropyResult clean = ServerEntropyAnalyzer.Analyze(distinct);
    Check(clean.DuplicateCount == 0, "Distinct randoms reported duplicates.");
    Check(!clean.AnyAllZero, "Distinct randoms reported all-zero.");
    Check(clean.UniqueCount == 8, "Distinct randoms reported wrong unique count.");

    // A repeated random -> duplicates detected.
    ServerEntropyResult repeated = ServerEntropyAnalyzer.Analyze(new[] { distinct[0], distinct[0], distinct[1] });
    Check(repeated.DuplicateCount == 1, "Repeated random was not detected.");

    // All-zero randoms -> flagged.
    ServerEntropyResult allZero = ServerEntropyAnalyzer.Analyze(new byte[][] { new byte[32], new byte[32] });
    Check(allZero.AnyAllZero, "All-zero random was not flagged.");
}

static void CheckTimingStatistics()
{
    // [1, 3, 5]: mean 3, Bessel-corrected sample stddev 2 (deviations -2, 0, +2 -> 8 / (3-1) = 4).
    TimingStatistics stats = TimingAnalyzer.Compute(new double[] { 1, 3, 5 });
    Check(stats.Count == 3, "Timing sample count is wrong.");
    Check(Math.Abs(stats.Mean - 3.0) < 1e-9, $"Timing mean is wrong: {stats.Mean}");
    Check(Math.Abs(stats.StdDev - 2.0) < 1e-9, $"Timing stddev is wrong: {stats.StdDev}");
    Check(Math.Abs(stats.Min - 1.0) < 1e-9 && Math.Abs(stats.Max - 5.0) < 1e-9, "Timing min/max are wrong.");

    // Empty and single-sample inputs must not throw and must return sensible all-zero / stddev-0 stats.
    TimingStatistics empty = TimingAnalyzer.Compute(Array.Empty<double>());
    Check(empty.Count == 0 && empty.Mean == 0 && empty.StdDev == 0 && empty.Min == 0 && empty.Max == 0,
        "Empty timing input should be all zero.");

    TimingStatistics single = TimingAnalyzer.Compute(new double[] { 7 });
    Check(single.Count == 1 && single.Mean == 7 && single.StdDev == 0 && single.Min == 7 && single.Max == 7,
        "Single-sample timing stats are wrong.");

    // Analyze maps the three metrics to their own statistics.
    var samples = new[]
    {
        new TlsProbeTimingSample { TcpConnectMilliseconds = 1, FirstResponseByteMilliseconds = 2, TotalProbeMilliseconds = 3 },
        new TlsProbeTimingSample { TcpConnectMilliseconds = 3, FirstResponseByteMilliseconds = 4, TotalProbeMilliseconds = 5 },
        new TlsProbeTimingSample { TcpConnectMilliseconds = 5, FirstResponseByteMilliseconds = 6, TotalProbeMilliseconds = 7 },
    };
    TimingAnalysisResult analysis = TimingAnalyzer.Analyze(samples);
    Check(analysis.SampleCount == 3, "Analyze sample count is wrong.");
    Check(Math.Abs(analysis.TcpConnect.Mean - 3.0) < 1e-9, "TcpConnect mean is wrong.");
    Check(Math.Abs(analysis.FirstResponseByte.Mean - 4.0) < 1e-9, "FirstResponseByte mean is wrong.");
    Check(Math.Abs(analysis.Total.Mean - 5.0) < 1e-9, "Total mean is wrong.");
}

static void CheckLiveTimingSideChannel()
{
    const ushort FastCipher = 0x1301;
    const ushort SlowCipher = 0x1302;
    const int SlowDelayMs = 200;
    const int ProbesPerCipher = 6;

    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;

    Exception? serverError = null;
    int expectedConnections = ProbesPerCipher * 3; // baseline + 2 ciphers

    var serverTask = Task.Run(() =>
    {
        try
        {
            for (int n = 0; n < expectedConnections; n++)
            {
                using TcpClient client = listener.AcceptTcpClient();
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;

                byte[] clientHello = StripRecordHeader(ReadTlsRecord(stream));
                SkipChangeCipherSpec(stream);

                ushort chosen = ExtractCipherSuites(clientHello)
                    .FirstOrDefault(c => (c & 0x0F0F) != 0x0A0A);
                if (chosen == 0)
                {
                    chosen = FastCipher;
                }

                if (chosen == SlowCipher)
                {
                    Thread.Sleep(SlowDelayMs);
                }

                stream.Write(BuildServerHelloForCipher(chosen));
            }
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    TimingSideChannelResult result = TimingSideChannelChecker.Check(
        "127.0.0.1", port,
        probesPerCipher: ProbesPerCipher,
        timeoutMs: 5000,
        ciphers: new ushort[] { FastCipher, SlowCipher });

    bool serverDone = serverTask.Wait(5000);
    listener.Stop();

    Check(serverDone, "Timing test server did not finish.");
    Check(serverError is null, $"Timing test server failed: {serverError}");
    Check(string.IsNullOrEmpty(result.ErrorMessage), $"Timing checker failed: {result.ErrorMessage}");

    CipherTimingComparison? comparison = result.CipherComparisons.FirstOrDefault(c =>
        (c.CipherA == FastCipher && c.CipherB == SlowCipher) ||
        (c.CipherA == SlowCipher && c.CipherB == FastCipher));
    Check(comparison is not null, "Fast/slow cipher comparison is missing.");
    Check(comparison!.ExceedsSigmaThreshold, "Fast/slow cipher timing difference was not flagged.");
    Check(result.Findings.Any(f => f.Name.Contains("timing", StringComparison.OrdinalIgnoreCase)),
        "No cross-cipher timing finding was produced.");
}

static ushort[] ExtractCipherSuites(byte[] clientHello)
{
    int offset = 4 + 2 + 32; // handshake header + legacy_version + random
    int sessionIdLength = clientHello[offset];
    offset += 1 + sessionIdLength;
    int cipherLength = (clientHello[offset] << 8) | clientHello[offset + 1];
    offset += 2;

    var ciphers = new List<ushort>();
    for (int i = 0; i + 1 < cipherLength; i += 2)
    {
        ciphers.Add((ushort)((clientHello[offset + i] << 8) | clientHello[offset + i + 1]));
    }

    return ciphers.ToArray();
}

static byte[] BuildServerHelloForCipher(ushort cipher)
{
    byte[] keyShare = new byte[32];
    RandomNumberGenerator.Fill(keyShare);

    var extensions = new List<byte>
    {
        0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20 // key_share: X25519, 32-byte key
    };
    extensions.AddRange(keyShare);
    extensions.AddRange(new byte[] { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 }); // supported_versions = TLS 1.3

    var body = new List<byte> { 0x03, 0x03 };
    byte[] random = new byte[32];
    RandomNumberGenerator.Fill(random);
    body.AddRange(random);
    body.Add(0); // session id length 0
    body.AddRange(new byte[] { (byte)(cipher >> 8), (byte)cipher, 0x00 }); // cipher + null compression
    body.AddRange(new byte[] { 0x00, (byte)extensions.Count });
    body.AddRange(extensions);

    return WrapHandshakeRecord(0x02, body);
}

static void CheckHpkeRfc9180()
{
    // RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode.
    const ushort kem = 0x0020, kdf = 0x0001, aead = 0x0001;
    byte[] info = Encoding.ASCII.GetBytes("Ode on a Grecian Urn");
    byte[] ikmE = Convert.FromHexString("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    byte[] pkRm = Convert.FromHexString("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    byte[] skRm = Convert.FromHexString("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    byte[] expectedPkEm = Convert.FromHexString("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");

    byte[] skE = Hpke.DeriveKeyPairScalar(ikmE);
    Check(X25519.GetPublicKey(skE).AsSpan().SequenceEqual(expectedPkEm), "DeriveKeyPair produced the wrong pkEm.");

    (byte[] enc, byte[] sharedSecret) = Hpke.Encap(kem, pkRm, ikmE);
    Check(enc.AsSpan().SequenceEqual(expectedPkEm), "Encap produced the wrong enc.");
    Check(Convert.ToHexString(sharedSecret).Equals(
            "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc", StringComparison.OrdinalIgnoreCase),
        "shared_secret mismatch.");

    HpkeKeySchedule schedule = Hpke.KeySchedule(kem, kdf, aead, sharedSecret, info);
    Check(Convert.ToHexString(schedule.Key).Equals("4531685d41d65f03dc48f6b8302c05b0", StringComparison.OrdinalIgnoreCase), "key mismatch.");
    Check(Convert.ToHexString(schedule.BaseNonce).Equals("56d890e5accaaf011cff4b7d", StringComparison.OrdinalIgnoreCase), "base_nonce mismatch.");
    Check(Convert.ToHexString(schedule.ExporterSecret).Equals(
            "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8", StringComparison.OrdinalIgnoreCase),
        "exporter_secret mismatch.");
    Check(Convert.ToHexString(schedule.KeyScheduleContext).Equals(
            "00725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d07cb6cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb05449",
            StringComparison.OrdinalIgnoreCase),
        "key_schedule_context mismatch.");

    // seq-0 encryption (pt = "Beauty is truth, truth beauty", aad = "Count-0").
    byte[] pt = Encoding.ASCII.GetBytes("Beauty is truth, truth beauty");
    byte[] aad0 = Encoding.ASCII.GetBytes("Count-0");
    HpkeSetupResult setup = Hpke.SetupBaseS(kem, kdf, aead, pkRm, info, ikmE);
    byte[] ct = setup.Context.Seal(aad0, pt);
    Check(Convert.ToHexString(ct).Equals(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
            StringComparison.OrdinalIgnoreCase),
        "seq-0 ciphertext mismatch.");

    HpkeContext recipient = Hpke.SetupBaseR(kem, kdf, aead, setup.Enc, skRm, info);
    Check(recipient.Open(aad0, ct).AsSpan().SequenceEqual(pt), "Open did not recover the plaintext.");

    Check(Convert.ToHexString(setup.Context.Export(Array.Empty<byte>(), 32)).Equals(
            "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee", StringComparison.OrdinalIgnoreCase),
        "export (empty context) mismatch.");
    Check(Convert.ToHexString(setup.Context.Export(new byte[] { 0x00 }, 32)).Equals(
            "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5", StringComparison.OrdinalIgnoreCase),
        "export (0x00 context) mismatch.");
    Check(Convert.ToHexString(setup.Context.Export(Encoding.ASCII.GetBytes("TestContext"), 32)).Equals(
            "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931", StringComparison.OrdinalIgnoreCase),
        "export (TestContext) mismatch.");
}

static void CheckEchConfigRoundTrip()
{
    var config = new EchConfig
    {
        ConfigId = 0x42,
        KemId = Hpke.KemIdX25519HkdfSha256,
        PublicKey = new byte[32],
        MaximumNameLength = 20,
        PublicName = "public.example.com",
    };
    config.PublicKey[0] = 9;
    config.CipherSuites.Add(new EchCipherSuite { KdfId = Hpke.KdfIdHkdfSha256, AeadId = Hpke.AeadIdAes128Gcm });
    config.CipherSuites.Add(new EchCipherSuite { KdfId = Hpke.KdfIdHkdfSha256, AeadId = Hpke.AeadIdAes256Gcm });
    config.Extensions.Add(new EchConfigExtension { Type = 0x0001, Data = new byte[] { 1, 2, 3 } });

    // A single ECHConfig is version(2) + length(2) + contents.
    byte[] serialized = EchConfigCodec.Serialize(config);
    Check(serialized[0] == 0xfe && serialized[1] == 0x0d, "ECHConfig version bytes are wrong.");
    int contentLength = (serialized[2] << 8) | serialized[3];
    Check(contentLength == serialized.Length - 4, "ECHConfig length field is wrong.");

    // An ECHConfigList is a uint16-length-prefixed vector.
    List<EchConfig> parsed = EchConfigCodec.ParseList(EchConfigCodec.SerializeList(new[] { config }));
    Check(parsed.Count == 1, "ParseList did not return exactly one config.");
    EchConfig c = parsed[0];
    Check(c.ConfigId == 0x42 && c.KemId == Hpke.KemIdX25519HkdfSha256, "config_id/kem_id round-trip failed.");
    Check(c.PublicKey.AsSpan().SequenceEqual(config.PublicKey), "public_key round-trip failed.");
    Check(c.MaximumNameLength == 20, "maximum_name_length round-trip failed.");
    Check(c.PublicName == "public.example.com", "public_name round-trip failed.");
    Check(c.CipherSuites.Count == 2 && c.CipherSuites[1].AeadId == Hpke.AeadIdAes256Gcm, "cipher_suites round-trip failed.");
    Check(c.Extensions.Count == 1 && c.Extensions[0].Data.Length == 3, "extensions round-trip failed.");
    Check(c.IsSupportedByClient, "A supported ECHConfig was reported unsupported.");

    string base64 = EchConfigCodec.ToBase64(new[] { config });
    List<EchConfig> parsed2 = EchConfigCodec.ParseBase64(base64);
    Check(parsed2.Count == 1 && parsed2[0].PublicName == "public.example.com", "base64 round-trip failed.");

    // Real-world validation: a Cloudflare ECHConfigList from the DNS HTTPS record for cloudflare-ech.com.
    const string cloudflareEch = "AEX+DQBBIQAgACBHpevGChthbvSZ9zgDQUw6U7O8EcOTlJFBpK7FxGuCdAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=";
    List<EchConfig> real = EchConfigCodec.ParseBase64(cloudflareEch);
    Check(real.Count == 1, "Cloudflare ECHConfigList did not parse to one config.");
    Check(real[0].ConfigId == 0x21, $"Cloudflare config_id mismatch: 0x{real[0].ConfigId:X2}.");
    Check(real[0].KemId == Hpke.KemIdX25519HkdfSha256, "Cloudflare kem_id mismatch.");
    Check(real[0].PublicName == "cloudflare-ech.com", $"Cloudflare public_name mismatch: '{real[0].PublicName}'.");
    Check(real[0].CipherSuites.Count == 1 &&
          real[0].CipherSuites[0].KdfId == Hpke.KdfIdHkdfSha256 &&
          real[0].CipherSuites[0].AeadId == Hpke.AeadIdAes128Gcm,
        "Cloudflare cipher_suites mismatch.");
    Check(real[0].IsSupportedByClient, "Cloudflare ECH config should be supported by this client.");
}

static void CheckEchClientRoundTrip()
{
    byte[] skR = X25519.GeneratePrivateKey();
    byte[] pkR = X25519.GetPublicKey(skR);

    var config = new EchConfig
    {
        ConfigId = 0x42,
        KemId = Hpke.KemIdX25519HkdfSha256,
        PublicKey = pkR,
        MaximumNameLength = 32,
        PublicName = "public.example.com",
    };
    config.CipherSuites.Add(new EchCipherSuite { KdfId = Hpke.KdfIdHkdfSha256, AeadId = Hpke.AeadIdAes128Gcm });

    EchClientResult result = EchClient.BuildClientHelloOuter("private.example.com", config);
    Check(string.IsNullOrEmpty(result.ErrorMessage), $"ECH client failed: {result.ErrorMessage}");
    Check(result.ClientHelloOuter.Length > 0, "ClientHelloOuter was not produced.");
    Check(!ContainsAscii(result.ClientHelloOuter, "private.example.com"), "The real SNI leaked into the outer ClientHello.");
    Check(ContainsAscii(result.ClientHelloOuter, "public.example.com"), "The outer ClientHello does not carry the public_name.");

    byte[] inner = RecoverEchInner(result.ClientHelloOuter, config, skR);
    Check(ContainsAscii(inner, "private.example.com"), "The decrypted ClientHelloInner does not contain the real SNI.");

    bool innerEch = false;
    foreach ((ushort type, byte[] data) in ExtractExtensions(inner))
    {
        if (type == 0xfe0d)
        {
            innerEch = data.Length == 1 && data[0] == 0x01;
        }
    }

    Check(innerEch, "The decrypted ClientHelloInner does not carry the inner ECH extension.");
}

static void CheckEchAcceptConfirmation()
{
    // Cross-checked against an independent Python (hashlib/hmac) implementation of
    // RFC 9849 section 7.2: accept_confirmation = HKDF-Expand-Label(HKDF-Extract(0, inner.random),
    // "ech accept confirmation", Transcript-Hash(ClientHelloInner, ServerHello with last 8 random bytes zeroed), 8).
    byte[] innerRandom = Enumerable.Repeat((byte)0x01, 32).ToArray();
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(innerRandom);
    body.Add(0x00);                          // session id length 0
    body.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // one cipher
    body.AddRange(new byte[] { 0x01, 0x00 }); // null compression
    body.AddRange(new byte[] { 0x00, 0x00 }); // no extensions
    byte[] innerMessage = WrapHandshakeMessage(0x01, body);

    var shBody = new List<byte> { 0x03, 0x03 };
    shBody.AddRange(Enumerable.Repeat((byte)0x02, 32));
    shBody.Add(0x00);
    shBody.AddRange(new byte[] { 0x13, 0x01, 0x00 });
    shBody.AddRange(new byte[] { 0x00, 0x00 });
    byte[] serverHello = WrapHandshakeMessage(0x02, shBody);

    byte[] confirmation = EchClient.ComputeAcceptConfirmation(0x1301, innerRandom, innerMessage, serverHello);
    Check(confirmation.Length == 8, "accept_confirmation must be 8 bytes.");
    Check(Convert.ToHexString(confirmation).Equals("13b50567fb78e114", StringComparison.OrdinalIgnoreCase),
        $"accept_confirmation mismatch (Python reference): {Convert.ToHexString(confirmation)}");
}

static void CheckLiveEchProbe()
{
    byte[] skR = X25519.GeneratePrivateKey();
    byte[] pkR = X25519.GetPublicKey(skR);
    var config = new EchConfig
    {
        ConfigId = 0x42,
        KemId = Hpke.KemIdX25519HkdfSha256,
        PublicKey = pkR,
        MaximumNameLength = 32,
        PublicName = "public.example.com",
    };
    config.CipherSuites.Add(new EchCipherSuite { KdfId = Hpke.KdfIdHkdfSha256, AeadId = Hpke.AeadIdAes128Gcm });

    // Part 1: an ECH-accepting server that decrypts the inner ClientHello and confirms acceptance.
    var acceptListener = new TcpListener(IPAddress.Loopback, 0);
    acceptListener.Start();
    int acceptPort = ((IPEndPoint)acceptListener.LocalEndpoint).Port;
    Exception? acceptError = null;

    var acceptTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = acceptListener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            byte[] outerRecord = ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            byte[] outerBody = StripRecordHeader(outerRecord).AsSpan(4).ToArray();

            byte[] outerSessionId = ExtractClientHelloSessionId(outerRecord);
            (ushort kdf, ushort aead, byte[] enc, byte[] payload) = ExtractEchOuterExtension(outerBody);

            byte[] info = Concat(Encoding.ASCII.GetBytes("tls ech"), new byte[] { 0x00 }, EchConfigCodec.Serialize(config));
            byte[] aad = outerBody.ToArray();
            Array.Clear(aad, aad.Length - payload.Length, payload.Length);

            HpkeContext context = Hpke.SetupBaseR(config.KemId, kdf, aead, enc, skR, info);
            byte[] encoded = context.Open(aad, payload);

            byte[] clientHelloBody = encoded.AsSpan(0, ClientHelloBodyLength(encoded)).ToArray();
            byte[] innerRandom = clientHelloBody.AsSpan(2, 32).ToArray();
            byte[] clientHelloWithSid = InsertSessionId(clientHelloBody, outerSessionId);
            byte[] innerMessage = WrapHandshakeMessage(0x01, new List<byte>(clientHelloWithSid));

            byte[] serverHelloMessage = StripRecordHeader(BuildServerHelloForCipher(0x1301));
            for (int i = 30; i < 38; i++)
            {
                serverHelloMessage[i] = 0;
            }

            byte[] confirmation = EchClient.ComputeAcceptConfirmation(0x1301, innerRandom, innerMessage, serverHelloMessage);
            for (int i = 0; i < 8; i++)
            {
                serverHelloMessage[30 + i] = confirmation[i];
            }

            stream.Write(WrapRecord(serverHelloMessage));
        }
        catch (Exception ex)
        {
            acceptError = ex;
        }
    });

    EchProbeResult accepted = EchProbe.Probe("127.0.0.1", acceptPort, config, 5000);
    bool acceptDone = acceptTask.Wait(5000);
    acceptListener.Stop();
    Check(acceptDone, "ECH-accepting server did not finish.");
    Check(acceptError is null, $"ECH-accepting server failed: {acceptError}");
    Check(accepted.EchAccepted == true, $"ECH was not detected as accepted: {accepted.ErrorMessage}");

    // Part 2: a plain server that ignores the ECH extension -> the client must report rejection.
    var rejectListener = new TcpListener(IPAddress.Loopback, 0);
    rejectListener.Start();
    int rejectPort = ((IPEndPoint)rejectListener.LocalEndpoint).Port;
    Exception? rejectError = null;

    var rejectTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = rejectListener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            stream.Write(BuildServerHelloForCipher(0x1301));
        }
        catch (Exception ex)
        {
            rejectError = ex;
        }
    });

    EchProbeResult rejected = EchProbe.Probe("127.0.0.1", rejectPort, config, 5000);
    bool rejectDone = rejectTask.Wait(5000);
    rejectListener.Stop();
    Check(rejectDone, "ECH-rejecting server did not finish.");
    Check(rejectError is null, $"ECH-rejecting server failed: {rejectError}");
    Check(rejected.EchAccepted == false, "ECH was not detected as rejected.");
}

static byte[] RecoverEchInner(byte[] outerRecord, EchConfig config, byte[] skR)
{
    byte[] body = outerRecord.AsSpan(9).ToArray();
    (ushort kdf, ushort aead, byte[] enc, byte[] payload) = ExtractEchOuterExtension(body);

    byte[] info = Concat(Encoding.ASCII.GetBytes("tls ech"), new byte[] { 0x00 }, EchConfigCodec.Serialize(config));
    byte[] aad = body.ToArray();
    Array.Clear(aad, aad.Length - payload.Length, payload.Length);

    HpkeContext context = Hpke.SetupBaseR(config.KemId, kdf, aead, enc, skR, info);
    return context.Open(aad, payload);
}

static (ushort Kdf, ushort Aead, byte[] Enc, byte[] Payload) ExtractEchOuterExtension(byte[] body)
{
    foreach ((ushort type, byte[] data) in ExtractExtensions(body))
    {
        if (type != 0xfe0d)
        {
            continue;
        }

        int p = 1; // skip ECHClientHelloType (0x00 = outer)
        ushort kdf = (ushort)((data[p] << 8) | data[p + 1]);
        ushort aead = (ushort)((data[p + 2] << 8) | data[p + 3]);
        p += 5; // kdf(2) + aead(2) + config_id(1)
        int encLen = (data[p] << 8) | data[p + 1];
        p += 2;
        byte[] enc = data.AsSpan(p, encLen).ToArray();
        p += encLen;
        int payloadLen = (data[p] << 8) | data[p + 1];
        p += 2;
        byte[] payload = data.AsSpan(p, payloadLen).ToArray();
        return (kdf, aead, enc, payload);
    }

    throw new InvalidOperationException("encrypted_client_hello extension not found.");
}

static List<(ushort Type, byte[] Data)> ExtractExtensions(byte[] body)
{
    int offset = 34; // legacy_version(2) + random(32)
    int sessionIdLen = body[offset];
    offset += 1 + sessionIdLen;
    int cipherLen = (body[offset] << 8) | body[offset + 1];
    offset += 2 + cipherLen;
    int compressionLen = body[offset];
    offset += 1 + compressionLen;
    int extensionsLen = (body[offset] << 8) | body[offset + 1];
    offset += 2;
    int extEnd = offset + extensionsLen;

    var result = new List<(ushort, byte[])>();
    while (offset + 4 <= extEnd)
    {
        ushort type = (ushort)((body[offset] << 8) | body[offset + 1]);
        int len = (body[offset + 2] << 8) | body[offset + 3];
        result.Add((type, body.AsSpan(offset + 4, len).ToArray()));
        offset += 4 + len;
    }

    return result;
}

static int ClientHelloBodyLength(byte[] body)
{
    int offset = 34; // legacy_version(2) + random(32)
    int sessionIdLen = body[offset];
    offset += 1 + sessionIdLen;
    int cipherLen = (body[offset] << 8) | body[offset + 1];
    offset += 2 + cipherLen;
    int compressionLen = body[offset];
    offset += 1 + compressionLen;
    int extensionsLen = (body[offset] << 8) | body[offset + 1];
    offset += 2 + extensionsLen;
    return offset;
}

static byte[] InsertSessionId(byte[] body, byte[] sessionId)
{
    var result = new byte[body.Length + sessionId.Length];
    Array.Copy(body, 0, result, 0, 35); // legacy_version(2) + random(32) + session_id_len(1)
    result[34] = (byte)sessionId.Length;
    sessionId.CopyTo(result, 35);
    Array.Copy(body, 35, result, 35 + sessionId.Length, body.Length - 35);
    return result;
}

static bool ContainsAscii(byte[] haystack, string ascii) => ContainsBytes(haystack, Encoding.ASCII.GetBytes(ascii));

static void CheckRawIpChecksums()
{
    IPAddress src = IPAddress.Parse("192.168.0.1");
    IPAddress dst = IPAddress.Parse("192.168.0.100");

    // IPv4 header checksum: the classic known vector (checksum field zeroed) -> 0xb861.
    byte[] knownHeader = Convert.FromHexString("450000730000400040110000c0a80001c0a800c7");
    Check(Checksum.InternetChecksum(knownHeader) == 0xb861, "IPv4 header checksum differs from the known 0xb861 vector.");

    // TCP / UDP / ICMP checksums, cross-checked against a Python (struct) reference implementation.
    byte[] tcp = new TcpHeader { SourcePort = 12345, DestinationPort = 443, SequenceNumber = 0x11223344, Syn = true }
        .Build(src, dst, Encoding.ASCII.GetBytes("hello"));
    Check(((tcp[16] << 8) | tcp[17]) == 0x73fb, "TCP checksum differs from the Python reference (0x73fb).");

    byte[] udp = new UdpHeader { SourcePort = 12345, DestinationPort = 53 }.Build(src, dst, Encoding.ASCII.GetBytes("hi"));
    Check(((udp[6] << 8) | udp[7]) == 0xe54c, "UDP checksum differs from the Python reference (0xe54c).");

    byte[] icmp = new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = 0x1234, SequenceNumber = 1 }
        .Build(Enumerable.Repeat((byte)0xAB, 8).ToArray());
    Check(((icmp[2] << 8) | icmp[3]) == 0x371c, "ICMP checksum differs from the Python reference (0x371c).");
}

static void CheckIpHeaderRoundTrip()
{
    var header = new Ipv4Header
    {
        DscpEcn = 0xB8,
        Identification = 0xABCD,
        DontFragment = true,
        Ttl = 64,
        Protocol = IpProtocolNumbers.Udp,
        Source = IPAddress.Parse("192.168.1.1"),
        Destination = IPAddress.Parse("10.0.0.1"),
    };
    byte[] packet = header.Build(new byte[] { 1, 2, 3, 4 });
    Ipv4Header parsed = Ipv4Header.Parse(packet);
    Check(parsed.DscpEcn == 0xB8, "IPv4 DSCP/TOS round-trip failed.");
    Check(parsed.Identification == 0xABCD, "IPv4 Identification round-trip failed.");
    Check(parsed.DontFragment, "IPv4 DF flag round-trip failed.");
    Check(parsed.Ttl == 64 && parsed.Protocol == IpProtocolNumbers.Udp, "IPv4 TTL/protocol round-trip failed.");
    Check(parsed.Source.Equals(header.Source) && parsed.Destination.Equals(header.Destination), "IPv4 addresses round-trip failed.");
    Check(parsed.PayloadLength == 4, "IPv4 payload length round-trip failed.");
    Check(Checksum.IsValid(packet.AsSpan(0, Ipv4Header.HeaderLength)), "IPv4 header checksum does not self-validate.");

    var v6 = new Ipv6Header
    {
        TrafficClass = 0x2E,
        FlowLabel = 0xABCDE,
        NextHeader = IpProtocolNumbers.Udp,
        HopLimit = 42,
        Source = IPAddress.Parse("2001:db8::1"),
        Destination = IPAddress.Parse("2001:db8::2")
    };
    byte[] v6Packet = v6.Build(new byte[] { 9, 9 });
    Ipv6Header v6parsed = Ipv6Header.Parse(v6Packet);
    Check(v6parsed.TrafficClass == 0x2E, "IPv6 traffic class round-trip failed.");
    Check(v6parsed.FlowLabel == 0xABCDE, "IPv6 flow label round-trip failed.");
    Check(v6parsed.NextHeader == IpProtocolNumbers.Udp && v6parsed.HopLimit == 42, "IPv6 next-header/hop-limit round-trip failed.");
    Check(v6parsed.Source.Equals(v6.Source) && v6parsed.Destination.Equals(v6.Destination), "IPv6 addresses round-trip failed.");
}

static void CheckEncapsulationRoundTrip()
{
    IPAddress src = IPAddress.Parse("192.168.1.1");
    IPAddress dst = IPAddress.Parse("10.0.0.1");

    byte[] inner = new Ipv4Header { Protocol = IpProtocolNumbers.Icmp, Source = src, Destination = dst }
        .Build(new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = 7 }.Build(new byte[4]));

    EncapsulationPacket ipInIp = EncapsulationProber.BuildIpInIp(inner, src, dst);
    Ipv4Header outerIp = Ipv4Header.Parse(ipInIp.Packet);
    Check(outerIp.Protocol == IpProtocolNumbers.IpInIp, "IP-in-IP outer protocol is not 4.");
    Check(outerIp.PayloadLength == inner.Length, "IP-in-IP payload is not the inner packet.");
    Check(Ipv4Header.Parse(ipInIp.Packet.AsSpan(Ipv4Header.HeaderLength)).Protocol == IpProtocolNumbers.Icmp,
        "IP-in-IP inner packet was not recovered.");

    EncapsulationPacket gre = EncapsulationProber.BuildGre(inner, src, dst);
    Ipv4Header outerGre = Ipv4Header.Parse(gre.Packet);
    Check(outerGre.Protocol == IpProtocolNumbers.Gre, "GRE outer protocol is not 47.");
    byte[] greHeader = gre.Packet.AsSpan(Ipv4Header.HeaderLength, 4).ToArray();
    Check(greHeader[2] == 0x08 && greHeader[3] == 0x00, "GRE protocol type is not IPv4 (0x0800).");
    Check(Ipv4Header.Parse(gre.Packet.AsSpan(Ipv4Header.HeaderLength + 4)).Protocol == IpProtocolNumbers.Icmp,
        "GRE inner packet was not recovered.");

    EncapsulationPacket sixInFour = EncapsulationProber.BuildIpv6InIpv4(
        new Ipv6Header { NextHeader = IpProtocolNumbers.Udp }.Build(new byte[2]), src, dst);
    Ipv4Header outer6 = Ipv4Header.Parse(sixInFour.Packet);
    Check(outer6.Protocol == IpProtocolNumbers.Ipv6InIpv4, "6in4 outer protocol is not 41.");
    Check(Ipv6Header.Parse(sixInFour.Packet.AsSpan(Ipv4Header.HeaderLength)).NextHeader == IpProtocolNumbers.Udp,
        "6in4 inner IPv6 header was not recovered.");

    EncapsulationResult all = EncapsulationProber.Build(src, dst, inner);
    Check(all.Packets.Count == 3 && all.Findings.Count == 1, "EncapsulationProber.Build did not produce 3 packets + a finding.");
}

static void CheckProtocolFuzzer()
{
    var header = new Ipv4Header { Protocol = IpProtocolNumbers.Tcp, Source = IPAddress.Loopback, Destination = IPAddress.Loopback };
    List<ProtocolMutation> mutations = ProtocolFuzzer.GenerateIpv4Mutations(header, new byte[] { 0xAA });

    Check(mutations.Any(m => m.Label == "bad-checksum"), "bad-checksum mutation is missing.");
    Check(mutations.Any(m => m.Label == "reserved-flag"), "reserved-flag mutation is missing.");
    Check(mutations.Any(m => m.Label == "fragment-overlap"), "fragment-overlap mutation is missing.");
    Check(mutations.Count(m => m.Label.StartsWith("ttl-")) == 5, "TTL sweep should produce 5 variants.");
    Check(mutations.Count(m => m.Label.StartsWith("id-")) == 3, "Identification sweep should produce 3 variants.");
    Check(mutations.Count(m => m.Label.StartsWith("dscp-")) == 3, "DSCP sweep should produce 3 variants.");

    ProtocolMutation bad = mutations.First(m => m.Label == "bad-checksum");
    Check(bad.Packet[10] == 0 && bad.Packet[11] == 0, "bad-checksum variant should zero the checksum field.");

    foreach (ProtocolMutation mutation in mutations.Where(m => m.Label != "bad-checksum"))
    {
        Check(Checksum.IsValid(mutation.Packet.AsSpan(0, Ipv4Header.HeaderLength)),
            $"Mutation '{mutation.Label}' has an invalid IPv4 checksum.");
    }
}

static void CheckFirewalkClassification()
{
    IPAddress responder = IPAddress.Parse("10.0.0.1");

    byte[] ttlExceeded = new IcmpHeader { Type = IcmpHeader.TimeExceeded, Code = 0 }.Build(new byte[8]);
    FirewalkHop hop = FirewalkChecker.ClassifyResponse(ttlExceeded, responder);
    Check(hop.Kind == FirewalkHopKind.TtlExceeded && hop.ResponderIp == "10.0.0.1", "TTL-exceeded was not classified as a hop.");

    byte[] unreachable = new IcmpHeader { Type = IcmpHeader.DestinationUnreachable, Code = 3 }.Build(new byte[8]);
    Check(FirewalkChecker.ClassifyResponse(unreachable, responder).Kind == FirewalkHopKind.TargetResponded,
        "Destination-unreachable was not classified as a target response.");

    byte[] echoReply = new IcmpHeader { Type = IcmpHeader.EchoReply }.Build(new byte[8]);
    Check(FirewalkChecker.ClassifyResponse(echoReply, responder).Kind == FirewalkHopKind.TargetResponded,
        "Echo-reply was not classified as a target response.");
}

static void CheckFirewalkAcl()
{
    IPAddress responder = IPAddress.Parse("10.0.0.2");

    // FindGateway: the last time-exceeded hop (before the target) is the gateway.
    var trace = new FirewalkResult { Target = "example.com" };
    trace.Hops.Add(new FirewalkHop { Ttl = 1, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.0.0.1" });
    trace.Hops.Add(new FirewalkHop { Ttl = 2, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.0.0.2" });
    trace.Hops.Add(new FirewalkHop { Ttl = 3, Kind = FirewalkHopKind.TargetResponded, ResponderIp = "192.0.2.10" });
    FirewalkHop? gateway = FirewalkChecker.FindGateway(trace);
    Check(gateway is not null && gateway.Ttl == 2 && gateway.ResponderIp == "10.0.0.2",
        "FindGateway did not return the last time-exceeded hop.");

    // ClassifyFirewalkResponse: time-exceeded => forwarded, unreachable/echo-reply => open.
    byte[] ttlExceeded = new IcmpHeader { Type = IcmpHeader.TimeExceeded, Code = 0 }.Build(new byte[8]);
    Check(FirewalkChecker.ClassifyFirewalkResponse(ttlExceeded, responder) == "forwarded",
        "Time-exceeded was not classified as 'forwarded'.");
    byte[] unreachable = new IcmpHeader { Type = IcmpHeader.DestinationUnreachable, Code = 3 }.Build(new byte[8]);
    Check(FirewalkChecker.ClassifyFirewalkResponse(unreachable, responder) == "open",
        "Destination-unreachable was not classified as 'open'.");
}

static void CheckRouteDivergence()
{
    // Two routable sources that diverge (distinct first-hop gateways and distinct hop counts).
    var divergent = new List<SpeculativeRoute>
    {
        new SpeculativeRoute { SourceIp = "192.168.1.10", Routable = true, ReachedTarget = true,
            Hops = new List<FirewalkHop> {
                new FirewalkHop { Ttl = 1, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.0.0.1" },
                new FirewalkHop { Ttl = 2, Kind = FirewalkHopKind.TargetResponded, ResponderIp = "192.0.2.10" } } },
        new SpeculativeRoute { SourceIp = "10.1.1.10", Routable = true, ReachedTarget = true,
            Hops = new List<FirewalkHop> {
                new FirewalkHop { Ttl = 1, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.2.0.1" },
                new FirewalkHop { Ttl = 2, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.2.0.2" },
                new FirewalkHop { Ttl = 3, Kind = FirewalkHopKind.TargetResponded, ResponderIp = "192.0.2.10" } } },
    };

    RouteDivergenceResult div = FirewalkChecker.CompareSpeculatedPaths(divergent);
    Check(div.Divergent, "Divergent paths were not flagged.");
    Check(div.Signals.Any(s => s.Contains("distinct first-hop")), "Distinct first-hop signal was missing.");
    Check(div.Signals.Any(s => s.Contains("different hop counts")), "Different hop-count signal was missing.");

    // Identical first hops and hop counts -> no divergence.
    var same = new List<SpeculativeRoute>
    {
        new SpeculativeRoute { SourceIp = "192.168.1.10", Routable = true, ReachedTarget = true,
            Hops = new List<FirewalkHop> { new FirewalkHop { Ttl = 1, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.0.0.1" } } },
        new SpeculativeRoute { SourceIp = "10.1.1.10", Routable = true, ReachedTarget = true,
            Hops = new List<FirewalkHop> { new FirewalkHop { Ttl = 1, Kind = FirewalkHopKind.TtlExceeded, ResponderIp = "10.0.0.1" } } },
    };
    Check(!FirewalkChecker.CompareSpeculatedPaths(same).Divergent, "Identical paths were incorrectly flagged as divergent.");
}

static void CheckEncapsulatedFirewalkBuild()
{
    IPAddress src = IPAddress.Parse("192.168.1.1");
    IPAddress dst = IPAddress.Parse("10.0.0.1");

    byte[] ipInIp = FirewalkChecker.BuildEncapsulatedProbe(src, dst, 0x1234, 7, FirewalkEncapsulation.IpInIp);
    Ipv4Header outerIp = Ipv4Header.Parse(ipInIp);
    Check(outerIp.Protocol == IpProtocolNumbers.IpInIp, "Encapsulated firewalk IP-in-IP outer protocol is not 4.");
    Check(outerIp.Ttl == 64, "Encapsulated firewalk outer TTL should be high (64).");
    Ipv4Header innerIp = Ipv4Header.Parse(ipInIp.AsSpan(Ipv4Header.HeaderLength));
    Check(innerIp.Protocol == IpProtocolNumbers.Icmp, "Encapsulated firewalk inner packet is not ICMP.");
    Check(innerIp.Ttl == 7, "Encapsulated firewalk inner TTL was not preserved.");

    byte[] gre = FirewalkChecker.BuildEncapsulatedProbe(src, dst, 0x1234, 3, FirewalkEncapsulation.Gre);
    Ipv4Header outerGre = Ipv4Header.Parse(gre);
    Check(outerGre.Protocol == IpProtocolNumbers.Gre, "Encapsulated firewalk GRE outer protocol is not 47.");
    Ipv4Header innerGre = Ipv4Header.Parse(gre.AsSpan(Ipv4Header.HeaderLength + 4));
    Check(innerGre.Protocol == IpProtocolNumbers.Icmp, "Encapsulated firewalk GRE inner packet is not ICMP.");
    Check(innerGre.Ttl == 3, "Encapsulated firewalk GRE inner TTL was not preserved.");
}

static void CheckLiveEncapsulationProbe()
{
    if (!RawIpSocket.IsSupported())
    {
        Console.WriteLine("  (SKIP: raw sockets unavailable — not elevated)");
        return;
    }

    EncapsulationResult result = EncapsulationProber.Probe("127.0.0.1", 500);
    Check(result.ErrorMessage == "", $"Encapsulation probe reported an error: {result.ErrorMessage}");
    Check(result.Responses.Count == 3, $"Expected 3 probe responses, got {result.Responses.Count}.");
}

static void CheckLiveFirewalk()
{
    if (!RawIpSocket.IsSupported())
    {
        Console.WriteLine("  (SKIP: raw sockets unavailable — not elevated)");
        return;
    }

    FirewalkAclResult result = FirewalkChecker.Firewalk(
        "127.0.0.1", "127.0.0.1", new[] { 80, 443 }, FirewalkProbeKind.TcpSyn, gatewayDistance: 1, timeoutMs: 500);
    Check(result.ErrorMessage == "", $"Firewalk reported an error: {result.ErrorMessage}");
    Check(result.Items.Count == 2, $"Expected 2 ACL items, got {result.Items.Count}.");
}

static void CheckLiveRawIpSocket()
{
    if (!RawIpSocket.IsSupported())
    {
        Console.WriteLine("  (SKIP: raw sockets unavailable — not elevated)");
        return;
    }

    using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
    int port = ((IPEndPoint)receiver.LocalEndPoint!).Port;
    receiver.ReceiveTimeout = 5000;

    const string payload = "raw-ip-probe";
    byte[] udp = new UdpHeader { SourcePort = 40000, DestinationPort = (ushort)port }
        .Build(IPAddress.Loopback, IPAddress.Loopback, Encoding.ASCII.GetBytes(payload));
    byte[] packet = new Ipv4Header { Protocol = IpProtocolNumbers.Udp, Source = IPAddress.Loopback, Destination = IPAddress.Loopback, Ttl = 64 }
        .Build(udp);

    using Socket sender = RawIpSocket.OpenRawIpSocket();
    RawIpSocket.SendRaw(sender, packet, IPAddress.Loopback);

    byte[] buffer = new byte[1024];
    int received = receiver.Receive(buffer);
    string got = Encoding.ASCII.GetString(buffer, 0, received);
    Check(got == payload, $"Raw-socket loopback delivered the wrong payload: '{got}'.");
}

static void CheckExtensionDiffCompare()
{
    var probes = new List<ExtensionDiffProbe>
    {
        new ExtensionDiffProbe { ProfileName = "Chrome", Success = true, NegotiatedVersionName = "TLSv1.3", NegotiatedCipherName = "TLS_AES_128_GCM_SHA256", ServerKeyShareGroupName = "x25519", Extensions = new List<string> { "supported_versions", "key_share" } },
        new ExtensionDiffProbe { ProfileName = "Firefox", Success = true, NegotiatedVersionName = "TLSv1.3", NegotiatedCipherName = "TLS_AES_128_GCM_SHA256", ServerKeyShareGroupName = "x25519", Extensions = new List<string> { "supported_versions", "key_share" } },
        new ExtensionDiffProbe { ProfileName = "Legacy", Success = true, NegotiatedVersionName = "TLSv1.2", NegotiatedCipherName = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ServerKeyShareGroupName = "", Extensions = new List<string>() },
        new ExtensionDiffProbe { ProfileName = "Chrome-NoSNI", Success = true, NegotiatedVersionName = "TLSv1.3", NegotiatedCipherName = "TLS_AES_128_GCM_SHA256", ServerKeyShareGroupName = "x25519", Extensions = new List<string> { "supported_versions", "key_share" } },
    };

    ExtensionDiffResult diff = ExtensionDiffer.Compare(probes);
    Check(diff.DifferingSignals.Any(s => s.StartsWith("negotiated version:")), "Version difference was not surfaced.");
    Check(diff.DifferingSignals.Any(s => s.StartsWith("negotiated cipher:")), "Cipher difference was not surfaced.");
    Check(diff.Findings.Count == 0, "No findings expected for a clean cross-version diff.");

    // GREASE intolerance: the GREASE-and-padding Chrome profile fails while Firefox succeeds.
    var greaseProbes = new List<ExtensionDiffProbe>
    {
        new ExtensionDiffProbe { ProfileName = "Chrome", Success = false, AlertCode = 40, AlertDescription = "handshake_failure" },
        new ExtensionDiffProbe { ProfileName = "Firefox", Success = true, NegotiatedVersionName = "TLSv1.3" },
    };
    ExtensionDiffResult grease = ExtensionDiffer.Compare(greaseProbes);
    Check(grease.Findings.Any(f => f.Name.Contains("GREASE / padding intolerance")), "GREASE intolerance lead was not detected.");

    // Single-variable isolation: only the no-GREASE variant succeeds -> GREASE is isolated, no generic lead.
    var isolatedProbes = new List<ExtensionDiffProbe>
    {
        new ExtensionDiffProbe { ProfileName = "Chrome", Success = false, AlertCode = 40 },
        new ExtensionDiffProbe { ProfileName = "Chrome-NoGrease", Success = true, NegotiatedVersionName = "TLSv1.3" },
        new ExtensionDiffProbe { ProfileName = "Chrome-NoPadding", Success = false, AlertCode = 40 },
        new ExtensionDiffProbe { ProfileName = "Chrome-NoAlpn", Success = false, AlertCode = 40 },
    };
    ExtensionDiffResult isolated = ExtensionDiffer.Compare(isolatedProbes);
    Check(isolated.Findings.Any(f => f.Name == "GREASE intolerance (isolated)"), "Single-variable GREASE isolation was not detected.");
    Check(!isolated.Findings.Any(f => f.Name.Contains("unconfirmed lead")), "The generic lead should not fire when a cause is isolated.");
}

static void CheckLiveExtensionDiff()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;

    Exception? serverError = null;
    const int connectionCount = 7; // Chrome, NoGrease, NoPadding, NoAlpn, Firefox, Legacy, NoSNI

    var serverTask = Task.Run(() =>
    {
        try
        {
            for (int n = 0; n < connectionCount; n++)
            {
                using TcpClient client = listener.AcceptTcpClient();
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;

                byte[] clientHello = StripRecordHeader(ReadTlsRecord(stream));
                SkipChangeCipherSpec(stream);

                ushort firstCipher = ExtractCipherSuites(clientHello).FirstOrDefault(c => (c & 0x0F0F) != 0x0A0A);
                if (firstCipher is 0x1301 or 0x1302 or 0x1303)
                {
                    stream.Write(BuildServerHelloForCipher(0x1301)); // TLS 1.3
                }
                else
                {
                    byte[] serverRandom = new byte[32];
                    RandomNumberGenerator.Fill(serverRandom);
                    stream.Write(WrapRecord(BuildTls12ServerHello(serverRandom))); // TLS 1.2
                }
            }
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    ExtensionDiffResult result = ExtensionDiffer.Probe("127.0.0.1", port, 5000);

    bool done = serverTask.Wait(5000);
    listener.Stop();

    Check(done, "Extension-diff test server did not finish.");
    Check(serverError is null, $"Extension-diff test server failed: {serverError}");
    Check(string.IsNullOrEmpty(result.ErrorMessage), $"Extension diff failed: {result.ErrorMessage}");
    Check(result.Probes.Count == 7, "Extension diff did not produce 7 probes.");
    Check(result.DifferingSignals.Any(s => s.StartsWith("negotiated version:")), "Version difference was not surfaced in the live diff.");
    Check(result.DifferingSignals.Any(s => s.StartsWith("negotiated cipher:")), "Cipher difference was not surfaced in the live diff.");
}

static void CheckProtocolSweepClassification()
{
    IPAddress responder = IPAddress.Parse("10.0.0.1");
    IPAddress target = IPAddress.Parse("10.0.0.5");
    byte[] quotedTcp = ProbeTransport.BuildIpv4(IPAddress.Loopback, target, IpProtocolNumbers.Tcp).AsSpan(0, Ipv4Header.HeaderLength).ToArray();

    // A protocol-unreachable error quoting a TCP probe to the target -> "closed".
    byte[] unreachable = new IcmpHeader { Type = IcmpHeader.DestinationUnreachable, Code = 2 }.Build(Concat(quotedTcp, new byte[8]));
    ProtocolSweepItem closed = FirewalkChecker.ClassifyProtocolSweepResponse(unreachable, responder, IpProtocolNumbers.Tcp, target);
    Check(closed.Status == "closed" && closed.ProtocolName == "tcp", "Protocol-unreachable was not classified as closed.");

    // A protocol-unreachable error quoting a DIFFERENT protocol -> not attributable -> "open|filtered".
    byte[] quotedUdp = ProbeTransport.BuildIpv4(IPAddress.Loopback, target, IpProtocolNumbers.Udp).AsSpan(0, Ipv4Header.HeaderLength).ToArray();
    byte[] mismatched = new IcmpHeader { Type = IcmpHeader.DestinationUnreachable, Code = 2 }.Build(Concat(quotedUdp, new byte[8]));
    Check(FirewalkChecker.ClassifyProtocolSweepResponse(mismatched, responder, IpProtocolNumbers.Tcp, target).Status == "open|filtered",
        "A response quoting a different protocol should not be attributed to this probe.");

    // An echo reply for a non-ICMP protocol -> not attributable -> "open|filtered"; for ICMP -> "open".
    byte[] echoReply = new IcmpHeader { Type = IcmpHeader.EchoReply }.Build(new byte[8]);
    Check(FirewalkChecker.ClassifyProtocolSweepResponse(echoReply, responder, IpProtocolNumbers.Tcp, target).Status == "open|filtered",
        "An echo reply should not be attributed to a non-ICMP protocol.");
    Check(FirewalkChecker.ClassifyProtocolSweepResponse(echoReply, responder, IpProtocolNumbers.Icmp, target).Status == "open",
        "An echo reply should be attributed to the ICMP protocol.");

    // A host-unreachable quoting our probe -> "filtered".
    byte[] hostUnreachable = new IcmpHeader { Type = IcmpHeader.DestinationUnreachable, Code = 1 }.Build(Concat(quotedTcp, new byte[8]));
    Check(FirewalkChecker.ClassifyProtocolSweepResponse(hostUnreachable, responder, IpProtocolNumbers.Tcp, target).Status == "filtered",
        "Host-unreachable was not classified as filtered.");
}

static void CheckSpoofedFrame()
{
    IPAddress spoofedSource = IPAddress.Parse("6.6.6.6");
    IPAddress destination = IPAddress.Parse("10.0.0.1");
    byte[] srcMac = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    byte[] dstMac = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

    byte[] frame = SpoofedSender.BuildSpoofedFrame(spoofedSource, destination, IpProtocolNumbers.Icmp, srcMac, dstMac, new byte[] { 1, 2 });

    EthernetFrame ethernet = EthernetFrame.Parse(frame);
    Check(ethernet.EtherType == EthernetFrame.EtherTypeIpv4, "EtherType is not IPv4.");
    Check(ethernet.SourceMac.AsSpan().SequenceEqual(srcMac), "Ethernet source MAC mismatch.");
    Check(ethernet.DestinationMac.AsSpan().SequenceEqual(dstMac), "Ethernet destination MAC mismatch.");

    Ipv4Header ip = Ipv4Header.Parse(frame.AsSpan(EthernetFrame.HeaderLength));
    Check(ip.Source.Equals(spoofedSource), "Spoofed source IP was not preserved.");
    Check(ip.Destination.Equals(destination), "Destination IP mismatch.");
    Check(ip.Protocol == IpProtocolNumbers.Icmp, "Inner protocol mismatch.");
}

static void CheckPacketCaptureDetection()
{
    PacketCaptureInjection.Initialize();
    if (!PacketCaptureInjection.IsInstalled)
    {
        Console.WriteLine("  (SKIP: Npcap not installed)");
        return;
    }

    Check(!string.IsNullOrEmpty(PacketCaptureInjection.Version), "pcap_lib_version returned an empty version string.");

    // Opening an adapter without elevation must fail gracefully (report an error), not crash.
    SpoofSendResult result = SpoofedSender.SendSpoofedIpv4(null, new byte[6], new byte[6], new byte[20]);
    Check(result.Status == SpoofSendStatus.OpenFailed, $"Expected OpenFailed without elevation, got {result.Status}.");
    Check(!string.IsNullOrEmpty(result.ErrorMessage), "A failed adapter open should report an error message.");
}

static void CheckStartTlsNegotiation()
{
    (string Name, StartTlsProtocol Protocol, Action<NetworkStream> Server)[] cases =
    {
        ("SMTP", StartTlsProtocol.Smtp, s => {
            WriteAscii(s, "220 test ESMTP\r\n");
            ExpectLine(s, "EHLO");
            WriteAscii(s, "250-test\r\n250 STARTTLS\r\n");
            ExpectLine(s, "STARTTLS");
            WriteAscii(s, "220 Ready\r\n");
        }),
        ("IMAP", StartTlsProtocol.Imap, s => {
            WriteAscii(s, "* OK ready\r\n");
            ExpectLine(s, "a001 STARTTLS");
            WriteAscii(s, "a001 OK done\r\n");
        }),
        ("POP3", StartTlsProtocol.Pop3, s => {
            WriteAscii(s, "+OK ready\r\n");
            ExpectLine(s, "STLS");
            WriteAscii(s, "+OK done\r\n");
        }),
        ("FTP", StartTlsProtocol.Ftp, s => {
            WriteAscii(s, "220 ready\r\n");
            ExpectLine(s, "AUTH TLS");
            WriteAscii(s, "234 proceed\r\n");
        }),
        ("PostgreSQL", StartTlsProtocol.PostgreSql, s => {
            ReadExact(s, new byte[8]);
            s.WriteByte((byte)'S');
        }),
        ("LDAP", StartTlsProtocol.Ldap, s => {
            ReadExact(s, new byte[31]);
            s.Write(Convert.FromHexString("300c02010178070a010004000400"));
        }),
        ("XMPP", StartTlsProtocol.Xmpp, s => {
            ExpectTag(s, "<stream:stream");
            WriteAscii(s, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>");
            ExpectTag(s, "<starttls");
            WriteAscii(s, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        }),
    };

    foreach ((string name, StartTlsProtocol protocol, Action<NetworkStream> server) in cases)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Exception? serverError = null;

        var serverTask = Task.Run(() =>
        {
            try
            {
                using TcpClient client = listener.AcceptTcpClient();
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                server(stream);
            }
            catch (Exception ex)
            {
                serverError = ex;
            }
            finally
            {
                listener.Stop();
            }
        });

        StartTlsResult result = StartTlsNegotiator.Negotiate("127.0.0.1", port, protocol, 5000);
        bool done = serverTask.Wait(5000);

        Check(done, $"{name}: STARTTLS test server did not finish.");
        Check(serverError is null, $"{name}: STARTTLS test server failed: {serverError}");
        Check(result.Success, $"{name}: STARTTLS negotiation failed: {result.ErrorMessage}");
        Check(result.Conversation.Count > 0, $"{name}: no conversation was recorded.");
    }
}

static void CheckStartTlsProbe()
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? serverError = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            WriteAscii(stream, "220 test ESMTP\r\n");
            ExpectLine(stream, "EHLO");
            WriteAscii(stream, "250-test\r\n250 STARTTLS\r\n");
            ExpectLine(stream, "STARTTLS");
            WriteAscii(stream, "220 Ready\r\n");

            ReadTlsRecord(stream);
            SkipChangeCipherSpec(stream);
            stream.Write(BuildServerHelloForCipher(0x1301));
        }
        catch (Exception ex)
        {
            serverError = ex;
        }
    });

    byte[] clientHello = TlsEngine.BuildClientHello(TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"));
    StartTlsProbeResult result = TlsEngine.PerformStartTlsProbe("127.0.0.1", port, StartTlsProtocol.Smtp, clientHello, 5000);

    bool done = serverTask.Wait(5000);
    listener.Stop();

    Check(done, "STARTTLS probe test server did not finish.");
    Check(serverError is null, $"STARTTLS probe test server failed: {serverError}");
    Check(result.StartTlsSucceeded, $"STARTTLS negotiation failed: {result.ErrorMessage}");
    Check(result.TlsResult is not null && result.TlsResult.Success, "TLS probe over STARTTLS did not receive a ServerHello.");
    Check(result.TlsResult!.NegotiatedCipher == 0x1301, "TLS probe over STARTTLS negotiated the wrong cipher.");
}

static void WriteAscii(NetworkStream stream, string text) => stream.Write(Encoding.ASCII.GetBytes(text));

static void ExpectLine(NetworkStream stream, string prefix)
{
    var sb = new StringBuilder();
    int c;
    while ((c = stream.ReadByte()) >= 0 && c != '\n')
    {
        if (c != '\r')
        {
            sb.Append((char)c);
        }
    }

    string line = sb.ToString();
    if (!line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidOperationException($"Expected a line starting with '{prefix}', got '{line}'.");
    }
}

static void ExpectTag(NetworkStream stream, string marker)
{
    var sb = new StringBuilder();
    bool seen = false;
    while (true)
    {
        int c = stream.ReadByte();
        if (c < 0)
        {
            break;
        }

        sb.Append((char)c);
        if (!seen)
        {
            seen = sb.ToString().Contains(marker, StringComparison.Ordinal);
        }

        if (seen && sb.ToString().Contains('>'))
        {
            break;
        }
    }
}

static void CheckCipherSuiteRegistry()
{
    CipherSuiteInfo? aes128 = CipherSuiteRegistry.Get(0x1301);
    Check(aes128 is not null && aes128.IsTls13 && aes128.IsPfs && aes128.IsAead, "TLS 1.3 AES-128-GCM metadata is wrong.");
    Check(aes128!.Grade == CipherSuiteGrade.Secure, "TLS 1.3 AES-128-GCM should be graded Secure.");
    Check(aes128.LibraryCipherSuiteName == "TLS_AES_128_GCM_SHA256", "TLS 1.3 OpenSSL name is wrong.");

    CipherSuiteInfo? ecdhe = CipherSuiteRegistry.Get(0xC02F);
    Check(ecdhe is not null && ecdhe.IsPfs && ecdhe.IsAead && ecdhe.Grade == CipherSuiteGrade.Secure, "ECDHE-RSA-AES128-GCM should be Secure PFS/AEAD.");
    Check(ecdhe!.LibraryCipherSuiteName == "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE OpenSSL name is wrong.");
    Check(ecdhe.KeyExchange == "ECDHE" && ecdhe.Authentication == "RSA", "ECDHE KEX/Auth is wrong.");

    Check(CipherSuiteRegistry.GetGrade(0x000A) == CipherSuiteGrade.Weak, "3DES should be graded Weak.");
    Check(CipherSuiteRegistry.GetGrade(0x0005) == CipherSuiteGrade.Insecure, "RC4 should be graded Insecure.");
    Check(CipherSuiteRegistry.GetGrade(0x0003) == CipherSuiteGrade.Insecure, "Export RC4 should be graded Insecure.");
    Check(CipherSuiteRegistry.GetGrade(0x009C) == CipherSuiteGrade.Legacy, "Static-RSA AES-GCM should be graded Legacy.");

    Check(CipherSuiteRegistry.IsWeak(0x000A) && CipherSuiteRegistry.IsWeak(0x0005) && !CipherSuiteRegistry.IsWeak(0xC02F),
        "IsWeak classification is wrong.");

    Check(CipherSuiteRegistry.GetName(0x1301) == "TLS_AES_128_GCM_SHA256", "GetName did not return the IANA name.");
    Check(CipherSuiteRegistry.Get(0x9999) is null, "An unlisted cipher should return null.");
    Check(CipherSuiteRegistry.GetName(0x9999) == "unknown_cipher_0x9999", "Fallback name for an unknown cipher is wrong.");
}

static void CheckClientPresets()
{
    (string Name, TlsProfile Profile)[] presets =
    {
        ("Edge", TlsProfilePresets.CreateGreasedCompactBrowserProfile("example.com")),
        ("OpenSSL", TlsProfilePresets.CreateCryptoLibraryClientProfile("example.com")),
        ("Schannel", TlsProfilePresets.CreatePlatformTlsClientProfile("example.com")),
        ("Android", TlsProfilePresets.CreateMobileTlsClientProfile("example.com")),
    };

    foreach ((string name, TlsProfile profile) in presets)
    {
        Check(profile.Name == name, $"{name} preset name is wrong.");
        Check(profile.CipherSuites.Length > 0, $"{name} preset has no cipher suites.");
        Check(profile.SupportedVersions.Any(v => v == 0x0304), $"{name} preset does not offer TLS 1.3.");
        Check(TlsEngine.BuildClientHello(profile).Length > 0, $"{name} preset did not build a ClientHello.");
    }

    var hashes = new HashSet<string>();
    foreach ((string _, TlsProfile profile) in presets)
    {
        hashes.Add(Ja3Fingerprinter.Compute(profile).Hash);
    }

    Check(hashes.Count >= 3, "The new presets did not produce sufficiently distinct JA3 fingerprints.");
}

static void CheckTlsByteMutations()
{
    byte[] record = TlsRecord.Wrap(0x16, new byte[] { 0x01, 0x00, 0x00, 0x10, 1, 2, 3, 4 });

    byte[] version = TlsByteMutations.OverrideRecordVersion(record, 0x0303);
    Check(version[1] == 0x03 && version[2] == 0x03, "Record version override failed.");

    byte[] length = TlsByteMutations.OverrideRecordLength(record, 0x0100);
    Check(length[3] == 0x01 && length[4] == 0x00, "Record length override failed.");

    byte[] handshake = TlsByteMutations.OverrideHandshakeLength(record, 0x010203);
    Check(handshake[6] == 0x01 && handshake[7] == 0x02 && handshake[8] == 0x03, "Handshake length override failed.");

    Check(TlsByteMutations.OverrideBytes(record, 0, new byte[] { 0x15 })[0] == 0x15, "Byte override failed.");
    byte[] zeroed = TlsByteMutations.ZeroBytes(record, 3, 2);
    Check(zeroed[3] == 0 && zeroed[4] == 0, "Zero bytes failed.");
    Check(TlsByteMutations.Truncate(record, 5).Length == 5, "Truncate failed.");

    byte[] injected = TlsByteMutations.InjectBytes(record, 5, new byte[] { 0xAA, 0xBB });
    Check(injected.Length == record.Length + 2 && injected[5] == 0xAA && injected[6] == 0xBB && injected[7] == record[5],
        "Inject bytes failed.");
}

static void CheckTlsWorkflowEngine()
{
    byte[] clientHello = TlsEngine.BuildClientHello(TlsProfilePresets.CreateGreasedPaddedBrowserProfile("localhost"));

    // 1. Happy path: send ClientHello, receive ServerHello.
    TlsWorkflowResult happy = RunWorkflowAgainstServer(
        s => { ReadTlsRecord(s); s.Write(BuildServerHelloForCipher(0x1301)); },
        new[] { TlsAction.SendBytes(clientHello, "send ClientHello"), TlsAction.ReceiveUntilServerHello("receive ServerHello") },
        out Exception? err1, out bool done1);
    Check(done1, "Happy-path workflow server did not finish.");
    Check(err1 is null, $"Happy-path workflow server failed: {err1}");
    Check(happy.Completed && happy.State.ServerHello is { Success: true }, "Happy-path workflow did not complete with a ServerHello.");

    // 2. Mutation: override the record version; the server still answers.
    TlsWorkflowResult mutated = RunWorkflowAgainstServer(
        s => { ReadTlsRecord(s); s.Write(BuildServerHelloForCipher(0x1301)); },
        new[] { TlsAction.MutateAndSend(clientHello, r => TlsByteMutations.OverrideRecordVersion(r, 0x0303), "mutate record version"), TlsAction.ReceiveUntilServerHello("receive ServerHello") },
        out Exception? err2, out bool done2);
    Check(done2, "Mutation workflow server did not finish.");
    Check(err2 is null, $"Mutation workflow server failed: {err2}");
    Check(mutated.Completed && mutated.State.ServerHello is { Success: true }, "Mutation workflow did not complete.");
    Check(mutated.State.SentBytes.Count == 1 && mutated.State.SentBytes[0][1] == 0x03 && mutated.State.SentBytes[0][2] == 0x03,
        "The mutated record version was not applied.");

    // 3. ExpectAlert: a rejecting server sends Alert 40 (handshake_failure).
    TlsWorkflowResult alert = RunWorkflowAgainstServer(
        s => { ReadTlsRecord(s); s.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 }); },
        new[] { TlsAction.SendBytes(clientHello), TlsAction.ExpectAlert(40) },
        out Exception? err3, out bool done3);
    Check(done3, "Alert workflow server did not finish.");
    Check(err3 is null, $"Alert workflow server failed: {err3}");
    Check(alert.Completed && alert.State.LastAlertCode == 40, "ExpectAlert(40) did not succeed.");

    // 4. ExpectAlert mismatch: server sends Alert 40 but the workflow expects 70 -> fails.
    TlsWorkflowResult mismatch = RunWorkflowAgainstServer(
        s => { ReadTlsRecord(s); s.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 }); },
        new[] { TlsAction.SendBytes(clientHello), TlsAction.ExpectAlert(70) },
        out Exception? err4, out bool done4);
    Check(done4, "Mismatch workflow server did not finish.");
    Check(!mismatch.Completed && mismatch.CompletedActions == 1, "ExpectAlert(70) should have failed on the alert mismatch.");
}

static TlsWorkflowResult RunWorkflowAgainstServer(Action<NetworkStream> serverHandler, TlsAction[] actions, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;
            serverHandler(stream);
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    TlsWorkflowResult result = TlsWorkflowEngine.Run("127.0.0.1", port, actions, 5000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static void CheckServerStackFingerprint()
{
    // ChaCha20 + SCT + TLS 1.3 -> Cloudflare.
    var cloudflareProbe = new TlsProbeResult { NegotiatedCipher = 0x1303, NegotiatedVersion = 0x0304, Success = true };
    cloudflareProbe.Extensions.Add(new TlsExtensionInfo { Type = 18, TypeName = "signed_certificate_timestamp" });
    TlsStackFingerprint cloudflare = TlsStackFingerprinter.Fingerprint(cloudflareProbe);
    Check(cloudflare.BestGuess == "Cloudflare", $"Expected Cloudflare, got {cloudflare.BestGuess}.");
    Check(cloudflare.Evidence.Contains(TlsStackMarkers.ChaCha20Preference) && cloudflare.Evidence.Contains(TlsStackMarkers.SctPresent),
        "Cloudflare markers were not extracted.");

    // GREASE intolerance + Alert 47 -> F5 BIG-IP.
    var f5Probe = new TlsProbeResult { AlertCode = 47, Success = false };
    var f5Report = new TlsDiagnosticReport();
    f5Report.Inferences.Add("Isolated: GREASE intolerance (succeeded with GREASE disabled).");
    TlsStackFingerprint f5 = TlsStackFingerprinter.Fingerprint(f5Probe, f5Report);
    Check(f5.BestGuess == "F5 BIG-IP", $"Expected F5 BIG-IP, got {f5.BestGuess}.");

    // Empty probe -> Unknown, no candidates.
    TlsStackFingerprint empty = TlsStackFingerprinter.Fingerprint(new TlsProbeResult());
    Check(empty.BestGuess == "Unknown" && empty.Candidates.Count == 0, "An empty probe should yield Unknown with no candidates.");

    // Corpus JSON round-trip.
    List<ServerStackSignature> parsed = ServerStackCorpus.ParseJson(ServerStackCorpus.DefaultJson);
    Check(parsed.Count == ServerStackCorpus.Default.Count, "Corpus JSON round-trip lost entries.");
    Check(parsed.Any(s => s.Name == "Cloudflare" && s.Markers.Contains(TlsStackMarkers.ChaCha20Preference)),
        "Corpus JSON round-trip did not preserve markers.");
}

static void CheckLiveCcsInjection()
{
    // Patched server: sends unexpected_message (Alert 10) after the early CCS.
    CcsInjectionResult patched = RunCcsServer(s =>
    {
        ReadTlsRecord(s); // ClientHello
        byte[] serverRandom = new byte[32];
        RandomNumberGenerator.Fill(serverRandom);
        s.Write(WrapRecord(BuildTls12ServerHello(serverRandom)));
        s.Write(WrapRecord(BuildTls12DummyCertificate()));
        s.Write(WrapRecord(BuildTls12ServerKeyExchange(X25519.GetPublicKey(X25519.GeneratePrivateKey()))));
        s.Write(WrapRecord(BuildTls12ServerHelloDone()));

        byte[] ccs = ReadTlsRecord(s); // early ChangeCipherSpec
        if (ccs[0] != 0x14)
        {
            throw new InvalidOperationException($"Expected ChangeCipherSpec, got 0x{ccs[0]:X2}.");
        }

        s.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0A }); // Alert 10 (unexpected_message)
    }, out Exception? err1, out bool done1);

    Check(done1, "Patched CCS server did not finish.");
    Check(err1 is null, $"Patched CCS server failed: {err1}");
    Check(patched.ReachedServerHelloDone && patched.EarlyCcsSent, "The CCS injection did not reach ServerHelloDone and inject the early CCS.");
    Check(patched.ServerAborted && patched.AlertCode == 10, "The patched server's alert was not detected.");
    Check(!patched.Vulnerable, "The patched server was incorrectly flagged as vulnerable.");

    // Vulnerable server: accepts the early CCS and closes without an alert.
    CcsInjectionResult vulnerable = RunCcsServer(s =>
    {
        ReadTlsRecord(s);
        byte[] serverRandom = new byte[32];
        RandomNumberGenerator.Fill(serverRandom);
        s.Write(WrapRecord(BuildTls12ServerHello(serverRandom)));
        s.Write(WrapRecord(BuildTls12DummyCertificate()));
        s.Write(WrapRecord(BuildTls12ServerKeyExchange(X25519.GetPublicKey(X25519.GeneratePrivateKey()))));
        s.Write(WrapRecord(BuildTls12ServerHelloDone()));
        ReadTlsRecord(s); // early CCS, accepted and ignored
    }, out Exception? err2, out bool done2);

    Check(done2, "Vulnerable CCS server did not finish.");
    Check(err2 is null, $"Vulnerable CCS server failed: {err2}");
    Check(vulnerable.Vulnerable, "The vulnerable server was not flagged.");
    Check(vulnerable.Findings.Any(f => f.Cve == "CVE-2014-0224"), "The CCS Injection finding was not produced.");
}

static CcsInjectionResult RunCcsServer(Action<NetworkStream> handler, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;
            handler(stream);
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    CcsInjectionResult result = CcsInjectionChecker.Check("127.0.0.1", port, 3000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static void CheckMannWhitney()
{
    // Cross-checked against a Python implementation of the normal-approximation Mann-Whitney U test.
    MannWhitneyResult clear = TimingAnalyzer.MannWhitneyU(new double[] { 1, 2, 3, 4, 5 }, new double[] { 6, 7, 8, 9, 10 });
    Check(Math.Abs(clear.U) < 1e-9, "clear-separation U mismatch.");
    Check(Math.Abs(clear.PValue - 0.009023) < 1e-4, $"clear-separation p-value mismatch: {clear.PValue}");
    Check(clear.Significant, "clear-separation should be significant.");

    MannWhitneyResult identical = TimingAnalyzer.MannWhitneyU(new double[] { 1, 2, 3, 4, 5 }, new double[] { 1, 2, 3, 4, 5 });
    Check(Math.Abs(identical.U - 12.5) < 1e-9, "identical U mismatch.");
    Check(Math.Abs(identical.PValue - 1.0) < 1e-6, "identical samples should have p=1.");
    Check(!identical.Significant, "identical samples should not be significant.");

    MannWhitneyResult ties = TimingAnalyzer.MannWhitneyU(new double[] { 1, 1, 2, 2, 3 }, new double[] { 2, 3, 3, 4, 4 });
    Check(Math.Abs(ties.U - 3.0) < 1e-9, "ties U mismatch.");
    Check(Math.Abs(ties.PValue - 0.040609) < 1e-4, $"ties p-value mismatch: {ties.PValue}");

    MannWhitneyResult overlap = TimingAnalyzer.MannWhitneyU(new double[] { 1, 2, 3, 4, 5 }, new double[] { 3, 4, 5, 6, 7 });
    Check(Math.Abs(overlap.U - 4.5) < 1e-9, "overlap U mismatch.");
    Check(Math.Abs(overlap.PValue - 0.091690) < 1e-4, $"overlap p-value mismatch: {overlap.PValue}");

    // An empty sample must not throw and must not be significant.
    MannWhitneyResult empty = TimingAnalyzer.MannWhitneyU(Array.Empty<double>(), new double[] { 1, 2 });
    Check(empty.PValue == 1.0 && !empty.Significant, "an empty sample should yield p=1 and not be significant.");

    // Wilcoxon signed-rank (cross-checked against Python).
    WilcoxonSignedRankResult positive = TimingAnalyzer.WilcoxonSignedRank(
        new double[] { 2, 3, 4, 5, 6, 7, 8 }, new double[] { 1, 1, 1, 1, 1, 1, 1 });
    Check(Math.Abs(positive.W - 28.0) < 1e-9, "positive-shift W mismatch.");
    Check(Math.Abs(positive.PValue - 0.017960) < 1e-4, $"positive-shift p-value mismatch: {positive.PValue}");
    Check(positive.Significant, "positive-shift should be significant.");

    WilcoxonSignedRankResult noDiff = TimingAnalyzer.WilcoxonSignedRank(
        new double[] { 1, 2, 3, 4, 5 }, new double[] { 1, 2, 3, 4, 5 });
    Check(noDiff.Count == 0 && noDiff.PValue == 1.0 && !noDiff.Significant, "no-difference should yield p=1.");
}

static void CheckLiveRsaPaddingOracle()
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=rsa-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    using X509Certificate2 cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    byte[] certDer = cert.Export(X509ContentType.Cert);

    // Vulnerable server: valid padding -> Alert 20, invalid padding -> Alert 51 (the Bleichenbacher oracle).
    RsaPaddingOracleResult vulnerable = RunRobotServer(s => ServeRsaFlight(s, rsa, certDer, vulnerable: true), out Exception? err1, out bool done1);
    Check(done1, "Vulnerable ROBOT server did not finish.");
    Check(err1 is null, $"Vulnerable ROBOT server failed: {err1}");
    Check(vulnerable.RsaStaticKeyHandshakeReached, "ROBOT probe did not reach the RSA handshake.");
    Check(vulnerable.OracleDetected, "The Bleichenbacher oracle was not detected on the vulnerable server.");
    Check(vulnerable.Findings.Any(f => f.Name.Contains("Bleichenbacher")), "The ROBOT finding was not produced.");

    // Patched server: both valid and invalid padding -> Alert 20 (no distinguisher).
    RsaPaddingOracleResult patched = RunRobotServer(s => ServeRsaFlight(s, rsa, certDer, vulnerable: false), out Exception? err2, out bool done2);
    Check(done2, "Patched ROBOT server did not finish.");
    Check(err2 is null, $"Patched ROBOT server failed: {err2}");
    Check(patched.RsaStaticKeyHandshakeReached, "ROBOT probe did not reach the RSA handshake.");
    Check(!patched.OracleDetected, "The patched server was incorrectly flagged with an oracle.");
}

static RsaPaddingOracleResult RunRobotServer(Action<NetworkStream> handler, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            // The checker opens one warm-up connection plus 2*samples probe connections (samples=6 -> 12 probes).
            for (int n = 0; n < 13; n++)
            {
                using TcpClient client = listener.AcceptTcpClient();
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                handler(stream);
            }
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    RsaPaddingOracleResult result = RsaPaddingOracleChecker.Check("127.0.0.1", port, samples: 6, timeoutMs: 3000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static void ServeRsaFlight(NetworkStream stream, RSA rsa, byte[] certDer, bool vulnerable)
{
    ReadTlsRecord(stream); // ClientHello

    byte[] serverRandom = new byte[32];
    RandomNumberGenerator.Fill(serverRandom);
    stream.Write(WrapRecord(BuildRsaServerHello(serverRandom)));
    stream.Write(WrapRecord(BuildRsaCertificateMessage(certDer)));
    stream.Write(WrapRecord(BuildTls12ServerHelloDone()));

    byte[] cke;
    try
    {
        cke = StripRecordHeader(ReadTlsRecord(stream)); // ClientKeyExchange
    }
    catch (IOException)
    {
        return; // the warm-up connection closes before sending a ClientKeyExchange
    }

    int ciphertextLength = (cke[4] << 8) | cke[5];
    byte[] ciphertext = cke.AsSpan(6, ciphertextLength).ToArray();

    byte alertCode;
    try
    {
        rsa.Decrypt(ciphertext, RSAEncryptionPadding.Pkcs1);
        alertCode = 20; // valid padding -> proceed (bad_record_mac here)
    }
    catch (CryptographicException)
    {
        alertCode = vulnerable ? (byte)51 : (byte)20; // decrypt_error (vulnerable) vs bad_record_mac (patched)
    }

    stream.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alertCode });
}

static byte[] BuildRsaServerHello(byte[] serverRandom)
{
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(serverRandom);
    body.Add(0);
    body.AddRange(new byte[] { 0x00, 0x2f, 0x00 }); // cipher TLS_RSA_WITH_AES_128_CBC_SHA + null compression
    body.AddRange(new byte[] { 0x00, 0x00 });
    return WrapHandshakeMessage(0x02, body);
}

static byte[] BuildRsaCertificateMessage(byte[] certDer)
{
    var body = new List<byte>();
    int listLength = 3 + certDer.Length;
    body.Add((byte)(listLength >> 16));
    body.Add((byte)(listLength >> 8));
    body.Add((byte)listLength);
    body.Add((byte)(certDer.Length >> 16));
    body.Add((byte)(certDer.Length >> 8));
    body.Add((byte)certDer.Length);
    body.AddRange(certDer);
    return WrapHandshakeMessage(0x0b, body);
}

static void CheckLiveSessionTicketBoundary()
{
    // Vulnerable server: returns a 32-byte session ID (the over-read signal).
    SessionTicketBoundaryResult vulnerable = RunSessionTicketBoundaryServer(32, out Exception? err1, out bool done1);
    Check(done1, "Vulnerable Ticketbleed server did not finish.");
    Check(err1 is null, $"Vulnerable Ticketbleed server failed: {err1}");
    Check(vulnerable.Vulnerable, "Ticketbleed was not detected on the vulnerable server.");
    Check(vulnerable.Findings.Any(f => f.Cve == "CVE-2016-9244"), "The Ticketbleed finding was not produced.");

    // Patched server: returns a 0-byte session ID.
    SessionTicketBoundaryResult patched = RunSessionTicketBoundaryServer(0, out Exception? err2, out bool done2);
    Check(done2, "Patched Ticketbleed server did not finish.");
    Check(err2 is null, $"Patched Ticketbleed server failed: {err2}");
    Check(!patched.Vulnerable, "The patched server was incorrectly flagged as vulnerable.");
}

static SessionTicketBoundaryResult RunSessionTicketBoundaryServer(int sessionIdLength, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;

            ReadTlsRecord(stream); // ClientHello
            SkipChangeCipherSpec(stream); // the dummy CCS that PerformProbe sends

            byte[] serverRandom = new byte[32];
            RandomNumberGenerator.Fill(serverRandom);
            byte[] sessionId = new byte[sessionIdLength];
            RandomNumberGenerator.Fill(sessionId);
            stream.Write(WrapRecord(BuildTls12ServerHelloWithSessionId(serverRandom, sessionId)));
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    SessionTicketBoundaryResult result = SessionTicketBoundaryChecker.Check("127.0.0.1", port, 5000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static byte[] BuildTls12ServerHelloWithSessionId(byte[] serverRandom, byte[] sessionId)
{
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(serverRandom);
    body.Add((byte)sessionId.Length);
    body.AddRange(sessionId);
    body.AddRange(new byte[] { 0xc0, 0x2f, 0x00 }); // cipher 0xc02f + null compression
    body.AddRange(new byte[] { 0x00, 0x00 }); // no extensions
    return WrapHandshakeMessage(0x02, body);
}

static void CheckLiveCbcPaddingOracle()
{
    // Vulnerable server: invalid padding -> decrypt_error (51); valid padding -> bad_record_mac (20).
    CbcPaddingOracleResult vulnerable = RunCbcPaddingServer(vulnerable: true, out Exception? err1, out bool done1);
    Check(done1, "Vulnerable CBC-padding server did not finish.");
    Check(err1 is null, $"Vulnerable CBC-padding server failed: {err1}");
    Check(vulnerable.HandshakeCompleted, "CBC padding-oracle probe did not complete the handshake.");
    Check(vulnerable.OracleDetected, "The CBC padding oracle was not detected on the vulnerable server.");
    Check(vulnerable.Findings.Any(f => f.Name == "CBC padding oracle"), "The padding-oracle finding was not produced.");

    // Patched server: both valid and invalid padding -> bad_record_mac (20).
    CbcPaddingOracleResult patched = RunCbcPaddingServer(vulnerable: false, out Exception? err2, out bool done2);
    Check(done2, "Patched CBC-padding server did not finish.");
    Check(err2 is null, $"Patched CBC-padding server failed: {err2}");
    Check(patched.HandshakeCompleted, "CBC padding-oracle probe did not complete the handshake.");
    Check(!patched.OracleDetected, "The patched server was incorrectly flagged with a padding oracle.");
}

static CbcPaddingOracleResult RunCbcPaddingServer(bool vulnerable, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            // The checker opens one warm-up connection plus 2*samples probe connections (samples=2 -> 5 total).
            for (int n = 0; n < 5; n++)
            {
                using TcpClient client = listener.AcceptTcpClient();
                using NetworkStream stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                ServeCbcPaddingFlight(stream, vulnerable);
            }
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    CbcPaddingOracleResult result = CbcPaddingOracleChecker.Check("127.0.0.1", port, samples: 2, timeoutMs: 5000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static void ServeCbcPaddingFlight(NetworkStream stream, bool vulnerable)
{
    const ushort cipher = 0xc013;
    HashAlgorithmName hash = HashAlgorithmName.SHA1;

    // ClientHello.
    byte[] clientHello = StripRecordHeader(ReadTlsRecord(stream));
    byte[] clientRandom = clientHello.AsSpan(6, 32).ToArray();

    // Server flight (P-256 ECDHE + 0xc013).
    TlsKeyShareMaterial serverKeys = TlsKeyShareGenerator.Generate(new ushort[] { 0x0017 });
    TlsKeyShareEntry serverEntry = serverKeys.Entries[0];
    byte[] serverRandom = new byte[32];
    RandomNumberGenerator.Fill(serverRandom);

    byte[] serverHello = BuildTls12CbcServerHello(serverRandom);
    byte[] certificate = BuildTls12DummyCertificate();
    byte[] serverKeyExchange = BuildTls12ServerKeyExchange(serverEntry.PublicKey);
    byte[] serverHelloDone = BuildTls12ServerHelloDone();
    stream.Write(WrapRecord(serverHello));
    stream.Write(WrapRecord(certificate));
    stream.Write(WrapRecord(serverKeyExchange));
    stream.Write(WrapRecord(serverHelloDone));

    // ClientKeyExchange + ECDH + master secret + CBC key block (mac 20 + mac 20 + key 16 + key 16).
    byte[] clientKeyExchange = StripRecordHeader(ReadTlsRecord(stream));
    byte[] clientPublic = clientKeyExchange.AsSpan(5, clientKeyExchange[4]).ToArray();

    byte[] premaster = serverEntry.DeriveSharedSecret(clientPublic)
        ?? throw new InvalidOperationException("Server ECDH failed.");
    byte[] masterSecret = Tls12Crypto.DeriveMasterSecret(hash, premaster, clientRandom, serverRandom);
    byte[] seed = new byte[serverRandom.Length + clientRandom.Length];
    serverRandom.CopyTo(seed, 0);
    clientRandom.CopyTo(seed, serverRandom.Length);
    byte[] keyBlock = Tls12Crypto.Prf(hash, masterSecret, "key expansion", seed, 72);
    byte[] clientMacKey = keyBlock.AsSpan(0, 20).ToArray();
    byte[] serverMacKey = keyBlock.AsSpan(20, 20).ToArray();
    byte[] clientKey = keyBlock.AsSpan(40, 16).ToArray();
    byte[] serverKey = keyBlock.AsSpan(56, 16).ToArray();

    // Client CCS + Finished (CBC).
    SkipChangeCipherSpec(stream);
    byte[] clientFinishedRecord = ReadTlsRecord(stream);
    byte[] clientFinishedIv = clientFinishedRecord.AsSpan(5, 16).ToArray();
    byte[] clientFinishedCipher = clientFinishedRecord.AsSpan(5 + 16).ToArray();
    byte[] clientFinishedPlain = Tls12Cbc.DecryptRecord(clientKey, clientMacKey, hash, clientFinishedIv, clientFinishedCipher, 20, out _);

    // Server CCS + Finished (CBC).
    byte[] serverFinishedHash = SHA1.HashData(Concat(
        clientHello, serverHello, certificate, serverKeyExchange, serverHelloDone, clientKeyExchange, clientFinishedPlain));
    byte[] serverVerifyData = Tls12Crypto.DeriveFinished(hash, masterSecret, "server finished", serverFinishedHash);
    byte[] serverFinished = BuildFinished(serverVerifyData);

    stream.Write(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 });
    byte[] serverFinishedIv = new byte[16];
    RandomNumberGenerator.Fill(serverFinishedIv);
    stream.Write(Tls12Cbc.EncryptRecord(serverKey, serverMacKey, hash, serverFinishedIv, 0, 0x16, serverFinished));

    // Application-data padding-oracle probe record.
    byte[] appRecord;
    try
    {
        appRecord = ReadTlsRecord(stream);
    }
    catch (IOException)
    {
        return; // the warm-up connection closes before sending application data
    }

    byte[] appIv = appRecord.AsSpan(5, 16).ToArray();
    byte[] appCipher = appRecord.AsSpan(5 + 16).ToArray();
    Tls12Cbc.DecryptRecord(clientKey, clientMacKey, hash, appIv, appCipher, 20, out bool paddingValid);

    byte alertCode = vulnerable ? (paddingValid ? (byte)20 : (byte)51) : (byte)20;
    stream.Write(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alertCode });
}

static byte[] BuildTls12CbcServerHello(byte[] serverRandom)
{
    var body = new List<byte> { 0x03, 0x03 };
    body.AddRange(serverRandom);
    body.Add(0); // session id length 0
    body.AddRange(new byte[] { 0xc0, 0x13, 0x00 }); // cipher 0xc013 + null compression
    body.AddRange(new byte[] { 0x00, 0x00 }); // no extensions
    return WrapHandshakeMessage(0x02, body);
}

static void CheckLiveCrossProtocolConfusion()
{
    // Real TLS server -> speaks TLS, no finding.
    CrossProtocolConfusionResult tls = RunCrossProtocolConfusionServer(s => {
        ReadTlsRecord(s);
        s.Write(BuildServerHelloForCipher(0x1301));
    }, out Exception? e1, out bool d1);
    Check(d1, "TLS ALPACA server did not finish.");
    Check(e1 is null, $"TLS ALPACA server failed: {e1}");
    Check(tls.SpeaksTls, "A real TLS ServerHello was not recognized as TLS.");
    Check(tls.Findings.Count == 0, "A TLS server was incorrectly flagged as ALPACA-vulnerable.");

    // SMTP server -> non-TLS banner, finding.
    CrossProtocolConfusionResult smtp = RunCrossProtocolConfusionServer(s => {
        ReadTlsRecord(s);
        WriteAscii(s, "220 test ESMTP\r\n");
    }, out Exception? e2, out bool d2);
    Check(d2, "SMTP ALPACA server did not finish.");
    Check(e2 is null, $"SMTP ALPACA server failed: {e2}");
    Check(!smtp.SpeaksTls && smtp.DetectedProtocol == "smtp/ftp", "The SMTP banner was not detected.");
    Check(smtp.Findings.Any(f => f.Cve == "CVE-2021-3618"), "The ALPACA finding was not produced for the SMTP server.");

    // Reflecting server -> echoes the ClientHello, finding with the reflection signal.
    CrossProtocolConfusionResult reflect = RunCrossProtocolConfusionServer(s => {
        s.Write(ReadTlsRecord(s)); // reflect the ClientHello back
    }, out Exception? e3, out bool d3);
    Check(d3, "Reflecting ALPACA server did not finish.");
    Check(e3 is null, $"Reflecting ALPACA server failed: {e3}");
    Check(!reflect.SpeaksTls && reflect.ReflectsClientHello, "The reflected ClientHello was not detected.");
    Check(reflect.Findings.Any(f => f.Cve == "CVE-2021-3618"), "The ALPACA finding was not produced for the reflecting server.");
}

static CrossProtocolConfusionResult RunCrossProtocolConfusionServer(Action<NetworkStream> server, out Exception? serverError, out bool serverDone)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    Exception? error = null;

    var serverTask = Task.Run(() =>
    {
        try
        {
            using TcpClient client = listener.AcceptTcpClient();
            using NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;
            server(stream);
        }
        catch (Exception ex)
        {
            error = ex;
        }
        finally
        {
            listener.Stop();
        }
    });

    CrossProtocolConfusionResult result = CrossProtocolConfusionChecker.Check("127.0.0.1", port, 5000);
    serverDone = serverTask.Wait(5000);
    serverError = error;
    return result;
}

static void CheckHkdf()
{
    // RFC 5869 Test Case 1 (SHA-256).
    byte[] ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
    byte[] salt = Convert.FromHexString("000102030405060708090a0b0c");
    byte[] info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");

    byte[] prk = Hkdf.Extract(HashAlgorithmName.SHA256, salt, ikm);
    Check(Convert.ToHexString(prk).Equals(
            "077709362C2E32DF0DDC3F0DC47BBA6390B6C73BB50F9C3122EC844AD7C2B3E5",
            StringComparison.OrdinalIgnoreCase),
        "HKDF-Extract PRK differs from RFC 5869 Test Case 1.");

    byte[] okm = Hkdf.Expand(HashAlgorithmName.SHA256, prk, info, 42);
    Check(Convert.ToHexString(okm).Equals(
            "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865",
            StringComparison.OrdinalIgnoreCase),
        "HKDF-Expand OKM differs from RFC 5869 Test Case 1.");
}

static bool ContainsBytes(byte[] haystack, byte[] needle)
{
    if (needle.Length == 0)
    {
        return true;
    }

    for (int i = 0; i <= haystack.Length - needle.Length; i++)
    {
        if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
        {
            return true;
        }
    }

    return false;
}

static void CheckRecordParsing()
{
    // Inner plaintext: content || inner type || zero padding.
    byte[] inner = { 0x01, 0x02, 0x03, 0x16, 0x00, 0x00 };
    (byte innerType, byte[] content) = Tls13RecordProtection.SplitInnerPlaintext(inner);
    Check(innerType == 0x16, "Inner content type was not recovered.");
    Check(content.Length == 3 && content[0] == 0x01 && content[2] == 0x03, "Inner content was not recovered.");

    // Certificate message body with two entries and empty request context.
    var body = new List<byte> { 0x00 }; // request context length 0
    body.AddRange(new byte[] { 0x00, 0x00, 0x12 }); // certificate_list length 18
    body.AddRange(new byte[] { 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC, 0x00, 0x00 }); // entry 1
    body.AddRange(new byte[] { 0x00, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00 }); // entry 2

    List<byte[]> certs = Tls13HandshakeParser.ExtractCertificates(body.ToArray());
    Check(certs.Count == 2, "Expected 2 certificates, got " + certs.Count);
    Check(certs[0].Length == 3 && certs[0][0] == 0xAA && certs[0][2] == 0xCC, "First certificate was not extracted correctly.");
    Check(certs[1].Length == 5 && certs[1][0] == 0x11 && certs[1][4] == 0x55, "Second certificate was not extracted correctly.");
}

static void CheckCertificateInfoParsing()
{
    // Generate a self-signed EC P-256 certificate with a SAN, then parse it directly.
    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=test.example", ecdsa, HashAlgorithmName.SHA256);
    var sanBuilder = new SubjectAlternativeNameBuilder();
    sanBuilder.AddDnsName("test.example");
    sanBuilder.AddDnsName("www.test.example");
    request.CertificateExtensions.Add(sanBuilder.Build());

    using X509Certificate2 cert = request.CreateSelfSigned(
        DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    byte[] der = cert.Export(X509ContentType.Cert);

    TlsCertificateInfo info = CertificateParser.Parse(der);
    Check(info.Subject == "test.example", $"Subject was not parsed correctly: '{info.Subject}'.");
    Check(info.SubjectAlternativeNames.Contains("www.test.example"), "SAN dNSName was not parsed.");
    Check(info.PublicKeyAlgorithm == "EC" && info.PublicKeyBits == 256, "EC key algorithm/size was not parsed.");
    Check(info.IsSelfSigned, "Self-signed flag was not set.");
    Check(info.Weaknesses.Count == 1 && info.Weaknesses[0] == "Self-signed", "Self-signed weakness was not detected.");
}

static void CheckCertificateScts()
{
    // Build a self-signed cert with a synthetic signed_certificate_timestamp extension.
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=sct.example", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.11129.2.4.2", BuildSctList(), critical: false));

    using X509Certificate2 cert = request.CreateSelfSigned(
        DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    byte[] der = cert.Export(X509ContentType.Cert);

    List<SctInfo> scts = CertificateParser.ParseScts(der);
    Check(scts.Count == 1, $"Expected 1 SCT, got {scts.Count}.");
    Check(scts[0].Version == 0, "SCT version was not parsed as v1 (0).");
    Check(scts[0].HashAlgorithm == "sha256", "SCT hash algorithm was not sha256.");
    Check(scts[0].SignatureAlgorithm == "ecdsa", "SCT signature algorithm was not ecdsa.");
    Check(scts[0].Timestamp.Year == 2020, "SCT timestamp was not parsed correctly.");
    Check(scts[0].LogId.Length == 64, "SCT log id (32 bytes hex) was not parsed.");
}

static byte[] BuildSctList()
{
    // SerializedSCT: version(1) || log_id(32) || timestamp(8) || extensions || DigitallySigned.
    var sct = new List<byte> { 0x00 }; // version v1
    for (int i = 0; i < 32; i++)
    {
        sct.Add((byte)i);
    }

    long millis = 1_600_000_000_000; // 2020-09-13T12:26:40Z
    for (int i = 7; i >= 0; i--)
    {
        sct.Add((byte)(millis >> (8 * i)));
    }

    sct.AddRange(new byte[] { 0x00, 0x00 }); // extensions length 0
    sct.Add(4); // hash = sha256
    sct.Add(3); // signature = ecdsa
    byte[] signature = new byte[64];
    for (int i = 0; i < signature.Length; i++)
    {
        signature[i] = (byte)(i + 1);
    }
    sct.Add((byte)(signature.Length >> 8));
    sct.Add((byte)signature.Length);
    sct.AddRange(signature);

    var list = new List<byte> { (byte)(sct.Count >> 8), (byte)sct.Count };
    list.AddRange(sct);
    return list.ToArray();
}

static void CheckOcspResponseParsing()
{
    byte[] good = BuildOcspResponse(revoked: false);
    OcspResponseInfo goodInfo = OcspParser.Parse(good);
    Check(goodInfo.ResponseStatus == 0 && goodInfo.ResponseStatusName == "successful", "OCSP response status was not parsed.");
    Check(goodInfo.IsBasicResponse, "OCSP response was not recognized as Basic.");
    Check(goodInfo.CertStatus == "good", "OCSP 'good' status was not parsed.");
    Check(goodInfo.ResponderId.Length == 40, "OCSP responder byKey was not parsed (20 bytes hex).");

    byte[] revoked = BuildOcspResponse(revoked: true);
    OcspResponseInfo revokedInfo = OcspParser.Parse(revoked);
    Check(revokedInfo.CertStatus == "revoked", "OCSP 'revoked' status was not parsed.");
    Check(revokedInfo.RevocationTime.HasValue, "OCSP revocation time was not parsed.");
}

static byte[] BuildOcspResponse(bool revoked)
{
    var basic = new AsnWriter(AsnEncodingRules.DER);
    using (basic.PushSequence()) // BasicOCSPResponse
    {
        using (basic.PushSequence()) // tbsResponseData (ResponseData)
        {
            byte[] keyHash = new byte[20];
            RandomNumberGenerator.Fill(keyHash);
            basic.WriteOctetString(keyHash, new Asn1Tag(TagClass.ContextSpecific, 2)); // responderID byKey

            basic.WriteGeneralizedTime(DateTimeOffset.UtcNow);

            using (basic.PushSequence()) // responses: SEQUENCE OF SingleResponse
            {
                using (basic.PushSequence()) // SingleResponse
                {
                    using (basic.PushSequence()) // certID
                    {
                        using (basic.PushSequence()) // hashAlgorithm (SHA-256)
                        {
                            basic.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1");
                            basic.WriteNull();
                        }
                        basic.WriteOctetString(new byte[32]); // issuerNameHash
                        basic.WriteOctetString(new byte[32]); // issuerKeyHash
                        basic.WriteInteger(12345L); // serialNumber
                    }

                    if (revoked)
                    {
                        using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1))) // [1] RevokedInfo
                        {
                            basic.WriteGeneralizedTime(DateTimeOffset.UtcNow.AddHours(-1));
                        }
                    }
                    else
                    {
                        basic.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0)); // [0] good
                    }

                    basic.WriteGeneralizedTime(DateTimeOffset.UtcNow); // thisUpdate
                }
            }
        }

        using (basic.PushSequence()) // signatureAlgorithm (sha256WithRSA)
        {
            basic.WriteObjectIdentifier("1.2.840.113549.1.1.11");
            basic.WriteNull();
        }
        basic.WriteBitString(new byte[64]); // signature
    }

    byte[] basicDer = basic.Encode();

    var outer = new AsnWriter(AsnEncodingRules.DER);
    using (outer.PushSequence()) // OCSPResponse
    {
        outer.WriteEncodedValue(new byte[] { 0x0A, 0x01, 0x00 }); // ENUMERATED 0 (successful)
        using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0))) // [0] ResponseBytes
        {
            outer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1"); // id-pkix-ocsp-basic
            outer.WriteOctetString(basicDer);
        }
    }

    return outer.Encode();
}

static void CheckCertificateValidator()
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=validator.example", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var sanBuilder = new SubjectAlternativeNameBuilder();
    sanBuilder.AddDnsName("validator.example");
    request.CertificateExtensions.Add(sanBuilder.Build());

    using X509Certificate2 cert = request.CreateSelfSigned(
        DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    byte[] der = cert.Export(X509ContentType.Cert);

    CertificateValidationResult result = CertificateValidator.Validate("validator.example", der);
    Check(result.Leaf is not null && result.Leaf.Subject == "validator.example", "Validator did not parse the leaf.");
    Check(result.Findings.Any(f => f.Name == "Self-signed"), "The self-signed weakness was not surfaced.");
    Check(result.Findings.Any(f => f.Name == "No embedded Certificate Transparency SCTs"), "The missing-SCT finding was not surfaced.");
    Check(result.Findings.Any(f => f.Name == "No OCSP stapling"), "The missing-OCSP finding was not surfaced.");
    Check(!result.Findings.Any(f => f.Name.Contains("Hostname mismatch")), "A matching hostname was incorrectly flagged.");

    CertificateValidationResult mismatch = CertificateValidator.Validate("other.example", der);
    Check(mismatch.Findings.Any(f => f.Name.Contains("Hostname mismatch")), "A hostname mismatch was not flagged.");
}

static void CheckReportSerialization()
{
    var findings = new List<VulnerabilityFinding>
    {
        new VulnerabilityFinding { Cve = "CVE-2016-2183", Name = "SWEET32 (3DES)", Severity = "Medium", Description = "3DES is weak.", Evidence = "Accepted 0x000A" },
        new VulnerabilityFinding { Name = "No OCSP stapling", Severity = "Info", Description = "No stapled OCSP.", Evidence = "" }
    };

    // Plain JSON round-trip (camelCase).
    string json = ReportWriter.ToJson(findings);
    using JsonDocument jsonDoc = JsonDocument.Parse(json);
    Check(jsonDoc.RootElement.GetArrayLength() == 2, "JSON report did not contain 2 findings.");
    Check(jsonDoc.RootElement[0].GetProperty("cve").GetString() == "CVE-2016-2183", "JSON report camelCase CVE was not emitted.");
    Check(jsonDoc.RootElement[1].GetProperty("name").GetString() == "No OCSP stapling", "JSON report name was not emitted.");

    // SARIF structure.
    string sarif = ReportWriter.ToSarif(findings, target: "example.com:443");
    using JsonDocument sarifDoc = JsonDocument.Parse(sarif);
    JsonElement root = sarifDoc.RootElement;
    Check(root.GetProperty("version").GetString() == "2.1.0", "SARIF version was not 2.1.0.");

    JsonElement run = root.GetProperty("runs")[0];
    JsonElement driver = run.GetProperty("tool").GetProperty("driver");
    Check(driver.GetProperty("name").GetString() == "probeEngine", "SARIF tool name was not emitted.");

    JsonElement results = run.GetProperty("results");
    Check(results.GetArrayLength() == 2, "SARIF did not contain 2 results.");

    JsonElement first = results[0];
    Check(first.GetProperty("ruleId").GetString() == "CVE-2016-2183", "SARIF ruleId did not use the CVE.");
    Check(first.GetProperty("level").GetString() == "warning", "SARIF Medium severity did not map to 'warning'.");
    Check(first.GetProperty("locations")[0].GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString() == "example.com:443", "SARIF location was not emitted.");
    Check(first.GetProperty("properties").GetProperty("evidence").GetString() == "Accepted 0x000A", "SARIF evidence property was not emitted.");

    JsonElement second = results[1];
    Check(second.GetProperty("level").GetString() == "note", "SARIF Info severity did not map to 'note'.");
    Check(second.GetProperty("ruleId").GetString() == "No OCSP stapling", "SARIF ruleId without a CVE should fall back to the name.");

    JsonElement rules = driver.GetProperty("rules");
    Check(rules.GetArrayLength() == 2, "SARIF rules array should have 2 distinct rules.");
}

static void CheckVulnerabilityMapper()
{
    var items = new List<CipherSweepItem>
    {
        new CipherSweepItem { CipherVal = 0x000A, Status = "Accepted", CipherName = "TLS_RSA_WITH_3DES_EDE_CBC_SHA" },
        new CipherSweepItem { CipherVal = 0x0004, Status = "Rejected", CipherName = "TLS_RSA_WITH_RC4_128_MD5" },
        new CipherSweepItem { CipherVal = 0x1301, Status = "Accepted", CipherName = "TLS_AES_128_GCM_SHA256" }
    };

    List<VulnerabilityFinding> findings = VulnerabilityMapper.MapCipherSweep(items);
    Check(findings.Count == 1, "Expected 1 finding (only the accepted weak 3DES cipher).");
    Check(findings[0].Cve == "CVE-2016-2183" && findings[0].Name.Contains("SWEET32"), "3DES finding was not mapped to SWEET32.");
    Check(findings[0].Severity == "Medium", "SWEET32 severity is not Medium.");
}

static void CheckResumptionSecrets()
{
    // RFC 8448 section 4: resumption master secret and PSK derived from the Section 3 handshake.
    const ushort cipher = 0x1301; // TLS_AES_128_GCM_SHA256
    byte[] masterSecret = Convert.FromHexString("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
    byte[] transcript = Convert.FromHexString("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d");
    byte[] nonce = Convert.FromHexString("0000");

    byte[] resMaster = Tls13KeySchedule.DeriveResumptionMasterSecret(cipher, masterSecret, transcript);
    Check(Convert.ToHexString(resMaster).Equals(
            "7DF235F2031D2A051287D02B0241B0BFDAF86CC856231F2D5ABA46C434EC196C",
            StringComparison.OrdinalIgnoreCase),
        "resumption_master_secret differs from RFC 8448 section 4.");

    byte[] psk = Tls13KeySchedule.DeriveResumptionPsk(cipher, resMaster, nonce);
    Check(Convert.ToHexString(psk).Equals(
            "4ECD0EB6EC3B4D87F5D6028F922CA4C5851A277FD41311C9E62D2C9492E1C4F3",
            StringComparison.OrdinalIgnoreCase),
        "resumption PSK differs from RFC 8448 section 4.");
}

static void CheckResumptionEarlyKeys()
{
    // RFC 8448 section 4: early secret, binder key, PSK binder, and early traffic secret.
    const ushort cipher = 0x1301; // TLS_AES_128_GCM_SHA256
    byte[] psk = Convert.FromHexString("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");

    byte[] earlySecret = Tls13KeySchedule.DeriveEarlySecret(cipher, psk);
    Check(Convert.ToHexString(earlySecret).Equals(
            "9B2188E9B2FC6D64D71DC329900E20BB41915000F678AA839CBB797CB7D8332C",
            StringComparison.OrdinalIgnoreCase),
        "early_secret differs from RFC 8448 section 4.");

    byte[] binderKey = Tls13KeySchedule.DeriveBinderKey(cipher, earlySecret);
    Check(Convert.ToHexString(binderKey).Equals(
            "69FE131A3BBAD5D63C64EEBCC30E395B9D8107726A13D074E389DBC8A4E47256",
            StringComparison.OrdinalIgnoreCase),
        "binder_key differs from RFC 8448 section 4.");

    byte[] finishedKey = Hkdf.ExpandLabel(HashAlgorithmName.SHA256, binderKey, "finished", Array.Empty<byte>(), 32);
    Check(Convert.ToHexString(finishedKey).Equals(
            "5588673E72CB59C87D220CAFFE94F2DEA9A3B1609F7D50E90A48227DB9ED7EAA",
            StringComparison.OrdinalIgnoreCase),
        "PSK binder finished_key differs from RFC 8448 section 4.");

    byte[] binderHash = Convert.FromHexString("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
    byte[] binder = Hkdf.Hmac(HashAlgorithmName.SHA256, finishedKey, binderHash);
    Check(Convert.ToHexString(binder).Equals(
            "3ADD4FB2D8FDF822A0CA3CF7678EF5E88DAE990141C5924D57BB6FA31B9E5F9D",
            StringComparison.OrdinalIgnoreCase),
        "PSK binder differs from RFC 8448 section 4.");

    byte[] chHash = Convert.FromHexString("08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913");
    byte[] earlyTrafficSecret = Tls13KeySchedule.DeriveEarlyTrafficSecret(cipher, earlySecret, chHash);
    Check(Convert.ToHexString(earlyTrafficSecret).Equals(
            "3FBBE6A60DEB66C30A32795ABA0EFF7EAA10105586E7BE5C09678D63B6CAAB62",
            StringComparison.OrdinalIgnoreCase),
        "client_early_traffic_secret differs from RFC 8448 section 4.");
}

static void CheckNewSessionTicket()
{
    // RFC 8448 section 4 NewSessionTicket: lifetime=30, age_add=0xfad6aac5, nonce=0x0000,
    // ticket=178 bytes, and an early_data extension (max_early_data_size=1024).
    var body = new List<byte>();
    body.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x1e });        // ticket_lifetime = 30
    body.AddRange(new byte[] { 0xfa, 0xd6, 0xaa, 0xc5 });        // ticket_age_add
    body.AddRange(new byte[] { 0x02, 0x00, 0x00 });              // nonce length 2 + nonce 0x0000
    body.AddRange(new byte[] { 0x00, 0xb2 });                    // ticket length 178
    body.AddRange(Enumerable.Repeat((byte)0xAB, 178));           // ticket (opaque)
    body.AddRange(new byte[] { 0x00, 0x08 });                    // extensions length 8
    body.AddRange(new byte[] { 0x00, 0x2a, 0x00, 0x04, 0x00, 0x00, 0x04, 0x00 }); // early_data

    var message = new List<byte> { 0x04 };                       // handshake type NewSessionTicket
    message.AddRange(new byte[] { (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count });
    message.AddRange(body);

    Tls13NewSessionTicket? ticket = Tls13NewSessionTicketParser.Parse(message.ToArray());
    Check(ticket is not null, "NewSessionTicket did not parse.");
    Check(ticket!.TicketLifetime == 30, "ticket_lifetime mismatch.");
    Check(ticket.TicketAgeAdd == 0xfad6aac5, "ticket_age_add mismatch.");
    Check(ticket.TicketNonce.AsSpan().SequenceEqual(new byte[] { 0x00, 0x00 }), "ticket_nonce mismatch.");
    Check(ticket.Ticket.Length == 178, "ticket length mismatch.");
    Check(ticket.Extensions.Count == 1 && ticket.Extensions[0].Type == 0x002a, "early_data extension not parsed.");
}

static byte[] WrapHandshakeRecord(byte handshakeType, List<byte> body)
{
    int handshakeLength = 4 + body.Count;
    var record = new List<byte>
    {
        0x16, 0x03, 0x03, (byte)(handshakeLength >> 8), (byte)handshakeLength,
        handshakeType, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count
    };
    record.AddRange(body);
    return record.ToArray();
}

static void Check(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}
