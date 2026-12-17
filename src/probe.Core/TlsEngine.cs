using System;
using System.Buffers;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Text;
using probe.Core.Serialization;

namespace probe.Core
{
    public class TlsExtension
    {
        public ushort Type { get; set; }
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    public class TlsExtensionInfo
    {
        public ushort Type { get; set; }
        public string TypeName { get; set; } = string.Empty;
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    public class TlsProbeResult
    {
        public string Target { get; set; } = string.Empty;
        /// <summary>
        /// True when a non-HRR ServerHello was observed. This does not mean that
        /// the TLS handshake completed or that the server was authenticated.
        /// A HelloRetryRequest has Success=false and IsHelloRetryRequest=true.
        /// </summary>
        public bool Success { get; set; }
        public long TcpConnectMilliseconds { get; set; }
        public long FirstResponseByteMilliseconds { get; set; }
        public long TotalProbeMilliseconds { get; set; }
        public string RecordType { get; set; } = "Unknown";
        public string HandshakeType { get; set; } = "Unknown";
        /// <summary>
        /// True when the server sent a HelloRetryRequest. Treat this as a retry
        /// signal, not as an ordinary failed probe.
        /// </summary>
        public bool IsHelloRetryRequest { get; set; }
        /// <summary>The raw ServerHello legacy_version field, before the supported_versions extension override.</summary>
        public ushort LegacyVersion { get; set; }
        public ushort NegotiatedVersion { get; set; }
        public string NegotiatedVersionName { get; set; } = string.Empty;
        public ushort NegotiatedCipher { get; set; }
        public string NegotiatedCipherName { get; set; } = string.Empty;
        /// <summary>The ServerHello compression method (0 = null, 1 = DEFLATE).</summary>
        public byte NegotiatedCompression { get; set; }
        public ushort ServerKeyShareGroup { get; set; }
        public byte[] ServerKeyShare { get; set; } = Array.Empty<byte>();
        /// <summary>
        /// The ServerHello legacy_session_id (or the HRR legacy_session_id_echo, which echoes
        /// the client's session id). Used to validate an HRR continuation.
        /// </summary>
        public byte[] SessionId { get; set; } = Array.Empty<byte>();
        /// <summary>The 32-byte ServerHello/HRR random. Enables weak-entropy detection across connections.</summary>
        public byte[] ServerRandom { get; set; } = Array.Empty<byte>();
        /// <summary>
        /// The raw ServerHello/HRR handshake message (type + length + body), excluding the record
        /// header. Retained so the TLS 1.3 transcript hash can be computed.
        /// </summary>
        public byte[] RawHandshakeMessage { get; set; } = Array.Empty<byte>();
        public string AlertLevel { get; set; } = string.Empty;
        public string AlertDescription { get; set; } = string.Empty;
        public byte AlertCode { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public List<TlsExtensionInfo> Extensions { get; set; } = new();
    }

    /// <summary>
    /// Result of a full ClientHello probe that retains the connection across a possible
    /// HelloRetryRequest, so the handshake state and key material are available to the caller.
    /// </summary>
    public sealed class TlsHandshakeResult
    {
        public bool Success { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public bool HelloRetryRequestOccurred { get; set; }
        public TlsProbeResult? HelloRetryRequest { get; set; }
        public TlsProbeResult? ServerHello { get; set; }
        /// <summary>The client's retained key share for the group the server selected.</summary>
        public TlsKeyShareEntry? SelectedKeyShare { get; set; }
        /// <summary>The raw ECDH shared secret (X25519 or NIST x-coordinate), when derivation succeeded.</summary>
        public byte[]? EcdhSecret { get; set; }
        /// <summary>The transcript hash through ServerHello, used to derive the handshake keys.</summary>
        public byte[]? TranscriptHash { get; set; }
        /// <summary>Handshake traffic keys/IVs derived from the ECDH secret and transcript.</summary>
        public Tls13HandshakeKeys? HandshakeKeys { get; set; }
        /// <summary>Decrypted post-ServerHello handshake messages (EncryptedExtensions, Certificate, etc.).</summary>
        public Tls13DecryptedHandshake? DecryptedHandshake { get; set; }
        /// <summary>True when the server's Finished verify_data matched the computed transcript MAC.</summary>
        public bool FinishedVerified { get; set; }
        /// <summary>True when the server requested client authentication (sent a CertificateRequest).</summary>
        public bool CertificateRequested { get; set; }
        /// <summary>True when a client Certificate + CertificateVerify flight was sent in response to a CertificateRequest.</summary>
        public bool ClientCertificateSent { get; set; }
        /// <summary>The server's parsed ECDSA CertificateVerify signature (r, s, and signed message hash z), when present.</summary>
        public EcdsaSignature? ServerEcdsaSignature { get; set; }
        /// <summary>The client's Finished handshake message (sent to complete the handshake).</summary>
        public byte[]? ClientFinished { get; set; }
        /// <summary>Application traffic keys derived after the handshake (for post-handshake records).</summary>
        public Tls13ApplicationKeys? ApplicationKeys { get; set; }
        /// <summary>Raw NewSessionTicket messages received after the client Finished (proves the handshake completed).</summary>
        public List<byte[]> NewSessionTickets { get; set; } = new();
        /// <summary>Parsed NewSessionTicket messages with their derived resumption PSKs.</summary>
        public List<Tls13NewSessionTicket> ParsedNewSessionTickets { get; set; } = new();
        /// <summary>resumption_master_secret (RFC 8446 section 7.1), from which resumption PSKs are derived.</summary>
        public byte[]? ResumptionMasterSecret { get; set; }
        public byte[] ClientHello1 { get; set; } = Array.Empty<byte>();
        public byte[] ClientHello2 { get; set; } = Array.Empty<byte>();
        public long TcpConnectMilliseconds { get; set; }
        public long FirstResponseByteMilliseconds { get; set; }
        public long TotalMilliseconds { get; set; }
    }

    /// <summary>Result of a PSK resumption (0-RTT) probe: whether the PSK and early data were accepted.</summary>
    public sealed class Tls13ResumptionProbeResult
    {
        public bool Success { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        /// <summary>True when the ServerHello carried a pre_shared_key extension (the offered PSK was accepted).</summary>
        public bool PskAccepted { get; set; }
        /// <summary>True when EncryptedExtensions carried the early_data extension (the server accepted 0-RTT data).</summary>
        public bool EarlyDataAccepted { get; set; }
        public ushort NegotiatedCipher { get; set; }
    }

    /// <summary>A built 0-RTT flight: the ClientHello record and early-data record, ready to send byte-identically for replay testing.</summary>
    public sealed class Tls13ZeroRttFlight
    {
        public byte[] ClientHelloRecord { get; init; } = Array.Empty<byte>();
        public byte[] EarlyDataRecord { get; init; } = Array.Empty<byte>();
        public byte[] HandshakeMessage { get; init; } = Array.Empty<byte>();
        public TlsKeyShareMaterial KeyShareMaterial { get; init; } = new();
    }

    /// <summary>A single raw TLS record (5-byte header retained plus payload).</summary>
    public sealed class TlsRawRecord
    {
        public byte Type { get; init; }
        public byte[] Header { get; init; } = Array.Empty<byte>();
        public byte[] Payload { get; init; } = Array.Empty<byte>();
    }

    public class CipherSweepItem
    {
        public string CipherName { get; set; } = string.Empty;
        public ushort CipherVal { get; set; }
        public string HexCode { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;
    }

    public static class TlsEngine
    {
        private delegate void ExtensionWriteCallback(ref TlsSpanWriter writer);
        private static readonly object SerializerSync = new();

        /// <summary>Dummy ChangeCipherSpec record sent after the ClientHello in TLS 1.3 compatibility mode.</summary>
        private static readonly byte[] ChangeCipherSpec = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };

        private static readonly ushort[] GreaseValues = {
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
            0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA
        };
        private static readonly ITlsExtensionSerializer[] BuiltInSerializers = new ITlsExtensionSerializer[]
        {
            new GreaseExtensionSerializer(),
            new SniExtensionSerializer(),
            new SupportedGroupsExtensionSerializer(),
            new SignatureAlgorithmsExtensionSerializer(),
            new AlpnExtensionSerializer(),
            new KeyShareExtensionSerializer(),
            new PskKeyExchangeModesExtensionSerializer(),
            new SupportedVersionsExtensionSerializer(),
            new EcPointFormatsExtensionSerializer(),
            new StatusRequestExtensionSerializer(),
            new PaddingExtensionSerializer()
        };
        private static readonly List<ITlsExtensionSerializer> CustomSerializers = new();

        /// <summary>
        /// The fixed 32-byte server random sent by a TLS 1.3 server in a HelloRetryRequest.
        /// Per RFC 8446 section 4.1.3, this is the SHA-256 hash of the ASCII string
        /// "HelloRetryRequest".
        /// </summary>
        public static readonly byte[] HelloRetryRequestRandom = {
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
            0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
            0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
        };

        public static bool IsHelloRetryRequestRandom(ReadOnlySpan<byte> serverRandom)
        {
            if (serverRandom.Length < HelloRetryRequestRandom.Length)
            {
                return false;
            }

            for (int i = 0; i < HelloRetryRequestRandom.Length; i++)
            {
                if (serverRandom[i] != HelloRetryRequestRandom[i])
                {
                    return false;
                }
            }

            return true;
        }

        private static ushort GetRandomGrease()
        {
            return GreaseValues[RandomNumberGenerator.GetInt32(GreaseValues.Length)];
        }

        public static IReadOnlyList<ITlsExtensionSerializer> RegisteredSerializers
        {
            get
            {
                lock (SerializerSync)
                {
                    return GetEffectiveSerializersNoLock().AsReadOnly();
                }
            }
        }

        public static void RegisterSerializer(ITlsExtensionSerializer serializer)
        {
            if (serializer is null)
            {
                throw new ArgumentNullException(nameof(serializer));
            }

            lock (SerializerSync)
            {
                int existingIndex = CustomSerializers.FindIndex(s => s.ExtensionType == serializer.ExtensionType);
                if (existingIndex >= 0)
                {
                    CustomSerializers.RemoveAt(existingIndex);
                }

                CustomSerializers.Add(serializer);
            }
        }

        public static bool UnregisterSerializer(ushort extensionType)
        {
            lock (SerializerSync)
            {
                int existingIndex = CustomSerializers.FindIndex(s => s.ExtensionType == extensionType);
                if (existingIndex < 0)
                {
                    return false;
                }

                CustomSerializers.RemoveAt(existingIndex);
                return true;
            }
        }

        public static void ResetSerializers()
        {
            lock (SerializerSync)
            {
                CustomSerializers.Clear();
            }
        }

        public static TlsExtension CreateSniExtension(string hostName)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteSni(ref writer, hostName));
        }

        public static TlsExtension CreateSupportedVersionsExtension(ushort[] versions)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteSupportedVersions(ref writer, versions));
        }

        public static TlsExtension CreateSupportedGroupsExtension(ushort[] groups)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteSupportedGroups(ref writer, groups));
        }

        public static TlsExtension CreateSignatureAlgorithmsExtension(ushort[] schemes)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteSignatureAlgorithms(ref writer, schemes));
        }

        public static TlsExtension CreateAlpnExtension(string[] protocols)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteAlpn(ref writer, protocols));
        }

        public static TlsExtension CreateKeyShareExtension(TlsKeyShareEntry[] entries)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteKeyShare(ref writer, entries));
        }

        public static TlsExtension CreatePskKeyExchangeModesExtension(byte[] modes)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WritePskKeyExchangeModes(ref writer, modes));
        }

        public static TlsExtension CreateEcPointFormatsExtension()
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteEcPointFormats(ref writer));
        }

        public static TlsExtension CreateStatusRequestExtension()
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteStatusRequest(ref writer));
        }

        public static string GetAlertDescriptionName(byte code)
        {
            switch (code)
            {
                case 0:   return "close_notify";
                case 10:  return "unexpected_message";
                case 20:  return "bad_record_mac";
                case 21:  return "decryption_failed_RESERVED";
                case 22:  return "record_overflow";
                case 30:  return "decompression_failure";
                case 40:  return "handshake_failure";
                case 41:  return "no_certificate_RESERVED";
                case 42:  return "bad_certificate";
                case 43:  return "unsupported_certificate";
                case 44:  return "certificate_revoked";
                case 45:  return "certificate_expired";
                case 46:  return "certificate_unknown";
                case 47:  return "illegal_parameter";
                case 48:  return "unknown_ca";
                case 49:  return "access_denied";
                case 50:  return "decode_error";
                case 51:  return "decrypt_error";
                case 60:  return "export_restriction_RESERVED";
                case 70:  return "protocol_version";
                case 71:  return "insufficient_security";
                case 80:  return "internal_error";
                case 86:  return "inappropriate_fallback";
                case 90:  return "user_canceled";
                case 100: return "no_renegotiation";
                case 109: return "missing_extension";
                case 110: return "unsupported_extension";
                case 111: return "certificate_unobtainable_RESERVED";
                case 112: return "unrecognized_name";
                case 113: return "bad_certificate_status_response";
                case 114: return "bad_certificate_hash_value";
                case 115: return "unknown_psk_identity";
                case 116: return "certificate_required";
                case 120: return "no_application_protocol";
                default:  return $"unknown_alert_{code}";
            }
        }

        public static string GetCipherSuiteName(ushort value)
        {
            switch (value)
            {
                case 0x1301: return "TLS_AES_128_GCM_SHA256";
                case 0x1302: return "TLS_AES_256_GCM_SHA384";
                case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
                case 0xc02b: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
                case 0xc02c: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
                case 0xc02f: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
                case 0xc030: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
                case 0xcca9: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
                case 0xcca8: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
                case 0x009c: return "TLS_RSA_WITH_AES_128_GCM_SHA256";
                case 0x009d: return "TLS_RSA_WITH_AES_256_GCM_SHA384";
                case 0x002f: return "TLS_RSA_WITH_AES_128_CBC_SHA";
                case 0x0035: return "TLS_RSA_WITH_AES_256_CBC_SHA";
                case 0xc013: return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA";
                case 0xc014: return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA";
                case 0x5600: return "TLS_FALLBACK_SCSV";
                default:
                    if ((value & 0x0F0F) == 0x0A0A) return $"TLS_GREASE_0x{value:X4}";
                    return $"unknown_cipher_0x{value:X4}";
            }
        }

        public static string GetTlsVersionName(ushort value)
        {
            switch (value)
            {
                case 0x0304: return "TLSv1.3";
                case 0x0303: return "TLSv1.2";
                case 0x0302: return "TLSv1.1";
                case 0x0301: return "TLSv1.0";
                case 0x0300: return "SSLv3";
                default: return $"unknown_version_0x{value:X4}";
            }
        }
        
        public static string GetGroupName(ushort value)
        {
            switch (value)
            {
                case 0x001d: return "x25519";
                case 0x0017: return "secp256r1";
                case 0x0018: return "secp384r1";
                case 0x0019: return "secp521r1";
                case 0x0100: return "ffdhe2048";
                case 0x0101: return "ffdhe3072";
                case 0x0102: return "ffdhe4096";
                default:
                    if ((value & 0x0F0F) == 0x0A0A) return $"GREASE_0x{value:X4}";
                    return $"unknown_group_0x{value:X4}";
            }
        }

        public static string GetExtensionName(ushort type)
        {
            switch (type)
            {
                case 0:  return "server_name";
                case 1:  return "max_fragment_length";
                case 5:  return "status_request";
                case 10: return "supported_groups";
                case 11: return "ec_point_formats";
                case 13: return "signature_algorithms";
                case 16: return "application_layer_protocol_negotiation";
                case 18: return "signed_certificate_timestamp";
                case 21: return "padding";
                case 23: return "extended_master_secret";
                case 43: return "supported_versions";
                case 44: return "cookie";
                case 45: return "psk_key_exchange_modes";
                case 51: return "key_share";
                case 65281: return "renegotiation_info";
                default:
                    if ((type & 0x0F0F) == 0x0A0A) return "GREASE";
                    return $"unknown_extension_0x{type:X4}";
            }
        }

        private static int SerializeClientHelloPass(TlsProfile profile, Span<byte> buffer, int paddingSize, TlsKeyShareMaterial keyShare)
        {
            var writer = new TlsSpanWriter(buffer);
            
            writer.WriteByte(0x16); // Handshake
            writer.WriteUInt16BigEndian(0x0301); // TLS 1.0 Wrapper
            int recordLenPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            
            int handshakeStart = writer.Position;
            writer.WriteByte(0x01); // ClientHello
            int handshakeLenPos = writer.Position;
            writer.WriteUInt24BigEndian(0);
            
            writer.WriteUInt16BigEndian(profile.LegacyVersion); // Client Version (legacy_version)
            
            Span<byte> randomBytes = stackalloc byte[32];
            if (profile.ClientRandom is { Length: 32 } clientRandom)
            {
                clientRandom.CopyTo(randomBytes);
            }
            else
            {
                RandomNumberGenerator.Fill(randomBytes);
            }
            writer.WriteBytes(randomBytes);

            if (profile.SessionId is { } sessionId)
            {
                // A non-null SessionId is written verbatim (including an empty array -> empty session id).
                writer.WriteByte((byte)sessionId.Length);
                writer.WriteBytes(sessionId);
            }
            else
            {
                writer.WriteByte(32); // Session ID len
                Span<byte> sid = stackalloc byte[32];
                RandomNumberGenerator.Fill(sid);
                writer.WriteBytes(sid);
            }
            
            // Ciphers
            int cipherCount = profile.CipherSuites.Length + (profile.EnableGrease ? 1 : 0);
            writer.WriteUInt16BigEndian((ushort)(cipherCount * 2));
            if (profile.EnableGrease) writer.WriteUInt16BigEndian(GetRandomGrease());
            foreach (var c in profile.CipherSuites) writer.WriteUInt16BigEndian(c);
            
            // Compression
            writer.WriteByte((byte)profile.CompressionMethods.Length);
            writer.WriteBytes(profile.CompressionMethods);
            
            // Extensions
            int extensionsLenPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            int extensionsStart = writer.Position;
            
            string sniName = profile.Sni ?? "";
            if (IPAddress.TryParse(sniName, out _)) sniName = "";
            var context = new TlsExtensionSerializationContext
            {
                Profile = profile,
                SanitizedSni = sniName,
                GreaseValue = profile.EnableGrease ? GetRandomGrease() : (ushort)0,
                PaddingSize = paddingSize,
                KeyShareMaterial = keyShare
            };

            foreach (var serializer in GetOrderedSerializers(profile, context))
            {
                WriteExtension(ref writer, serializer.Serialize(profile, context));
            }

            writer.BackpatchUInt16(extensionsLenPos, (ushort)(writer.Position - extensionsStart));
            
            int totalHandshakeLen = writer.Position - handshakeStart - 4;
            buffer[handshakeLenPos] = (byte)(totalHandshakeLen >> 16);
            buffer[handshakeLenPos + 1] = (byte)(totalHandshakeLen >> 8);
            buffer[handshakeLenPos + 2] = (byte)totalHandshakeLen;

            writer.BackpatchUInt16(recordLenPos, (ushort)(writer.Position - recordLenPos - 2));

            return writer.Position;
        }

        public static byte[] BuildClientHello(TlsProfile profile)
        {
            return BuildClientHello(profile, out _);
        }

        public static byte[] BuildClientHello(TlsProfile profile, out TlsKeyShareMaterial keyShareMaterial)
        {
            keyShareMaterial = TlsKeyShareGenerator.Generate(profile.KeyShareGroups ?? profile.SupportedGroups);

            byte[] buffer = ArrayPool<byte>.Shared.Rent(8192);
            try
            {
                int length = SerializeClientHelloPass(profile, buffer, 0, keyShareMaterial);
                
                if (profile.PaddingTargetSize > 0)
                {
                    int handshakeSize = length - 5; // minus record header
                    int neededPadding = profile.PaddingTargetSize - handshakeSize - 4; // 4 bytes for padding extension header
                    if (neededPadding >= 0)
                    {
                        length = SerializeClientHelloPass(profile, buffer, neededPadding, keyShareMaterial);
                    }
                }
                
                return buffer.AsSpan(0, length).ToArray();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        public static TlsProbeResult ParseResponse(ReadOnlySpan<byte> buffer)
        {
            var result = new TlsProbeResult { Success = false };
            var reader = new TlsSpanReader(buffer);

            while (reader.Remaining >= 5)
            {
                byte recordType = reader.ReadByte();
                ushort version = reader.ReadUInt16BigEndian();
                ushort length = reader.ReadUInt16BigEndian();

                if (reader.Remaining < length)
                {
                    result.ErrorMessage = $"Incomplete record. Expected {length}, got {reader.Remaining}";
                    break;
                }

                var recordData = reader.ReadBytes(length);

                if (recordType == 21) // Alert
                {
                    result.RecordType = "Alert";
                    if (recordData.Length >= 2)
                    {
                        result.AlertLevel = recordData[0] == 2 ? "Fatal" : "Warning";
                        result.AlertCode = recordData[1];
                        result.AlertDescription = GetAlertDescriptionName(result.AlertCode);
                        result.ErrorMessage = $"TLS Alert: {result.AlertLevel} - {result.AlertDescription}";
                    }
                    return result;
                }
                else if (recordType == 22) // Handshake
                {
                    result.RecordType = "Handshake";
                    if (recordData.Length < 4)
                    {
                        return FailParse(result, "Handshake record is shorter than its 4-byte header.");
                    }

                    var hsReader = new TlsSpanReader(recordData);
                    byte handshakeType = hsReader.ReadByte();
                    uint handshakeLen = hsReader.ReadUInt24BigEndian();

                    if (handshakeType != 2)
                    {
                        // Not a ServerHello/HelloRetryRequest. Skip this handshake message and
                        // continue scanning any subsequent records still in the buffer.
                        continue;
                    }

                    result.RawHandshakeMessage = recordData.ToArray();

                    // A TLS 1.3 ServerHello/HelloRetryRequest is never fragmented across records,
                    // so its declared body length must fit within this record's payload.
                    if (handshakeLen > hsReader.Remaining)
                    {
                        return FailParse(result,
                            $"Handshake body declares {handshakeLen} bytes but only {hsReader.Remaining} remain in the record.");
                    }

                    int handshakeEnd = hsReader.Position + (int)handshakeLen;

                    if (hsReader.Remaining < 2)
                    {
                        return FailParse(result, "ServerHello legacy_version is truncated.");
                    }

                    result.NegotiatedVersion = hsReader.ReadUInt16BigEndian();
                    result.NegotiatedVersionName = GetTlsVersionName(result.NegotiatedVersion);
                    result.LegacyVersion = result.NegotiatedVersion;

                    if (hsReader.Remaining < 32)
                    {
                        return FailParse(result, "ServerHello random is truncated.");
                    }

                    ReadOnlySpan<byte> serverRandom = hsReader.ReadBytes(32);
                    result.ServerRandom = serverRandom.ToArray();
                    bool isHelloRetryRequest = IsHelloRetryRequestRandom(serverRandom);

                    if (hsReader.Remaining < 1)
                    {
                        return FailParse(result, "ServerHello session id length is truncated.");
                    }

                    byte sidLen = hsReader.ReadByte();
                    if (hsReader.Remaining < sidLen)
                    {
                        return FailParse(result, "ServerHello session id is truncated.");
                    }

                    result.SessionId = hsReader.ReadBytes(sidLen).ToArray();

                    if (hsReader.Remaining < 2)
                    {
                        return FailParse(result, "ServerHello cipher suite is truncated.");
                    }

                    result.NegotiatedCipher = hsReader.ReadUInt16BigEndian();
                    result.NegotiatedCipherName = GetCipherSuiteName(result.NegotiatedCipher);

                    if (hsReader.Remaining < 1)
                    {
                        return FailParse(result, "ServerHello compression method is truncated.");
                    }

                    result.NegotiatedCompression = hsReader.ReadByte();

                    // Extensions are optional in TLS 1.2 but present in every TLS 1.3 handshake.
                    if (hsReader.Position < handshakeEnd)
                    {
                        if (hsReader.Remaining < 2)
                        {
                            return FailParse(result, "ServerHello extensions length is truncated.");
                        }

                        ushort extensionsLen = hsReader.ReadUInt16BigEndian();
                        int extEnd = hsReader.Position + extensionsLen;
                        if (extEnd > handshakeEnd)
                        {
                            return FailParse(result,
                                $"ServerHello extensions length {extensionsLen} exceeds the handshake body.");
                        }

                        while (hsReader.Position + 4 <= extEnd)
                        {
                            ushort extType = hsReader.ReadUInt16BigEndian();
                            ushort extLen = hsReader.ReadUInt16BigEndian();

                            if (hsReader.Position + extLen > extEnd)
                            {
                                return FailParse(result,
                                    $"Extension 0x{extType:X4} length {extLen} exceeds the extensions block.");
                            }

                            var extData = hsReader.ReadBytes(extLen);
                            result.Extensions.Add(new TlsExtensionInfo
                            {
                                Type = extType,
                                TypeName = GetExtensionName(extType),
                                Data = extData.ToArray()
                            });

                            if (extType == 0x002b && extData.Length >= 2) // supported_versions
                            {
                                ushort selectedVer = (ushort)((extData[0] << 8) | extData[1]);
                                result.NegotiatedVersion = selectedVer;
                                result.NegotiatedVersionName = GetTlsVersionName(selectedVer);
                            }
                            else if (extType == 0x0033) // key_share
                            {
                                // ServerHello: group (2) + key length (2) + key bytes.
                                // HelloRetryRequest: group (2) only, no key bytes.
                                if (extData.Length < 2) continue;

                                var ksReader = new TlsSpanReader(extData);
                                result.ServerKeyShareGroup = ksReader.ReadUInt16BigEndian();
                                if (ksReader.Remaining >= 2)
                                {
                                    ushort keyLen = ksReader.ReadUInt16BigEndian();
                                    if (ksReader.Remaining >= keyLen)
                                    {
                                        result.ServerKeyShare = ksReader.ReadBytes(keyLen).ToArray();
                                    }
                                }
                            }
                        }
                    }

                    // Only after every field parsed cleanly do we classify the outcome.
                    result.HandshakeType = isHelloRetryRequest ? "HelloRetryRequest" : "ServerHello";
                    result.IsHelloRetryRequest = isHelloRetryRequest;
                    result.Success = !isHelloRetryRequest;
                    return result;
                }
            }

            if (string.IsNullOrEmpty(result.ErrorMessage))
                result.ErrorMessage = "No ServerHello or Alert records found.";

            return result;
        }

        private static TlsProbeResult FailParse(TlsProbeResult result, string message)
        {
            result.Success = false;
            result.ErrorMessage = message;
            return result;
        }

        /// <summary>
        /// Owns a TCP connection for the duration of a probe or handshake, keeping the socket
        /// open across a possible HelloRetryRequest continuation.
        /// </summary>
        internal sealed class TlsConnection : IDisposable
        {
            private readonly TcpClient _tcp;
            private readonly NetworkStream _stream;
            private readonly Stopwatch _totalStopwatch;
            private readonly int _readTimeoutMs;
            private bool _firstByteCaptured;

            public long TcpConnectMilliseconds { get; }
            public long FirstResponseByteMilliseconds { get; private set; }
            public long TotalMilliseconds => _totalStopwatch.ElapsedMilliseconds;

            private TlsConnection(TcpClient tcp, NetworkStream stream, int timeoutMs, long connectMilliseconds)
            {
                _tcp = tcp;
                _stream = stream;
                _stream.WriteTimeout = timeoutMs;
                _stream.ReadTimeout = timeoutMs;
                _readTimeoutMs = timeoutMs;
                TcpConnectMilliseconds = connectMilliseconds;
                _totalStopwatch = Stopwatch.StartNew();
            }

            /// <summary>Temporarily changes the socket read timeout (used when draining post-handshake records).</summary>
            public void SetReadTimeout(int ms) => _stream.ReadTimeout = ms;

            /// <summary>Restores the socket read timeout to its original value.</summary>
            public void ResetReadTimeout() => _stream.ReadTimeout = _readTimeoutMs;

            public static TlsConnection Connect(string host, int port, int timeoutMs)
            {
                var tcp = new TcpClient();
                var connectStopwatch = Stopwatch.StartNew();
                var connectTask = tcp.ConnectAsync(host, port);
                if (!connectTask.Wait(timeoutMs))
                {
                    tcp.Dispose();
                    throw new TimeoutException("TCP connection timeout");
                }

                connectStopwatch.Stop();
                tcp.NoDelay = true;
                var stream = tcp.GetStream();
                return new TlsConnection(tcp, stream, timeoutMs, connectStopwatch.ElapsedMilliseconds);
            }

            /// <summary>Adopts an already-connected stream (e.g. after a STARTTLS upgrade) into a TLS connection.</summary>
            public static TlsConnection FromStream(TcpClient tcp, NetworkStream stream, int timeoutMs, long connectMilliseconds)
            {
                return new TlsConnection(tcp, stream, timeoutMs, connectMilliseconds);
            }

            /// <summary>
            /// Sends a ClientHello and assembles TLS records until a terminal response
            /// (ServerHello, HelloRetryRequest, or Alert) is available.
            /// </summary>
            public byte[] SendAndRead(ReadOnlySpan<byte> clientHello)
            {
                _stream.Write(clientHello);
                // TLS 1.3 compatibility mode: the client sends a dummy ChangeCipherSpec
                // (RFC 8446 appendix D.4). Servers simply drop it, so its exact placement
                // relative to the flight is not security-relevant.
                _stream.Write(ChangeCipherSpec);
                return ReadUntilServerHello();
            }

            /// <summary>Reads TLS records until a terminal ServerHello/HelloRetryRequest or Alert arrives.</summary>
            public byte[] ReadUntilServerHello()
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(32768);
                try
                {
                    int totalBytesRead = 0;
                    const int MaxRecords = 16;

                    for (int recordCount = 0; recordCount < MaxRecords; recordCount++)
                    {
                        if (totalBytesRead + 5 > buffer.Length)
                        {
                            break;
                        }

                        int headerRead = 0;
                        while (headerRead < 5)
                        {
                            int n = _stream.Read(buffer, totalBytesRead + headerRead, 5 - headerRead);
                            if (n <= 0)
                            {
                                headerRead = -1;
                                break;
                            }

                            if (!_firstByteCaptured)
                            {
                                FirstResponseByteMilliseconds = _totalStopwatch.ElapsedMilliseconds;
                                _firstByteCaptured = true;
                            }

                            headerRead += n;
                        }

                        if (headerRead < 0)
                        {
                            break; // connection closed mid-header; parse what we have so far
                        }

                        int headerOffset = totalBytesRead;
                        ushort recLen = (ushort)((buffer[headerOffset + 3] << 8) | buffer[headerOffset + 4]);
                        totalBytesRead += 5;

                        if (headerOffset + 5 + recLen > buffer.Length)
                        {
                            break; // declared record length would overflow the buffer
                        }

                        while (totalBytesRead < headerOffset + 5 + recLen)
                        {
                            int n = _stream.Read(buffer, totalBytesRead, headerOffset + 5 + recLen - totalBytesRead);
                            if (n <= 0)
                            {
                                break;
                            }

                            totalBytesRead += n;
                        }

                        byte recordType = buffer[headerOffset];
                        if (recordType == 21)
                        {
                            break; // Alert is terminal
                        }

                        if (recordType == 22 && totalBytesRead >= headerOffset + 6)
                        {
                            byte handshakeType = buffer[headerOffset + 5];
                            if (handshakeType == 2)
                            {
                                break; // ServerHello / HelloRetryRequest is terminal
                            }
                        }
                    }

                    return buffer.AsSpan(0, totalBytesRead).ToArray();
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }

            public void Dispose()
            {
                _tcp.Dispose();
            }

            /// <summary>Reads a single raw TLS record (header + payload). Returns null at end of stream.</summary>
            public TlsRawRecord? ReadRawRecord()
            {
                byte[] header = new byte[5];
                int read = 0;
                while (read < 5)
                {
                    int n = _stream.Read(header, read, 5 - read);
                    if (n <= 0)
                    {
                        return null;
                    }

                    read += n;
                }

                int length = (header[3] << 8) | header[4];
                byte[] payload = new byte[length];
                int payloadRead = 0;
                while (payloadRead < length)
                {
                    int n = _stream.Read(payload, payloadRead, length - payloadRead);
                    if (n <= 0)
                    {
                        break;
                    }

                    payloadRead += n;
                }

                return new TlsRawRecord { Type = header[0], Header = header, Payload = payload.AsSpan(0, payloadRead).ToArray() };
            }

            /// <summary>Writes raw bytes to the connection.</summary>
            public void SendRaw(ReadOnlySpan<byte> bytes)
            {
                _stream.Write(bytes);
            }
        }

        public static TlsProbeResult PerformProbe(string host, int port, ReadOnlySpan<byte> clientHello, int timeoutMs = 5000)
        {
            var result = new TlsProbeResult { Target = $"{host}:{port}" };
            try
            {
                using var connection = TlsConnection.Connect(host, port, timeoutMs);
                byte[] response = connection.SendAndRead(clientHello);

                var parsed = ParseResponse(response);
                parsed.Target = result.Target;
                parsed.TcpConnectMilliseconds = connection.TcpConnectMilliseconds;
                parsed.FirstResponseByteMilliseconds = connection.FirstResponseByteMilliseconds;
                parsed.TotalProbeMilliseconds = connection.TotalMilliseconds;
                return parsed;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
                return result;
            }
        }

        /// <summary>
        /// Performs a STARTTLS protocol upgrade (SMTP/IMAP/POP3/FTP/LDAP/XMPP/PostgreSQL) and then a
        /// raw ClientHello probe over the upgraded connection.
        /// </summary>
        public static Transport.StartTlsProbeResult PerformStartTlsProbe(string host, int port, Transport.StartTlsProtocol protocol, ReadOnlySpan<byte> clientHello, int timeoutMs = 5000)
        {
            var result = new Transport.StartTlsProbeResult
            {
                Target = $"{host}:{port}",
                Protocol = Transport.StartTlsNegotiator.GetProtocolName(protocol)
            };

            Transport.StartTlsResult startTls = Transport.StartTlsNegotiator.Negotiate(host, port, protocol, timeoutMs);
            result.StartTlsSucceeded = startTls.Success;
            result.Banner = startTls.Banner;
            result.Conversation = startTls.Conversation;
            if (!startTls.Success || startTls.Client is null || startTls.Stream is null)
            {
                result.ErrorMessage = startTls.ErrorMessage;
                return result;
            }

            try
            {
                using var connection = TlsConnection.FromStream(startTls.Client, startTls.Stream, timeoutMs, startTls.ConnectMilliseconds);
                byte[] response = connection.SendAndRead(clientHello);
                var parsed = ParseResponse(response);
                parsed.Target = result.Target;
                parsed.TcpConnectMilliseconds = connection.TcpConnectMilliseconds;
                parsed.FirstResponseByteMilliseconds = connection.FirstResponseByteMilliseconds;
                parsed.TotalProbeMilliseconds = connection.TotalMilliseconds;
                result.TlsResult = parsed;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        /// <summary>
        /// Performs a full ClientHello probe on a single connection, handling a HelloRetryRequest
        /// by sending a conforming second ClientHello, and retaining the key material and derived
        /// raw ECDH secret for the selected share.
        /// </summary>
        public static TlsHandshakeResult PerformHandshake(string host, int port, TlsProfile profile, int timeoutMs = 15000)
        {
            var result = new TlsHandshakeResult();
            try
            {
                byte[] clientRandom = new byte[32];
                RandomNumberGenerator.Fill(clientRandom);
                byte[] clientSessionId = new byte[32];
                RandomNumberGenerator.Fill(clientSessionId);

                var ch1Profile = profile.Clone();
                ch1Profile.ClientRandom = clientRandom;
                ch1Profile.SessionId = clientSessionId;

                byte[] clientHello1 = BuildClientHello(ch1Profile, out TlsKeyShareMaterial material1);
                result.ClientHello1 = clientHello1;

                using (var connection = TlsConnection.Connect(host, port, timeoutMs))
                {
                    var parsed1 = ParseResponse(connection.SendAndRead(clientHello1));

                    if (parsed1.IsHelloRetryRequest)
                    {
                        result.HelloRetryRequestOccurred = true;
                        result.HelloRetryRequest = parsed1;

                        string? hrrError = ValidateHelloRetryRequest(parsed1, ch1Profile, clientSessionId);
                        if (hrrError is not null)
                        {
                            result.ErrorMessage = hrrError;
                        }
                        else
                        {
                            TlsProfile ch2Profile = BuildClientHello2(ch1Profile, parsed1, clientRandom);
                            byte[] clientHello2 = BuildClientHello(ch2Profile, out TlsKeyShareMaterial material2);
                            result.ClientHello2 = clientHello2;

                            var parsed2 = ParseResponse(connection.SendAndRead(clientHello2));

                            if (parsed2.IsHelloRetryRequest)
                            {
                                result.ErrorMessage = "Server sent a second HelloRetryRequest; rejecting.";
                            }
                            else if (!parsed2.Success)
                            {
                                result.ErrorMessage = $"Final response was not a successful ServerHello: {parsed2.ErrorMessage}";
                                result.ServerHello = parsed2;
                            }
                            else if (parsed2.NegotiatedCipher != parsed1.NegotiatedCipher)
                            {
                                result.ErrorMessage = $"Final ServerHello selected cipher 0x{parsed2.NegotiatedCipher:X4}, but the HRR committed to 0x{parsed1.NegotiatedCipher:X4}.";
                                result.ServerHello = parsed2;
                            }
                            else if (parsed2.ServerKeyShareGroup != parsed1.ServerKeyShareGroup)
                            {
                                result.ErrorMessage = $"Final ServerHello selected group 0x{parsed2.ServerKeyShareGroup:X4}, but the HRR requested 0x{parsed1.ServerKeyShareGroup:X4}.";
                                result.ServerHello = parsed2;
                            }
                            else
                            {
                                result.ServerHello = parsed2;
                                CompleteSecretDerivation(result, parsed2, material2);
                                if (result.Success && result.EcdhSecret is not null)
                                {
                                    CompleteKeySchedule(result, parsed2.NegotiatedCipher, result.EcdhSecret,
                                        HandshakeMessage(clientHello1), parsed1.RawHandshakeMessage,
                                        HandshakeMessage(clientHello2), parsed2.RawHandshakeMessage);
                                    if (result.HandshakeKeys is not null)
                                    {
                                        result.DecryptedHandshake = ReadDecryptedHandshake(connection, result.HandshakeKeys);
                                        CompleteHandshakeEvaluation(result, host, parsed2.NegotiatedCipher,
                                            HandshakeMessage(clientHello1), parsed1.RawHandshakeMessage,
                                            HandshakeMessage(clientHello2), parsed2.RawHandshakeMessage);
                                        SendClientFlight(connection, result, parsed2.NegotiatedCipher,
                                            HandshakeMessage(clientHello1), parsed1.RawHandshakeMessage,
                                            HandshakeMessage(clientHello2), parsed2.RawHandshakeMessage);
                                    }
                                }
                            }
                        }
                    }
                    else if (parsed1.Success)
                    {
                        result.ServerHello = parsed1;
                        CompleteSecretDerivation(result, parsed1, material1);
                        if (result.Success && result.EcdhSecret is not null)
                        {
                            CompleteKeySchedule(result, parsed1.NegotiatedCipher, result.EcdhSecret,
                                HandshakeMessage(clientHello1), parsed1.RawHandshakeMessage);
                            if (result.HandshakeKeys is not null)
                            {
                                result.DecryptedHandshake = ReadDecryptedHandshake(connection, result.HandshakeKeys);
                                CompleteHandshakeEvaluation(result, host, parsed1.NegotiatedCipher,
                                    HandshakeMessage(clientHello1), null, null, parsed1.RawHandshakeMessage);
                                SendClientFlight(connection, result, parsed1.NegotiatedCipher,
                                    HandshakeMessage(clientHello1), null, null, parsed1.RawHandshakeMessage);
                            }
                        }
                    }
                    else
                    {
                        result.ErrorMessage = parsed1.ErrorMessage;
                    }

                    result.TcpConnectMilliseconds = connection.TcpConnectMilliseconds;
                    result.FirstResponseByteMilliseconds = connection.FirstResponseByteMilliseconds;
                    result.TotalMilliseconds = connection.TotalMilliseconds;
                }

                return result;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
                return result;
            }
        }

        /// <summary>Builds a 0-RTT flight (ClientHello + early data) for a given ticket.</summary>
        public static Tls13ZeroRttFlight BuildZeroRttFlight(string host, ushort cipher, Tls13NewSessionTicket ticket)
        {
            Tls13ResumptionClientHello ch = Tls13ResumptionClientHelloBuilder.Build(
                host, cipher, ticket.Ticket, ticket.TicketAgeAdd, ticket.ResumptionPsk);

            byte[] earlyData = Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            byte[] earlyInner = Tls13RecordProtection.BuildInnerPlaintext(earlyData, 0x17);
            byte[] earlyRecord = Tls13RecordProtection.EncryptAesGcm(
                ch.EarlyTrafficKey, ch.EarlyTrafficIv, 0, earlyInner);

            return new Tls13ZeroRttFlight
            {
                ClientHelloRecord = ch.Record,
                EarlyDataRecord = earlyRecord,
                HandshakeMessage = ch.HandshakeMessage,
                KeyShareMaterial = ch.KeyShareMaterial,
            };
        }

        /// <summary>
        /// Performs a PSK resumption probe (0-RTT): offers the ticket as a PSK with early data,
        /// then reads the ServerHello and decrypted flight to determine whether the PSK and the
        /// early data were accepted (RFC 8446 section 4.2.10 and 4.2.11).
        /// </summary>
        public static Tls13ResumptionProbeResult PerformZeroRttProbe(
            string host, int port, ushort cipher, Tls13NewSessionTicket ticket, int timeoutMs = 15000)
        {
            Tls13ZeroRttFlight flight = BuildZeroRttFlight(host, cipher, ticket);
            return SendZeroRttFlight(host, port, cipher, ticket, flight, timeoutMs);
        }

        /// <summary>Sends a pre-built 0-RTT flight and reports whether the PSK and early data were accepted.</summary>
        public static Tls13ResumptionProbeResult SendZeroRttFlight(
            string host, int port, ushort cipher, Tls13NewSessionTicket ticket, Tls13ZeroRttFlight flight, int timeoutMs = 15000)
        {
            var result = new Tls13ResumptionProbeResult();
            try
            {
                using var connection = TlsConnection.Connect(host, port, timeoutMs);

                // Send the ClientHello followed immediately by early application data (0-RTT).
                connection.SendRaw(flight.ClientHelloRecord);
                connection.SendRaw(flight.EarlyDataRecord);

                // Read the ServerHello.
                TlsProbeResult serverHello = ParseResponse(connection.ReadUntilServerHello());
                if (!serverHello.Success)
                {
                    result.ErrorMessage = serverHello.ErrorMessage;
                    return result;
                }

                result.NegotiatedCipher = serverHello.NegotiatedCipher;
                result.PskAccepted = serverHello.Extensions.Exists(e => e.Type == 0x0029);
                result.Success = true;

                // Without PSK acceptance the server fell back to a full handshake; stop here.
                if (!result.PskAccepted || serverHello.ServerKeyShare is null)
                {
                    return result;
                }

                // Derive the ECDH secret and PSK-based handshake keys.
                System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
                TlsKeyShareEntry? entry = flight.KeyShareMaterial.Find(serverHello.ServerKeyShareGroup);
                if (entry is null || entry.DeriveSharedSecret(serverHello.ServerKeyShare) is not { Length: > 0 } ecdh)
                {
                    result.ErrorMessage = "ECDH shared secret derivation failed for the resumption handshake.";
                    return result;
                }

                byte[] transcript = Hkdf.TranscriptHash(hash, flight.HandshakeMessage, serverHello.RawHandshakeMessage);
                Tls13HandshakeKeys keys = Tls13KeySchedule.DeriveHandshakeKeysWithPsk(
                    cipher, ticket.ResumptionPsk, ecdh, transcript);

                // Read the server's encrypted flight (CCS, EncryptedExtensions, Finished).
                var fragments = new List<byte[]>();
                ulong sequenceNumber = 0;
                for (int i = 0; i < 16; i++)
                {
                    TlsRawRecord? record = connection.ReadRawRecord();
                    if (record is null)
                    {
                        break;
                    }

                    if (record.Type == 0x14) // ChangeCipherSpec
                    {
                        continue;
                    }

                    if (record.Type == 0x15) // plaintext Alert
                    {
                        break;
                    }

                    if (record.Type == 0x17)
                    {
                        byte[] plaintext = Tls13RecordProtection.DecryptAesGcm(
                            keys.ServerKey, keys.ServerIv, sequenceNumber++, record.Header, record.Payload);
                        (byte innerType, byte[] content) = Tls13RecordProtection.SplitInnerPlaintext(plaintext);
                        if (innerType == 0x16)
                        {
                            fragments.Add(content);
                            // Stop at the server Finished; later records are application data
                            // encrypted under the application traffic keys.
                            if (ContainsFinishedMessage(content))
                            {
                                break;
                            }
                        }
                        else if (innerType == 0x15)
                        {
                            break;
                        }
                    }
                }

                Tls13DecryptedHandshake dh = Tls13HandshakeParser.Parse(fragments);
                result.EarlyDataAccepted = dh.EncryptedExtensions is not null &&
                                           ContainsEarlyDataExtension(dh.EncryptedExtensions);
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static bool ContainsEarlyDataExtension(byte[] encryptedExtensions)
        {
            // EncryptedExtensions: [type 0x08][length(3)][extensions_len(2)][extensions...]
            if (encryptedExtensions.Length < 6)
            {
                return false;
            }

            int offset = 4; // skip the handshake header
            int extensionsLength = (encryptedExtensions[offset] << 8) | encryptedExtensions[offset + 1];
            offset += 2;
            int end = Math.Min(offset + extensionsLength, encryptedExtensions.Length);

            while (offset + 4 <= end)
            {
                ushort type = (ushort)((encryptedExtensions[offset] << 8) | encryptedExtensions[offset + 1]);
                ushort length = (ushort)((encryptedExtensions[offset + 2] << 8) | encryptedExtensions[offset + 3]);
                if (type == 0x002a) // early_data
                {
                    return true;
                }

                offset += 4 + length;
            }

            return false;
        }

        private static string? ValidateHelloRetryRequest(TlsProbeResult hrr, TlsProfile ch1Profile, byte[] clientSessionId)
        {
            if (hrr.LegacyVersion != 0x0303)
            {
                return $"HelloRetryRequest legacy_version 0x{hrr.LegacyVersion:X4} is not TLS 1.2 (0x0303).";
            }

            if (!hrr.SessionId.AsSpan().SequenceEqual(clientSessionId))
            {
                return "HelloRetryRequest legacy_session_id_echo does not match the client's session id.";
            }

            if (Array.IndexOf(ch1Profile.CipherSuites, hrr.NegotiatedCipher) < 0)
            {
                return $"HelloRetryRequest selected cipher 0x{hrr.NegotiatedCipher:X4} was not offered by the client.";
            }

            if (Array.IndexOf(ch1Profile.SupportedGroups, hrr.ServerKeyShareGroup) < 0)
            {
                return $"HelloRetryRequest requested group 0x{hrr.ServerKeyShareGroup:X4} was not offered by the client.";
            }

            if (hrr.NegotiatedVersion != 0x0304)
            {
                return $"HelloRetryRequest negotiated version 0x{hrr.NegotiatedVersion:X4} is not TLS 1.3.";
            }

            return null;
        }

        private static TlsProfile BuildClientHello2(TlsProfile ch1Profile, TlsProbeResult hrr, byte[] clientRandom)
        {
            var ch2 = ch1Profile.Clone();
            ch2.ClientRandom = clientRandom;
            ch2.SessionId = hrr.SessionId;
            ch2.KeyShareGroups = new[] { hrr.ServerKeyShareGroup };

            TlsExtensionInfo? cookieExtension = hrr.Extensions.Find(e => e.Type == 0x002C);
            if (cookieExtension is { Data.Length: > 0 })
            {
                var entries = new List<TlsProfileCustomExtension>(
                    ch2.CustomExtensionEntries ?? Array.Empty<TlsProfileCustomExtension>())
                {
                    new TlsProfileCustomExtension
                    {
                        Type = 0x002C,
                        Data = cookieExtension.Data,
                        Mode = TlsProfileExtensionMode.AppendAdditional
                    }
                };
                ch2.CustomExtensionEntries = entries.ToArray();
            }

            return ch2;
        }

        private static void CompleteSecretDerivation(TlsHandshakeResult result, TlsProbeResult serverHello, TlsKeyShareMaterial material)
        {
            TlsKeyShareEntry? entry = material.Find(serverHello.ServerKeyShareGroup);
            if (entry is null)
            {
                result.ErrorMessage = $"No client key share retained for server-selected group 0x{serverHello.ServerKeyShareGroup:X4}.";
                return;
            }

            byte[]? secret = entry.DeriveSharedSecret(serverHello.ServerKeyShare);
            if (secret is null || secret.Length == 0)
            {
                result.ErrorMessage = "ECDH shared secret derivation failed.";
                return;
            }

            // RFC 7748 section 6.1: reject the all-zero shared secret (small-order input point).
            if (secret.All(b => b == 0))
            {
                result.ErrorMessage = "ECDH shared secret is all-zero (small-order point); rejecting.";
                return;
            }

            result.SelectedKeyShare = entry;
            result.EcdhSecret = secret;
            result.Success = true;
        }

        private static byte[] HandshakeMessage(byte[] record)
        {
            return record.Length > 5 ? record.AsSpan(5).ToArray() : Array.Empty<byte>();
        }

        private static void CompleteKeySchedule(TlsHandshakeResult result, ushort cipher, byte[] ecdhSecret, params byte[][] transcriptMessages)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            byte[] transcriptHash = Hkdf.TranscriptHash(hash, transcriptMessages);
            result.TranscriptHash = transcriptHash;
            result.HandshakeKeys = Tls13KeySchedule.DeriveHandshakeKeys(cipher, ecdhSecret, transcriptHash);
        }

        private static Tls13DecryptedHandshake ReadDecryptedHandshake(TlsConnection connection, Tls13HandshakeKeys keys)
        {
            var fragments = new List<byte[]>();
            var trace = new List<string>();
            ulong sequenceNumber = 0;
            const int MaxRecords = 32;

            for (int i = 0; i < MaxRecords; i++)
            {
                TlsRawRecord? record = connection.ReadRawRecord();
                if (record is null)
                {
                    trace.Add("EOF (connection closed)");
                    break;
                }

                trace.Add($"record {i}: type=0x{record.Type:X2} len={record.Payload.Length}");

                if (record.Type == 0x14) // ChangeCipherSpec (TLS 1.3 compatibility mode)
                {
                    continue;
                }

                if (record.Type == 0x15) // plaintext Alert
                {
                    break;
                }

                if (record.Type == 0x17) // encrypted application-data record
                {
                    byte[] plaintext = Tls13RecordProtection.DecryptAesGcm(
                        keys.ServerKey, keys.ServerIv, sequenceNumber++, record.Header, record.Payload);

                    (byte innerType, byte[] content) = Tls13RecordProtection.SplitInnerPlaintext(plaintext);
                    trace.Add($"  decrypted innerType=0x{innerType:X2} contentLen={content.Length}");
                    if (innerType == 0x16) // handshake
                    {
                        fragments.Add(content);
                        // The server's Finished is the final message of its flight. Once received,
                        // stop reading: the server will not send further handshake records until
                        // the client sends its own Finished (blocking here would deadlock).
                        if (ContainsFinishedMessage(content))
                        {
                            break;
                        }
                    }
                    else if (innerType == 0x15) // encrypted Alert
                    {
                        break;
                    }
                }
            }

            var result = Tls13HandshakeParser.Parse(fragments);
            result.RecordTrace = trace;
            return result;
        }

        /// <summary>
        /// Scans decrypted inner-plaintext handshake bytes for a Finished message (handshake type 0x14).
        /// </summary>
        private static bool ContainsFinishedMessage(ReadOnlySpan<byte> content)
        {
            int offset = 0;
            while (offset + 4 <= content.Length)
            {
                byte type = content[offset];
                int length = (content[offset + 1] << 16) | (content[offset + 2] << 8) | content[offset + 3];
                if (offset + 4 + length > content.Length)
                {
                    break;
                }

                if (type == 0x14) // Finished
                {
                    return true;
                }

                offset += 4 + length;
            }

            return false;
        }

        private static void CompleteHandshakeEvaluation(TlsHandshakeResult result, string host, ushort cipher,
            byte[]? ch1Handshake, byte[]? hrrHandshake, byte[]? ch2Handshake, byte[]? serverHelloHandshake)
        {
            if (result.DecryptedHandshake is not { } dh)
            {
                return;
            }

            result.CertificateRequested = dh.CertificateRequest is not null;

            if (dh.ParsedCertificates.Count > 0)
            {
                CertificateParser.EvaluateHostname(dh.ParsedCertificates[0], host);
                CertificateParser.EvaluateChain(dh.ParsedCertificates);
            }

            if (dh.Finished is { Length: > 4 } finished && result.HandshakeKeys is { } keys)
            {
                System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
                var messages = new List<byte[]>();
                if (ch1Handshake is not null) messages.Add(ch1Handshake);
                if (hrrHandshake is not null) messages.Add(hrrHandshake);
                if (ch2Handshake is not null) messages.Add(ch2Handshake);
                if (serverHelloHandshake is not null) messages.Add(serverHelloHandshake);
                if (dh.EncryptedExtensions is not null) messages.Add(dh.EncryptedExtensions);
                if (dh.CertificateRequest is not null) messages.Add(dh.CertificateRequest);
                if (dh.CertificateMessage is not null) messages.Add(dh.CertificateMessage);
                if (dh.CertificateVerify is not null) messages.Add(dh.CertificateVerify);

                byte[] transcript = Hkdf.TranscriptHash(hash, messages.ToArray());
                byte[] finishedKey = Tls13KeySchedule.DeriveFinishedKey(cipher, keys.ServerTrafficSecret);
                byte[] expected = Hkdf.Hmac(hash, finishedKey, transcript);
                byte[] actual = finished.AsSpan(4).ToArray();
                result.FinishedVerified = expected.AsSpan().SequenceEqual(actual);
            }

            // Parse the server's CertificateVerify ECDSA signature (r, s, and signed message hash
            // z) for nonce-reuse analysis. Its transcript stops at the server Certificate.
            if (dh.CertificateVerify is not null)
            {
                System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
                var cvMessages = new List<byte[]>();
                if (ch1Handshake is not null) cvMessages.Add(ch1Handshake);
                if (hrrHandshake is not null) cvMessages.Add(hrrHandshake);
                if (ch2Handshake is not null) cvMessages.Add(ch2Handshake);
                if (serverHelloHandshake is not null) cvMessages.Add(serverHelloHandshake);
                if (dh.EncryptedExtensions is not null) cvMessages.Add(dh.EncryptedExtensions);
                if (dh.CertificateRequest is not null) cvMessages.Add(dh.CertificateRequest);
                if (dh.CertificateMessage is not null) cvMessages.Add(dh.CertificateMessage);

                byte[] cvTranscript = Hkdf.TranscriptHash(hash, cvMessages.ToArray());
                result.ServerEcdsaSignature = EcdsaSignatureParser.ParseServerCertificateVerify(dh.CertificateVerify, cvTranscript);
            }
        }

        private static void SendClientFlight(TlsConnection connection, TlsHandshakeResult result, ushort cipher,
            byte[]? ch1Handshake, byte[]? hrrHandshake, byte[]? ch2Handshake, byte[]? serverHelloHandshake)
        {
            if (result.HandshakeKeys is not { } keys || result.DecryptedHandshake is not { } dh || dh.Finished is not { } serverFinished)
            {
                return;
            }

            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);

            // Transcript through the server's Finished (one message further than the server's
            // Finished verification transcript, which stops at CertificateVerify).
            var messages = new List<byte[]>();
            if (ch1Handshake is not null) messages.Add(ch1Handshake);
            if (hrrHandshake is not null) messages.Add(hrrHandshake);
            if (ch2Handshake is not null) messages.Add(ch2Handshake);
            if (serverHelloHandshake is not null) messages.Add(serverHelloHandshake);
            if (dh.EncryptedExtensions is not null) messages.Add(dh.EncryptedExtensions);
            if (dh.CertificateRequest is not null) messages.Add(dh.CertificateRequest);
            if (dh.CertificateMessage is not null) messages.Add(dh.CertificateMessage);
            if (dh.CertificateVerify is not null) messages.Add(dh.CertificateVerify);
            messages.Add(serverFinished);

            // mTLS: if the server requested client authentication, build the client Certificate +
            // CertificateVerify, inserting them into the transcript before the client Finished.
            byte[]? clientCertificate = null;
            byte[]? clientCertificateVerify = null;
            if (dh.CertificateRequest is not null)
            {
                TlsClientCertificate cert = TlsClientCertificateGenerator.Generate();
                clientCertificate = TlsClientCertificateGenerator.BuildCertificateMessage(cert.Der);

                byte[] certVerifyTranscript = Hkdf.TranscriptHash(
                    hash, new List<byte[]>(messages) { clientCertificate }.ToArray());
                byte[] content = BuildCertificateVerifyContent("TLS 1.3, client CertificateVerify", certVerifyTranscript);
                byte[] signature = cert.Key.SignData(content, HashAlgorithmName.SHA256); // DER-encoded ECDSA-Sig-Value
                clientCertificateVerify = BuildCertificateVerifyMessage(0x0403, signature);

                messages.Add(clientCertificate);
                messages.Add(clientCertificateVerify);
                result.ClientCertificateSent = true;
            }

            byte[] transcript = Hkdf.TranscriptHash(hash, messages.ToArray());

            byte[] finishedKey = Tls13KeySchedule.DeriveFinishedKey(cipher, keys.ClientTrafficSecret);
            byte[] verifyData = Hkdf.Hmac(hash, finishedKey, transcript);

            byte[] finished = new byte[4 + verifyData.Length];
            finished[0] = 0x14;
            finished[1] = (byte)(verifyData.Length >> 16);
            finished[2] = (byte)(verifyData.Length >> 8);
            finished[3] = (byte)verifyData.Length;
            verifyData.CopyTo(finished, 4);
            result.ClientFinished = finished;

            // Encrypt and send the client flight, preceded by a compatibility-mode CCS.
            connection.SendRaw(ChangeCipherSpec);
            ulong clientSequence = 0;
            if (clientCertificate is not null)
            {
                connection.SendRaw(EncryptClientHandshake(keys, ref clientSequence, clientCertificate));
            }

            if (clientCertificateVerify is not null)
            {
                connection.SendRaw(EncryptClientHandshake(keys, ref clientSequence, clientCertificateVerify));
            }

            connection.SendRaw(EncryptClientHandshake(keys, ref clientSequence, finished));

            // Derive application traffic keys for post-handshake records (NewSessionTicket, etc.).
            result.ApplicationKeys = Tls13KeySchedule.DeriveApplicationKeys(cipher, keys.HandshakeSecret, transcript);

            // Read the server's post-handshake NewSessionTicket(s). Their presence confirms the
            // client Finished was accepted and the handshake completed.
            ReadNewSessionTickets(connection, result);

            // Resumption: derive resumption_master_secret from the transcript through the client
            // Finished, then derive each ticket's resumption PSK (RFC 8446 sections 4.6.1 / 7.1).
            if (result.ApplicationKeys is { } appKeys && appKeys.MasterSecret.Length > 0)
            {
                var resumptionMessages = new List<byte[]>(messages) { finished };
                byte[] resumptionTranscript = Hkdf.TranscriptHash(hash, resumptionMessages.ToArray());
                result.ResumptionMasterSecret = Tls13KeySchedule.DeriveResumptionMasterSecret(
                    cipher, appKeys.MasterSecret, resumptionTranscript);

                foreach (byte[] raw in result.NewSessionTickets)
                {
                    Tls13NewSessionTicket? ticket = Tls13NewSessionTicketParser.Parse(raw);
                    if (ticket is null)
                    {
                        continue;
                    }

                    ticket.ResumptionPsk = Tls13KeySchedule.DeriveResumptionPsk(
                        cipher, result.ResumptionMasterSecret, ticket.TicketNonce);
                    result.ParsedNewSessionTickets.Add(ticket);
                }
            }
        }

        private static byte[] EncryptClientHandshake(Tls13HandshakeKeys keys, ref ulong sequenceNumber, byte[] handshakeMessage)
        {
            byte[] innerPlaintext = Tls13RecordProtection.BuildInnerPlaintext(handshakeMessage, 0x16);
            return Tls13RecordProtection.EncryptAesGcm(keys.ClientKey, keys.ClientIv, sequenceNumber++, innerPlaintext);
        }

        private static byte[] BuildCertificateVerifyContent(string context, byte[] transcriptHash)
        {
            byte[] contextBytes = Encoding.ASCII.GetBytes(context);
            byte[] content = new byte[64 + contextBytes.Length + 1 + transcriptHash.Length];
            Array.Fill(content, (byte)0x20, 0, 64);
            contextBytes.CopyTo(content, 64);
            content[64 + contextBytes.Length] = 0x00;
            transcriptHash.CopyTo(content, 64 + contextBytes.Length + 1);
            return content;
        }

        private static byte[] BuildCertificateVerifyMessage(ushort scheme, byte[] signature)
        {
            byte[] message = new byte[4 + 2 + 2 + signature.Length];
            int offset = 0;
            message[offset++] = 0x0f; // CertificateVerify
            int bodyLength = 2 + 2 + signature.Length;
            message[offset++] = (byte)(bodyLength >> 16);
            message[offset++] = (byte)(bodyLength >> 8);
            message[offset++] = (byte)bodyLength;
            message[offset++] = (byte)(scheme >> 8);
            message[offset++] = (byte)scheme;
            message[offset++] = (byte)(signature.Length >> 8);
            message[offset++] = (byte)signature.Length;
            signature.CopyTo(message, offset);
            return message;
        }

        private static void ReadNewSessionTickets(TlsConnection connection, TlsHandshakeResult result)
        {
            if (result.ApplicationKeys is not { } appKeys)
            {
                return;
            }

            var fragments = new List<byte[]>();
            ulong sequenceNumber = 0;
            const int MaxRecords = 8;

            // The server sends NewSessionTicket(s) promptly after the client Finished, then
            // waits for application data. Use a short read timeout so we stop once the tickets
            // have been delivered instead of blocking until the server's idle timeout.
            connection.SetReadTimeout(3000);

            for (int i = 0; i < MaxRecords; i++)
            {
                TlsRawRecord? record;
                try
                {
                    record = connection.ReadRawRecord();
                }
                catch (System.IO.IOException)
                {
                    break; // read timeout: no further post-handshake records
                }

                if (record is null)
                {
                    break;
                }

                if (record.Type == 0x14) // ChangeCipherSpec
                {
                    continue;
                }

                if (record.Type == 0x15) // plaintext Alert
                {
                    break;
                }

                if (record.Type == 0x17) // encrypted application-data record
                {
                    byte[] plaintext = Tls13RecordProtection.DecryptAesGcm(
                        appKeys.ServerKey, appKeys.ServerIv, sequenceNumber++, record.Header, record.Payload);

                    (byte innerType, byte[] content) = Tls13RecordProtection.SplitInnerPlaintext(plaintext);
                    if (innerType == 0x16) // handshake
                    {
                        fragments.Add(content);
                    }
                    else if (innerType == 0x15) // encrypted Alert
                    {
                        break;
                    }
                }
            }

            connection.ResetReadTimeout();

            foreach (byte[] fragment in fragments)
            {
                int offset = 0;
                while (offset + 4 <= fragment.Length)
                {
                    byte type = fragment[offset];
                    int length = (fragment[offset + 1] << 16) | (fragment[offset + 2] << 8) | fragment[offset + 3];
                    if (offset + 4 + length > fragment.Length)
                    {
                        break;
                    }

                    if (type == 0x04) // NewSessionTicket
                    {
                        result.NewSessionTickets.Add(fragment.AsSpan(offset, 4 + length).ToArray());
                    }

                    offset += 4 + length;
                }
            }
        }

        /// <summary>
        /// Collects the server's 32-byte ServerHello random across <paramref name="count"/> fresh
        /// connections, for weak-entropy analysis via <see cref="Reconnaissance.ServerEntropyAnalyzer"/>.
        /// </summary>
        public static List<byte[]> CollectServerRandoms(string host, int port, int count, int timeoutMs = 5000)
        {
            var randoms = new List<byte[]>(count);
            for (int i = 0; i < count; i++)
            {
                var profile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                byte[] clientHello = BuildClientHello(profile);
                var result = PerformProbe(host, port, clientHello, timeoutMs);
                if (result.Success && result.ServerRandom.Length == 32)
                {
                    randoms.Add(result.ServerRandom);
                }
            }

            return randoms;
        }

        public static List<CipherSweepItem> RunCipherSweep(string host, int port, int timeoutMs)
        {
            var testMatrix = new Dictionary<string, ushort>
            {
                { "TLS_AES_256_GCM_SHA384 (TLS 1.3)", 0x1302 },
                { "TLS_AES_128_GCM_SHA256 (TLS 1.3)", 0x1301 },
                { "TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3)", 0x1303 },
                { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xC030 },
                { "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC02F },
                { "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC02C },
                { "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02B },
                { "TLS_RSA_WITH_AES_256_CBC_SHA (Weak)", 0x0035 },
                { "TLS_RSA_WITH_RC4_128_MD5 (Insecure)", 0x0004 },
                // Downgrade / weak / anonymous / export suites (CVE-relevant)
                { "TLS_RSA_WITH_RC4_128_SHA (RC4)", 0x0005 },
                { "TLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)", 0x000A },
                { "TLS_RSA_EXPORT_WITH_RC4_40_MD5 (FREAK)", 0x0003 },
                { "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA (FREAK)", 0x0008 },
                { "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA (Logjam)", 0x0014 },
                { "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5 (Anonymous export)", 0x0017 },
                { "TLS_DH_anon_WITH_RC4_128_MD5 (Anonymous)", 0x0018 },
                { "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA (Anonymous)", 0x001B },
                { "TLS_NULL_WITH_NULL_NULL (NULL)", 0x0000 },
                { "FAKE_CIPHER (Anomaly Test)", 0xFF00 }
            };

            var results = new List<CipherSweepItem>();
            foreach (var entry in testMatrix)
            {
                ushort cipherVal = entry.Value;
                ushort[] versions = (cipherVal == 0x1301 || cipherVal == 0x1302 || cipherVal == 0x1303)
                    ? new ushort[] { 0x0304, 0x0303 }
                    : new ushort[] { 0x0303 };

                var profile = TlsProfilePresets.GetLegacy(host);
                profile.CipherSuites = new[] { cipherVal };
                profile.SupportedVersions = versions;

                var clientHello = BuildClientHello(profile);
                var response = PerformProbe(host, port, clientHello, timeoutMs);

                string status = "Rejected";
                string details = response.ErrorMessage;

                if (response.Success)
                {
                    status = "Accepted";
                    details = $"Server negotiated: {response.NegotiatedCipherName} (0x{response.NegotiatedCipher:X4})";
                }
                else if (response.RecordType == "Alert")
                {
                    status = "Alert";
                    details = $"TLS Alert {response.AlertCode}: {response.AlertDescription}";
                }

                results.Add(new CipherSweepItem
                {
                    CipherName = entry.Key,
                    CipherVal = cipherVal,
                    HexCode = $"0x{cipherVal:X4}",
                    Status = status,
                    Details = details
                });
            }
            return results;
        }

        internal static TlsExtension CreatePaddingExtension(int paddingSize)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WritePadding(ref writer, paddingSize));
        }

        internal static TlsExtension CreateEmptyGreaseExtension(ushort type)
        {
            return SerializeExtension((ref TlsSpanWriter writer) => TlsExtensionSerializer.WriteEmptyGrease(ref writer, type));
        }

        private static TlsExtension SerializeExtension(ExtensionWriteCallback callback)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
            try
            {
                var writer = new TlsSpanWriter(buffer);
                callback(ref writer);

                if (writer.Position < 4)
                {
                    throw new InvalidOperationException("Serialized extension is too short.");
                }

                ushort type = (ushort)((buffer[0] << 8) | buffer[1]);
                ushort dataLength = (ushort)((buffer[2] << 8) | buffer[3]);
                if (writer.Position < 4 + dataLength)
                {
                    throw new InvalidOperationException("Serialized extension payload is incomplete.");
                }

                return new TlsExtension
                {
                    Type = type,
                    Data = buffer.AsSpan(4, dataLength).ToArray()
                };
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static void WriteExtension(ref TlsSpanWriter writer, TlsExtension extension)
        {
            writer.WriteUInt16BigEndian(extension.Type);
            writer.WriteUInt16BigEndian((ushort)extension.Data.Length);
            writer.WriteBytes(extension.Data);
        }

        private static List<ITlsExtensionSerializer> GetOrderedSerializers(TlsProfile profile, TlsExtensionSerializationContext context)
        {
            List<ITlsExtensionSerializer> effectiveSerializers = GetEffectiveSerializersSnapshot();
            foreach (TlsExtension customExtension in profile.CustomExtensions ?? Array.Empty<TlsExtension>())
            {
                if (customExtension is null)
                {
                    continue;
                }

                ApplyProfileExtension(effectiveSerializers, new TlsProfileCustomExtension
                {
                    Type = customExtension.Type,
                    Data = customExtension.Data is null ? Array.Empty<byte>() : customExtension.Data.ToArray(),
                    Mode = TlsProfileExtensionMode.ReplaceExisting
                });
            }

            foreach (TlsProfileCustomExtension customEntry in profile.CustomExtensionEntries ?? Array.Empty<TlsProfileCustomExtension>())
            {
                if (customEntry is null)
                {
                    continue;
                }

                ApplyProfileExtension(effectiveSerializers, customEntry);
            }

            List<ITlsExtensionSerializer> applicable = new();
            foreach (ITlsExtensionSerializer serializer in effectiveSerializers)
            {
                if (serializer.ShouldSerialize(profile, context))
                {
                    applicable.Add(serializer);
                }
            }

            List<ITlsExtensionSerializer> ordered = new();
            if (profile.ExtensionOrder != null && profile.ExtensionOrder.Length > 0)
            {
                foreach (ushort orderType in profile.ExtensionOrder)
                {
                    int index = applicable.FindIndex(serializer => orderType == 0x0A0A
                        ? serializer.ExtensionType == 0x0A0A
                        : serializer.ExtensionType == orderType);
                    if (index >= 0)
                    {
                        ordered.Add(applicable[index]);
                        applicable.RemoveAt(index);
                    }
                }
            }

            ordered.AddRange(applicable);
            return ordered;
        }

        private static void ApplyProfileExtension(List<ITlsExtensionSerializer> effectiveSerializers, TlsProfileCustomExtension customEntry)
        {
            ITlsExtensionSerializer fixedSerializer = new FixedPayloadExtensionSerializer(new TlsExtension
            {
                Type = customEntry.Type,
                Data = customEntry.Data is null ? Array.Empty<byte>() : customEntry.Data.ToArray()
            });

            if (customEntry.Mode == TlsProfileExtensionMode.AppendAdditional)
            {
                effectiveSerializers.Add(fixedSerializer);
                return;
            }

            int existingIndex = effectiveSerializers.FindIndex(serializer => serializer.ExtensionType == fixedSerializer.ExtensionType);
            if (existingIndex >= 0)
            {
                effectiveSerializers[existingIndex] = fixedSerializer;
            }
            else
            {
                effectiveSerializers.Add(fixedSerializer);
            }
        }

        private static List<ITlsExtensionSerializer> GetEffectiveSerializersSnapshot()
        {
            lock (SerializerSync)
            {
                return GetEffectiveSerializersNoLock();
            }
        }

        private static List<ITlsExtensionSerializer> GetEffectiveSerializersNoLock()
        {
            List<ITlsExtensionSerializer> effective = new(BuiltInSerializers);
            foreach (ITlsExtensionSerializer customSerializer in CustomSerializers)
            {
                int builtInIndex = effective.FindIndex(serializer => serializer.ExtensionType == customSerializer.ExtensionType);
                if (builtInIndex >= 0)
                {
                    effective[builtInIndex] = customSerializer;
                }
                else
                {
                    effective.Add(customSerializer);
                }
            }

            return effective;
        }
    }
}
