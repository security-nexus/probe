using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core.Ech
{
    /// <summary>The outputs of building an ECH ClientHelloOuter (RFC 9849 section 6.1).</summary>
    public sealed class EchClientResult
    {
        public string Target { get; set; } = string.Empty;
        public string PublicName { get; set; } = string.Empty;
        public byte ConfigId { get; set; }
        public EchCipherSuite? CipherSuite { get; set; }

        /// <summary>The ClientHelloInner handshake message (type + length + body), used for the transcript hash.</summary>
        public byte[] ClientHelloInner { get; set; } = Array.Empty<byte>();

        /// <summary>The complete ClientHelloOuter record, ready to send to the client-facing server.</summary>
        public byte[] ClientHelloOuter { get; set; } = Array.Empty<byte>();

        /// <summary>The HPKE encapsulated key written into the outer "encrypted_client_hello" extension.</summary>
        public byte[] Enc { get; set; } = Array.Empty<byte>();

        /// <summary>The padded ClientHelloInner plaintext (EncodedClientHelloInner).</summary>
        public byte[] EncodedClientHelloInner { get; set; } = Array.Empty<byte>();

        /// <summary>The ClientHelloOuterAAD used to seal the inner ClientHello (for debugging / server-side recovery).</summary>
        public byte[] ClientHelloOuterAad { get; set; } = Array.Empty<byte>();

        /// <summary>The 32-byte ClientHelloInner random, used to compute accept_confirmation.</summary>
        public byte[] InnerRandom { get; set; } = Array.Empty<byte>();

        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Builds a TLS Encrypted Client Hello (ECH) ClientHelloOuter from an ECHConfig (RFC 9849
    /// sections 5 and 6). The real ClientHello (SNI, ALPN) is encrypted into the inner
    /// ClientHelloInner, which is carried in the outer "encrypted_client_hello" (0xfe0d) extension
    /// under HPKE. The outer ClientHello carries only the innocuous public_name.
    /// </summary>
    public static class EchClient
    {
        public const ushort EchExtensionType = 0xfe0d;
        private const int AeadTagLength = 16; // every RFC 9180 AEAD appends a 16-byte tag

        private static readonly ushort[] Tls13CipherSuites = { 0x1301, 0x1302, 0x1303 };

        public static EchClientResult BuildClientHelloOuter(string host, EchConfig config)
        {
            var result = new EchClientResult { Target = host, PublicName = config.PublicName, ConfigId = config.ConfigId };
            try
            {
                EchCipherSuite? suite = config.SelectCipherSuite();
                if (suite is null)
                {
                    result.ErrorMessage = "No supported HPKE cipher suite in the ECH config.";
                    return result;
                }

                result.CipherSuite = suite;

                byte[] innerSessionId = new byte[32];
                RandomNumberGenerator.Fill(innerSessionId);

                // 1. ClientHelloInner: the real ClientHello, TLS 1.3 only, with the inner ECH extension.
                byte[] innerRecord = TlsEngine.BuildClientHello(BuildInnerProfile(host, innerSessionId), out _);
                byte[] innerMessage = innerRecord.AsSpan(5).ToArray(); // handshake message (type + length + body)
                byte[] innerBody = innerRecord.AsSpan(9).ToArray();    // ClientHello body (legacy_version ...)
                result.ClientHelloInner = innerMessage;
                result.InnerRandom = innerBody.AsSpan(2, 32).ToArray();

                // 2. EncodedClientHelloInner: copy the body with an empty legacy_session_id, then pad.
                result.EncodedClientHelloInner = ApplyPadding(RemoveSessionId(innerBody), host, config.MaximumNameLength);

                // 3. HPKE setup (RFC 9849 section 6.1): info = "tls ech" || 0x00 || ECHConfig.
                HpkeSetupResult setup = Hpke.SetupBaseS(
                    config.KemId, suite.KdfId, suite.AeadId, config.PublicKey, BuildHpkeInfo(config));
                result.Enc = setup.Enc;

                int payloadLength = result.EncodedClientHelloInner.Length + AeadTagLength;

                // 4. ClientHelloOuter with a zero-filled payload placeholder; the placeholder is the
                //    trailing payloadLength bytes of the record, so the AAD already matches the final
                //    ClientHelloOuter (only the payload differs, and the AAD requires it zeroed).
                byte[] outerEchData = BuildOuterEchExtension(suite, config.ConfigId, setup.Enc, payloadLength);
                byte[] outerRecord = TlsEngine.BuildClientHello(BuildOuterProfile(config.PublicName, innerSessionId, outerEchData), out _);

                // 5. ClientHelloOuterAAD = the serialized outer ClientHello (no record/handshake header).
                byte[] aad = outerRecord.AsSpan(9).ToArray();
                result.ClientHelloOuterAad = aad;

                // 6. Seal the inner ClientHello and splice the ciphertext over the zero placeholder.
                byte[] finalPayload = setup.Context.Seal(aad, result.EncodedClientHelloInner);
                byte[] outer = new byte[outerRecord.Length];
                outerRecord.AsSpan(0, outerRecord.Length - payloadLength).CopyTo(outer);
                finalPayload.CopyTo(outer, outer.Length - payloadLength);
                result.ClientHelloOuter = outer;

                return result;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
                return result;
            }
        }

        /// <summary>
        /// Computes the 8-byte accept_confirmation a backend server embeds in the last 8 bytes of
        /// ServerHello.random when it accepts ECH (RFC 9849 section 7.2).
        /// </summary>
        public static byte[] ComputeAcceptConfirmation(ushort negotiatedCipher, ReadOnlySpan<byte> innerRandom, byte[] clientHelloInnerMessage, byte[] serverHelloMessage)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(negotiatedCipher);
            int hashLength = Hkdf.HashLength(hash);

            // Zero the last 8 bytes of ServerHello.random (the confirmation slot) before hashing.
            byte[] modifiedServerHello = serverHelloMessage.ToArray();
            int randomOffset = 4 + 2; // handshake header (4 bytes) + legacy_version (2 bytes)
            for (int i = 0; i < 8; i++)
            {
                modifiedServerHello[randomOffset + 32 - 8 + i] = 0;
            }

            byte[] transcript = Hkdf.TranscriptHash(hash, clientHelloInnerMessage, modifiedServerHello);
            byte[] prk = Hkdf.Extract(hash, new byte[hashLength], innerRandom);
            return Hkdf.ExpandLabel(hash, prk, "ech accept confirmation", transcript, 8);
        }

        private static TlsProfile BuildInnerProfile(string host, byte[] sessionId)
        {
            TlsProfile profile = TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host);
            profile.SessionId = sessionId;
            profile.CipherSuites = Tls13CipherSuites;
            profile.SupportedVersions = new ushort[] { 0x0304 };
            profile.CustomExtensionEntries = new[]
            {
                new TlsProfileCustomExtension { Type = EchExtensionType, Data = new byte[] { 0x01 }, Mode = TlsProfileExtensionMode.ReplaceExisting }
            };
            return profile;
        }

        private static TlsProfile BuildOuterProfile(string publicName, byte[] sessionId, byte[] outerEchData)
        {
            TlsProfile profile = TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(publicName);
            profile.Sni = publicName;
            profile.SessionId = sessionId;
            profile.Alpn = Array.Empty<string>(); // sensitive ALPN must not leak into the outer ClientHello
            profile.CipherSuites = Tls13CipherSuites;
            profile.SupportedVersions = new ushort[] { 0x0304 };
            profile.CustomExtensionEntries = new[]
            {
                new TlsProfileCustomExtension { Type = EchExtensionType, Data = outerEchData, Mode = TlsProfileExtensionMode.ReplaceExisting }
            };
            return profile;
        }

        private static byte[] BuildHpkeInfo(EchConfig config)
        {
            byte[] serialized = EchConfigCodec.Serialize(config);
            byte[] label = Encoding.ASCII.GetBytes("tls ech");
            byte[] info = new byte[label.Length + 1 + serialized.Length];
            label.CopyTo(info, 0);
            info[label.Length] = 0x00;
            serialized.CopyTo(info, label.Length + 1);
            return info;
        }

        private static byte[] BuildOuterEchExtension(EchCipherSuite suite, byte configId, byte[] enc, int payloadLength)
        {
            var data = new List<byte>(1 + 2 + 2 + 1 + 2 + enc.Length + 2 + payloadLength);
            data.Add(0x00); // ECHClientHelloType.outer
            WriteU16(data, suite.KdfId);
            WriteU16(data, suite.AeadId);
            data.Add(configId);
            WriteU16(data, (ushort)enc.Length);
            data.AddRange(enc);
            WriteU16(data, (ushort)payloadLength);
            data.AddRange(new byte[payloadLength]); // zero placeholder, replaced after sealing
            return data.ToArray();
        }

        private static byte[] RemoveSessionId(byte[] body)
        {
            int sessionIdLength = body[34];
            var result = new byte[body.Length - sessionIdLength];
            Array.Copy(body, 0, result, 0, 35); // legacy_version(2) + random(32) + session_id_len(1)
            result[34] = 0;                     // empty legacy_session_id
            Array.Copy(body, 35 + sessionIdLength, result, 35, body.Length - 35 - sessionIdLength);
            return result;
        }

        private static byte[] ApplyPadding(byte[] innerBody, string sni, byte maximumNameLength)
        {
            // RFC 9849 section 6.1.3: SNI-length padding, then round the whole message up to a multiple of 32.
            int d = string.IsNullOrEmpty(sni) ? 0 : sni.Length;
            int sniPadding = d > 0 ? Math.Max(0, maximumNameLength - d) : maximumNameLength + 9;
            int paddedLength = innerBody.Length + sniPadding;
            int roundUp = 31 - ((paddedLength - 1) % 32);
            int totalPadding = sniPadding + roundUp;

            var result = new byte[innerBody.Length + totalPadding];
            innerBody.CopyTo(result, 0);
            return result; // trailing bytes are zero
        }

        private static void WriteU16(List<byte> buffer, ushort value)
        {
            buffer.Add((byte)(value >> 8));
            buffer.Add((byte)value);
        }
    }
}
