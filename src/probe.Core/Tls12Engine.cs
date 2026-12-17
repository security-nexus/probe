using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace probe.Core
{
    /// <summary>Result of a TLS 1.2 handshake.</summary>
    public sealed class Tls12HandshakeResult
    {
        public bool Success { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public ushort NegotiatedCipher { get; set; }
        /// <summary>True when the server's TLS 1.2 Finished verify_data matched the computed PRF.</summary>
        public bool FinishedVerified { get; set; }
        public byte[]? MasterSecret { get; set; }
        public List<string> RecordTrace { get; set; } = new();
    }

    /// <summary>An established TLS 1.2 connection, kept open for post-handshake probing (e.g. heartbeat).</summary>
    public sealed class Tls12Session : IDisposable
    {
        internal TlsEngine.TlsConnection Connection { get; init; } = null!;
        public Tls12HandshakeResult Result { get; init; } = new();
        public byte[] ClientKey { get; set; } = Array.Empty<byte>();
        public byte[] ClientIv { get; set; } = Array.Empty<byte>();
        public byte[] ServerKey { get; set; } = Array.Empty<byte>();
        public byte[] ServerIv { get; set; } = Array.Empty<byte>();
        public byte[] ClientMacKey { get; set; } = Array.Empty<byte>();
        public byte[] ServerMacKey { get; set; } = Array.Empty<byte>();

        /// <summary>Writes raw bytes to the connection (e.g. a heartbeat record).</summary>
        public void SendRaw(byte[] bytes) => Connection.SendRaw(bytes);

        /// <summary>Reads a single raw TLS record, or null at end of stream.</summary>
        public TlsRawRecord? ReadRawRecord() => Connection.ReadRawRecord();

        /// <summary>Temporarily changes the socket read timeout (for bounded post-handshake probes).</summary>
        public void SetReadTimeout(int ms) => Connection.SetReadTimeout(ms);

        public void Dispose() => Connection.Dispose();
    }

    /// <summary>
    /// A minimal TLS 1.2 client: completes an ECDHE handshake with an AES-GCM cipher suite
    /// (RFC 5246 / 5288 / 8422). This is the foundation for Heartbleed and renegotiation testing.
    /// </summary>
    public static class Tls12Engine
    {
        private static readonly byte[] ChangeCipherSpec = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };

        public static Tls12HandshakeResult PerformHandshake(string host, int port, TlsProfile profile, int timeoutMs = 15000)
        {
            using Tls12Session session = EstablishSession(host, port, profile, timeoutMs);
            return session.Result;
        }

        /// <summary>Establishes a TLS 1.2 session and leaves the connection open for post-handshake probing.</summary>
        public static Tls12Session EstablishSession(string host, int port, TlsProfile profile, int timeoutMs = 15000)
        {
            // Force a TLS 1.2 ClientHello: legacy_version 0x0303, no supported_versions/key_share.
            profile.SupportedVersions = Array.Empty<ushort>();
            profile.LegacyVersion = 0x0303;
            profile.KeyShareGroups = Array.Empty<ushort>();
            byte[] clientHelloRecord = TlsEngine.BuildClientHello(profile);
            byte[] clientHello = clientHelloRecord.AsSpan(5).ToArray();
            byte[] clientRandom = clientHello.AsSpan(6, 32).ToArray();

            TlsEngine.TlsConnection connection = TlsEngine.TlsConnection.Connect(host, port, timeoutMs);
            var session = new Tls12Session { Connection = connection };
            RunHandshake(session, clientHelloRecord, clientHello, clientRandom);
            return session;
        }

        private static void RunHandshake(Tls12Session session, byte[] clientHelloRecord, byte[] clientHello, byte[] clientRandom)
        {
            var result = session.Result;
            TlsEngine.TlsConnection connection = session.Connection;
            try
            {
                connection.SendRaw(clientHelloRecord);

                TlsProbeResult sh = TlsEngine.ParseResponse(connection.ReadUntilServerHello());
                if (!sh.Success)
                {
                    result.ErrorMessage = sh.ErrorMessage;
                    return;
                }

                result.NegotiatedCipher = sh.NegotiatedCipher;
                CipherSpec spec = GetCipherSpec(sh.NegotiatedCipher);
                byte[] serverHello = sh.RawHandshakeMessage ?? throw new InvalidOperationException("ServerHello message missing.");

                // Read the plaintext server flight: Certificate, ServerKeyExchange, ServerHelloDone.
                var transcript = new List<byte[]> { clientHello, serverHello };
                byte[]? serverKeyExchange = null;
                bool serverHelloDone = false;
                for (int i = 0; i < 16 && !serverHelloDone; i++)
                {
                    TlsRawRecord? record = connection.ReadRawRecord();
                    if (record is null)
                    {
                        break;
                    }

                    result.RecordTrace.Add($"server flight record {i}: type=0x{record.Type:X2} len={record.Payload.Length}");
                    if (record.Type != 0x16)
                    {
                        continue;
                    }

                    foreach (byte[] message in SplitHandshakeMessages(record.Payload))
                    {
                        transcript.Add(message);
                        if (message[0] == 0x0c) serverKeyExchange = message;      // ServerKeyExchange
                        else if (message[0] == 0x0e) serverHelloDone = true;      // ServerHelloDone
                    }
                }

                if (serverKeyExchange is null)
                {
                    result.ErrorMessage = "Server did not send ServerKeyExchange (only ECDHE ciphers are supported).";
                    return;
                }

                // Parse the server's ephemeral EC public key from ServerKeyExchange.
                ushort group = (ushort)((serverKeyExchange[5] << 8) | serverKeyExchange[6]);
                int pointLength = serverKeyExchange[7];
                byte[] serverEphemeral = serverKeyExchange.AsSpan(8, pointLength).ToArray();

                // Generate a client ephemeral key for the same group and derive the premaster secret.
                TlsKeyShareMaterial clientKeys = TlsKeyShareGenerator.Generate(new[] { group });
                TlsKeyShareEntry clientEntry = clientKeys.Entries[0];
                byte[] premaster = clientEntry.DeriveSharedSecret(serverEphemeral)
                    ?? throw new InvalidOperationException("ECDH premaster secret derivation failed.");

                // Master secret + key block (RFC 5246 section 8.1). CBC ciphers add a per-direction MAC key
                // before the encryption key; AEAD ciphers have no MAC key and a short fixed IV.
                byte[] masterSecret = Tls12Crypto.DeriveMasterSecret(spec.Hash, premaster, clientRandom, sh.ServerRandom);
                result.MasterSecret = masterSecret;

                byte[] seed = new byte[sh.ServerRandom.Length + clientRandom.Length];
                sh.ServerRandom.CopyTo(seed, 0);
                clientRandom.CopyTo(seed, sh.ServerRandom.Length);
                int keyBlockLength = 2 * spec.MacLength + 2 * spec.KeyLength + 2 * spec.FixedIvLength;
                byte[] keyBlock = Tls12Crypto.Prf(spec.Hash, masterSecret, "key expansion", seed, keyBlockLength);

                int offset = 0;
                byte[] clientMacKey = spec.MacLength > 0 ? keyBlock.AsSpan(offset, spec.MacLength).ToArray() : Array.Empty<byte>();
                offset += spec.MacLength;
                byte[] serverMacKey = spec.MacLength > 0 ? keyBlock.AsSpan(offset, spec.MacLength).ToArray() : Array.Empty<byte>();
                offset += spec.MacLength;
                byte[] clientKey = keyBlock.AsSpan(offset, spec.KeyLength).ToArray();
                offset += spec.KeyLength;
                byte[] serverKey = keyBlock.AsSpan(offset, spec.KeyLength).ToArray();
                offset += spec.KeyLength;
                byte[] clientIv = spec.FixedIvLength > 0 ? keyBlock.AsSpan(offset, spec.FixedIvLength).ToArray() : Array.Empty<byte>();
                offset += spec.FixedIvLength;
                byte[] serverIv = spec.FixedIvLength > 0 ? keyBlock.AsSpan(offset, spec.FixedIvLength).ToArray() : Array.Empty<byte>();
                session.ClientKey = clientKey;
                session.ClientIv = clientIv;
                session.ServerKey = serverKey;
                session.ServerIv = serverIv;
                session.ClientMacKey = clientMacKey;
                session.ServerMacKey = serverMacKey;

                // Build and send ClientKeyExchange + CCS + client Finished.
                byte[] clientKeyExchange = BuildClientKeyExchange(clientEntry.PublicKey);
                transcript.Add(clientKeyExchange);

                byte[] clientFinished = BuildFinished(
                    Tls12Crypto.DeriveFinished(spec.Hash, masterSecret, "client finished", HashHandshake(spec.Hash, transcript)));
                transcript.Add(clientFinished);

                // The server Finished hash includes the client Finished (RFC 5246 section 7.4.9).
                byte[] serverFinishedHash = HashHandshake(spec.Hash, transcript);

                connection.SendRaw(WrapHandshakeRecord(clientKeyExchange));
                connection.SendRaw(ChangeCipherSpec);
                connection.SendRaw(EncryptClientFinishedRecord(spec, clientKey, clientMacKey, clientIv, clientFinished));

                // Read the server's CCS + Finished.
                byte[]? serverFinished = null;
                ulong serverSequence = 0;
                for (int i = 0; i < 4 && serverFinished is null; i++)
                {
                    TlsRawRecord? record = connection.ReadRawRecord();
                    if (record is null)
                    {
                        break;
                    }

                    if (record.Type == 0x14)
                    {
                        continue;
                    }

                    if (record.Type == 0x15)
                    {
                        break;
                    }

                    if (record.Type == 0x16)
                    {
                        byte[] plaintext = DecryptServerRecord(spec, serverKey, serverMacKey, serverIv, serverSequence++, record);
                        foreach (byte[] message in SplitHandshakeMessages(plaintext))
                        {
                            if (message[0] == 0x14)
                            {
                                serverFinished = message;
                            }
                        }
                    }
                }

                if (serverFinished is { Length: > 4 } sf)
                {
                    byte[] expected = Tls12Crypto.DeriveFinished(spec.Hash, masterSecret, "server finished", serverFinishedHash);
                    result.FinishedVerified = expected.AsSpan().SequenceEqual(sf.AsSpan(4));
                }

                result.Success = true;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }
        }

        private sealed class CipherSpec
        {
            public required HashAlgorithmName Hash { get; init; }
            public required int KeyLength { get; init; }
            public required int FixedIvLength { get; init; }
            public required int MacLength { get; init; }
        }

        private static CipherSpec GetCipherSpec(ushort cipher)
        {
            return cipher switch
            {
                0xc02f => new CipherSpec { Hash = HashAlgorithmName.SHA256, KeyLength = 16, FixedIvLength = 4, MacLength = 0 }, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                0xc030 => new CipherSpec { Hash = HashAlgorithmName.SHA384, KeyLength = 32, FixedIvLength = 4, MacLength = 0 }, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                0xc013 => new CipherSpec { Hash = HashAlgorithmName.SHA1, KeyLength = 16, FixedIvLength = 0, MacLength = 20 }, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                _ => throw new NotSupportedException($"TLS 1.2 cipher 0x{cipher:X4} is not supported."),
            };
        }

        private static byte[] HashHandshake(HashAlgorithmName hash, List<byte[]> messages)
        {
            int total = 0;
            foreach (byte[] message in messages)
            {
                total += message.Length;
            }

            byte[] buffer = new byte[total];
            int offset = 0;
            foreach (byte[] message in messages)
            {
                message.CopyTo(buffer, offset);
                offset += message.Length;
            }

            return hash.Name switch
            {
                "SHA1" => SHA1.HashData(buffer),
                "SHA384" => SHA384.HashData(buffer),
                _ => SHA256.HashData(buffer),
            };
        }

        private static List<byte[]> SplitHandshakeMessages(byte[] payload)
        {
            var messages = new List<byte[]>();
            int offset = 0;
            while (offset + 4 <= payload.Length)
            {
                int length = (payload[offset + 1] << 16) | (payload[offset + 2] << 8) | payload[offset + 3];
                if (offset + 4 + length > payload.Length)
                {
                    break;
                }

                messages.Add(payload.AsSpan(offset, 4 + length).ToArray());
                offset += 4 + length;
            }

            return messages;
        }

        private static byte[] BuildClientKeyExchange(byte[] publicKey)
        {
            byte[] message = new byte[4 + 1 + publicKey.Length];
            message[0] = 0x10; // ClientKeyExchange
            int bodyLength = 1 + publicKey.Length;
            message[1] = (byte)(bodyLength >> 16);
            message[2] = (byte)(bodyLength >> 8);
            message[3] = (byte)bodyLength;
            message[4] = (byte)publicKey.Length;
            publicKey.CopyTo(message, 5);
            return message;
        }

        private static byte[] BuildFinished(byte[] verifyData)
        {
            byte[] message = new byte[4 + verifyData.Length];
            message[0] = 0x14; // Finished
            message[1] = (byte)(verifyData.Length >> 16);
            message[2] = (byte)(verifyData.Length >> 8);
            message[3] = (byte)verifyData.Length;
            verifyData.CopyTo(message, 4);
            return message;
        }

        private static byte[] WrapHandshakeRecord(byte[] handshakeMessage)
        {
            byte[] record = new byte[5 + handshakeMessage.Length];
            record[0] = 0x16;
            record[1] = 0x03;
            record[2] = 0x03;
            record[3] = (byte)(handshakeMessage.Length >> 8);
            record[4] = (byte)handshakeMessage.Length;
            handshakeMessage.CopyTo(record, 5);
            return record;
        }

        private static byte[] EncryptClientFinishedRecord(CipherSpec spec, byte[] key, byte[] macKey, byte[] fixedIv, byte[] handshakeMessage)
        {
            if (spec.MacLength == 0)
            {
                return EncryptGcmHandshakeRecord(key, fixedIv, 0, handshakeMessage);
            }

            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);
            return Tls12Cbc.EncryptRecord(key, macKey, spec.Hash, iv, 0, 0x16, handshakeMessage);
        }

        private static byte[] DecryptServerRecord(CipherSpec spec, byte[] key, byte[] macKey, byte[] fixedIv, ulong sequenceNumber, TlsRawRecord record)
        {
            if (spec.MacLength == 0)
            {
                return Tls12Crypto.DecryptAesGcm(key, fixedIv, sequenceNumber, record.Header, record.Payload);
            }

            byte[] iv = record.Payload.AsSpan(0, 16).ToArray();
            byte[] ciphertext = record.Payload.AsSpan(16).ToArray();
            return Tls12Cbc.DecryptRecord(key, macKey, spec.Hash, iv, ciphertext, spec.MacLength, out _);
        }

        private static byte[] EncryptGcmHandshakeRecord(byte[] key, byte[] fixedIv, ulong sequenceNumber, byte[] handshakeMessage)
        {
            byte[] explicitNonce = new byte[8];
            for (int i = 0; i < 8; i++)
            {
                explicitNonce[7 - i] = (byte)(sequenceNumber >> (8 * i));
            }

            return Tls12Crypto.EncryptAesGcm(key, fixedIv, explicitNonce, sequenceNumber, 0x16, handshakeMessage);
        }
    }
}
