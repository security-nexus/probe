using System;
using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using probe.Core.Serialization;

namespace probe.Core
{
    /// <summary>
    /// A resumption ClientHello built for 0-RTT or PSK session resumption, carrying the
    /// derived early-data keys and the PSK binder computed over the truncated ClientHello.
    /// </summary>
    public sealed class Tls13ResumptionClientHello
    {
        /// <summary>Full ClientHello TLS record (5-byte header + handshake message).</summary>
        public byte[] Record { get; init; } = Array.Empty<byte>();
        /// <summary>The ClientHello handshake message (with its 4-byte handshake header), for transcript hashing.</summary>
        public byte[] HandshakeMessage { get; init; } = Array.Empty<byte>();
        /// <summary>The fresh ephemeral key share offered in this ClientHello.</summary>
        public TlsKeyShareMaterial KeyShareMaterial { get; init; } = new();
        /// <summary>The client random used (32 bytes).</summary>
        public byte[] ClientRandom { get; init; } = Array.Empty<byte>();
        /// <summary>The PSK binder (HMAC over the truncated ClientHello).</summary>
        public byte[] Binder { get; init; } = Array.Empty<byte>();
        /// <summary>client_early_traffic_secret (RFC 8446 section 7.1).</summary>
        public byte[] EarlyTrafficSecret { get; init; } = Array.Empty<byte>();
        /// <summary>Early-data write key.</summary>
        public byte[] EarlyTrafficKey { get; init; } = Array.Empty<byte>();
        /// <summary>Early-data write IV.</summary>
        public byte[] EarlyTrafficIv { get; init; } = Array.Empty<byte>();
    }

    /// <summary>
    /// Builds a TLS 1.3 resumption ClientHello with a <c>pre_shared_key</c> extension (identity
    /// + PSK binder) and an <c>early_data</c> extension, deriving the early-data traffic keys.
    /// Implements RFC 8446 sections 4.2.11 and 7.1.
    /// </summary>
    public static class Tls13ResumptionClientHelloBuilder
    {
        private static readonly ushort[] SignatureAlgorithms =
        {
            0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0603, 0x0401, 0x0501, 0x0601, 0x0201
        };

        /// <summary>
        /// Builds a resumption ClientHello offering the given ticket as the PSK identity.
        /// <paramref name="ticketAgeAdd"/> and <paramref name="psk"/> come from a previously
        /// parsed NewSessionTicket (age 0 assumed, so the obfuscated age equals ticket_age_add).
        /// </summary>
        public static Tls13ResumptionClientHello Build(string host, ushort cipher, byte[] ticket, uint ticketAgeAdd, byte[] psk)
        {
            TlsKeyShareMaterial keyShareMaterial = TlsKeyShareGenerator.Generate(new ushort[] { 0x001d });
            TlsKeyShareEntry keyShare = keyShareMaterial.Entries[0];

            byte[] clientRandom = new byte[32];
            RandomNumberGenerator.Fill(clientRandom);
            byte[] sessionId = new byte[32];
            RandomNumberGenerator.Fill(sessionId);

            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            int binderLength = Hkdf.HashLength(hash);

            byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
            try
            {
                var writer = new TlsSpanWriter(buffer);

                // Handshake message (record header is added afterward).
                writer.WriteByte(0x01); // ClientHello
                int handshakeLenPos = writer.Position;
                writer.WriteUInt24BigEndian(0);

                writer.WriteUInt16BigEndian(0x0303); // legacy_version
                writer.WriteBytes(clientRandom);
                writer.WriteByte((byte)sessionId.Length);
                writer.WriteBytes(sessionId);

                // cipher_suites (offer only the cipher the PSK was derived under, so the negotiated
                // cipher and thus the key-schedule hash are deterministic)
                writer.WriteUInt16BigEndian(2);
                writer.WriteUInt16BigEndian(cipher);

                // compression_methods
                writer.WriteByte(1);
                writer.WriteByte(0x00);

                // extensions
                int extensionsLenPos = writer.Position;
                writer.WriteUInt16BigEndian(0);
                int extensionsStart = writer.Position;

                // 1. server_name (SNI)
                if (!string.IsNullOrEmpty(host) && !IPAddress.TryParse(host, out _))
                {
                    byte[] hostBytes = Encoding.ASCII.GetBytes(host);
                    int sniStart = writer.Position;
                    writer.WriteUInt16BigEndian(0x0000);
                    int sniLenPos = writer.Position;
                    writer.WriteUInt16BigEndian(0);
                    int listLenPos = writer.Position;
                    writer.WriteUInt16BigEndian(0);
                    writer.WriteByte(0x00); // name_type = host_name
                    writer.WriteUInt16BigEndian((ushort)hostBytes.Length);
                    writer.WriteBytes(hostBytes);
                    int sniLen = writer.Position - sniStart - 4;
                    writer.BackpatchUInt16(sniLenPos, (ushort)sniLen);
                    writer.BackpatchUInt16(listLenPos, (ushort)(sniLen - 2));
                }

                // 2. supported_versions
                writer.WriteUInt16BigEndian(0x002b);
                writer.WriteUInt16BigEndian(3);
                writer.WriteByte(2);
                writer.WriteUInt16BigEndian(0x0304);

                // 3. supported_groups
                writer.WriteUInt16BigEndian(0x000a);
                writer.WriteUInt16BigEndian(4);
                writer.WriteUInt16BigEndian(2);
                writer.WriteUInt16BigEndian(0x001d);

                // 3.5 application_layer_protocol_negotiation (must match the ticket's negotiated ALPN)
                var alpnProtocols = new[] { "h2", "http/1.1" };
                writer.WriteUInt16BigEndian(0x0010);
                int alpnLenPos = writer.Position;
                writer.WriteUInt16BigEndian(0);
                int alpnListLenPos = writer.Position;
                writer.WriteUInt16BigEndian(0);
                foreach (string protocol in alpnProtocols)
                {
                    byte[] protocolBytes = Encoding.ASCII.GetBytes(protocol);
                    writer.WriteByte((byte)protocolBytes.Length);
                    writer.WriteBytes(protocolBytes);
                }
                int alpnListLen = writer.Position - alpnListLenPos - 2;
                writer.BackpatchUInt16(alpnListLenPos, (ushort)alpnListLen);
                writer.BackpatchUInt16(alpnLenPos, (ushort)(alpnListLen + 2));

                // 4. signature_algorithms
                writer.WriteUInt16BigEndian(0x000d);
                writer.WriteUInt16BigEndian((ushort)(SignatureAlgorithms.Length * 2 + 2));
                writer.WriteUInt16BigEndian((ushort)(SignatureAlgorithms.Length * 2));
                foreach (ushort sig in SignatureAlgorithms)
                {
                    writer.WriteUInt16BigEndian(sig);
                }

                // 5. key_share (x25519)
                writer.WriteUInt16BigEndian(0x0033);
                int keyShareLenPos = writer.Position;
                writer.WriteUInt16BigEndian(0);
                writer.WriteUInt16BigEndian((ushort)(2 + 2 + keyShare.PublicKey.Length));
                writer.WriteUInt16BigEndian(0x001d);
                writer.WriteUInt16BigEndian((ushort)keyShare.PublicKey.Length);
                writer.WriteBytes(keyShare.PublicKey);
                writer.BackpatchUInt16(keyShareLenPos, (ushort)(writer.Position - keyShareLenPos - 2));

                // 6. psk_key_exchange_modes
                writer.WriteUInt16BigEndian(0x002d);
                writer.WriteUInt16BigEndian(2);
                writer.WriteByte(1);
                writer.WriteByte(0x01); // psk_dhe_ke

                // 7. early_data (empty)
                writer.WriteUInt16BigEndian(0x002a);
                writer.WriteUInt16BigEndian(0);

                // 8. pre_shared_key (must be the last extension)
                writer.WriteUInt16BigEndian(0x0029);
                int pskExtLenPos = writer.Position;
                writer.WriteUInt16BigEndian(0);

                // identities: [identity_len][ticket][obfuscated_ticket_age]
                writer.WriteUInt16BigEndian((ushort)(2 + ticket.Length + 4));
                writer.WriteUInt16BigEndian((ushort)ticket.Length);
                writer.WriteBytes(ticket);
                WriteUInt32BigEndian(ref writer, ticketAgeAdd);
                int identitiesEnd = writer.Position; // truncated ClientHello ends here

                // binders: [binders_len][binder_len][binder]
                writer.WriteUInt16BigEndian((ushort)(1 + binderLength));
                writer.WriteByte((byte)binderLength);
                int binderPos = writer.Position;
                for (int i = 0; i < binderLength; i++)
                {
                    writer.WriteByte(0);
                }

                writer.BackpatchUInt16(pskExtLenPos, (ushort)(writer.Position - pskExtLenPos - 2));
                writer.BackpatchUInt16(extensionsLenPos, (ushort)(writer.Position - extensionsStart));

                int bodyLength = writer.Position - 4;
                buffer[handshakeLenPos] = (byte)(bodyLength >> 16);
                buffer[handshakeLenPos + 1] = (byte)(bodyLength >> 8);
                buffer[handshakeLenPos + 2] = (byte)bodyLength;

                int messageLength = writer.Position;

                // Compute the PSK binder over the truncated ClientHello (up to the identities field).
                byte[] prefix = buffer.AsSpan(0, identitiesEnd).ToArray();
                byte[] earlySecret = Tls13KeySchedule.DeriveEarlySecret(cipher, psk);
                byte[] binderKey = Tls13KeySchedule.DeriveBinderKey(cipher, earlySecret);
                byte[] binder = Tls13KeySchedule.DerivePskBinder(cipher, binderKey, prefix);
                binder.CopyTo(buffer, binderPos);

                byte[] handshakeMessage = buffer.AsSpan(0, messageLength).ToArray();

                // Wrap in a TLS record.
                byte[] record = new byte[5 + messageLength];
                record[0] = 0x16;
                record[1] = 0x03;
                record[2] = 0x01;
                record[3] = (byte)(messageLength >> 8);
                record[4] = (byte)messageLength;
                handshakeMessage.CopyTo(record, 5);

                // Derive early-data traffic keys from the full ClientHello transcript.
                byte[] fullTranscript = Hkdf.TranscriptHash(hash, handshakeMessage);
                byte[] earlyTrafficSecret = Tls13KeySchedule.DeriveEarlyTrafficSecret(cipher, earlySecret, fullTranscript);
                (byte[] earlyKey, byte[] earlyIv) = Tls13KeySchedule.DeriveEarlyTrafficKeys(cipher, earlyTrafficSecret);

                return new Tls13ResumptionClientHello
                {
                    Record = record,
                    HandshakeMessage = handshakeMessage,
                    KeyShareMaterial = keyShareMaterial,
                    ClientRandom = clientRandom,
                    Binder = binder,
                    EarlyTrafficSecret = earlyTrafficSecret,
                    EarlyTrafficKey = earlyKey,
                    EarlyTrafficIv = earlyIv,
                };
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static void WriteUInt32BigEndian(ref TlsSpanWriter writer, uint value)
        {
            writer.WriteByte((byte)(value >> 24));
            writer.WriteByte((byte)(value >> 16));
            writer.WriteByte((byte)(value >> 8));
            writer.WriteByte((byte)value);
        }
    }
}
