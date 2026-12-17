using System;

namespace probe.Core
{
    /// <summary>Handshake traffic keys and IVs derived by the TLS 1.3 key schedule.</summary>
    public sealed class Tls13HandshakeKeys
    {
        public byte[] HandshakeSecret { get; init; } = Array.Empty<byte>();
        public byte[] ClientTrafficSecret { get; init; } = Array.Empty<byte>();
        public byte[] ServerTrafficSecret { get; init; } = Array.Empty<byte>();
        public byte[] ClientKey { get; init; } = Array.Empty<byte>();
        public byte[] ServerKey { get; init; } = Array.Empty<byte>();
        public byte[] ClientIv { get; init; } = Array.Empty<byte>();
        public byte[] ServerIv { get; init; } = Array.Empty<byte>();
    }

    /// <summary>Application traffic keys and IVs derived after the handshake (for post-handshake data).</summary>
    public sealed class Tls13ApplicationKeys
    {
        /// <summary>The master secret, from which exporter/resumption secrets are further derived.</summary>
        public byte[] MasterSecret { get; init; } = Array.Empty<byte>();
        public byte[] ClientTrafficSecret { get; init; } = Array.Empty<byte>();
        public byte[] ServerTrafficSecret { get; init; } = Array.Empty<byte>();
        public byte[] ClientKey { get; init; } = Array.Empty<byte>();
        public byte[] ServerKey { get; init; } = Array.Empty<byte>();
        public byte[] ClientIv { get; init; } = Array.Empty<byte>();
        public byte[] ServerIv { get; init; } = Array.Empty<byte>();
    }

    /// <summary>
    /// Implements the TLS 1.3 key schedule (RFC 8446 section 7.1) for the handshake traffic
    /// secrets. Assumes a fresh full handshake without PSK (early_secret derives from zeroes).
    /// </summary>
    public static class Tls13KeySchedule
    {
        public static Tls13HandshakeKeys DeriveHandshakeKeys(ushort cipher, byte[] ecdhSecret, byte[] transcriptHash)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            byte[] zeros = new byte[Hkdf.HashLength(hash)];
            byte[] earlySecret = Hkdf.Extract(hash, zeros, zeros);
            return DeriveHandshakeKeysFromEarlySecret(cipher, earlySecret, ecdhSecret, transcriptHash);
        }

        /// <summary>
        /// Derives handshake traffic keys for a PSK resumption handshake, where the early secret
        /// is HKDF-Extract(0, PSK) instead of HKDF-Extract(0, 0) (RFC 8446 section 7.1).
        /// </summary>
        public static Tls13HandshakeKeys DeriveHandshakeKeysWithPsk(ushort cipher, byte[] psk, byte[] ecdhSecret, byte[] transcriptHash)
        {
            byte[] earlySecret = DeriveEarlySecret(cipher, psk);
            return DeriveHandshakeKeysFromEarlySecret(cipher, earlySecret, ecdhSecret, transcriptHash);
        }

        private static Tls13HandshakeKeys DeriveHandshakeKeysFromEarlySecret(ushort cipher, byte[] earlySecret, byte[] ecdhSecret, byte[] transcriptHash)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            int keyLength = cipher == 0x1301 ? 16 : 32; // AES-128 = 16; AES-256 / ChaCha20 = 32
            const int ivLength = 12;

            byte[] derivedSecret = Hkdf.DeriveSecret(hash, earlySecret, "derived", Hkdf.TranscriptHash(hash));
            byte[] handshakeSecret = Hkdf.Extract(hash, derivedSecret, ecdhSecret);

            byte[] clientSecret = Hkdf.DeriveSecret(hash, handshakeSecret, "c hs traffic", transcriptHash);
            byte[] serverSecret = Hkdf.DeriveSecret(hash, handshakeSecret, "s hs traffic", transcriptHash);

            return new Tls13HandshakeKeys
            {
                HandshakeSecret = handshakeSecret,
                ClientTrafficSecret = clientSecret,
                ServerTrafficSecret = serverSecret,
                ClientKey = Hkdf.ExpandLabel(hash, clientSecret, "key", Array.Empty<byte>(), keyLength),
                ServerKey = Hkdf.ExpandLabel(hash, serverSecret, "key", Array.Empty<byte>(), keyLength),
                ClientIv = Hkdf.ExpandLabel(hash, clientSecret, "iv", Array.Empty<byte>(), ivLength),
                ServerIv = Hkdf.ExpandLabel(hash, serverSecret, "iv", Array.Empty<byte>(), ivLength),
            };
        }

        /// <summary>
        /// Derives the application traffic keys/IVs from the handshake secret and the transcript
        /// hash through the server's Finished (RFC 8446 section 7.1).
        /// </summary>
        public static Tls13ApplicationKeys DeriveApplicationKeys(ushort cipher, byte[] handshakeSecret, byte[] transcriptHash)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            int hashLength = Hkdf.HashLength(hash);
            int keyLength = cipher == 0x1301 ? 16 : 32;
            const int ivLength = 12;

            byte[] derivedSecret = Hkdf.DeriveSecret(hash, handshakeSecret, "derived", Hkdf.TranscriptHash(hash));
            byte[] zeros = new byte[hashLength];
            byte[] masterSecret = Hkdf.Extract(hash, derivedSecret, zeros);

            byte[] clientSecret = Hkdf.DeriveSecret(hash, masterSecret, "c ap traffic", transcriptHash);
            byte[] serverSecret = Hkdf.DeriveSecret(hash, masterSecret, "s ap traffic", transcriptHash);

            return new Tls13ApplicationKeys
            {
                MasterSecret = masterSecret,
                ClientTrafficSecret = clientSecret,
                ServerTrafficSecret = serverSecret,
                ClientKey = Hkdf.ExpandLabel(hash, clientSecret, "key", Array.Empty<byte>(), keyLength),
                ServerKey = Hkdf.ExpandLabel(hash, serverSecret, "key", Array.Empty<byte>(), keyLength),
                ClientIv = Hkdf.ExpandLabel(hash, clientSecret, "iv", Array.Empty<byte>(), ivLength),
                ServerIv = Hkdf.ExpandLabel(hash, serverSecret, "iv", Array.Empty<byte>(), ivLength),
            };
        }

        /// <summary>Derives the Finished MAC key from a handshake traffic secret (RFC 8446 section 4.4.4).</summary>
        public static byte[] DeriveFinishedKey(ushort cipher, byte[] trafficSecret)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            return Hkdf.ExpandLabel(hash, trafficSecret, "finished", Array.Empty<byte>(), Hkdf.HashLength(hash));
        }

        /// <summary>Derives resumption_master_secret (RFC 8446 section 7.1) from the master secret and the transcript through the client Finished.</summary>
        public static byte[] DeriveResumptionMasterSecret(ushort cipher, byte[] masterSecret, byte[] transcriptHash)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            return Hkdf.DeriveSecret(hash, masterSecret, "res master", transcriptHash);
        }

        /// <summary>Derives the resumption PSK from resumption_master_secret and the ticket nonce (RFC 8446 section 4.6.1).</summary>
        public static byte[] DeriveResumptionPsk(ushort cipher, byte[] resumptionMasterSecret, byte[] ticketNonce)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            return Hkdf.ExpandLabel(hash, resumptionMasterSecret, "resumption", ticketNonce, Hkdf.HashLength(hash));
        }

        /// <summary>Derives the early secret from a resumption PSK: HKDF-Extract(0, PSK) (RFC 8446 section 7.1).</summary>
        public static byte[] DeriveEarlySecret(ushort cipher, byte[] psk)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            byte[] zeros = new byte[Hkdf.HashLength(hash)];
            return Hkdf.Extract(hash, zeros, psk);
        }

        /// <summary>Derives the PSK binder key: Derive-Secret(early_secret, "res binder", "") (RFC 8446 section 4.2.11.2).</summary>
        public static byte[] DeriveBinderKey(ushort cipher, byte[] earlySecret)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            return Hkdf.DeriveSecret(hash, earlySecret, "res binder", Hkdf.TranscriptHash(hash));
        }

        /// <summary>Derives the client early traffic secret: Derive-Secret(early_secret, "c e traffic", ClientHello) (RFC 8446 section 7.1).</summary>
        public static byte[] DeriveEarlyTrafficSecret(ushort cipher, byte[] earlySecret, byte[] clientHelloTranscript)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            return Hkdf.DeriveSecret(hash, earlySecret, "c e traffic", clientHelloTranscript);
        }

        /// <summary>Derives the client early traffic key and IV from the early traffic secret.</summary>
        public static (byte[] Key, byte[] Iv) DeriveEarlyTrafficKeys(ushort cipher, byte[] earlyTrafficSecret)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            int keyLength = cipher == 0x1301 ? 16 : 32;
            byte[] key = Hkdf.ExpandLabel(hash, earlyTrafficSecret, "key", Array.Empty<byte>(), keyLength);
            byte[] iv = Hkdf.ExpandLabel(hash, earlyTrafficSecret, "iv", Array.Empty<byte>(), 12);
            return (key, iv);
        }

        /// <summary>
        /// Computes the PSK binder: HMAC(finished_key, Transcript-Hash(truncated ClientHello)),
        /// where finished_key = HKDF-Expand-Label(binder_key, "finished", "", Hash.length)
        /// (RFC 8446 section 4.2.11.2).
        /// </summary>
        public static byte[] DerivePskBinder(ushort cipher, byte[] binderKey, byte[] truncatedClientHello)
        {
            System.Security.Cryptography.HashAlgorithmName hash = Hkdf.GetHashForCipher(cipher);
            byte[] finishedKey = Hkdf.ExpandLabel(hash, binderKey, "finished", Array.Empty<byte>(), Hkdf.HashLength(hash));
            byte[] transcriptHash = Hkdf.TranscriptHash(hash, truncatedClientHello);
            return Hkdf.Hmac(hash, finishedKey, transcriptHash);
        }
    }
}
