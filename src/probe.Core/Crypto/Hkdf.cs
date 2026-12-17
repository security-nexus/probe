using System;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core
{
    /// <summary>
    /// HKDF (RFC 5869) plus the TLS 1.3 labeled key-derivation helpers (RFC 8446 section 7.1).
    /// Implemented over <see cref="HMAC"/> so it works without external dependencies.
    /// </summary>
    public static class Hkdf
    {
        /// <summary>Maps a TLS 1.3 cipher suite to the hash used by its key schedule.</summary>
        public static HashAlgorithmName GetHashForCipher(ushort cipher)
        {
            return cipher switch
            {
                0x1301 => HashAlgorithmName.SHA256, // TLS_AES_128_GCM_SHA256
                0x1302 => HashAlgorithmName.SHA384, // TLS_AES_256_GCM_SHA384
                0x1303 => HashAlgorithmName.SHA256, // TLS_CHACHA20_POLY1305_SHA256
                _ => throw new NotSupportedException($"No hash defined for cipher 0x{cipher:X4}.")
            };
        }

        public static int HashLength(HashAlgorithmName hash) => hash.Name == "SHA384" ? 48 : 32;

        /// <summary>HKDF-Extract: HMAC-Hash(salt, IKM).</summary>
        public static byte[] Extract(HashAlgorithmName hash, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> ikm)
        {
            using HMAC hmac = CreateHmac(hash, salt);
            return hmac.ComputeHash(ikm.ToArray());
        }

        /// <summary>HKDF-Expand: T(1) || T(2) || ... where T(i) = HMAC(PRK, T(i-1) || info || i).</summary>
        public static byte[] Expand(HashAlgorithmName hash, ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int length)
        {
            int hashLength = HashLength(hash);
            if (length < 0 || length > 255 * hashLength)
            {
                throw new ArgumentOutOfRangeException(nameof(length));
            }

            var result = new byte[length];
            byte[] previous = Array.Empty<byte>();
            int offset = 0;
            byte counter = 1;

            while (offset < length)
            {
                byte[] input = new byte[previous.Length + info.Length + 1];
                previous.CopyTo(input, 0);
                info.CopyTo(input.AsSpan(previous.Length));
                input[input.Length - 1] = counter;

                using HMAC hmac = CreateHmac(hash, prk);
                previous = hmac.ComputeHash(input);

                int copy = Math.Min(previous.Length, length - offset);
                Array.Copy(previous, 0, result, offset, copy);
                offset += copy;
                counter++;
            }

            return result;
        }

        /// <summary>
        /// HKDF-Expand-Label (RFC 8446 section 7.1): expands a secret with a label that is
        /// prefixed with "tls13 " and framed as an HkdfLabel struct.
        /// </summary>
        public static byte[] ExpandLabel(HashAlgorithmName hash, ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> context, int length)
        {
            byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);

            byte[] hkdfLabel = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
            hkdfLabel[0] = (byte)(length >> 8);
            hkdfLabel[1] = (byte)length;
            hkdfLabel[2] = (byte)fullLabel.Length;
            fullLabel.CopyTo(hkdfLabel, 3);
            hkdfLabel[3 + fullLabel.Length] = (byte)context.Length;
            context.CopyTo(hkdfLabel.AsSpan(4 + fullLabel.Length));

            return Expand(hash, secret, hkdfLabel, length);
        }

        /// <summary>Derive-Secret (RFC 8446 section 7.1) = HKDF-Expand-Label over the transcript hash.</summary>
        public static byte[] DeriveSecret(HashAlgorithmName hash, ReadOnlySpan<byte> secret, string label, ReadOnlySpan<byte> transcriptHash)
        {
            return ExpandLabel(hash, secret, label, transcriptHash, HashLength(hash));
        }

        /// <summary>Transcript-Hash: the hash of the concatenated handshake messages.</summary>
        public static byte[] TranscriptHash(HashAlgorithmName hash, params byte[][] messages)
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

            return hash.Name == "SHA384" ? SHA384.HashData(buffer) : SHA256.HashData(buffer);
        }

        /// <summary>HMAC-Hash over the given key and data, using the hash selected by <paramref name="hash"/>.</summary>
        public static byte[] Hmac(HashAlgorithmName hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        {
            using HMAC hmac = CreateHmac(hash, key);
            return hmac.ComputeHash(data.ToArray());
        }

        private static HMAC CreateHmac(HashAlgorithmName hash, ReadOnlySpan<byte> key)
        {
            return hash.Name switch
            {
                "SHA1" => new HMACSHA1(key.ToArray()),
                "SHA256" => new HMACSHA256(key.ToArray()),
                "SHA384" => new HMACSHA384(key.ToArray()),
                _ => throw new NotSupportedException($"Unsupported hash {hash.Name}.")
            };
        }
    }
}
