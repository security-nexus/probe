using System;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core
{
    /// <summary>
    /// TLS 1.2 PRF (RFC 5246 section 5) and AES-GCM record protection (RFC 5288). TLS 1.2 uses
    /// the PRF instead of HKDF, and a MAC/IV key block instead of the TLS 1.3 key schedule.
    /// </summary>
    public static class Tls12Crypto
    {
        /// <summary>P_hash: HMAC(secret, A(1) || seed) || HMAC(secret, A(2) || seed) || ...</summary>
        public static byte[] PHash(HashAlgorithmName hash, byte[] secret, byte[] seed, int length)
        {
            var result = new byte[length];
            byte[] a = seed;
            int offset = 0;
            while (offset < length)
            {
                a = Hkdf.Hmac(hash, secret, a);
                byte[] input = new byte[a.Length + seed.Length];
                a.CopyTo(input, 0);
                seed.CopyTo(input, a.Length);
                byte[] block = Hkdf.Hmac(hash, secret, input);
                int copy = Math.Min(block.Length, length - offset);
                Array.Copy(block, 0, result, offset, copy);
                offset += copy;
            }

            return result;
        }

        /// <summary>PRF(secret, label, seed) = P_hash(secret, label || seed).</summary>
        public static byte[] Prf(HashAlgorithmName hash, byte[] secret, string label, byte[] seed, int length)
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            byte[] fullSeed = new byte[labelBytes.Length + seed.Length];
            labelBytes.CopyTo(fullSeed, 0);
            seed.CopyTo(fullSeed, labelBytes.Length);
            return PHash(hash, secret, fullSeed, length);
        }

        /// <summary>Derives the TLS 1.2 master secret from the premaster secret and the two randoms.</summary>
        public static byte[] DeriveMasterSecret(HashAlgorithmName hash, byte[] premasterSecret, byte[] clientRandom, byte[] serverRandom)
        {
            byte[] seed = new byte[clientRandom.Length + serverRandom.Length];
            clientRandom.CopyTo(seed, 0);
            serverRandom.CopyTo(seed, clientRandom.Length);
            return Prf(hash, premasterSecret, "master secret", seed, 48);
        }

        /// <summary>Derives the TLS 1.2 Finished verify_data (12 bytes).</summary>
        public static byte[] DeriveFinished(HashAlgorithmName hash, byte[] masterSecret, string label, byte[] handshakeMessagesHash)
        {
            return Prf(hash, masterSecret, label, handshakeMessagesHash, 12);
        }

        /// <summary>Builds the nonce for a TLS 1.2 AES-GCM record: fixed IV (4 bytes) || explicit nonce (8 bytes).</summary>
        public static byte[] BuildNonce(byte[] fixedIv, byte[] explicitNonce)
        {
            byte[] nonce = new byte[fixedIv.Length + explicitNonce.Length];
            fixedIv.CopyTo(nonce, 0);
            explicitNonce.CopyTo(nonce, fixedIv.Length);
            return nonce;
        }

        /// <summary>
        /// Encrypts one TLS 1.2 AES-GCM record. Returns type(1) || version(2) || length(2) ||
        /// explicit nonce(8) || ciphertext || tag(16).
        /// </summary>
        public static byte[] EncryptAesGcm(byte[] key, byte[] fixedIv, byte[] explicitNonce, ulong sequenceNumber, byte recordType, byte[] plaintext)
        {
            const int tagLength = 16;
            byte[] nonce = BuildNonce(fixedIv, explicitNonce);

            // AAD = seq_num (8) || type (1) || version (2) || plaintext length (2).
            byte[] aad = BuildAad(sequenceNumber, recordType, plaintext.Length);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[tagLength];
            using var aes = new AesGcm(key, tagLength);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            int recordLength = 8 + ciphertext.Length + tagLength;
            byte[] record = new byte[5 + recordLength];
            record[0] = recordType;
            record[1] = 0x03;
            record[2] = 0x03;
            record[3] = (byte)(recordLength >> 8);
            record[4] = (byte)recordLength;
            explicitNonce.CopyTo(record, 5);
            ciphertext.CopyTo(record, 5 + explicitNonce.Length);
            tag.CopyTo(record, 5 + explicitNonce.Length + ciphertext.Length);
            return record;
        }

        /// <summary>Decrypts one TLS 1.2 AES-GCM record payload (explicit nonce || ciphertext || tag).</summary>
        public static byte[] DecryptAesGcm(byte[] key, byte[] fixedIv, ulong sequenceNumber, byte[] recordHeader, byte[] payload)
        {
            const int tagLength = 16;
            byte[] explicitNonce = payload.AsSpan(0, 8).ToArray();
            byte[] nonce = BuildNonce(fixedIv, explicitNonce);

            int plaintextLength = payload.Length - 8 - tagLength;
            ReadOnlySpan<byte> ciphertext = payload.AsSpan(8, plaintextLength);
            ReadOnlySpan<byte> tag = payload.AsSpan(payload.Length - tagLength);

            byte[] aad = BuildAad(sequenceNumber, recordHeader[0], plaintextLength);
            byte[] plaintext = new byte[plaintextLength];
            using var aes = new AesGcm(key, tagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }

        /// <summary>AAD for TLS 1.2 AEAD: sequence number (8) || type (1) || version (2) || plaintext length (2).</summary>
        private static byte[] BuildAad(ulong sequenceNumber, byte recordType, int plaintextLength)
        {
            byte[] aad = new byte[8 + 5];
            for (int i = 0; i < 8; i++)
            {
                aad[i] = (byte)(sequenceNumber >> (8 * (7 - i)));
            }

            aad[8] = recordType;
            aad[9] = 0x03;
            aad[10] = 0x03;
            aad[11] = (byte)(plaintextLength >> 8);
            aad[12] = (byte)plaintextLength;
            return aad;
        }
    }
}
