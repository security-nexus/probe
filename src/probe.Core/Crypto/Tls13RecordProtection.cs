using System;
using System.Security.Cryptography;

namespace probe.Core
{
    /// <summary>
    /// TLS 1.3 record protection (RFC 8446 section 5.2): AEAD decryption of encrypted
    /// application-data (0x17) records using the derived traffic keys and IVs.
    /// </summary>
    public static class Tls13RecordProtection
    {
        /// <summary>
        /// Decrypts one TLS 1.3 record with AES-GCM. <paramref name="ciphertext"/> is the record
        /// payload (ciphertext || 16-byte tag) and <paramref name="recordHeader"/> is the 5-byte
        /// record header used as additional authenticated data.
        /// </summary>
        public static byte[] DecryptAesGcm(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ulong sequenceNumber, ReadOnlySpan<byte> recordHeader, ReadOnlySpan<byte> ciphertext)
        {
            const int tagLength = 16;
            byte[] nonce = BuildNonce(iv, sequenceNumber);

            ReadOnlySpan<byte> cipher = ciphertext[..^tagLength];
            ReadOnlySpan<byte> tag = ciphertext[^tagLength..];

            byte[] plaintext = new byte[cipher.Length];
            using var aes = new AesGcm(key, tagLength);
            aes.Decrypt(nonce, cipher, tag, plaintext, recordHeader);
            return plaintext;
        }

        /// <summary>
        /// Splits a decrypted TLSInnerPlaintext into its inner content type and content,
        /// stripping trailing zero padding (RFC 8446 section 5.2).
        /// </summary>
        public static (byte InnerType, byte[] Content) SplitInnerPlaintext(ReadOnlySpan<byte> plaintext)
        {
            int end = plaintext.Length;
            while (end > 0 && plaintext[end - 1] == 0)
            {
                end--;
            }

            if (end == 0)
            {
                return (0, Array.Empty<byte>());
            }

            byte innerType = plaintext[end - 1];
            byte[] content = plaintext[..(end - 1)].ToArray();
            return (innerType, content);
        }

        private static byte[] BuildNonce(ReadOnlySpan<byte> iv, ulong sequenceNumber)
        {
            byte[] nonce = iv.ToArray();
            for (int i = 0; i < 8; i++)
            {
                nonce[nonce.Length - 1 - i] ^= (byte)(sequenceNumber >> (8 * i));
            }

            return nonce;
        }

        /// <summary>
        /// Builds a TLSInnerPlaintext: content || inner content type || zero padding
        /// (RFC 8446 section 5.2).
        /// </summary>
        public static byte[] BuildInnerPlaintext(ReadOnlySpan<byte> content, byte innerType)
        {
            byte[] plaintext = new byte[content.Length + 1];
            content.CopyTo(plaintext);
            plaintext[^1] = innerType;
            return plaintext;
        }

        /// <summary>
        /// Encrypts one TLS 1.3 record with AES-GCM using the client traffic key and IV, and
        /// returns the full record (5-byte header || ciphertext || 16-byte tag).
        /// </summary>
        public static byte[] EncryptAesGcm(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ulong sequenceNumber, ReadOnlySpan<byte> innerPlaintext)
        {
            const int tagLength = 16;
            byte[] nonce = BuildNonce(iv, sequenceNumber);

            int recordLength = innerPlaintext.Length + tagLength;
            byte[] header = new byte[5];
            header[0] = 0x17; // application data
            header[1] = 0x03;
            header[2] = 0x03;
            header[3] = (byte)(recordLength >> 8);
            header[4] = (byte)recordLength;

            byte[] ciphertext = new byte[innerPlaintext.Length];
            byte[] tag = new byte[tagLength];
            using var aes = new AesGcm(key, tagLength);
            aes.Encrypt(nonce, innerPlaintext, ciphertext, tag, header);

            byte[] record = new byte[5 + recordLength];
            header.CopyTo(record, 0);
            ciphertext.CopyTo(record, 5);
            tag.CopyTo(record, 5 + ciphertext.Length);
            return record;
        }
    }
}
