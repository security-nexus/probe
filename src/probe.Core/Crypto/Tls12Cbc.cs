using System;
using System.Security.Cryptography;

namespace probe.Core
{
    /// <summary>
    /// TLS 1.2 CBC record protection (MAC-then-encrypt, RFC 5246 section 6.2.3). Used by the POODLE
    /// padding-oracle probe. AES-CBC with an explicit IV (TLS 1.1+); the MAC is HMAC over
    /// seq(8) || type(1) || version(2) || length(2) || plaintext.
    /// </summary>
    public static class Tls12Cbc
    {
        /// <summary>
        /// Encrypts one TLS 1.2 CBC record. <paramref name="validPadding"/> selects conforming vs.
        /// deliberately malformed padding; the padding-oracle probe uses <c>false</c>.
        /// </summary>
        public static byte[] EncryptRecord(byte[] key, byte[] macKey, HashAlgorithmName hash, byte[] iv, ulong sequenceNumber, byte recordType, byte[] plaintext, bool validPadding = true)
        {
            byte[] mac = ComputeMac(macKey, hash, sequenceNumber, recordType, plaintext);
            byte[] body = new byte[plaintext.Length + mac.Length];
            plaintext.CopyTo(body, 0);
            mac.CopyTo(body, plaintext.Length);

            byte[] padded = AddPadding(body, 16, validPadding);
            byte[] ciphertext = AesCbcEncrypt(key, iv, padded);

            int recordLength = iv.Length + ciphertext.Length;
            byte[] record = new byte[5 + recordLength];
            record[0] = recordType;
            record[1] = 0x03;
            record[2] = 0x03;
            record[3] = (byte)(recordLength >> 8);
            record[4] = (byte)recordLength;
            iv.CopyTo(record, 5);
            ciphertext.CopyTo(record, 5 + iv.Length);
            return record;
        }

        /// <summary>
        /// Decrypts one TLS 1.2 CBC record body (explicit IV || ciphertext), verifies the padding, and returns
        /// the plaintext with the MAC stripped. <paramref name="paddingValid"/> reports whether the padding conformed.
        /// </summary>
        public static byte[] DecryptRecord(byte[] key, byte[] macKey, HashAlgorithmName hash, byte[] iv, byte[] ciphertext, int macLength, out bool paddingValid)
        {
            byte[] padded = AesCbcDecrypt(key, iv, ciphertext);
            paddingValid = false;
            if (padded.Length == 0)
            {
                return Array.Empty<byte>();
            }

            int paddingLength = padded[^1];
            if (paddingLength >= 1 && paddingLength <= padded.Length)
            {
                paddingValid = true;
                for (int i = 1; i <= paddingLength; i++)
                {
                    if (padded[padded.Length - i] != paddingLength)
                    {
                        paddingValid = false;
                        break;
                    }
                }
            }

            if (!paddingValid || padded.Length < paddingLength + macLength)
            {
                return Array.Empty<byte>();
            }

            return padded.AsSpan(0, padded.Length - paddingLength - macLength).ToArray();
        }

        private static byte[] ComputeMac(byte[] macKey, HashAlgorithmName hash, ulong sequenceNumber, byte recordType, byte[] plaintext)
        {
            byte[] input = new byte[8 + 1 + 2 + 2 + plaintext.Length];
            for (int i = 0; i < 8; i++)
            {
                input[i] = (byte)(sequenceNumber >> (8 * (7 - i)));
            }

            input[8] = recordType;
            input[9] = 0x03;
            input[10] = 0x03;
            input[11] = (byte)(plaintext.Length >> 8);
            input[12] = (byte)plaintext.Length;
            plaintext.CopyTo(input, 13);
            return Hkdf.Hmac(hash, macKey, input);
        }

        private static byte[] AddPadding(byte[] body, int blockSize, bool valid)
        {
            int paddingLength = blockSize - (body.Length % blockSize);
            var result = new byte[body.Length + paddingLength];
            body.CopyTo(result, 0);

            byte padByte = valid ? (byte)paddingLength : (byte)0x00;
            for (int i = 0; i < paddingLength; i++)
            {
                result[body.Length + i] = padByte;
            }

            if (!valid)
            {
                // The length byte is correct, but the preceding bytes are 0x00 -> the padding check fails.
                result[^1] = (byte)paddingLength;
            }

            return result;
        }

        private static byte[] AesCbcEncrypt(byte[] key, byte[] iv, byte[] plaintext)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            aes.IV = iv;
            using ICryptoTransform encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
        }

        private static byte[] AesCbcDecrypt(byte[] key, byte[] iv, byte[] ciphertext)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            aes.IV = iv;
            using ICryptoTransform decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }
    }
}
