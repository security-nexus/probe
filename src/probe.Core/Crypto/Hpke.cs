using System;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core
{
    /// <summary>
    /// The intermediate outputs of the HPKE key schedule (RFC 9180 section 5.1). Exposed so
    /// callers and tests can inspect the derived key material.
    /// </summary>
    public sealed class HpkeKeySchedule
    {
        public byte[] Key { get; init; } = Array.Empty<byte>();
        public byte[] BaseNonce { get; init; } = Array.Empty<byte>();
        public byte[] ExporterSecret { get; init; } = Array.Empty<byte>();
        public byte[] KeyScheduleContext { get; init; } = Array.Empty<byte>();
    }

    /// <summary>Result of a base-mode HPKE setup on the sender side: the encapsulated key plus the encryption context.</summary>
    public sealed class HpkeSetupResult
    {
        public byte[] Enc { get; init; } = Array.Empty<byte>();
        public HpkeContext Context { get; init; } = null!;
    }

    /// <summary>
    /// A stateful HPKE encryption/decryption context (RFC 9180 section 5.2). Nonces are derived
    /// from a base nonce and an incrementing sequence number; the sender and recipient use their
    /// own directional contexts so the sequence numbers stay aligned.
    /// </summary>
    public sealed class HpkeContext
    {
        private readonly ushort _kemId;
        private readonly ushort _kdfId;
        private readonly ushort _aeadId;
        private readonly byte[] _key;
        private readonly byte[] _baseNonce;
        private readonly byte[] _exporterSecret;
        private ulong _seq;

        internal HpkeContext(ushort kemId, ushort kdfId, ushort aeadId, byte[] key, byte[] baseNonce, byte[] exporterSecret)
        {
            _kemId = kemId;
            _kdfId = kdfId;
            _aeadId = aeadId;
            _key = key;
            _baseNonce = baseNonce;
            _exporterSecret = exporterSecret;
        }

        public byte[] Key => _key;
        public byte[] BaseNonce => _baseNonce;
        public byte[] ExporterSecret => _exporterSecret;

        public byte[] Seal(ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
        {
            byte[] nonce = ComputeNonce(_seq);
            _seq++;
            return Hpke.AeadSeal(_aeadId, _key, nonce, aad, plaintext);
        }

        public byte[] Open(ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext)
        {
            byte[] nonce = ComputeNonce(_seq);
            _seq++;
            return Hpke.AeadOpen(_aeadId, _key, nonce, aad, ciphertext);
        }

        public byte[] Export(ReadOnlySpan<byte> exporterContext, int length)
        {
            return Hpke.LabeledExpand(Hpke.HashForKdf(_kdfId), Hpke.HpkeSuiteId(_kemId, _kdfId, _aeadId), _exporterSecret, "sec", exporterContext, length);
        }

        private byte[] ComputeNonce(ulong seq)
        {
            const int nonceLength = 12;
            byte[] seqBytes = new byte[nonceLength];
            ulong value = seq;
            for (int i = nonceLength - 1; i >= 0; i--)
            {
                seqBytes[i] = (byte)(value & 0xFF);
                value >>= 8;
            }

            byte[] nonce = new byte[nonceLength];
            for (int i = 0; i < nonceLength; i++)
            {
                nonce[i] = (byte)(_baseNonce[i] ^ seqBytes[i]);
            }

            return nonce;
        }
    }

    /// <summary>
    /// Hybrid Public Key Encryption (HPKE, RFC 9180), base mode only. Supports the KEM / KDF / AEAD
    /// combinations used by TLS Encrypted Client Hello (RFC 9849): DHKEM(X25519, HKDF-SHA256),
    /// HKDF-SHA256, and the AES-GCM / ChaCha20-Poly1305 AEADs. Auth / PSK modes are not needed for
    /// ECH and are intentionally omitted.
    /// </summary>
    public static class Hpke
    {
        // KEM identifiers (RFC 9180 section 7.1).
        public const ushort KemIdX25519HkdfSha256 = 0x0020;

        // KDF identifiers (RFC 9180 section 7.2).
        public const ushort KdfIdHkdfSha256 = 0x0001;
        public const ushort KdfIdHkdfSha384 = 0x0002;

        // AEAD identifiers (RFC 9180 section 7.3).
        public const ushort AeadIdAes128Gcm = 0x0001;
        public const ushort AeadIdAes256Gcm = 0x0002;
        public const ushort AeadIdChaCha20Poly1305 = 0x0003;
        public const ushort AeadIdExportOnly = 0xFFFF;

        private const byte ModeBase = 0x00;
        private const int Nn = 12; // nonce length for every AEAD defined in RFC 9180
        private const int Nt = 16; // tag length for every AEAD defined in RFC 9180

        private static readonly byte[] HpkeV1 = Encoding.ASCII.GetBytes("HPKE-v1");
        private static readonly byte[] KemPrefix = Encoding.ASCII.GetBytes("KEM");
        private static readonly byte[] HpkePrefix = Encoding.ASCII.GetBytes("HPKE");

        /// <summary>True when the (kem_id, kdf_id, aead_id) combination is supported.</summary>
        public static bool IsSupported(ushort kemId, ushort kdfId, ushort aeadId) =>
            kemId == KemIdX25519HkdfSha256 &&
            (kdfId == KdfIdHkdfSha256 || kdfId == KdfIdHkdfSha384) &&
            (aeadId is AeadIdAes128Gcm or AeadIdAes256Gcm or AeadIdChaCha20Poly1305 or AeadIdExportOnly);

        /// <summary>
        /// DeriveKeyPair for DHKEM(X25519, HKDF-SHA256) (RFC 9180 section 7.1.3). Returns the
        /// 32-byte private scalar derived from <paramref name="ikm"/>; the corresponding public
        /// key is X25519.GetPublicKey of that scalar (clamped internally).
        /// </summary>
        public static byte[] DeriveKeyPairScalar(ReadOnlySpan<byte> ikm)
        {
            byte[] kemSuiteId = SuiteId(KemPrefix, KemIdX25519HkdfSha256);
            byte[] dkpPrk = LabeledExtract(HashAlgorithmName.SHA256, kemSuiteId, ReadOnlySpan<byte>.Empty, "dkp_prk", ikm);
            return LabeledExpand(HashAlgorithmName.SHA256, kemSuiteId, dkpPrk, "sk", ReadOnlySpan<byte>.Empty, 32);
        }

        /// <summary>Generates a fresh X25519 key pair, used for ephemeral encapsulation.</summary>
        private static byte[] GenerateEphemeralScalar() => X25519.GeneratePrivateKey();

        /// <summary>
        /// DHKEM Encap (RFC 9180 section 4.1). When <paramref name="ikmE"/> is supplied, the
        /// ephemeral key is derived deterministically from it (for test-vector verification);
        /// otherwise a fresh random key is generated.
        /// </summary>
        public static (byte[] Enc, byte[] SharedSecret) Encap(ushort kemId, ReadOnlySpan<byte> pkR, byte[]? ikmE = null)
        {
            EnsureKem(kemId);
            if (pkR.Length != 32)
            {
                throw new ArgumentException("DHKEM(X25519) recipient public key must be 32 bytes.", nameof(pkR));
            }

            byte[] skE = ikmE is { Length: > 0 } ikm ? DeriveKeyPairScalar(ikm) : GenerateEphemeralScalar();
            byte[] enc = X25519.GetPublicKey(skE);
            byte[] sharedSecret = ExtractAndExpand(kemId, X25519.ScalarMult(skE, pkR), Concat(enc, pkR.ToArray()));
            return (enc, sharedSecret);
        }

        /// <summary>DHKEM Decap (RFC 9180 section 4.1).</summary>
        public static byte[] Decap(ushort kemId, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> skR)
        {
            EnsureKem(kemId);
            if (enc.Length != 32)
            {
                throw new ArgumentException("DHKEM(X25519) encapsulated key must be 32 bytes.", nameof(enc));
            }

            byte[] pkRm = X25519.GetPublicKey(skR);
            return ExtractAndExpand(kemId, X25519.ScalarMult(skR, enc), Concat(enc.ToArray(), pkRm));
        }

        /// <summary>
        /// HPKE key schedule (RFC 9180 section 5.1), base mode (no PSK). Exposes the derived
        /// key, base nonce, exporter secret, and the intermediate key_schedule_context.
        /// </summary>
        public static HpkeKeySchedule KeySchedule(ushort kemId, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> info)
        {
            HashAlgorithmName hash = HashForKdf(kdfId);
            byte[] suiteId = HpkeSuiteId(kemId, kdfId, aeadId);
            int nk = KeyLength(aeadId);
            int nh = Hkdf.HashLength(hash);

            byte[] pskIdHash = LabeledExtract(hash, suiteId, ReadOnlySpan<byte>.Empty, "psk_id_hash", ReadOnlySpan<byte>.Empty);
            byte[] infoHash = LabeledExtract(hash, suiteId, ReadOnlySpan<byte>.Empty, "info_hash", info);
            byte[] keyScheduleContext = Concat(new[] { ModeBase }, pskIdHash, infoHash);

            byte[] secret = LabeledExtract(hash, suiteId, sharedSecret, "secret", ReadOnlySpan<byte>.Empty);
            byte[] key = LabeledExpand(hash, suiteId, secret, "key", keyScheduleContext, nk);
            byte[] baseNonce = LabeledExpand(hash, suiteId, secret, "base_nonce", keyScheduleContext, Nn);
            byte[] exporterSecret = LabeledExpand(hash, suiteId, secret, "exp", keyScheduleContext, nh);

            return new HpkeKeySchedule
            {
                Key = key,
                BaseNonce = baseNonce,
                ExporterSecret = exporterSecret,
                KeyScheduleContext = keyScheduleContext
            };
        }

        /// <summary>SetupBaseS (RFC 9180 section 5.1.1): sender-side context plus the encapsulated key.</summary>
        public static HpkeSetupResult SetupBaseS(ushort kemId, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> pkR, ReadOnlySpan<byte> info, byte[]? ikmE = null)
        {
            (byte[] enc, byte[] sharedSecret) = Encap(kemId, pkR, ikmE);
            HpkeKeySchedule schedule = KeySchedule(kemId, kdfId, aeadId, sharedSecret, info);
            return new HpkeSetupResult
            {
                Enc = enc,
                Context = new HpkeContext(kemId, kdfId, aeadId, schedule.Key, schedule.BaseNonce, schedule.ExporterSecret)
            };
        }

        /// <summary>SetupBaseR (RFC 9180 section 5.1.1): recipient-side context.</summary>
        public static HpkeContext SetupBaseR(ushort kemId, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> skR, ReadOnlySpan<byte> info)
        {
            byte[] sharedSecret = Decap(kemId, enc, skR);
            HpkeKeySchedule schedule = KeySchedule(kemId, kdfId, aeadId, sharedSecret, info);
            return new HpkeContext(kemId, kdfId, aeadId, schedule.Key, schedule.BaseNonce, schedule.ExporterSecret);
        }

        /// <summary>Single-shot SealBase (RFC 9180 section 6.1).</summary>
        public static (byte[] Enc, byte[] Ciphertext) SealBase(ushort kemId, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> pkR, ReadOnlySpan<byte> info, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, byte[]? ikmE = null)
        {
            HpkeSetupResult setup = SetupBaseS(kemId, kdfId, aeadId, pkR, info, ikmE);
            return (setup.Enc, setup.Context.Seal(aad, plaintext));
        }

        /// <summary>Single-shot OpenBase (RFC 9180 section 6.1).</summary>
        public static byte[] OpenBase(ushort kemId, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> skR, ReadOnlySpan<byte> info, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext)
        {
            HpkeContext context = SetupBaseR(kemId, kdfId, aeadId, enc, skR, info);
            return context.Open(aad, ciphertext);
        }

        // -- internal helpers shared with HpkeContext ---------------------------------------------

        internal static byte[] AeadSeal(ushort aeadId, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
        {
            if (aeadId == AeadIdExportOnly)
            {
                throw new InvalidOperationException("The export-only AEAD cannot seal plaintext.");
            }

            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[Nt];
            switch (aeadId)
            {
                case AeadIdAes128Gcm:
                case AeadIdAes256Gcm:
                    using (var aes = new AesGcm(key, Nt))
                    {
                        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                    }
                    break;
                case AeadIdChaCha20Poly1305:
                    using (var chacha = new ChaCha20Poly1305(key))
                    {
                        chacha.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                    }
                    break;
                default:
                    throw new NotSupportedException($"Unsupported HPKE AEAD id 0x{aeadId:X4}.");
            }

            return Concat(ciphertext, tag);
        }

        internal static byte[] AeadOpen(ushort aeadId, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext)
        {
            if (aeadId == AeadIdExportOnly)
            {
                throw new InvalidOperationException("The export-only AEAD cannot open ciphertext.");
            }

            byte[] body = ciphertext[..^Nt].ToArray();
            byte[] tag = ciphertext[^Nt..].ToArray();
            byte[] plaintext = new byte[body.Length];
            switch (aeadId)
            {
                case AeadIdAes128Gcm:
                case AeadIdAes256Gcm:
                    using (var aes = new AesGcm(key, Nt))
                    {
                        aes.Decrypt(nonce, body, tag, plaintext, aad);
                    }
                    break;
                case AeadIdChaCha20Poly1305:
                    using (var chacha = new ChaCha20Poly1305(key))
                    {
                        chacha.Decrypt(nonce, body, tag, plaintext, aad);
                    }
                    break;
                default:
                    throw new NotSupportedException($"Unsupported HPKE AEAD id 0x{aeadId:X4}.");
            }

            return plaintext;
        }

        internal static HashAlgorithmName HashForKdf(ushort kdfId) => kdfId switch
        {
            KdfIdHkdfSha256 => HashAlgorithmName.SHA256,
            KdfIdHkdfSha384 => HashAlgorithmName.SHA384,
            _ => throw new NotSupportedException($"Unsupported HPKE KDF id 0x{kdfId:X4}.")
        };

        internal static byte[] HpkeSuiteId(ushort kemId, ushort kdfId, ushort aeadId) =>
            SuiteId(HpkePrefix, kemId, kdfId, aeadId);

        internal static byte[] LabeledExpand(HashAlgorithmName hash, byte[] suiteId, ReadOnlySpan<byte> prk, string label, ReadOnlySpan<byte> info, int length)
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            byte[] labeledInfo = Concat(I2osp(length, 2), HpkeV1, suiteId, labelBytes, info.ToArray());
            return Hkdf.Expand(hash, prk, labeledInfo, length);
        }

        private static byte[] ExtractAndExpand(ushort kemId, ReadOnlySpan<byte> dh, ReadOnlySpan<byte> kemContext)
        {
            if (dh.Length == 0 || IsAllZero(dh))
            {
                // RFC 9180 section 7.1.4: the X25519 all-zero shared secret (low-order point) must be rejected.
                throw new CryptographicException("DHKEM(X25519) produced an all-zero shared secret.");
            }

            byte[] kemSuiteId = SuiteId(KemPrefix, kemId);
            byte[] eaePrk = LabeledExtract(HashAlgorithmName.SHA256, kemSuiteId, ReadOnlySpan<byte>.Empty, "eae_prk", dh);
            return LabeledExpand(HashAlgorithmName.SHA256, kemSuiteId, eaePrk, "shared_secret", kemContext, 32);
        }

        private static bool IsAllZero(ReadOnlySpan<byte> value)
        {
            foreach (byte b in value)
            {
                if (b != 0)
                {
                    return false;
                }
            }

            return true;
        }

        private static byte[] LabeledExtract(HashAlgorithmName hash, byte[] suiteId, ReadOnlySpan<byte> salt, string label, ReadOnlySpan<byte> ikm)
        {
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            byte[] labeledIkm = Concat(HpkeV1, suiteId, labelBytes, ikm.ToArray());
            return Extract(hash, salt, labeledIkm);
        }

        private static byte[] Extract(HashAlgorithmName hash, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> ikm)
        {
            // HKDF-Extract treats an empty salt as Hash.length zero bytes (RFC 5869 section 2.2).
            byte[] normalizedSalt = salt.Length == 0 ? new byte[Hkdf.HashLength(hash)] : salt.ToArray();
            return Hkdf.Extract(hash, normalizedSalt, ikm);
        }

        private static void EnsureKem(ushort kemId)
        {
            if (kemId != KemIdX25519HkdfSha256)
            {
                throw new NotSupportedException($"Unsupported HPKE KEM id 0x{kemId:X4}.");
            }
        }

        private static int KeyLength(ushort aeadId) => aeadId switch
        {
            AeadIdAes128Gcm => 16,
            AeadIdAes256Gcm => 32,
            AeadIdChaCha20Poly1305 => 32,
            AeadIdExportOnly => 0,
            _ => throw new NotSupportedException($"Unsupported HPKE AEAD id 0x{aeadId:X4}.")
        };

        private static byte[] SuiteId(byte[] prefix, params ushort[] ids)
        {
            byte[] result = new byte[prefix.Length + ids.Length * 2];
            prefix.CopyTo(result, 0);
            for (int i = 0; i < ids.Length; i++)
            {
                I2osp(ids[i], 2).CopyTo(result, prefix.Length + i * 2);
            }

            return result;
        }

        private static byte[] I2osp(int value, int width)
        {
            var result = new byte[width];
            for (int i = width - 1; i >= 0; i--)
            {
                result[i] = (byte)(value & 0xFF);
                value >>= 8;
            }

            return result;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            int total = 0;
            foreach (byte[] part in parts)
            {
                total += part.Length;
            }

            var result = new byte[total];
            int offset = 0;
            foreach (byte[] part in parts)
            {
                part.CopyTo(result, offset);
                offset += part.Length;
            }

            return result;
        }
    }
}
