using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace probe.Core
{
    /// <summary>
    /// A single ephemeral key share entry: the named group plus the generated public key
    /// (in TLS key_share wire format) and the retained private key.
    /// </summary>
    public sealed class TlsKeyShareEntry
    {
        public ushort Group { get; init; }

        /// <summary>Public key in TLS key_share wire format (raw X25519 u-coordinate, or uncompressed NIST point).</summary>
        public byte[] PublicKey { get; init; } = Array.Empty<byte>();

        /// <summary>Private scalar in raw form (32 bytes for X25519, 32/48 bytes for P-256/P-384).</summary>
        public byte[] PrivateKey { get; init; } = Array.Empty<byte>();

        /// <summary>
        /// Derives the raw ECDH shared secret against a server public key in the same group.
        /// Returns null when the group is unsupported or the server public key is malformed.
        /// </summary>
        public byte[]? DeriveSharedSecret(ReadOnlySpan<byte> serverPublicKey)
        {
            if (Group == 0x001d)
            {
                return X25519.ScalarMult(PrivateKey, serverPublicKey);
            }

            return TlsKeyShareGenerator.DeriveNistSharedSecret(Group, PrivateKey, serverPublicKey);
        }
    }

    /// <summary>Collection of ephemeral key share entries generated for a single ClientHello.</summary>
    public sealed class TlsKeyShareMaterial
    {
        public IReadOnlyList<TlsKeyShareEntry> Entries { get; init; } = Array.Empty<TlsKeyShareEntry>();

        public TlsKeyShareEntry? Find(ushort group)
        {
            foreach (TlsKeyShareEntry entry in Entries)
            {
                if (entry.Group == group)
                {
                    return entry;
                }
            }

            return null;
        }
    }

    /// <summary>
    /// Generates real ephemeral key shares for the groups the engine offers in the
    /// <c>key_share</c> extension, retaining the private keys so a later handshake stage
    /// can derive the shared secret.
    /// </summary>
    public static class TlsKeyShareGenerator
    {
        private static readonly HashSet<ushort> SupportedGroups = new HashSet<ushort> { 0x001d, 0x0017, 0x0018 };

        public static bool IsSupportedGroup(ushort group) => SupportedGroups.Contains(group);

        public static TlsKeyShareMaterial Generate(IEnumerable<ushort> groups)
        {
            var entries = new List<TlsKeyShareEntry>();
            foreach (ushort group in groups)
            {
                if (!IsSupportedGroup(group))
                {
                    continue;
                }

                entries.Add(GenerateEntry(group));
            }

            return new TlsKeyShareMaterial { Entries = entries };
        }

        private static TlsKeyShareEntry GenerateEntry(ushort group)
        {
            if (group == 0x001d)
            {
                byte[] xPrivateKey = X25519.GeneratePrivateKey();
                byte[] xPublicKey = X25519.GetPublicKey(xPrivateKey);
                return new TlsKeyShareEntry { Group = group, PublicKey = xPublicKey, PrivateKey = xPrivateKey };
            }

            ECCurve curve = GetCurve(group);
            using var ecdh = ECDiffieHellman.Create(curve);
            if (ecdh is null)
            {
                throw new NotSupportedException($"ECDiffieHellman could not be created for group 0x{group:X4}.");
            }

            ECParameters parameters = ecdh.ExportParameters(includePrivateParameters: true);
            byte[] publicKey = EncodeUncompressedPoint(parameters.Q.X!, parameters.Q.Y!);
            return new TlsKeyShareEntry { Group = group, PublicKey = publicKey, PrivateKey = parameters.D! };
        }

        internal static byte[]? DeriveNistSharedSecret(ushort group, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> serverPublicKey)
        {
            ECCurve curve;
            try
            {
                curve = GetCurve(group);
            }
            catch (NotSupportedException)
            {
                return null;
            }

            int coordinateLength = group == 0x0017 ? 32 : 48;
            if (serverPublicKey.Length != 1 + 2 * coordinateLength || serverPublicKey[0] != 0x04)
            {
                return null;
            }

            try
            {
                using var ecdh = ECDiffieHellman.Create(curve);
                if (ecdh is null)
                {
                    return null;
                }

                ecdh.ImportParameters(new ECParameters
                {
                    Curve = curve,
                    D = privateKey.ToArray()
                });

                using var serverEcdh = ECDiffieHellman.Create(curve);
                if (serverEcdh is null)
                {
                    return null;
                }

                // The OS provider validates that Q is on the curve; an off-curve point throws here.
                serverEcdh.ImportParameters(new ECParameters
                {
                    Curve = curve,
                    Q = new ECPoint
                    {
                        X = serverPublicKey.Slice(1, coordinateLength).ToArray(),
                        Y = serverPublicKey.Slice(1 + coordinateLength, coordinateLength).ToArray()
                    }
                });

                return ecdh.DeriveRawSecretAgreement(serverEcdh.PublicKey);
            }
            catch (Exception)
            {
                return null; // invalid (off-curve) point or provider rejection
            }
        }

        private static ECCurve GetCurve(ushort group)
        {
            return group switch
            {
                0x0017 => ECCurve.NamedCurves.nistP256,
                0x0018 => ECCurve.NamedCurves.nistP384,
                _ => throw new NotSupportedException($"Unsupported key share group 0x{group:X4}.")
            };
        }

        private static byte[] EncodeUncompressedPoint(byte[] x, byte[] y)
        {
            byte[] result = new byte[1 + x.Length + y.Length];
            result[0] = 0x04;
            Buffer.BlockCopy(x, 0, result, 1, x.Length);
            Buffer.BlockCopy(y, 0, result, 1 + x.Length, y.Length);
            return result;
        }
    }
}
