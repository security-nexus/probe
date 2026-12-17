using System;
using System.Collections.Generic;
using System.Text;

namespace probe.Core.Ech
{
    /// <summary>An HPKE symmetric cipher suite (KDF id + AEAD id) from an ECHConfig (RFC 9849 section 4).</summary>
    public sealed class EchCipherSuite
    {
        public ushort KdfId { get; set; }
        public ushort AeadId { get; set; }

        public override string ToString() => $"KDF 0x{KdfId:X4} / AEAD 0x{AeadId:X4}";
    }

    /// <summary>An ECHConfig extension (RFC 9849 section 4.2).</summary>
    public sealed class EchConfigExtension
    {
        public ushort Type { get; set; }
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    /// <summary>A parsed ECH configuration (RFC 9849 section 4).</summary>
    public sealed class EchConfig
    {
        public ushort Version { get; set; } = EchConfigCodec.EchVersion;
        public byte ConfigId { get; set; }
        public ushort KemId { get; set; }
        public byte[] PublicKey { get; set; } = Array.Empty<byte>();
        public List<EchCipherSuite> CipherSuites { get; set; } = new();
        public byte MaximumNameLength { get; set; }
        public string PublicName { get; set; } = string.Empty;
        public List<EchConfigExtension> Extensions { get; set; } = new();

        /// <summary>True when the config advertises a KEM and at least one KDF/AEAD suite this library supports.</summary>
        public bool IsSupportedByClient =>
            Version == EchConfigCodec.EchVersion &&
            KemId == Hpke.KemIdX25519HkdfSha256 &&
            CipherSuites.Exists(c => Hpke.IsSupported(KemId, c.KdfId, c.AeadId));

        /// <summary>The first supported (KDF, AEAD) suite, or null when none is supported.</summary>
        public EchCipherSuite? SelectCipherSuite()
        {
            foreach (EchCipherSuite suite in CipherSuites)
            {
                if (Hpke.IsSupported(KemId, suite.KdfId, suite.AeadId))
                {
                    return suite;
                }
            }

            return null;
        }
    }

    /// <summary>
    /// Parses and serializes ECHConfig / ECHConfigList structures (RFC 9849 section 4).
    /// ECHConfigLists are delivered out-of-band (DNS SVCB/HTTPS records per RFC 9848), typically
    /// as base64; this codec handles the byte-level encoding and the base64 wrapper.
    /// </summary>
    public static class EchConfigCodec
    {
        public const ushort EchVersion = 0xfe0d;

        /// <summary>Decodes a base64 ECHConfigList (as published in a DNS HTTPS/SVCB "ech" parameter).</summary>
        public static List<EchConfig> ParseBase64(string base64) => ParseList(Convert.FromBase64String(base64));

        /// <summary>Encodes an ECHConfigList to base64.</summary>
        public static string ToBase64(IReadOnlyList<EchConfig> configs) => Convert.ToBase64String(SerializeList(configs));

        /// <summary>Parses an ECHConfigList (a uint16-length-prefixed vector of self-delimiting ECHConfig structs).</summary>
        public static List<EchConfig> ParseList(ReadOnlySpan<byte> list)
        {
            var configs = new List<EchConfig>();
            if (list.Length < 2)
            {
                return configs;
            }

            int totalLength = ReadU16(list, 0);
            int end = Math.Min(2 + totalLength, list.Length);
            int offset = 2;
            while (offset < end)
            {
                EchConfig? config = ParseOne(list, ref offset);
                if (config is null)
                {
                    break;
                }

                configs.Add(config);
            }

            return configs;
        }

        /// <summary>Parses a single ECHConfig starting at <paramref name="offset"/> and advances the offset.</summary>
        public static EchConfig? ParseOne(ReadOnlySpan<byte> data, ref int offset)
        {
            if (offset + 4 > data.Length)
            {
                return null;
            }

            ushort version = ReadU16(data, offset);
            ushort length = ReadU16(data, offset + 2);
            offset += 4;

            if (offset + length > data.Length)
            {
                return null;
            }

            var config = new EchConfig { Version = version };
            if (version != EchVersion)
            {
                offset += length; // skip unsupported versions via the length field
                return config;
            }

            ReadOnlySpan<byte> contents = data.Slice(offset, length);
            offset += length;
            if (!ParseContents(contents, config))
            {
                return null;
            }

            return config;
        }

        /// <summary>Serializes an ECHConfigList (a uint16-length-prefixed vector of ECHConfig structs).</summary>
        public static byte[] SerializeList(IReadOnlyList<EchConfig> configs)
        {
            var entries = new List<byte>();
            foreach (EchConfig config in configs)
            {
                entries.AddRange(Serialize(config));
            }

            var buffer = new List<byte>(2 + entries.Count);
            WriteU16(buffer, (ushort)entries.Count);
            buffer.AddRange(entries);
            return buffer.ToArray();
        }

        /// <summary>Serializes a single ECHConfig (version + length + contents).</summary>
        public static byte[] Serialize(EchConfig config)
        {
            byte[] contents = SerializeContents(config);
            var buffer = new List<byte>(4 + contents.Length);
            WriteU16(buffer, config.Version);
            WriteU16(buffer, (ushort)contents.Length);
            buffer.AddRange(contents);
            return buffer.ToArray();
        }

        private static bool ParseContents(ReadOnlySpan<byte> data, EchConfig config)
        {
            int offset = 0;

            // HpkeKeyConfig: config_id, kem_id, public_key, cipher_suites.
            if (offset + 1 + 2 > data.Length)
            {
                return false;
            }

            config.ConfigId = data[offset];
            config.KemId = ReadU16(data, offset + 1);
            offset += 3;

            if (offset + 2 > data.Length)
            {
                return false;
            }

            int publicKeyLength = ReadU16(data, offset);
            offset += 2;
            if (publicKeyLength == 0 || offset + publicKeyLength > data.Length)
            {
                return false;
            }

            config.PublicKey = data.Slice(offset, publicKeyLength).ToArray();
            offset += publicKeyLength;

            if (offset + 2 > data.Length)
            {
                return false;
            }

            int cipherSuitesLength = ReadU16(data, offset);
            offset += 2;
            if (cipherSuitesLength % 4 != 0 || offset + cipherSuitesLength > data.Length)
            {
                return false;
            }

            config.CipherSuites.Clear();
            for (int i = 0; i < cipherSuitesLength; i += 4)
            {
                config.CipherSuites.Add(new EchCipherSuite
                {
                    KdfId = ReadU16(data, offset + i),
                    AeadId = ReadU16(data, offset + i + 2)
                });
            }

            offset += cipherSuitesLength;

            // maximum_name_length, public_name, extensions.
            if (offset + 1 + 1 > data.Length)
            {
                return false;
            }

            config.MaximumNameLength = data[offset];
            int publicNameLength = data[offset + 1];
            offset += 2;

            if (publicNameLength == 0 || offset + publicNameLength > data.Length)
            {
                return false;
            }

            config.PublicName = Encoding.ASCII.GetString(data.Slice(offset, publicNameLength));
            offset += publicNameLength;

            if (offset + 2 > data.Length)
            {
                return false;
            }

            int extensionsLength = ReadU16(data, offset);
            offset += 2;
            if (offset + extensionsLength > data.Length)
            {
                return false;
            }

            config.Extensions.Clear();
            int extensionsEnd = offset + extensionsLength;
            while (offset + 4 <= extensionsEnd)
            {
                ushort type = ReadU16(data, offset);
                int extensionDataLength = ReadU16(data, offset + 2);
                offset += 4;
                if (offset + extensionDataLength > extensionsEnd)
                {
                    return false;
                }

                config.Extensions.Add(new EchConfigExtension
                {
                    Type = type,
                    Data = data.Slice(offset, extensionDataLength).ToArray()
                });
                offset += extensionDataLength;
            }

            return offset == extensionsEnd;
        }

        private static byte[] SerializeContents(EchConfig config)
        {
            var buffer = new List<byte>();
            buffer.Add(config.ConfigId);
            WriteU16(buffer, config.KemId);
            WriteOpaque16(buffer, config.PublicKey);

            int cipherSuitesLength = config.CipherSuites.Count * 4;
            WriteU16(buffer, (ushort)cipherSuitesLength);
            foreach (EchCipherSuite suite in config.CipherSuites)
            {
                WriteU16(buffer, suite.KdfId);
                WriteU16(buffer, suite.AeadId);
            }

            buffer.Add(config.MaximumNameLength);
            byte[] publicName = Encoding.ASCII.GetBytes(config.PublicName);
            WriteOpaque8(buffer, publicName);

            var extensions = new List<byte>();
            foreach (EchConfigExtension extension in config.Extensions)
            {
                WriteU16(extensions, extension.Type);
                WriteOpaque16(extensions, extension.Data);
            }

            WriteU16(buffer, (ushort)extensions.Count);
            buffer.AddRange(extensions);
            return buffer.ToArray();
        }

        private static ushort ReadU16(ReadOnlySpan<byte> data, int offset) => (ushort)((data[offset] << 8) | data[offset + 1]);

        private static void WriteU16(List<byte> buffer, ushort value)
        {
            buffer.Add((byte)(value >> 8));
            buffer.Add((byte)value);
        }

        private static void WriteOpaque16(List<byte> buffer, byte[] data)
        {
            WriteU16(buffer, (ushort)data.Length);
            buffer.AddRange(data);
        }

        private static void WriteOpaque8(List<byte> buffer, byte[] data)
        {
            buffer.Add((byte)data.Length);
            buffer.AddRange(data);
        }
    }
}
