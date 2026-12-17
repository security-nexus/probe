using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core.Reconnaissance
{
    /// <summary>A JA4 ClientHello fingerprint: a readable prefix plus two truncated SHA-256 hashes.</summary>
    public sealed class Ja4Fingerprint
    {
        /// <summary>The full fingerprint: "a_b_c".</summary>
        public string Hash { get; init; } = string.Empty;
        /// <summary>The readable prefix (protocol, version, SNI, cipher/ext counts, ALPN).</summary>
        public string PartA { get; init; } = string.Empty;
        /// <summary>12-char truncated SHA-256 of the sorted cipher suites.</summary>
        public string PartB { get; init; } = string.Empty;
        /// <summary>12-char truncated SHA-256 of the sorted extensions + signature algorithms.</summary>
        public string PartC { get; init; } = string.Empty;
        /// <summary>The unhashed, sorted cipher list used to compute part b.</summary>
        public string RawB { get; init; } = string.Empty;
        /// <summary>The unhashed extension + signature-algorithm list used to compute part c.</summary>
        public string RawC { get; init; } = string.Empty;
    }

    /// <summary>
    /// Computes the JA4 fingerprint of a built ClientHello by parsing the raw record. JA4 sorts
    /// the cipher and extension lists before hashing and strips GREASE values, making it stable
    /// against ordering/randomization (unlike JA3).
    /// </summary>
    public static class Ja4Fingerprinter
    {
        public static Ja4Fingerprint Compute(TlsProfile profile)
        {
            return Compute(TlsEngine.BuildClientHello(profile));
        }

        public static Ja4Fingerprint Compute(byte[] clientHelloRecord)
        {
            var empty = new Ja4Fingerprint { Hash = "000000000000_000000000000_000000000000", PartA = "t00i0000", PartB = "000000000000", PartC = "000000000000" };
            if (clientHelloRecord.Length < 10 || clientHelloRecord[0] != 0x16 || clientHelloRecord[5] != 0x01)
            {
                return empty;
            }

            int offset = 9; // skip record header (5) + handshake header (4); now at legacy_version

            ushort legacyVersion = (ushort)((clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1]);
            offset += 2;

            offset += 32; // random

            int sessionIdLength = clientHelloRecord[offset];
            offset += 1 + sessionIdLength;

            int cipherLength = (clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1];
            offset += 2;
            var ciphers = new List<ushort>();
            for (int i = 0; i < cipherLength; i += 2)
            {
                ciphers.Add((ushort)((clientHelloRecord[offset + i] << 8) | clientHelloRecord[offset + i + 1]));
            }

            offset += cipherLength;

            int compressionLength = clientHelloRecord[offset];
            offset += 1 + compressionLength;

            int extensionsLength = (clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1];
            offset += 2;
            int extensionsEnd = offset + extensionsLength;

            var extensionTypes = new List<ushort>();
            bool hasSni = false;
            string alpnValue = string.Empty;
            ushort maxVersion = 0;
            var signatureAlgorithms = new List<ushort>();

            while (offset + 4 <= extensionsEnd)
            {
                ushort extType = (ushort)((clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1]);
                ushort extDataLength = (ushort)((clientHelloRecord[offset + 2] << 8) | clientHelloRecord[offset + 3]);
                offset += 4;
                int dataEnd = offset + extDataLength;
                extensionTypes.Add(extType);

                if (extType == 0x0000) // server_name
                {
                    hasSni = true;
                }
                else if (extType == 0x0010) // ALPN
                {
                    int listLength = (clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1];
                    int firstLen = clientHelloRecord[offset + 2];
                    alpnValue = Encoding.ASCII.GetString(clientHelloRecord, offset + 3, firstLen);
                }
                else if (extType == 0x002b) // supported_versions
                {
                    int listLength = clientHelloRecord[offset];
                    for (int i = offset + 1; i < offset + 1 + listLength; i += 2)
                    {
                        ushort version = (ushort)((clientHelloRecord[i] << 8) | clientHelloRecord[i + 1]);
                        if (!IsGrease(version) && version > maxVersion)
                        {
                            maxVersion = version;
                        }
                    }
                }
                else if (extType == 0x000d) // signature_algorithms
                {
                    int listLength = (clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1];
                    for (int i = offset + 2; i + 2 <= offset + 2 + listLength; i += 2)
                    {
                        ushort scheme = (ushort)((clientHelloRecord[i] << 8) | clientHelloRecord[i + 1]);
                        if (!IsGrease(scheme))
                        {
                            signatureAlgorithms.Add(scheme);
                        }
                    }
                }

                offset = dataEnd;
            }

            // Version: highest in supported_versions, else legacy_version.
            string versionCode = VersionCode(maxVersion != 0 ? maxVersion : legacyVersion);
            string sniCode = hasSni ? "d" : "i";

            List<ushort> nonGreaseCiphers = ciphers.Where(c => !IsGrease(c)).ToList();
            List<ushort> nonGreaseExtensions = extensionTypes.Where(e => !IsGrease(e)).ToList();

            string cipherCount = Math.Min(nonGreaseCiphers.Count, 99).ToString("D2");
            string extensionCount = Math.Min(nonGreaseExtensions.Count, 99).ToString("D2");

            string alpnCode = alpnValue.Length > 0 ? $"{alpnValue[0]}{alpnValue[^1]}" : "00";

            string partA = $"t{versionCode}{sniCode}{cipherCount}{extensionCount}{alpnCode}";

            // Part b: truncated SHA-256 of the sorted, comma-separated cipher suites.
            List<ushort> sortedCiphers = nonGreaseCiphers.OrderBy(c => c).ToList();
            string rawB = string.Join(",", sortedCiphers.Select(c => c.ToString("x4")));
            string partB = rawB.Length == 0 ? "000000000000" : TruncatedSha256(rawB);

            // Part c: truncated SHA-256 of sorted extensions (minus SNI/ALPN) + "_" + signature algorithms.
            List<ushort> sortedExtensions = nonGreaseExtensions
                .Where(e => e != 0x0000 && e != 0x0010)
                .OrderBy(e => e)
                .ToList();
            string extPart = string.Join(",", sortedExtensions.Select(e => e.ToString("x4")));
            string sigPart = string.Join(",", signatureAlgorithms.Select(s => s.ToString("x4")));
            string rawC = sigPart.Length == 0 ? extPart : $"{extPart}_{sigPart}";
            string partC = rawC.Length == 0 ? "000000000000" : TruncatedSha256(rawC);

            return new Ja4Fingerprint
            {
                Hash = $"{partA}_{partB}_{partC}",
                PartA = partA,
                PartB = partB,
                PartC = partC,
                RawB = rawB,
                RawC = rawC,
            };
        }

        private static bool IsGrease(ushort value) => (value & 0x0F0F) == 0x0A0A;

        private static string VersionCode(ushort version)
        {
            return version switch
            {
                0x0304 => "13",
                0x0303 => "12",
                0x0302 => "11",
                0x0301 => "10",
                0x0300 => "s3",
                0x0002 => "s2",
                _ => "00",
            };
        }

        private static string TruncatedSha256(string input)
        {
            byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(input));
            return Convert.ToHexString(hash)[..12].ToLowerInvariant();
        }
    }
}
