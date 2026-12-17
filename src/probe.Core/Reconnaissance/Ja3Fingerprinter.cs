using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace probe.Core.Reconnaissance
{
    /// <summary>A JA3 ClientHello fingerprint: the MD5 over the version, ciphers, extensions, curves, and point formats.</summary>
    public sealed class Ja3Fingerprint
    {
        /// <summary>The MD5 hash (uppercase hex) of the JA3 string.</summary>
        public string Hash { get; init; } = string.Empty;
        /// <summary>The legacy_version as a decimal string (e.g. "771" for 0x0303).</summary>
        public string SslVersion { get; init; } = string.Empty;
        /// <summary>Dash-separated decimal cipher suite values.</summary>
        public string Ciphers { get; init; } = string.Empty;
        /// <summary>Dash-separated decimal extension type values (in wire order).</summary>
        public string Extensions { get; init; } = string.Empty;
        /// <summary>Dash-separated decimal supported group values.</summary>
        public string Curves { get; init; } = string.Empty;
        /// <summary>Dash-separated decimal EC point format values.</summary>
        public string PointFormats { get; init; } = string.Empty;
        /// <summary>The full JA3 string (version,ciphers,extensions,curves,pointFormats).</summary>
        public string FullString { get; init; } = string.Empty;
    }

    /// <summary>
    /// Computes the JA3 fingerprint of a built ClientHello by parsing the raw record, so the
    /// result matches the actual bytes sent (including GREASE, padding, and extension order).
    /// </summary>
    public static class Ja3Fingerprinter
    {
        /// <summary>Builds the ClientHello for a profile and returns its JA3 fingerprint.</summary>
        public static Ja3Fingerprint Compute(TlsProfile profile)
        {
            return Compute(TlsEngine.BuildClientHello(profile));
        }

        /// <summary>Parses a built ClientHello record and returns its JA3 fingerprint.</summary>
        public static Ja3Fingerprint Compute(byte[] clientHelloRecord)
        {
            if (clientHelloRecord.Length < 10 || clientHelloRecord[0] != 0x16)
            {
                return new Ja3Fingerprint();
            }

            int offset = 5; // skip the record header
            if (clientHelloRecord[offset] != 0x01)
            {
                return new Ja3Fingerprint();
            }

            offset += 4; // handshake type + 3-byte length; now at legacy_version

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

            var extensions = new List<ushort>();
            var curves = new List<ushort>();
            var pointFormats = new List<byte>();

            while (offset + 4 <= extensionsEnd)
            {
                ushort extType = (ushort)((clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1]);
                ushort extDataLength = (ushort)((clientHelloRecord[offset + 2] << 8) | clientHelloRecord[offset + 3]);
                offset += 4;
                extensions.Add(extType);

                if (extType == 0x000a) // supported_groups
                {
                    int listLength = (clientHelloRecord[offset] << 8) | clientHelloRecord[offset + 1];
                    for (int i = offset + 2; i + 2 <= offset + 2 + listLength; i += 2)
                    {
                        curves.Add((ushort)((clientHelloRecord[i] << 8) | clientHelloRecord[i + 1]));
                    }
                }
                else if (extType == 0x000b) // ec_point_formats
                {
                    int listLength = clientHelloRecord[offset];
                    for (int i = offset + 1; i < offset + 1 + listLength; i++)
                    {
                        pointFormats.Add(clientHelloRecord[i]);
                    }
                }

                offset += extDataLength;
            }

            string sslVersion = legacyVersion.ToString();
            string ciphersStr = string.Join("-", ciphers.Select(c => c.ToString()));
            string extensionsStr = string.Join("-", extensions.Select(e => e.ToString()));
            string curvesStr = string.Join("-", curves.Select(c => c.ToString()));
            string pointFormatsStr = string.Join("-", pointFormats.Select(p => p.ToString()));
            string full = $"{sslVersion},{ciphersStr},{extensionsStr},{curvesStr},{pointFormatsStr}";
            string hash = Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(full)));

            return new Ja3Fingerprint
            {
                Hash = hash,
                SslVersion = sslVersion,
                Ciphers = ciphersStr,
                Extensions = extensionsStr,
                Curves = curvesStr,
                PointFormats = pointFormatsStr,
                FullString = full,
            };
        }
    }
}
