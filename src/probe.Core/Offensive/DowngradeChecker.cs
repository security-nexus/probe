using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core.Offensive
{
    /// <summary>Result of a downgrade / fallback check: accepted versions plus SCSV behavior.</summary>
    public sealed class DowngradeCheckResult
    {
        public List<string> AcceptedVersions { get; set; } = new();
        /// <summary>True when the server sent Alert 86 (inappropriate_fallback) in response to the SCSV probe.</summary>
        public bool SentInappropriateFallback { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
    }

    /// <summary>
    /// Downgrade / fallback testing (RFC 7507): probes decreasing protocol versions and verifies
    /// the server's TLS_FALLBACK_SCSV handling. Maps acceptance of weak versions to CVEs.
    /// </summary>
    public static class DowngradeChecker
    {
        public const ushort TlsFallbackScsv = 0x5600;

        public static DowngradeCheckResult RunDowngradeCheck(string host, int port, int timeoutMs = 5000)
        {
            var result = new DowngradeCheckResult();

            // TLS 1.3 probe: Firefox preset already offers TLS 1.3 ciphers and
            // supported_versions = [TLS 1.3, TLS 1.2]. Accept only if TLS 1.3 negotiated.
            var tls13Response = TlsEngine.PerformProbe(
                host, port, TlsEngine.BuildClientHello(TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host)), timeoutMs);
            if (tls13Response.Success && tls13Response.NegotiatedVersion == 0x0304)
            {
                result.AcceptedVersions.Add("TLS 1.3");
            }

            // TLS 1.2 and below: lower the legacy_version and drop the supported_versions extension.
            var legacyVersions = new (string Name, ushort Legacy)[]
            {
                ("TLS 1.2", 0x0303),
                ("TLS 1.1", 0x0302),
                ("TLS 1.0", 0x0301),
                ("SSLv3", 0x0300),
            };

            foreach ((string name, ushort legacy) in legacyVersions)
            {
                var profile = TlsProfilePresets.GetLegacy(host);
                profile.SupportedVersions = Array.Empty<ushort>();
                profile.LegacyVersion = legacy;
                var response = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);
                if (response.Success)
                {
                    result.AcceptedVersions.Add(name);
                }
            }

            // SCSV probe: offer TLS 1.2 with TLS_FALLBACK_SCSV to test downgrade detection.
            var scsvProfile = TlsProfilePresets.GetLegacy(host);
            scsvProfile.SupportedVersions = new ushort[] { 0x0303 };
            scsvProfile.CipherSuites = scsvProfile.CipherSuites.Append(TlsFallbackScsv).ToArray();
            var scsvResponse = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(scsvProfile), timeoutMs);
            result.SentInappropriateFallback = scsvResponse.AlertCode == 86;

            if (result.AcceptedVersions.Contains("SSLv3"))
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Cve = "CVE-2014-3566",
                    Name = "POODLE (SSLv3)",
                    Severity = "High",
                    Description = "Server accepts SSLv3, which is vulnerable to the POODLE padding-oracle attack.",
                    Evidence = "SSLv3 handshake was accepted."
                });
            }

            if (result.AcceptedVersions.Contains("TLS 1.0"))
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Cve = "CVE-2011-3389",
                    Name = "BEAST (TLS 1.0 CBC)",
                    Severity = "Medium",
                    Description = "Server accepts TLS 1.0 CBC, which is vulnerable to the BEAST chosen-plaintext attack.",
                    Evidence = "TLS 1.0 handshake was accepted."
                });
            }

            // If the server supports TLS 1.3 but accepted the SCSV probe without Alert 86,
            // it fails to detect a downgrade attempt.
            if (result.AcceptedVersions.Contains("TLS 1.3") && !result.SentInappropriateFallback)
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Name = "Missing downgrade protection (SCSV)",
                    Severity = "Medium",
                    Description = "Server supports TLS 1.3 but accepted a TLS 1.2 ClientHello carrying TLS_FALLBACK_SCSV without sending inappropriate_fallback (Alert 86).",
                    Evidence = "TLS 1.2 + SCSV was accepted instead of rejected."
                });
            }

            return result;
        }
    }
}
