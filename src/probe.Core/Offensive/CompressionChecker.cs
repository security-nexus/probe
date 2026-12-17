using System.Collections.Generic;

namespace probe.Core.Offensive
{
    /// <summary>Result of a TLS compression (CRIME) check.</summary>
    public sealed class CompressionCheckResult
    {
        /// <summary>True when the server negotiated DEFLATE (0x01) compression.</summary>
        public bool CompressionEnabled { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
    }

    /// <summary>
    /// CRIME (CVE-2012-4929) check: offers DEFLATE compression alongside null and flags the
    /// server if it negotiates compression. TLS compression enables a chosen-plaintext
    /// length-oracle attack against HTTPS cookies.
    /// </summary>
    public static class CompressionChecker
    {
        public static CompressionCheckResult Check(string host, int port, int timeoutMs = 5000)
        {
            var result = new CompressionCheckResult();

            var profile = TlsProfilePresets.GetLegacy(host);
            profile.CompressionMethods = new byte[] { 0x00, 0x01 }; // null + DEFLATE
            var response = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);

            result.CompressionEnabled = response.Success && response.NegotiatedCompression == 0x01;

            if (result.CompressionEnabled)
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Cve = "CVE-2012-4929",
                    Name = "CRIME (TLS compression enabled)",
                    Severity = "Medium",
                    Description = "Server negotiated DEFLATE compression, enabling the CRIME chosen-plaintext length-oracle attack against TLS-compressed HTTPS.",
                    Evidence = "Server selected DEFLATE (0x01) as the compression method."
                });
            }

            return result;
        }
    }
}
