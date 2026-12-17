using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core.Offensive
{
    /// <summary>Result of a renegotiation (RFC 5746) support check.</summary>
    public sealed class RenegotiationCheckResult
    {
        /// <summary>True when the ServerHello echoed the renegotiation_info extension (secure renegotiation supported).</summary>
        public bool SupportsSecureRenegotiation { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
    }

    /// <summary>
    /// Checks for RFC 5746 secure renegotiation support. A TLS 1.2 ServerHello that does not
    /// echo the renegotiation_info extension (0xff01) is potentially vulnerable to the
    /// CVE-2009-3555 renegotiation MITM attack.
    /// </summary>
    public static class RenegotiationChecker
    {
        public const ushort RenegotiationInfoExtension = 0xFF01;

        public static RenegotiationCheckResult Check(string host, int port, int timeoutMs = 5000)
        {
            var result = new RenegotiationCheckResult();

            // TLS 1.2 ClientHello carrying an empty renegotiation_info extension.
            // RFC 5746 RenegotiationInfo = renegotiated_connection<0..255>, so the initial
            // value is a single zero length byte (not an empty extension payload).
            var profile = TlsProfilePresets.GetLegacy(host);
            profile.CustomExtensionEntries = new[]
            {
                new TlsProfileCustomExtension
                {
                    Type = RenegotiationInfoExtension,
                    Data = new byte[] { 0x00 },
                    Mode = TlsProfileExtensionMode.AppendAdditional
                }
            };

            var response = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);
            result.SupportsSecureRenegotiation =
                response.Success && response.Extensions.Any(e => e.Type == RenegotiationInfoExtension);

            if (!result.SupportsSecureRenegotiation)
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Cve = "CVE-2009-3555",
                    Name = "Insecure renegotiation (no RFC 5746 support)",
                    Severity = "High",
                    Description = "The TLS 1.2 ServerHello did not echo the renegotiation_info extension, indicating the server may be vulnerable to the renegotiation MITM attack.",
                    Evidence = "renegotiation_info (0xff01) was absent from the ServerHello."
                });
            }

            return result;
        }
    }
}
