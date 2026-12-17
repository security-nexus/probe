using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core.Offensive
{
    /// <summary>Result of a certificate-chain validation: parsed chain, SCTs, OCSP status, and findings.</summary>
    public sealed class CertificateValidationResult
    {
        public string Host { get; set; } = string.Empty;
        public TlsCertificateInfo? Leaf { get; set; }
        public List<TlsCertificateInfo> Chain { get; set; } = new();
        public List<SctInfo> Scts { get; set; } = new();
        public bool OcspStapled { get; set; }
        public OcspResponseInfo? Ocsp { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
    }

    /// <summary>
    /// Certificate-chain / OCSP / SCT validation. Parses the presented chain (leaf + intermediates), flags
    /// hostname mismatches and chain breaks, extracts Certificate Transparency SCTs, and — when a stapled
    /// OCSP response is supplied — reports the revocation status. Composes everything into risk findings.
    /// </summary>
    public static class CertificateValidator
    {
        public static CertificateValidationResult Validate(
            string host,
            byte[] leafDer,
            IReadOnlyList<byte[]>? intermediates = null,
            byte[]? stapledOcsp = null)
        {
            var result = new CertificateValidationResult { Host = host };

            var chain = new List<TlsCertificateInfo>();
            chain.Add(CertificateParser.Parse(leafDer));
            if (intermediates is not null)
            {
                foreach (byte[] der in intermediates)
                {
                    chain.Add(CertificateParser.Parse(der));
                }
            }

            result.Chain = chain;
            result.Leaf = chain.FirstOrDefault();

            if (result.Leaf is not null)
            {
                CertificateParser.EvaluateHostname(result.Leaf, host);
            }

            CertificateParser.EvaluateChain(chain);
            result.Scts = CertificateParser.ParseScts(leafDer);

            if (stapledOcsp is not null)
            {
                result.OcspStapled = true;
                result.Ocsp = OcspParser.Parse(stapledOcsp);
            }

            result.Findings = BuildFindings(result);
            return result;
        }

        private static List<VulnerabilityFinding> BuildFindings(CertificateValidationResult result)
        {
            var findings = new List<VulnerabilityFinding>();

            // Certificate weaknesses (expired, self-signed, weak key, weak signature, hostname, chain breaks).
            findings.AddRange(VulnerabilityMapper.MapCertificates(result.Chain));

            // Certificate Transparency: flag the absence of embedded SCTs as a hardening gap.
            if (result.Scts.Count == 0)
            {
                findings.Add(new VulnerabilityFinding
                {
                    Name = "No embedded Certificate Transparency SCTs",
                    Severity = "Info",
                    Description = "The leaf certificate carries no embedded Signed Certificate Timestamps (RFC 6962), so it does not prove inclusion in a Certificate Transparency log.",
                    Evidence = $"Certificate '{result.Leaf?.Subject}' has no signed_certificate_timestamp extension."
                });
            }

            // OCSP stapling / revocation.
            if (result.Ocsp is null)
            {
                findings.Add(new VulnerabilityFinding
                {
                    Name = "No OCSP stapling",
                    Severity = "Info",
                    Description = "The server did not provide a stapled OCSP response; clients must fetch revocation status out-of-band.",
                    Evidence = $"No CertificateStatus message was observed for '{result.Host}'."
                });
            }
            else if (result.Ocsp.CertStatus == "revoked")
            {
                findings.Add(new VulnerabilityFinding
                {
                    Name = "Certificate revoked (OCSP)",
                    Severity = "High",
                    Description = "The stapled OCSP response reports the leaf certificate as revoked.",
                    Evidence = result.Ocsp.RevocationTime is { } revokedAt
                        ? $"Revoked at {revokedAt:O}" + (result.Ocsp.RevocationReason >= 0 ? $" (reason {result.Ocsp.RevocationReason})" : string.Empty) + "."
                        : "OCSP status is revoked."
                });
            }
            else if (result.Ocsp.CertStatus == "unknown")
            {
                findings.Add(new VulnerabilityFinding
                {
                    Name = "OCSP status unknown",
                    Severity = "Info",
                    Description = "The stapled OCSP response does not cover the leaf certificate (status unknown).",
                    Evidence = $"Responder '{result.Ocsp.ResponderId}' returned status 'unknown'."
                });
            }

            return findings;
        }
    }
}
