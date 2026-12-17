using System;
using System.Collections.Generic;
using System.Linq;
using probe.Core.Offensive;

namespace probe.Core.Reconnaissance
{
    /// <summary>A single profile's probe outcome, reduced to the signals the diff compares.</summary>
    public sealed class ExtensionDiffProbe
    {
        public string ProfileName { get; set; } = string.Empty;
        public bool Success { get; set; }
        public ushort NegotiatedVersion { get; set; }
        public string NegotiatedVersionName { get; set; } = string.Empty;
        public ushort NegotiatedCipher { get; set; }
        public string NegotiatedCipherName { get; set; } = string.Empty;
        public ushort ServerKeyShareGroup { get; set; }
        public string ServerKeyShareGroupName { get; set; } = string.Empty;
        public byte AlertCode { get; set; }
        public string AlertDescription { get; set; } = string.Empty;
        /// <summary>The ServerHello extension type names the server returned (empty for failed probes).</summary>
        public List<string> Extensions { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>Result of a cross-profile extension diff.</summary>
    public sealed class ExtensionDiffResult
    {
        public string Target { get; set; } = string.Empty;
        public List<ExtensionDiffProbe> Probes { get; set; } = new();
        /// <summary>Human-readable signals that differ across profiles (e.g. "negotiated version: TLSv1.3 | TLSv1.2").</summary>
        public List<string> DifferingSignals { get; set; } = new();
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Probes a target with several ClientHello profiles (Chrome / Firefox / Legacy / Chrome-NoSNI)
    /// and diffs the ServerHello responses — negotiated version/cipher, key-share group, alert, and
    /// the returned extension set — surfacing GREASE intolerance, version preference, and extension
    /// behavior differences between runs.
    /// </summary>
    public static class ExtensionDiffer
    {
        public static ExtensionDiffResult Probe(string host, int port, int timeoutMs = 5000)
        {
            var result = new ExtensionDiffResult { Target = $"{host}:{port}" };
            try
            {
                foreach ((string name, TlsProfile profile) in BuildProfiles(host))
                {
                    TlsProbeResult probe = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);
                    result.Probes.Add(ToDiffProbe(name, probe));
                }

                ExtensionDiffResult compared = Compare(result.Probes);
                result.DifferingSignals = compared.DifferingSignals;
                result.Findings = compared.Findings;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        /// <summary>Diffs a set of already-collected probes (offline-testable).</summary>
        public static ExtensionDiffResult Compare(IReadOnlyList<ExtensionDiffProbe> probes)
        {
            var result = new ExtensionDiffResult { Probes = probes.ToList() };
            if (probes.Count == 0)
            {
                return result;
            }

            var signals = new List<string>();
            AppendDistinct(signals, "outcome", probes.Select(p => p.Success ? "success" : "failure"));
            AppendDistinct(signals, "negotiated version", probes.Select(p => p.NegotiatedVersionName));
            AppendDistinct(signals, "negotiated cipher", probes.Select(p => p.NegotiatedCipherName));
            AppendDistinct(signals, "server key-share group", probes.Select(p => p.ServerKeyShareGroupName));
            AppendDistinct(signals, "alert", probes.Select(p => p.AlertCode == 0 ? string.Empty : $"{p.AlertDescription} ({p.AlertCode})"));
            AppendDistinct(signals, "ServerHello extensions", probes.Select(p => string.Join(",", p.Extensions.OrderBy(x => x))));
            result.DifferingSignals = signals;

            // Single-variable paired probes: Chrome vs Chrome-with-one-field-removed isolates the cause.
            DetectSingleVariableIsolation(result, probes);

            // Generic lead, only when the paired probes did not isolate a cause. The GREASE-and-padding
            // Chrome profile differs from Firefox in more than GREASE/padding (extension order, signature
            // algorithms), so this is a lead for further probing rather than a confirmed isolation.
            ExtensionDiffProbe? greasedBrowserProbe = probes.FirstOrDefault(p => p.ProfileName == "Chrome");
            ExtensionDiffProbe? ungreasedBrowserProbe = probes.FirstOrDefault(p => p.ProfileName == "Firefox");
            if (greasedBrowserProbe is not null && ungreasedBrowserProbe is not null && !greasedBrowserProbe.Success && ungreasedBrowserProbe.Success && result.Findings.Count == 0)
            {
                result.Findings.Add(new VulnerabilityFinding
                {
                    Name = "Possible GREASE / padding intolerance (unconfirmed lead)",
                    Severity = "Low",
                    Description = "The GREASE-and-padding Chrome profile failed while the non-GREASE Firefox profile succeeded, but none of the single-variable paired probes isolated GREASE, padding, or ALPN. The profiles also differ in extension order and signature algorithms. Treat as a lead for further controlled probing.",
                    Evidence = greasedBrowserProbe.AlertCode != 0
                        ? $"Chrome got alert {greasedBrowserProbe.AlertCode} ({greasedBrowserProbe.AlertDescription}); Firefox negotiated {ungreasedBrowserProbe.NegotiatedVersionName}."
                        : "The Chrome probe failed while Firefox succeeded."
                });
            }

            return result;
        }

        private static void AppendDistinct(List<string> signals, string label, IEnumerable<string> values)
        {
            List<string> distinct = values.Where(v => !string.IsNullOrEmpty(v)).Distinct(StringComparer.Ordinal).ToList();
            if (distinct.Count > 1)
            {
                signals.Add($"{label}: {string.Join(" | ", distinct)}");
            }
        }

        /// <summary>
        /// The probe set: Chrome plus single-variable variants (Chrome with only GREASE, only padding, or
        /// only ALPN removed), Firefox, Legacy, and No-SNI. The single-variable variants differ from Chrome
        /// in exactly one field, so a base-fails/variant-succeeds pair isolates that field.
        /// </summary>
        private static (string Name, TlsProfile Profile)[] BuildProfiles(string host)
        {
            TlsProfile noGrease = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
            noGrease.EnableGrease = false;
            TlsProfile noPadding = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
            noPadding.PaddingTargetSize = 0;
            TlsProfile noAlpn = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
            noAlpn.Alpn = Array.Empty<string>();

            return new (string, TlsProfile)[]
            {
                ("Chrome", TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host)),
                ("Chrome-NoGrease", noGrease),
                ("Chrome-NoPadding", noPadding),
                ("Chrome-NoAlpn", noAlpn),
                ("Firefox", TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host)),
                ("Legacy", TlsProfilePresets.GetLegacy(host)),
                ("Chrome-NoSNI", TlsProfilePresets.CreateGreasedPaddedBrowserProfile(null)),
            };
        }

        private static void DetectSingleVariableIsolation(ExtensionDiffResult result, IReadOnlyList<ExtensionDiffProbe> probes)
        {
            ExtensionDiffProbe? greasedBrowserProbe = probes.FirstOrDefault(p => p.ProfileName == "Chrome");
            if (greasedBrowserProbe is null || greasedBrowserProbe.Success)
            {
                return;
            }

            (string Variant, string Name, string Description)[] pairs =
            {
                ("Chrome-NoGrease", "GREASE intolerance (isolated)", "The GREASE-enabled Chrome profile failed while the identical profile with GREASE disabled succeeded, isolating GREASE (cipher/extension/group/version) as the cause."),
                ("Chrome-NoPadding", "Padding intolerance (isolated)", "The 512-byte-padded Chrome profile failed while the identical profile with padding disabled succeeded, isolating ClientHello padding as the cause."),
                ("Chrome-NoAlpn", "ALPN intolerance (isolated)", "The Chrome profile offering ALPN (h2, http/1.1) failed while the identical profile without ALPN succeeded, isolating the ALPN offer as the cause."),
            };

            foreach ((string variant, string name, string description) in pairs)
            {
                ExtensionDiffProbe? v = probes.FirstOrDefault(p => p.ProfileName == variant);
                if (v is not null && v.Success)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Name = name,
                        Severity = "Medium",
                        Description = description,
                        Evidence = $"Chrome failed; {variant} succeeded."
                    });
                }
            }
        }

        private static ExtensionDiffProbe ToDiffProbe(string name, TlsProbeResult probe) => new()
        {
            ProfileName = name,
            Success = probe.Success,
            NegotiatedVersion = probe.NegotiatedVersion,
            NegotiatedVersionName = probe.NegotiatedVersionName,
            NegotiatedCipher = probe.NegotiatedCipher,
            NegotiatedCipherName = probe.NegotiatedCipherName,
            ServerKeyShareGroup = probe.ServerKeyShareGroup,
            ServerKeyShareGroupName = TlsEngine.GetGroupName(probe.ServerKeyShareGroup),
            AlertCode = probe.AlertCode,
            AlertDescription = probe.AlertDescription,
            Extensions = probe.Extensions.Select(e => e.TypeName).ToList(),
            ErrorMessage = probe.ErrorMessage
        };
    }
}
