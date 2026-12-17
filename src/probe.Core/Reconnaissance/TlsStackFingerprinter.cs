using System;
using System.Collections.Generic;
using System.Linq;
using probe.Core.Data;

namespace probe.Core.Reconnaissance
{
    /// <summary>A server TLS-stack fingerprint: the best guess plus ranked candidates and evidence.</summary>
    public sealed class TlsStackFingerprint
    {
        public string BestGuess { get; set; } = "Unknown";
        public List<StackCandidate> Candidates { get; set; } = new();
        /// <summary>The signal markers that were observed and used for classification.</summary>
        public List<string> Evidence { get; set; } = new();
    }

    /// <summary>
    /// Maps composite probe signals — negotiated cipher preference, returned extensions, alert behavior,
    /// and the diagnostic state machine's GREASE inferences — to a best-guess server stack by scoring the
    /// observed markers against the labeled <see cref="ServerStackCorpus"/>. Low-confidence by design; the
    /// corpus is data (JSON) so it can grow without recompiling.
    /// </summary>
    public static class TlsStackFingerprinter
    {
        public static HashSet<string> ExtractMarkers(TlsProbeResult result, probe.Core.Heuristics.TlsDiagnosticReport? report = null)
        {
            var markers = new HashSet<string>(StringComparer.Ordinal);

            if (result.NegotiatedCipher == 0x1303)
            {
                markers.Add(TlsStackMarkers.ChaCha20Preference);
            }

            if (result.NegotiatedCipher is 0x1301 or 0x1302)
            {
                markers.Add(TlsStackMarkers.AesGcmPreference);
            }

            if (result.NegotiatedVersion == 0x0304)
            {
                markers.Add(TlsStackMarkers.Tls13Supported);
            }

            if (result.Extensions.Any(e => e.Type == 18))
            {
                markers.Add(TlsStackMarkers.SctPresent);
            }

            if (result.Extensions.Any(e => e.Type == 5))
            {
                markers.Add(TlsStackMarkers.OcspStapling);
            }

            if (result.AlertCode == 47)
            {
                markers.Add(TlsStackMarkers.AlertIllegalParameter);
            }

            if (report is not null &&
                report.Inferences.Any(i => i.Contains("GREASE", StringComparison.OrdinalIgnoreCase) && i.Contains("Isolated", StringComparison.OrdinalIgnoreCase)))
            {
                markers.Add(TlsStackMarkers.GreaseIntolerance);
            }

            return markers;
        }

        /// <summary>Scores observed markers against the corpus and returns the ranked result (offline-testable).</summary>
        public static TlsStackFingerprint Classify(IReadOnlySet<string> markers, IReadOnlyList<ServerStackSignature>? corpus = null)
        {
            corpus ??= ServerStackCorpus.Default;
            var fingerprint = new TlsStackFingerprint
            {
                Evidence = markers.OrderBy(m => m, StringComparer.Ordinal).ToList()
            };

            foreach (ServerStackSignature signature in corpus)
            {
                List<string> matched = signature.Markers.Where(markers.Contains).ToList();
                if (matched.Count > 0)
                {
                    fingerprint.Candidates.Add(new StackCandidate { Name = signature.Name, Score = matched.Count, MatchedMarkers = matched });
                }
            }

            fingerprint.Candidates = fingerprint.Candidates
                .OrderByDescending(c => c.Score)
                .ThenBy(c => c.Name, StringComparer.Ordinal)
                .ToList();
            fingerprint.BestGuess = fingerprint.Candidates.Count > 0 ? fingerprint.Candidates[0].Name : "Unknown";
            return fingerprint;
        }

        public static TlsStackFingerprint Fingerprint(TlsProbeResult result, probe.Core.Heuristics.TlsDiagnosticReport? report = null, IReadOnlyList<ServerStackSignature>? corpus = null)
            => Classify(ExtractMarkers(result, report), corpus);
    }
}
