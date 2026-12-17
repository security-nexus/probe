using System;
using System.Collections.Generic;
using System.Linq;
using probe.Core.Reconnaissance;

namespace probe.Core.Offensive
{
    /// <summary>A pairwise cross-cipher / cross-version timing comparison.</summary>
    public sealed class CipherTimingComparison
    {
        public ushort CipherA { get; set; }
        public string CipherAName { get; set; } = string.Empty;
        public ushort CipherB { get; set; }
        public string CipherBName { get; set; } = string.Empty;
        public double MeanMillisecondsA { get; set; }
        public double MeanMillisecondsB { get; set; }
        /// <summary>Absolute difference between the two mean handshake times.</summary>
        public double MeanDifferenceMilliseconds { get; set; }
        /// <summary>The larger of the two per-cipher standard deviations.</summary>
        public double Sigma { get; set; }
        /// <summary>sigmaFactor * Sigma — the threshold the mean difference must exceed.</summary>
        public double SigmaThresholdMilliseconds { get; set; }
        /// <summary>True when the mean difference exceeds the sigma threshold and a minimum absolute floor.</summary>
        public bool ExceedsSigmaThreshold { get; set; }
    }

    /// <summary>Result of a timing side-channel check: baseline statistics, pairwise cipher comparisons, and findings.</summary>
    public sealed class TimingSideChannelResult
    {
        public string Target { get; set; } = string.Empty;
        public int BaselineSampleCount { get; set; }
        public int ProbesPerCipher { get; set; }
        /// <summary>Every raw sample captured (baseline probes and per-cipher probes).</summary>
        public List<TlsProbeTimingSample> Samples { get; set; } = new();
        public TimingAnalysisResult Baseline { get; set; } = new();
        public List<CipherTimingComparison> CipherComparisons { get; set; } = new();
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Timing side-channel / load-balancing heuristics. Probes a target repeatedly to compute
    /// timing statistics, then flags (a) high first-response-byte variance — consistent with a
    /// load-balanced or anycast endpoint — and (b) cross-cipher / cross-version handshake-time
    /// differences beyond <paramref name="sigmaFactor"/>σ, a <em>weak</em> side-channel signal
    /// rather than a definitive attack. Findings are deliberately framed as heuristics.
    /// </summary>
    public static class TimingSideChannelChecker
    {
        public const double DefaultSigmaFactor = 3.0;
        public const double DefaultFirstByteCvThreshold = 0.5;
        public const double DefaultMinAbsoluteDifferenceMs = 10.0;

        /// <summary>
        /// Default ciphers compared pairwise. The first three are TLS 1.3 (cross-cipher);
        /// 0xC02F is TLS 1.2 (cross-version).
        /// </summary>
        private static readonly ushort[] DefaultCiphers = { 0x1301, 0x1302, 0x1303, 0xC02F };

        public static TimingSideChannelResult Check(
            string host,
            int port,
            int probesPerCipher = 8,
            int timeoutMs = 5000,
            IReadOnlyList<ushort>? ciphers = null,
            double sigmaFactor = DefaultSigmaFactor,
            double firstByteCvThreshold = DefaultFirstByteCvThreshold,
            double minAbsoluteDifferenceMs = DefaultMinAbsoluteDifferenceMs)
        {
            int probeCount = Math.Max(1, probesPerCipher);
            var result = new TimingSideChannelResult { Target = $"{host}:{port}", ProbesPerCipher = probeCount };

            try
            {
                // 1. Baseline: repeated probes with the default (Chrome) profile, for the
                //    first-response-byte variance heuristic.
                var baselineSamples = new List<TlsProbeTimingSample>();
                var baselineProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                for (int i = 0; i < probeCount; i++)
                {
                    TlsProbeTimingSample sample = ToSample(
                        TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(baselineProfile), timeoutMs));
                    baselineSamples.Add(sample);
                    result.Samples.Add(sample);
                }

                result.BaselineSampleCount = baselineSamples.Count;
                result.Baseline = TimingAnalyzer.Analyze(baselineSamples);

                TimingStatistics firstByte = result.Baseline.FirstResponseByte;
                if (firstByte.Count >= 3 &&
                    firstByte.CoefficientOfVariation >= firstByteCvThreshold &&
                    (firstByte.Max - firstByte.Min) >= 2.0)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Name = "High first-byte timing variance (possible anycast / load balancing)",
                        Severity = "Info",
                        Description = "First-response-byte latency varied substantially across repeated probes, consistent with a load-balanced or anycast endpoint serving requests from machines with different response latencies.",
                        Evidence = $"First-byte mean {firstByte.Mean:F1} ms, stddev {firstByte.StdDev:F1} ms (CV {firstByte.CoefficientOfVariation:F2}) over {firstByte.Count} probes."
                    });
                }

                // 2. Cross-cipher / cross-version timing: probe each cipher with an otherwise
                //    identical single-cipher ClientHello and compare mean handshake times pairwise.
                IReadOnlyList<ushort> effectiveCiphers = ciphers is { Count: > 0 } ? ciphers : DefaultCiphers;
                var perCipher = new Dictionary<ushort, TimingStatistics>();
                foreach (ushort cipher in effectiveCiphers)
                {
                    TlsProfile profile = BuildSingleCipherProfile(host, cipher);
                    var samples = new List<double>();
                    for (int i = 0; i < probeCount; i++)
                    {
                        TlsProbeResult probe = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);
                        result.Samples.Add(ToSample(probe));
                        if (probe.Success && probe.NegotiatedCipher == cipher)
                        {
                            samples.Add(probe.TotalProbeMilliseconds);
                        }
                    }

                    if (samples.Count >= 2)
                    {
                        perCipher[cipher] = TimingAnalyzer.Compute(samples);
                    }
                }

                var accepted = perCipher.OrderBy(kv => kv.Key).ToList();
                for (int i = 0; i < accepted.Count; i++)
                {
                    for (int j = i + 1; j < accepted.Count; j++)
                    {
                        (ushort cipherA, TimingStatistics statsA) = (accepted[i].Key, accepted[i].Value);
                        (ushort cipherB, TimingStatistics statsB) = (accepted[j].Key, accepted[j].Value);
                        double difference = Math.Abs(statsA.Mean - statsB.Mean);
                        double sigma = Math.Max(statsA.StdDev, statsB.StdDev);
                        double threshold = sigmaFactor * sigma;
                        bool exceeds = difference >= minAbsoluteDifferenceMs && difference > threshold;

                        var comparison = new CipherTimingComparison
                        {
                            CipherA = cipherA,
                            CipherAName = TlsEngine.GetCipherSuiteName(cipherA),
                            CipherB = cipherB,
                            CipherBName = TlsEngine.GetCipherSuiteName(cipherB),
                            MeanMillisecondsA = statsA.Mean,
                            MeanMillisecondsB = statsB.Mean,
                            MeanDifferenceMilliseconds = difference,
                            Sigma = sigma,
                            SigmaThresholdMilliseconds = threshold,
                            ExceedsSigmaThreshold = exceeds
                        };
                        result.CipherComparisons.Add(comparison);

                        if (exceeds)
                        {
                            result.Findings.Add(new VulnerabilityFinding
                            {
                                Name = "Cross-cipher timing difference (weak side-channel signal)",
                                Severity = "Info",
                                Description = $"Mean handshake time differs by {difference:F1} ms between {comparison.CipherAName} and {comparison.CipherBName}, exceeding {sigmaFactor:F1}σ (threshold {threshold:F1} ms). This is a weak, non-definitive timing side-channel signal; it may reflect benign cipher-dependent computation, key exchange, or anycast routing rather than a usable attack.",
                                Evidence = $"{comparison.CipherAName}: mean {statsA.Mean:F1} ms, σ {statsA.StdDev:F1}; {comparison.CipherBName}: mean {statsB.Mean:F1} ms, σ {statsB.StdDev:F1}."
                            });
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static TlsProfile BuildSingleCipherProfile(string host, ushort cipher)
        {
            TlsProfile profile = TlsProfilePresets.GetLegacy(host);
            profile.CipherSuites = new[] { cipher };
            bool tls13 = cipher is 0x1301 or 0x1302 or 0x1303;
            profile.SupportedVersions = tls13 ? new ushort[] { 0x0304, 0x0303 } : new ushort[] { 0x0303 };
            return profile;
        }

        private static TlsProbeTimingSample ToSample(TlsProbeResult probe) => new()
        {
            Target = probe.Target,
            NegotiatedVersion = probe.NegotiatedVersion,
            NegotiatedVersionName = probe.NegotiatedVersionName,
            NegotiatedCipher = probe.NegotiatedCipher,
            NegotiatedCipherName = probe.NegotiatedCipherName,
            TcpConnectMilliseconds = probe.TcpConnectMilliseconds,
            FirstResponseByteMilliseconds = probe.FirstResponseByteMilliseconds,
            TotalProbeMilliseconds = probe.TotalProbeMilliseconds
        };
    }
}
