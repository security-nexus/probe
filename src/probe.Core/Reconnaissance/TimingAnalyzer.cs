using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core.Reconnaissance
{
    /// <summary>
    /// A single probe's timing measurements plus the parameters the server negotiated. Feeds
    /// <see cref="TimingAnalyzer"/> and <see cref="Offensive.TimingSideChannelChecker"/>.
    /// </summary>
    public sealed class TlsProbeTimingSample
    {
        public string Target { get; set; } = string.Empty;
        public ushort NegotiatedVersion { get; set; }
        public string NegotiatedVersionName { get; set; } = string.Empty;
        public ushort NegotiatedCipher { get; set; }
        public string NegotiatedCipherName { get; set; } = string.Empty;
        public long TcpConnectMilliseconds { get; set; }
        public long FirstResponseByteMilliseconds { get; set; }
        public long TotalProbeMilliseconds { get; set; }
    }

    /// <summary>Summary statistics over a set of timing measurements (milliseconds, as doubles).</summary>
    public sealed class TimingStatistics
    {
        public int Count { get; set; }
        public double Mean { get; set; }
        public double StdDev { get; set; }
        public double Min { get; set; }
        public double Max { get; set; }

        /// <summary>Coefficient of variation (StdDev / Mean). 0 when Mean is 0.</summary>
        public double CoefficientOfVariation => Mean > 0 ? StdDev / Mean : 0;
    }

    /// <summary>Statistics for the three timing metrics every probe captures.</summary>
    public sealed class TimingAnalysisResult
    {
        public int SampleCount { get; set; }
        public TimingStatistics TcpConnect { get; set; } = new();
        public TimingStatistics FirstResponseByte { get; set; } = new();
        public TimingStatistics Total { get; set; } = new();
    }

    /// <summary>Result of a Mann-Whitney U (Wilcoxon rank-sum) test over two independent samples.</summary>
    public sealed class MannWhitneyResult
    {
        public int CountA { get; set; }
        public int CountB { get; set; }
        public double U { get; set; }
        public double Z { get; set; }
        public double PValue { get; set; }
        public bool Significant { get; set; }
        public double Alpha { get; set; }
    }

    /// <summary>Result of a Wilcoxon signed-rank test over two paired samples.</summary>
    public sealed class WilcoxonSignedRankResult
    {
        /// <summary>Number of non-zero differences.</summary>
        public int Count { get; set; }
        public double W { get; set; }
        public double Z { get; set; }
        public double PValue { get; set; }
        public bool Significant { get; set; }
        public double Alpha { get; set; }
    }

    /// <summary>
    /// Computes summary statistics over probe timing measurements, turning the raw
    /// TcpConnect / FirstResponseByte / Total milliseconds into a signal for side-channel
    /// and load-balancing / anycast inference.
    /// </summary>
    public static class TimingAnalyzer
    {
        public static TimingAnalysisResult Analyze(IEnumerable<TlsProbeTimingSample> samples)
        {
            TlsProbeTimingSample[] list = samples?.ToArray() ?? Array.Empty<TlsProbeTimingSample>();
            return new TimingAnalysisResult
            {
                SampleCount = list.Length,
                TcpConnect = Compute(list.Select(s => (double)s.TcpConnectMilliseconds)),
                FirstResponseByte = Compute(list.Select(s => (double)s.FirstResponseByteMilliseconds)),
                Total = Compute(list.Select(s => (double)s.TotalProbeMilliseconds)),
            };
        }

        /// <summary>
        /// Sample statistics with Bessel-corrected (n-1) standard deviation. Empty input yields
        /// an all-zero result; a single sample yields StdDev = 0.
        /// </summary>
        public static TimingStatistics Compute(IEnumerable<double> values)
        {
            double[] list = values?.ToArray() ?? Array.Empty<double>();
            var stats = new TimingStatistics { Count = list.Length };
            if (list.Length == 0)
            {
                return stats;
            }

            double mean = list.Average();
            stats.Mean = mean;
            stats.Min = list.Min();
            stats.Max = list.Max();

            if (list.Length > 1)
            {
                double sumSquares = 0;
                foreach (double value in list)
                {
                    double delta = value - mean;
                    sumSquares += delta * delta;
                }

                stats.StdDev = Math.Sqrt(sumSquares / (list.Length - 1));
            }

            return stats;
        }

        /// <summary>
        /// Mann-Whitney U (Wilcoxon rank-sum) test over two independent samples, using the normal
        /// approximation with tie correction. Small <see cref="MannWhitneyResult.PValue"/> indicates the
        /// two samples come from different distributions — the statistical signal behind timing-oracle
        /// detection (e.g. Marvin/Bleichenbacher) where a plain mean difference is not conclusive.
        /// </summary>
        public static MannWhitneyResult MannWhitneyU(IEnumerable<double> sampleA, IEnumerable<double> sampleB, double alpha = 0.05)
        {
            double[] a = (sampleA ?? Array.Empty<double>()).ToArray();
            double[] b = (sampleB ?? Array.Empty<double>()).ToArray();
            int n1 = a.Length;
            int n2 = b.Length;
            var result = new MannWhitneyResult { CountA = n1, CountB = n2, Alpha = alpha };

            if (n1 == 0 || n2 == 0)
            {
                result.PValue = 1.0;
                return result;
            }

            int n = n1 + n2;
            var combined = new (double Value, bool IsA)[n];
            for (int i = 0; i < n1; i++)
            {
                combined[i] = (a[i], true);
            }

            for (int i = 0; i < n2; i++)
            {
                combined[n1 + i] = (b[i], false);
            }

            Array.Sort(combined, (x, y) => x.Value.CompareTo(y.Value));

            double[] ranks = new double[n];
            double tieCorrection = 0;
            int k = 0;
            while (k < n)
            {
                int j = k;
                while (j + 1 < n && combined[j + 1].Value == combined[k].Value)
                {
                    j++;
                }

                double avgRank = (k + 1 + j + 1) / 2.0;
                for (int m = k; m <= j; m++)
                {
                    ranks[m] = avgRank;
                }

                int tieSize = j - k + 1;
                if (tieSize > 1)
                {
                    tieCorrection += (double)((long)tieSize * tieSize * tieSize - tieSize);
                }

                k = j + 1;
            }

            double rankSumA = 0;
            for (int i = 0; i < n; i++)
            {
                if (combined[i].IsA)
                {
                    rankSumA += ranks[i];
                }
            }

            double u1 = rankSumA - n1 * (n1 + 1) / 2.0;
            double u = Math.Min(u1, n1 * n2 - u1);

            double variance = tieCorrection == 0
                ? n1 * n2 * (n + 1) / 12.0
                : (n1 * n2 / 12.0) * (n + 1 - tieCorrection / (n * (n - 1.0)));

            double z = (u - n1 * n2 / 2.0) / Math.Sqrt(variance);
            result.U = u;
            result.Z = z;
            result.PValue = 2 * (1 - NormalCdf(Math.Abs(z)));
            result.Significant = result.PValue < alpha;
            return result;
        }

        /// <summary>
        /// Wilcoxon signed-rank test over two paired samples, using the normal approximation with tie
        /// correction. Used for before/after or matched-pair timing comparisons.
        /// </summary>
        public static WilcoxonSignedRankResult WilcoxonSignedRank(IEnumerable<double> sampleX, IEnumerable<double> sampleY, double alpha = 0.05)
        {
            double[] x = (sampleX ?? Array.Empty<double>()).ToArray();
            double[] y = (sampleY ?? Array.Empty<double>()).ToArray();
            int count = Math.Min(x.Length, y.Length);
            var result = new WilcoxonSignedRankResult { Alpha = alpha };

            var differences = new List<(double Diff, double Abs)>();
            for (int i = 0; i < count; i++)
            {
                double diff = x[i] - y[i];
                if (diff != 0)
                {
                    differences.Add((diff, Math.Abs(diff)));
                }
            }

            int n = differences.Count;
            result.Count = n;
            if (n == 0)
            {
                result.PValue = 1.0;
                return result;
            }

            (double Abs, int Index)[] sorted = differences.Select((d, i) => (d.Abs, i)).OrderBy(d => d.Abs).ToArray();
            double[] ranks = new double[n];
            double tieCorrection = 0;
            int k = 0;
            while (k < n)
            {
                int j = k;
                while (j + 1 < n && sorted[j + 1].Abs == sorted[k].Abs)
                {
                    j++;
                }

                double avgRank = (k + 1 + j + 1) / 2.0;
                for (int m = k; m <= j; m++)
                {
                    ranks[sorted[m].Index] = avgRank;
                }

                int tieSize = j - k + 1;
                if (tieSize > 1)
                {
                    tieCorrection += (double)((long)tieSize * tieSize * tieSize - tieSize);
                }

                k = j + 1;
            }

            double w = 0;
            for (int i = 0; i < n; i++)
            {
                if (differences[i].Diff > 0)
                {
                    w += ranks[i];
                }
            }

            double mean = n * (n + 1) / 4.0;
            double variance = tieCorrection == 0
                ? n * (n + 1) * (2 * n + 1) / 24.0
                : n * (n + 1) * (2 * n + 1) / 24.0 - tieCorrection / 48.0;

            double z = (w - mean) / Math.Sqrt(variance);
            result.W = w;
            result.Z = z;
            result.PValue = 2 * (1 - NormalCdf(Math.Abs(z)));
            result.Significant = result.PValue < alpha;
            return result;
        }

        private static double NormalCdf(double x) => 0.5 * (1 + Erf(x / Math.Sqrt(2)));

        /// <summary>Error function via the Abramowitz &amp; Stegun 7.1.26 approximation (max error ~1.5e-7).</summary>
        private static double Erf(double x)
        {
            double sign = x < 0 ? -1.0 : 1.0;
            x = Math.Abs(x);
            double t = 1.0 / (1.0 + 0.3275911 * x);
            double y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.Exp(-x * x);
            return sign * y;
        }
    }
}
