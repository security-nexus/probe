using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core.Reconnaissance
{
    /// <summary>Result of weak-entropy analysis over a set of captured server randoms.</summary>
    public sealed class ServerEntropyResult
    {
        public int SampleCount { get; set; }
        public int UniqueCount { get; set; }
        public int DuplicateCount { get; set; }
        public double ShannonEntropyPerByte { get; set; }
        /// <summary>Rough entropy estimate across the 32-byte server random.</summary>
        public double EstimatedEntropyBits { get; set; }
        public bool AnyAllZero { get; set; }
        public string Verdict { get; set; } = string.Empty;
    }

    /// <summary>
    /// Heuristic weak-entropy detection for the server's 32-byte ServerHello random.
    /// Repeated or low-entropy randoms indicate a weak server PRNG, which can make
    /// session keys predictable.
    /// </summary>
    public static class ServerEntropyAnalyzer
    {
        public static ServerEntropyResult Analyze(IEnumerable<byte[]> serverRandoms)
        {
            var randoms = serverRandoms.Where(r => r is { Length: > 0 }).ToArray();
            var result = new ServerEntropyResult { SampleCount = randoms.Length };

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (byte[] random in randoms)
            {
                if (!seen.Add(Convert.ToHexString(random)))
                {
                    result.DuplicateCount++;
                }
            }

            result.UniqueCount = seen.Count;

            long[] frequency = new long[256];
            int totalBytes = 0;
            foreach (byte[] random in randoms)
            {
                foreach (byte b in random)
                {
                    frequency[b]++;
                    totalBytes++;
                }
            }

            double entropy = 0;
            if (totalBytes > 0)
            {
                foreach (long count in frequency)
                {
                    if (count == 0)
                    {
                        continue;
                    }

                    double probability = (double)count / totalBytes;
                    entropy -= probability * Math.Log2(probability);
                }
            }

            result.ShannonEntropyPerByte = entropy;
            result.EstimatedEntropyBits = entropy * 32;
            result.AnyAllZero = randoms.Any(r => r.All(b => b == 0));

            if (result.AnyAllZero)
            {
                result.Verdict = "All-zero server random observed (severe entropy failure).";
            }
            else if (result.DuplicateCount > 0)
            {
                result.Verdict = $"{result.DuplicateCount} repeated server random(s) observed across {result.SampleCount} connections (possible weak PRNG).";
            }
            else if (result.SampleCount >= 16 && entropy < 4.0)
            {
                // Only flag low entropy on a large enough sample set; Shannon entropy is biased
                // downward on small samples, so this threshold is deliberately conservative.
                result.Verdict = $"Heavily biased byte distribution ({entropy:F2} bits/byte over {totalBytes} bytes) — possible weak PRNG.";
            }
            else
            {
                result.Verdict = "No weakness detected (duplicate and all-zero checks clean).";
            }

            return result;
        }
    }
}
