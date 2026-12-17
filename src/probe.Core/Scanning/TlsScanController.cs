using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using probe.Core.Offensive;
using probe.Core.Reconnaissance;

namespace probe.Core.Scanning
{
    /// <summary>
    /// Orchestrates multi-target scans with bounded concurrency, per-target rate limiting, an
    /// auditable run log, and explicit test selection. This is the guardrail layer for
    /// authorized, controlled use of the offensive probes.
    /// </summary>
    public sealed class TlsScanController
    {
        private readonly TlsScanOptions _options;
        private readonly TlsAuditLog _audit = new();

        public TlsScanController(TlsScanOptions options)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
        }

        /// <summary>The audit trail populated as the scan runs (also written to disk if AuditLogPath is set).</summary>
        public TlsAuditLog Audit => _audit;

        /// <summary>Expands a flags value into its individual test kinds (in stable declaration order).</summary>
        public static IReadOnlyList<TlsTestKind> ExpandTests(TlsTestKind tests)
        {
            var result = new List<TlsTestKind>();
            foreach (TlsTestKind kind in Enum.GetValues<TlsTestKind>())
            {
                if (kind is TlsTestKind.None or TlsTestKind.All)
                {
                    continue;
                }

                if (tests.HasFlag(kind))
                {
                    result.Add(kind);
                }
            }

            return result;
        }

        public async Task<IReadOnlyList<TlsScanTargetResult>> ScanAsync(IEnumerable<TlsScanTarget> targets, CancellationToken ct = default)
        {
            IReadOnlyList<TlsScanTarget> targetList = targets.ToList();
            int maxConcurrency = Math.Max(1, _options.MaxConcurrency);
            using var semaphore = new SemaphoreSlim(maxConcurrency);
            var throttle = new TargetThrottle(_options.MinIntervalPerTarget, _options.ScanDelay);

            IEnumerable<Task<TlsScanTargetResult>> tasks = targetList.Select(target => RunTargetAsync(target, semaphore, throttle, ct));
            TlsScanTargetResult[] results = await Task.WhenAll(tasks).ConfigureAwait(false);

            if (_options.AuditLogPath is { Length: > 0 } path)
            {
                _audit.SaveJson(path);
            }

            return results;
        }

        private async Task<TlsScanTargetResult> RunTargetAsync(TlsScanTarget target, SemaphoreSlim semaphore, TargetThrottle throttle, CancellationToken ct)
        {
            var targetResult = new TlsScanTargetResult { Target = target };
            try
            {
                if (IsBlocked(target))
                {
                    AuditEntry entry = _audit.Record(target.ToString(), "allowlist", "blocked", "Target is not present in the allowlist; skipped.");
                    targetResult.Entries.Add(entry);
                    targetResult.Blocked = true;
                    return targetResult;
                }

                await semaphore.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    foreach (TlsTestKind test in ExpandTests(_options.Tests))
                    {
                        ct.ThrowIfCancellationRequested();
                        await throttle.WaitAsync(target.ToString(), ct).ConfigureAwait(false);

                        TlsTestOutcome outcome = RunTest(test, target);
                        AuditEntry entry = _audit.Record(
                            target.ToString(),
                            test.ToString(),
                            outcome.Success ? "completed" : "failed",
                            outcome.Summary,
                            outcome.Findings);
                        targetResult.Entries.Add(entry);
                        targetResult.Findings.AddRange(outcome.Findings);
                    }
                }
                finally
                {
                    semaphore.Release();
                }
            }
            catch (OperationCanceledException)
            {
                _audit.Record(target.ToString(), "scan", "cancelled", "Scan was cancelled.");
            }
            catch (Exception ex)
            {
                _audit.Record(target.ToString(), "scan", "error", ex.Message);
            }

            return targetResult;
        }

        private bool IsBlocked(TlsScanTarget target)
        {
            if (_options.TargetAllowlist is null)
            {
                return false;
            }

            return !_options.TargetAllowlist.Contains(target.Host)
                && !_options.TargetAllowlist.Contains(target.ToString())
                && !_options.TargetAllowlist.Contains($"{target.Host}:{target.Port}")
                && (target.Label is null || !_options.TargetAllowlist.Contains(target.Label));
        }

        private TlsTestOutcome RunTest(TlsTestKind test, TlsScanTarget target)
        {
            switch (test)
            {
                case TlsTestKind.Handshake:
                {
                    TlsHandshakeResult h = TlsEngine.PerformHandshake(target.Host, target.Port, TlsProfilePresets.CreateGreasedPaddedBrowserProfile(target.Host), _options.TimeoutMs);
                    string summary = h.Success && h.FinishedVerified
                        ? $"TLS 1.3 handshake completed (cipher 0x{h.ServerHello?.NegotiatedCipher:X4}); server Finished verified."
                        : $"Handshake did not complete: {h.ErrorMessage}";
                    return new TlsTestOutcome(new List<VulnerabilityFinding>(), h.Success, summary);
                }

                case TlsTestKind.VulnerabilityScan:
                {
                    List<CipherSweepItem> sweep = TlsEngine.RunCipherSweep(target.Host, target.Port, _options.TimeoutMs);
                    List<VulnerabilityFinding> findings = VulnerabilityMapper.MapCipherSweep(sweep);
                    return new TlsTestOutcome(findings, true, $"{findings.Count} vulnerability finding(s) from the cipher sweep.");
                }

                case TlsTestKind.DowngradeCheck:
                {
                    DowngradeCheckResult d = DowngradeChecker.RunDowngradeCheck(target.Host, target.Port, _options.TimeoutMs);
                    return new TlsTestOutcome(d.Findings, true,
                        $"{d.Findings.Count} finding(s); accepted versions: {string.Join(", ", d.AcceptedVersions)}.");
                }

                case TlsTestKind.RenegotiationCheck:
                {
                    RenegotiationCheckResult r = RenegotiationChecker.Check(target.Host, target.Port, _options.TimeoutMs);
                    return new TlsTestOutcome(r.Findings, true, $"Secure renegotiation supported: {r.SupportsSecureRenegotiation}.");
                }

                case TlsTestKind.CompressionCheck:
                {
                    CompressionCheckResult c = CompressionChecker.Check(target.Host, target.Port, _options.TimeoutMs);
                    return new TlsTestOutcome(c.Findings, true, $"DEFLATE compression negotiated: {c.CompressionEnabled}.");
                }

                case TlsTestKind.ZeroRttReplay:
                {
                    ZeroRttReplayResult z = ZeroRttReplayChecker.Run(target.Host, target.Port, _options.TimeoutMs);
                    return new TlsTestOutcome(z.Findings, true,
                        $"0-RTT early data accepted: {z.FirstEarlyDataAccepted}; replayed early data accepted: {z.ReplayEarlyDataAccepted}.");
                }

                case TlsTestKind.HeartbeatBounds:
                {
                    HeartbeatBoundsResult hb = HeartbeatBoundsChecker.Check(target.Host, target.Port, _options.TimeoutMs);
                    return new TlsTestOutcome(hb.Findings, true, $"Heartbleed over-read detected: {hb.Vulnerable}.");
                }

                case TlsTestKind.ServerEntropy:
                {
                    List<byte[]> randoms = TlsEngine.CollectServerRandoms(target.Host, target.Port, 16, _options.TimeoutMs);
                    ServerEntropyResult entropy = ServerEntropyAnalyzer.Analyze(randoms);
                    var findings = new List<VulnerabilityFinding>();
                    if (entropy.AnyAllZero || entropy.DuplicateCount > 0 || (entropy.SampleCount >= 16 && entropy.ShannonEntropyPerByte < 4.0))
                    {
                        findings.Add(new VulnerabilityFinding
                        {
                            Name = "Weak server random entropy",
                            Severity = "Medium",
                            Description = entropy.Verdict,
                            Evidence = $"Shannon entropy {entropy.ShannonEntropyPerByte:F2} bits/byte across {entropy.SampleCount} samples."
                        });
                    }

                    return new TlsTestOutcome(findings, true, entropy.Verdict);
                }

                default:
                    return new TlsTestOutcome(new List<VulnerabilityFinding>(), false, "Unknown test kind.");
            }
        }

        private sealed record TlsTestOutcome(List<VulnerabilityFinding> Findings, bool Success, string Summary);

        private sealed class TargetThrottle
        {
            private readonly TimeSpan _minInterval;
            private readonly TimeSpan _delay;
            private readonly Dictionary<string, DateTimeOffset> _last = new();
            private readonly object _sync = new();

            public TargetThrottle(TimeSpan minInterval, TimeSpan delay)
            {
                _minInterval = minInterval;
                _delay = delay;
            }

            public async Task WaitAsync(string target, CancellationToken ct)
            {
                DateTimeOffset last;
                lock (_sync)
                {
                    _last.TryGetValue(target, out last);
                }

                DateTimeOffset now = DateTimeOffset.UtcNow;
                TimeSpan wait = TimeSpan.Zero;
                if (_minInterval > TimeSpan.Zero)
                {
                    TimeSpan since = now - last;
                    if (since < _minInterval)
                    {
                        wait = _minInterval - since;
                    }
                }

                lock (_sync)
                {
                    _last[target] = now + wait;
                }

                if (wait > TimeSpan.Zero)
                {
                    await Task.Delay(wait, ct).ConfigureAwait(false);
                }

                if (_delay > TimeSpan.Zero)
                {
                    await Task.Delay(_delay, ct).ConfigureAwait(false);
                }
            }
        }
    }
}
