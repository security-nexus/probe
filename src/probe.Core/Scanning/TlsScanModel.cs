using System;
using System.Collections.Generic;
using probe.Core.Offensive;

namespace probe.Core.Scanning
{
    /// <summary>
    /// The set of probe/attack tests a scan can run against a target. Values are flags so an
    /// operator can select exactly which checks to run (test selection).
    /// </summary>
    [Flags]
    public enum TlsTestKind
    {
        None = 0,
        /// <summary>TLS 1.3 full handshake (Finished verification + certificate evaluation).</summary>
        Handshake = 1 << 0,
        /// <summary>Single-cipher sweep mapped to CVEs (VulnerabilityMapper).</summary>
        VulnerabilityScan = 1 << 1,
        /// <summary>Version downgrade / SCSV check (RFC 7507).</summary>
        DowngradeCheck = 1 << 2,
        /// <summary>Secure renegotiation support (RFC 5746).</summary>
        RenegotiationCheck = 1 << 3,
        /// <summary>CRIME compression check (CVE-2012-4929).</summary>
        CompressionCheck = 1 << 4,
        /// <summary>0-RTT early-data replay verification.</summary>
        ZeroRttReplay = 1 << 5,
        /// <summary>Heartbleed over-read detection (CVE-2014-0160).</summary>
        HeartbeatBounds = 1 << 6,
        /// <summary>Server random entropy analysis.</summary>
        ServerEntropy = 1 << 7,
        /// <summary>Run every available test.</summary>
        All = ~0,
    }

    /// <summary>A scan target: a host and port with an optional human-readable label.</summary>
    public sealed class TlsScanTarget
    {
        public string Host { get; set; } = string.Empty;
        public int Port { get; set; } = 443;
        public string? Label { get; set; }

        public override string ToString() => Label is null ? $"{Host}:{Port}" : $"{Label} ({Host}:{Port})";
    }

    /// <summary>Guardrail configuration for a scan: concurrency, rate limiting, scope, and selection.</summary>
    public sealed class TlsScanOptions
    {
        /// <summary>Maximum number of targets probed concurrently.</summary>
        public int MaxConcurrency { get; set; } = 4;
        /// <summary>Minimum interval between successive probes against the same target (rate limiting).</summary>
        public TimeSpan MinIntervalPerTarget { get; set; } = TimeSpan.Zero;
        /// <summary>Fixed delay before every probe (intentional slowdown, e.g. to avoid sandboxing or to observe keepalive behavior).</summary>
        public TimeSpan ScanDelay { get; set; } = TimeSpan.Zero;
        /// <summary>Which tests to run (test selection).</summary>
        public TlsTestKind Tests { get; set; } = TlsTestKind.All;
        /// <summary>Per-probe timeout in milliseconds.</summary>
        public int TimeoutMs { get; set; } = 15000;
        /// <summary>When set, the audit log is written to this JSON file after the scan completes.</summary>
        public string? AuditLogPath { get; set; }
        /// <summary>Optional allowlist of host, host:port, or label values. Targets outside it are skipped and audited as blocked.</summary>
        public IReadOnlySet<string>? TargetAllowlist { get; set; }
    }

    /// <summary>Aggregated outcome for a single target across the selected tests.</summary>
    public sealed class TlsScanTargetResult
    {
        public TlsScanTarget Target { get; init; } = null!;
        /// <summary>True when the target was skipped because it was not in the allowlist.</summary>
        public bool Blocked { get; set; }
        public List<VulnerabilityFinding> Findings { get; } = new();
        public List<AuditEntry> Entries { get; } = new();
    }
}
