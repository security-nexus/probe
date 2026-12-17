using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using probe.Core.Offensive;

namespace probe.Core.Scanning
{
    /// <summary>A single auditable record: target, action, outcome, details, and any findings.</summary>
    public sealed class AuditEntry
    {
        public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
        public string Target { get; init; } = string.Empty;
        public string Action { get; init; } = string.Empty;
        /// <summary>Outcome: "completed", "failed", "blocked", "cancelled", or "error".</summary>
        public string Outcome { get; init; } = string.Empty;
        public string Details { get; init; } = string.Empty;
        public List<VulnerabilityFinding> Findings { get; init; } = new();
    }

    /// <summary>
    /// A thread-safe, append-only audit log recording every probe and finding, providing the
    /// timestamped target → action → outcome trail required for authorized offensive testing.
    /// </summary>
    public sealed class TlsAuditLog
    {
        private readonly object _sync = new();
        private readonly List<AuditEntry> _entries = new();

        public IReadOnlyList<AuditEntry> Entries
        {
            get { lock (_sync) return _entries.ToArray(); }
        }

        public int Count
        {
            get { lock (_sync) return _entries.Count; }
        }

        public AuditEntry Record(string target, string action, string outcome, string details, IEnumerable<VulnerabilityFinding>? findings = null)
        {
            var entry = new AuditEntry
            {
                Timestamp = DateTimeOffset.UtcNow,
                Target = target,
                Action = action,
                Outcome = outcome,
                Details = details,
                Findings = findings?.ToList() ?? new List<VulnerabilityFinding>(),
            };

            lock (_sync)
            {
                _entries.Add(entry);
            }

            return entry;
        }

        /// <summary>Writes the full audit trail to a JSON file (pretty-printed).</summary>
        public void SaveJson(string path)
        {
            List<AuditEntry> snapshot;
            lock (_sync)
            {
                snapshot = _entries.ToList();
            }

            string json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(path, json);
        }
    }
}
