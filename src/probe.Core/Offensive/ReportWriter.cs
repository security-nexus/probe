using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace probe.Core.Offensive
{
    /// <summary>
    /// Serializes <see cref="VulnerabilityFinding"/> collections to plain JSON or SARIF 2.1.0
    /// (the Static Analysis Results Interchange Format) for CI/SAST ingestion. SARIF is written
    /// with <see cref="Utf8JsonWriter"/> (no reflection), so it is AOT-safe.
    /// </summary>
    public static class ReportWriter
    {
        public const string SarifSchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };

        /// <summary>Serializes the findings to an indented camelCase JSON array.</summary>
        public static string ToJson(IEnumerable<VulnerabilityFinding> findings)
            => JsonSerializer.Serialize(findings.ToList(), JsonOptions);

        /// <summary>Serializes the findings to a SARIF 2.1.0 document. <paramref name="target"/> becomes the result location URI.</summary>
        public static string ToSarif(
            IEnumerable<VulnerabilityFinding> findings,
            string? target = null,
            string toolName = "probeEngine",
            string toolVersion = "1.0.0")
        {
            List<VulnerabilityFinding> list = findings.ToList();
            string[] ruleIds = list.Select(ToRuleId).Distinct().ToArray();

            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
            {
                writer.WriteStartObject();
                writer.WriteString("$schema", SarifSchemaUri);
                writer.WriteString("version", "2.1.0");

                writer.WriteStartArray("runs");
                writer.WriteStartObject();

                writer.WriteStartObject("tool");
                writer.WriteStartObject("driver");
                writer.WriteString("name", toolName);
                writer.WriteString("version", toolVersion);
                WriteRules(writer, list, ruleIds);
                writer.WriteEndObject(); // driver
                writer.WriteEndObject(); // tool

                WriteResults(writer, list, ruleIds, target);

                writer.WriteEndObject(); // run
                writer.WriteEndArray();  // runs
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(stream.ToArray());
        }

        private static void WriteRules(Utf8JsonWriter writer, List<VulnerabilityFinding> list, string[] ruleIds)
        {
            writer.WriteStartArray("rules");
            foreach (string ruleId in ruleIds)
            {
                VulnerabilityFinding first = list.First(f => ToRuleId(f) == ruleId);

                writer.WriteStartObject();
                writer.WriteString("id", ruleId);
                writer.WriteString("name", first.Name);
                writer.WriteStartObject("shortDescription");
                writer.WriteString("text", first.Name);
                writer.WriteEndObject();
                writer.WriteStartObject("fullDescription");
                writer.WriteString("text", first.Description);
                writer.WriteEndObject();
                writer.WriteStartObject("defaultConfiguration");
                writer.WriteString("level", ToSarifLevel(first.Severity));
                writer.WriteEndObject();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
        }

        private static void WriteResults(Utf8JsonWriter writer, List<VulnerabilityFinding> list, string[] ruleIds, string? target)
        {
            writer.WriteStartArray("results");
            for (int i = 0; i < list.Count; i++)
            {
                VulnerabilityFinding f = list[i];
                string ruleId = ToRuleId(f);
                int ruleIndex = Array.IndexOf(ruleIds, ruleId);

                writer.WriteStartObject();
                writer.WriteString("ruleId", ruleId);
                writer.WriteNumber("ruleIndex", ruleIndex);
                writer.WriteString("level", ToSarifLevel(f.Severity));
                writer.WriteStartObject("message");
                writer.WriteString("text", f.Description);
                writer.WriteEndObject();

                if (!string.IsNullOrWhiteSpace(target))
                {
                    writer.WriteStartArray("locations");
                    writer.WriteStartObject();
                    writer.WriteStartObject("physicalLocation");
                    writer.WriteStartObject("artifactLocation");
                    writer.WriteString("uri", target);
                    writer.WriteEndObject();
                    writer.WriteEndObject();
                    writer.WriteEndObject();
                    writer.WriteEndArray();
                }

                writer.WriteStartObject("properties");
                writer.WriteString("name", f.Name);
                writer.WriteString("severity", f.Severity);
                if (!string.IsNullOrWhiteSpace(f.Cve))
                {
                    writer.WriteString("cve", f.Cve);
                }

                if (!string.IsNullOrWhiteSpace(f.Evidence))
                {
                    writer.WriteString("evidence", f.Evidence);
                }

                writer.WriteEndObject();

                writer.WriteEndObject();
            }

            writer.WriteEndArray();
        }

        private static string ToRuleId(VulnerabilityFinding f)
            => string.IsNullOrWhiteSpace(f.Cve) ? f.Name : f.Cve;

        private static string ToSarifLevel(string severity) => (severity ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "critical" or "high" => "error",
            "medium" => "warning",
            _ => "note"
        };
    }
}
