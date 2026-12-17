using System.Collections.Generic;
using System.Text.Json;

namespace probe.Core.Data
{
    /// <summary>Signal-marker keys extracted from a probe and matched against the server-stack corpus.</summary>
    public static class TlsStackMarkers
    {
        public const string ChaCha20Preference = "chaCha20Preference";
        public const string SctPresent = "sctPresent";
        public const string OcspStapling = "ocspStapling";
        public const string GreaseIntolerance = "greaseIntolerance";
        public const string AlertIllegalParameter = "alertIllegalParameter";
        public const string Tls13Supported = "tls13Supported";
        public const string AesGcmPreference = "aesGcmPreference";
    }

    /// <summary>A labeled server-stack signature: a name plus the signal markers that indicate it.</summary>
    public sealed class ServerStackSignature
    {
        public string Name { get; set; } = string.Empty;
        public List<string> Markers { get; set; } = new();
        public string Confidence { get; set; } = "low";
    }

    /// <summary>A ranked classifier candidate: a stack and how many of its markers matched.</summary>
    public sealed class StackCandidate
    {
        public string Name { get; set; } = string.Empty;
        public int Score { get; set; }
        public List<string> MatchedMarkers { get; set; } = new();
    }

    /// <summary>
    /// The labeled server-stack corpus (Cloudflare, Google Frontend, F5 BIG-IP, IIS/Schannel, Apache, ...),
    /// serializable to/from JSON so operators can extend it with freshly captured fingerprints. Each entry
    /// is a set of signal markers; <c>TlsStackFingerprinter.Classify</c> scores observed markers against them.
    /// </summary>
    public static class ServerStackCorpus
    {
        public static IReadOnlyList<ServerStackSignature> Default { get; } = BuildDefault();

        public static string DefaultJson =>
            JsonSerializer.Serialize(Default, new JsonSerializerOptions { WriteIndented = true });

        public static List<ServerStackSignature> ParseJson(string json) =>
            JsonSerializer.Deserialize<List<ServerStackSignature>>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
            ?? new List<ServerStackSignature>();

        private static List<ServerStackSignature> BuildDefault() => new()
        {
            new ServerStackSignature
            {
                Name = "Cloudflare",
                Confidence = "medium",
                Markers = new List<string> { TlsStackMarkers.ChaCha20Preference, TlsStackMarkers.SctPresent, TlsStackMarkers.Tls13Supported }
            },
            new ServerStackSignature
            {
                Name = "Google Frontend (GFE)",
                Confidence = "medium",
                Markers = new List<string> { TlsStackMarkers.ChaCha20Preference, TlsStackMarkers.Tls13Supported }
            },
            new ServerStackSignature
            {
                Name = "F5 BIG-IP",
                Confidence = "high",
                Markers = new List<string> { TlsStackMarkers.GreaseIntolerance, TlsStackMarkers.AlertIllegalParameter }
            },
            new ServerStackSignature
            {
                Name = "IIS / Schannel",
                Confidence = "low",
                Markers = new List<string> { TlsStackMarkers.OcspStapling, TlsStackMarkers.Tls13Supported }
            },
            new ServerStackSignature
            {
                Name = "Apache httpd",
                Confidence = "low",
                Markers = new List<string> { TlsStackMarkers.OcspStapling }
            },
            new ServerStackSignature
            {
                Name = "CDN / modern TLS stack",
                Confidence = "low",
                Markers = new List<string> { TlsStackMarkers.SctPresent }
            }
        };
    }
}
