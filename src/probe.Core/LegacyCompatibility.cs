using System;
using System.Collections.Generic;

namespace probe
{
    public class TlsProfile : probe.Core.TlsProfile
    {
        public static TlsProfile FromCore(probe.Core.TlsProfile profile) => new()
        {
            Name = profile.Name,
            CipherSuites = profile.CipherSuites,
            SupportedVersions = profile.SupportedVersions,
            SupportedGroups = profile.SupportedGroups,
            SignatureAlgorithms = profile.SignatureAlgorithms,
            Alpn = profile.Alpn,
            EnableGrease = profile.EnableGrease,
            PaddingTargetSize = profile.PaddingTargetSize,
            Sni = profile.Sni,
            ExtensionOrder = profile.ExtensionOrder,
            CustomExtensions = CloneExtensions(profile.CustomExtensions),
            CustomExtensionEntries = CloneCustomExtensionEntries(profile.CustomExtensionEntries)
        };

        private static probe.Core.TlsExtension[] CloneExtensions(probe.Core.TlsExtension[]? extensions)
        {
            if (extensions is null || extensions.Length == 0)
            {
                return Array.Empty<probe.Core.TlsExtension>();
            }

            var clones = new probe.Core.TlsExtension[extensions.Length];
            for (int i = 0; i < extensions.Length; i++)
            {
                var extension = extensions[i];
                clones[i] = extension is null
                    ? new probe.Core.TlsExtension()
                    : new probe.Core.TlsExtension
                    {
                        Type = extension.Type,
                        Data = extension.Data is null ? Array.Empty<byte>() : extension.Data.ToArray()
                    };
            }

            return clones;
        }

        private static probe.Core.TlsProfileCustomExtension[] CloneCustomExtensionEntries(probe.Core.TlsProfileCustomExtension[]? entries)
        {
            if (entries is null || entries.Length == 0)
            {
                return Array.Empty<probe.Core.TlsProfileCustomExtension>();
            }

            var clones = new probe.Core.TlsProfileCustomExtension[entries.Length];
            for (int i = 0; i < entries.Length; i++)
            {
                var entry = entries[i];
                clones[i] = entry is null
                    ? new probe.Core.TlsProfileCustomExtension()
                    : new probe.Core.TlsProfileCustomExtension
                    {
                        Type = entry.Type,
                        Data = entry.Data is null ? Array.Empty<byte>() : entry.Data.ToArray(),
                        Mode = entry.Mode
                    };
            }

            return clones;
        }
    }

    public static class TlsProfilePresets
    {
        public static TlsProfile CreateGreasedPaddedBrowserProfile(string? sni = null) => TlsProfile.FromCore(probe.Core.TlsProfilePresets.CreateGreasedPaddedBrowserProfile(sni));
        public static TlsProfile CreateUngreasedX25519FirstBrowserProfile(string? sni = null) => TlsProfile.FromCore(probe.Core.TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(sni));
        public static TlsProfile CreateUngreasedP256FirstBrowserProfile(string? sni = null) => TlsProfile.FromCore(probe.Core.TlsProfilePresets.CreateUngreasedP256FirstBrowserProfile(sni));
        public static TlsProfile GetLegacy(string? sni = null) => TlsProfile.FromCore(probe.Core.TlsProfilePresets.GetLegacy(sni));
    }

    public class TlsExtension
    {
        public ushort Type { get; set; }
        public byte[] Data { get; set; } = Array.Empty<byte>();

        public static TlsExtension FromCore(probe.Core.TlsExtension extension) => new()
        {
            Type = extension.Type,
            Data = extension.Data
        };
    }

    public class TlsExtensionInfo
    {
        public ushort Type { get; set; }
        public string TypeName { get; set; } = string.Empty;
        public byte[] Data { get; set; } = Array.Empty<byte>();

        public static TlsExtensionInfo FromCore(probe.Core.TlsExtensionInfo info) => new()
        {
            Type = info.Type,
            TypeName = info.TypeName,
            Data = info.Data
        };
    }

    public class TlsProbeResult
    {
        public string Target { get; set; } = string.Empty;
        public bool Success { get; set; }
        public long TcpConnectMilliseconds { get; set; }
        public long FirstResponseByteMilliseconds { get; set; }
        public long TotalProbeMilliseconds { get; set; }
        public string RecordType { get; set; } = string.Empty;
        public string HandshakeType { get; set; } = string.Empty;
        public bool IsHelloRetryRequest { get; set; }
        public ushort LegacyVersion { get; set; }
        public ushort NegotiatedVersion { get; set; }
        public string NegotiatedVersionName { get; set; } = string.Empty;
        public ushort NegotiatedCipher { get; set; }
        public string NegotiatedCipherName { get; set; } = string.Empty;
        public ushort ServerKeyShareGroup { get; set; }
        public byte[] ServerKeyShare { get; set; } = Array.Empty<byte>();
        public byte[] SessionId { get; set; } = Array.Empty<byte>();
        public byte[] ServerRandom { get; set; } = Array.Empty<byte>();
        public string AlertLevel { get; set; } = string.Empty;
        public string AlertDescription { get; set; } = string.Empty;
        public byte AlertCode { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public List<TlsExtensionInfo> Extensions { get; set; } = new();

        public static TlsProbeResult FromCore(probe.Core.TlsProbeResult result)
        {
            var mapped = new TlsProbeResult
            {
                Target = result.Target,
                Success = result.Success,
                TcpConnectMilliseconds = result.TcpConnectMilliseconds,
                FirstResponseByteMilliseconds = result.FirstResponseByteMilliseconds,
                TotalProbeMilliseconds = result.TotalProbeMilliseconds,
                RecordType = result.RecordType,
                HandshakeType = result.HandshakeType,
                IsHelloRetryRequest = result.IsHelloRetryRequest,
                LegacyVersion = result.LegacyVersion,
                NegotiatedVersion = result.NegotiatedVersion,
                NegotiatedVersionName = result.NegotiatedVersionName,
                NegotiatedCipher = result.NegotiatedCipher,
                NegotiatedCipherName = result.NegotiatedCipherName,
                ServerKeyShareGroup = result.ServerKeyShareGroup,
                ServerKeyShare = result.ServerKeyShare,
                SessionId = result.SessionId,
                ServerRandom = result.ServerRandom,
                AlertLevel = result.AlertLevel,
                AlertDescription = result.AlertDescription,
                AlertCode = result.AlertCode,
                ErrorMessage = result.ErrorMessage
            };

            foreach (probe.Core.TlsExtensionInfo extension in result.Extensions)
            {
                mapped.Extensions.Add(TlsExtensionInfo.FromCore(extension));
            }

            return mapped;
        }
    }

    public class CipherSweepItem
    {
        public string CipherName { get; set; } = string.Empty;
        public ushort CipherVal { get; set; }
        public string HexCode { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;

        public static CipherSweepItem FromCore(probe.Core.CipherSweepItem item) => new()
        {
            CipherName = item.CipherName,
            CipherVal = item.CipherVal,
            HexCode = item.HexCode,
            Status = item.Status,
            Details = item.Details
        };
    }

    public class PlaintextCheckResult
    {
        public bool IsPlaintext { get; set; }
        public string Note { get; set; } = string.Empty;
        public string Snippet { get; set; } = string.Empty;

        public static PlaintextCheckResult FromCore(probe.Core.PlaintextCheckResult result) => new()
        {
            IsPlaintext = result.IsPlaintext,
            Note = result.Note,
            Snippet = result.Snippet
        };
    }

    public class ServerCertChainResult
    {
        public bool Success { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public List<byte[]> Certificates { get; set; } = new();
        public byte[] Pkcs7Data { get; set; } = Array.Empty<byte>();

        public static ServerCertChainResult FromCore(probe.Core.ServerCertChainResult result) => new()
        {
            Success = result.Success,
            ErrorMessage = result.ErrorMessage,
            Certificates = new List<byte[]>(result.Certificates),
            Pkcs7Data = result.Pkcs7Data
        };
    }

    public class TlsDiagnosticRun
    {
        public string RunName { get; set; } = string.Empty;
        public bool Success { get; set; }
        public TlsProbeResult? Result { get; set; }

        public static TlsDiagnosticRun FromCore(probe.Core.Heuristics.TlsDiagnosticRun run) => new()
        {
            RunName = run.RunName,
            Success = run.Success,
            Result = run.Result is null ? null : TlsProbeResult.FromCore(run.Result)
        };
    }

    public class TlsDiagnosticReport
    {
        public string Target { get; set; } = string.Empty;
        public List<TlsDiagnosticRun> Runs { get; set; } = new();
        public List<string> Inferences { get; set; } = new();

        public static TlsDiagnosticReport FromCore(probe.Core.Heuristics.TlsDiagnosticReport report)
        {
            var mapped = new TlsDiagnosticReport
            {
                Target = report.Target,
                Inferences = new List<string>(report.Inferences)
            };

            foreach (probe.Core.Heuristics.TlsDiagnosticRun run in report.Runs)
            {
                mapped.Runs.Add(TlsDiagnosticRun.FromCore(run));
            }

            return mapped;
        }
    }

    public static class TlsEngine
    {
        public static IReadOnlyList<probe.Core.ITlsExtensionSerializer> RegisteredSerializers => probe.Core.TlsEngine.RegisteredSerializers;
        public static TlsExtension CreateSniExtension(string hostName) => TlsExtension.FromCore(probe.Core.TlsEngine.CreateSniExtension(hostName));
        public static TlsExtension CreateSupportedVersionsExtension(ushort[] versions) => TlsExtension.FromCore(probe.Core.TlsEngine.CreateSupportedVersionsExtension(versions));
        public static TlsExtension CreateSupportedGroupsExtension(ushort[] groups) => TlsExtension.FromCore(probe.Core.TlsEngine.CreateSupportedGroupsExtension(groups));
        public static TlsExtension CreateSignatureAlgorithmsExtension(ushort[] schemes) => TlsExtension.FromCore(probe.Core.TlsEngine.CreateSignatureAlgorithmsExtension(schemes));
        public static TlsExtension CreateAlpnExtension(string[] protocols) => TlsExtension.FromCore(probe.Core.TlsEngine.CreateAlpnExtension(protocols));
        public static TlsExtension CreateKeyShareExtension(ushort[] groups, Random rand)
        {
            var material = probe.Core.TlsKeyShareGenerator.Generate(groups);
            return TlsExtension.FromCore(probe.Core.TlsEngine.CreateKeyShareExtension(material.Entries.ToArray()));
        }
        public static TlsExtension CreatePskKeyExchangeModesExtension(byte[] modes) => TlsExtension.FromCore(probe.Core.TlsEngine.CreatePskKeyExchangeModesExtension(modes));
        public static TlsExtension CreateEcPointFormatsExtension() => TlsExtension.FromCore(probe.Core.TlsEngine.CreateEcPointFormatsExtension());
        public static TlsExtension CreateStatusRequestExtension() => TlsExtension.FromCore(probe.Core.TlsEngine.CreateStatusRequestExtension());
        public static byte[] BuildClientHello(TlsProfile profile) => probe.Core.TlsEngine.BuildClientHello(profile);
        public static string GetAlertDescriptionName(byte code) => probe.Core.TlsEngine.GetAlertDescriptionName(code);
        public static string GetExtensionName(ushort type) => probe.Core.TlsEngine.GetExtensionName(type);
        public static string GetCipherSuiteName(ushort value) => probe.Core.TlsEngine.GetCipherSuiteName(value);
        public static string GetTlsVersionName(ushort value) => probe.Core.TlsEngine.GetTlsVersionName(value);
        public static void RegisterSerializer(probe.Core.ITlsExtensionSerializer serializer) => probe.Core.TlsEngine.RegisterSerializer(serializer);
        public static bool UnregisterSerializer(ushort extensionType) => probe.Core.TlsEngine.UnregisterSerializer(extensionType);
        public static void ResetSerializers() => probe.Core.TlsEngine.ResetSerializers();
        public static TlsProbeResult ParseResponse(byte[] buffer, int length) => TlsProbeResult.FromCore(probe.Core.TlsEngine.ParseResponse(buffer.AsSpan(0, length)));
        public static TlsProbeResult PerformProbe(string ipOrHost, int port, byte[] clientHello, int timeoutMs) => TlsProbeResult.FromCore(probe.Core.TlsEngine.PerformProbe(ipOrHost, port, clientHello, timeoutMs));

        public static List<CipherSweepItem> RunCipherSweep(string host, int port, int timeoutMs)
        {
            var results = new List<CipherSweepItem>();
            foreach (probe.Core.CipherSweepItem item in probe.Core.TlsEngine.RunCipherSweep(host, port, timeoutMs))
            {
                results.Add(CipherSweepItem.FromCore(item));
            }

            return results;
        }
    }

    public static class PlaintextChecker
    {
        public static PlaintextCheckResult CheckPlaintext(string host, int port, int timeoutMs) => PlaintextCheckResult.FromCore(probe.Core.PlaintextChecker.CheckPlaintext(host, port, timeoutMs));
    }

    public static class CertChainDownloader
    {
        public static ServerCertChainResult GetServerCertificates(string host, int port, int timeoutMs) => ServerCertChainResult.FromCore(probe.Core.CertChainDownloader.GetServerCertificates(host, port, timeoutMs));
    }

    public static class TlsDiagnosticsEngine
    {
        public static TlsDiagnosticReport RunDiagnostics(string host, int port, int timeoutMs) => TlsDiagnosticReport.FromCore(probe.Core.TlsDiagnosticsEngine.RunDiagnostics(host, port, timeoutMs));
    }
}
