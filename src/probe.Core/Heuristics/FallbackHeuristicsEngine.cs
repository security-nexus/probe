using System;
using System.Collections.Generic;

namespace probe.Core.Heuristics
{
    public interface IProbingBehavior
    {
        string Name { get; }
        probe.Core.TlsProfile CreateProfile(string host);
    }

    public interface IHeuristicAnalyzer
    {
        probe.Core.Heuristics.TlsDiagnosticReport Analyze(string targetHost, int port);
    }

    public class TlsDiagnosticRun
    {
        public string RunName { get; set; } = string.Empty;
        public bool Success { get; set; }
        public probe.Core.TlsProbeResult? Result { get; set; }
    }

    public class TlsDiagnosticReport
    {
        public string Target { get; set; } = string.Empty;
        public List<TlsDiagnosticRun> Runs { get; set; } = new();
        public List<string> Inferences { get; set; } = new();
    }

    public class FallbackHeuristicsEngine : IHeuristicAnalyzer
    {
        public probe.Core.Heuristics.TlsDiagnosticReport Analyze(string targetHost, int port)
        {
            var report = new probe.Core.Heuristics.TlsDiagnosticReport { Target = $"{targetHost}:{port}" };

            // Plaintext check first - catches HTTP-on-443 misconfigurations
            var plainCheck = PlaintextChecker.CheckPlaintext(targetHost, port, 5000);
            if (plainCheck.IsPlaintext)
            {
                report.Inferences.Add($"Endpoint is serving plaintext HTTP on port {port} ({plainCheck.Note})");
                return report;
            }

            // 1. Chrome Preset
            var greasedBrowserProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(targetHost);
            byte[] greasedBrowserPacket = TlsEngine.BuildClientHello(greasedBrowserProfile);
            var greasedBrowserResult = TlsEngine.PerformProbe(targetHost, port, greasedBrowserPacket);

            report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome Preset", Success = greasedBrowserResult.Success, Result = greasedBrowserResult });

            if (greasedBrowserResult.Success)
            {
                report.Inferences.Add("Endpoint accepts Chrome ClientHello fingerprint");
                report.Inferences.Add("Endpoint accepts GREASE values and padding");
                
                // Probe without SNI
                var noSniProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(null); // No SNI
                var noSniResult = TlsEngine.PerformProbe(targetHost, port, TlsEngine.BuildClientHello(noSniProfile));
                report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome (No SNI)", Success = noSniResult.Success, Result = noSniResult });
                
                if (noSniResult.Success)
                    report.Inferences.Add("SNI is optional");
                else
                    report.Inferences.Add("Endpoint requires SNI");
            }
            else
            {
                if (greasedBrowserResult.AlertCode == 112)
                {
                    report.Inferences.Add("Endpoint rejects standard SNI with unrecognized_name");
                }
                else
                {
                    report.Inferences.Add("Endpoint rejected Chrome profile.");
                    
                    // Fallback to Firefox (No GREASE)
                    var ungreasedBrowserProfile = TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(targetHost);
                    var ungreasedBrowserResult = TlsEngine.PerformProbe(targetHost, port, TlsEngine.BuildClientHello(ungreasedBrowserProfile));
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Firefox Preset", Success = ungreasedBrowserResult.Success, Result = ungreasedBrowserResult });

                    if (ungreasedBrowserResult.Success)
                    {
                        report.Inferences.Add("Endpoint is GREASE-intolerant (succeeded with Firefox Preset)");
                    }
                    else
                    {
                        // Fallback to Legacy (TLS 1.2)
                        var legProfile = TlsProfilePresets.GetLegacy(targetHost);
                        var legResult = TlsEngine.PerformProbe(targetHost, port, TlsEngine.BuildClientHello(legProfile));
                        report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Legacy Preset", Success = legResult.Success, Result = legResult });

                        if (legResult.Success)
                            report.Inferences.Add("Endpoint rejects TLS 1.3 offerings; only supports TLS 1.2");
                        else
                            report.Inferences.Add("Endpoint rejects all standard and legacy profiles");
                    }
                }
            }

            return report;
        }
    }
}
