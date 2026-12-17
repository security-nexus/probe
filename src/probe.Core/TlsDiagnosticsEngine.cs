using System;
namespace probe.Core
{
    /// <summary>
    /// Executes the multi-probe adaptive diagnostic state machine to infer endpoint TLS policy.
    /// Runs a PlaintextChecker first, then escalates through Chrome -> Firefox -> Legacy probes,
    /// branching on specific TLS alert codes to isolate SNI, GREASE, and protocol version restrictions.
    /// </summary>
    public static class TlsDiagnosticsEngine
    {
        private static void AddTimingInference(probe.Core.Heuristics.TlsDiagnosticReport report, string runName, TlsProbeResult result)
        {
            if (result.TotalProbeMilliseconds <= 0)
            {
                return;
            }

            if (result.FirstResponseByteMilliseconds > 0)
            {
                report.Inferences.Add(
                    $"{runName} timing: TCP connect {result.TcpConnectMilliseconds} ms, first response byte {result.FirstResponseByteMilliseconds} ms, total probe {result.TotalProbeMilliseconds} ms.");
                return;
            }

            if (!string.IsNullOrEmpty(result.ErrorMessage))
            {
                report.Inferences.Add(
                    $"{runName} timing: no TLS response bytes received before failure; TCP connect {result.TcpConnectMilliseconds} ms, total probe {result.TotalProbeMilliseconds} ms.");
            }
        }

        public static probe.Core.Heuristics.TlsDiagnosticReport RunDiagnostics(string host, int port, int timeoutMs = 5000)
        {
            var report = new probe.Core.Heuristics.TlsDiagnosticReport { Target = $"{host}:{port}" };

            // 1. Plaintext check - catches misconfigured HTTP-on-443 before wasting TLS probes
            var plainCheck = PlaintextChecker.CheckPlaintext(host, port, timeoutMs);
            if (plainCheck.IsPlaintext)
            {
                report.Inferences.Add($"Endpoint is serving plaintext HTTP on port {port} ({plainCheck.Note})");
                return report;
            }

            // 2. Chrome preset probe (TLS 1.3 + GREASE + Padding + SNI)
            var greasedBrowserProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
            byte[] greasedBrowserPacket = TlsEngine.BuildClientHello(greasedBrowserProfile);
            var greasedBrowserResult = TlsEngine.PerformProbe(host, port, greasedBrowserPacket, timeoutMs);
            report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome Preset", Success = greasedBrowserResult.Success, Result = greasedBrowserResult });
            AddTimingInference(report, "Chrome Preset", greasedBrowserResult);

            if (greasedBrowserResult.Success)
            {
                report.Inferences.Add("Endpoint accepts Chrome ClientHello fingerprint");
                report.Inferences.Add($"Endpoint supports {greasedBrowserResult.NegotiatedVersionName}");
                report.Inferences.Add("Endpoint accepts GREASE values and padding");

                // No-SNI probe to determine SNI dependency
                var greasedBrowserWithoutSniProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                greasedBrowserWithoutSniProfile.Sni = "";
                var rNoSni = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(greasedBrowserWithoutSniProfile), timeoutMs);
                report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome (No SNI)", Success = rNoSni.Success, Result = rNoSni });
                AddTimingInference(report, "Chrome (No SNI)", rNoSni);

                if (rNoSni.Success)
                    report.Inferences.Add("SNI is optional (server responded without it)");
                else
                    report.Inferences.Add("Endpoint requires SNI (failed when probed without SNI)");
            }
            else
            {
                // Scenario HRR: HelloRetryRequest - the server demands a different key share group.
                if (greasedBrowserResult.IsHelloRetryRequest)
                {
                    string groupName = TlsEngine.GetGroupName(greasedBrowserResult.ServerKeyShareGroup);
                    report.Inferences.Add(
                        $"Endpoint sent HelloRetryRequest and requested key share group {groupName} (0x{greasedBrowserResult.ServerKeyShareGroup:X4})");

                    // Continue the handshake on the same connection: PerformHandshake handles the HRR by
                    // reusing the ClientHello1 random/session id and sending a conforming ClientHello2.
                    var rHandshake = TlsEngine.PerformHandshake(host, port, greasedBrowserProfile, timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun
                    {
                        RunName = "Chrome HRR continuation",
                        Success = rHandshake.Success,
                        Result = rHandshake.ServerHello
                    });

                    if (rHandshake.Success)
                    {
                        report.Inferences.Add(
                            $"HRR continuation succeeded: negotiated {rHandshake.ServerHello?.NegotiatedVersionName ?? "?"} with {rHandshake.ServerHello?.NegotiatedCipherName ?? "?"} (Finished verified: {rHandshake.FinishedVerified}).");
                    }
                    else
                    {
                        report.Inferences.Add($"HRR continuation did not complete: {rHandshake.ErrorMessage}");
                    }
                }
                // Scenario A: unrecognized_name (Alert 112) - SNI isolation
                else if (greasedBrowserResult.AlertCode == 112)
                {
                    report.Inferences.Add($"Endpoint rejects standard SNI ({host}) with Alert 112 (unrecognized_name)");

                    var greasedBrowserWithoutSniProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                    greasedBrowserWithoutSniProfile.Sni = "";
                    var rNoSni = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(greasedBrowserWithoutSniProfile), timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome (No SNI)", Success = rNoSni.Success, Result = rNoSni });
                    AddTimingInference(report, "Chrome (No SNI)", rNoSni);

                    if (rNoSni.Success)
                        report.Inferences.Add("Endpoint requires probing WITHOUT SNI or with a different domain name (succeeded when probed without SNI)");
                    else
                        report.Inferences.Add("Endpoint rejects both SNI and No SNI configurations");
                }
                // Scenario B: handshake_failure (Alert 40) or TCP drop/reset/timeout - GREASE/Padding isolation
                else if (greasedBrowserResult.AlertCode == 40 || greasedBrowserResult.RecordType == "Unknown" ||
                         (!string.IsNullOrEmpty(greasedBrowserResult.ErrorMessage) &&
                          (greasedBrowserResult.ErrorMessage.Contains("closed") || greasedBrowserResult.ErrorMessage.Contains("reset") || greasedBrowserResult.ErrorMessage.Contains("timeout"))))
                {
                    report.Inferences.Add(greasedBrowserResult.AlertCode == 40
                        ? "Endpoint rejected Chrome profile with Alert 40 (handshake_failure)"
                        : "TCP connection was reset, timed out, or closed abruptly during Chrome probe");

                    // Firefox preset - no GREASE, no padding
                    var ungreasedBrowserProfile = TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host);
                    var ungreasedBrowserResult = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(ungreasedBrowserProfile), timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Firefox Preset", Success = ungreasedBrowserResult.Success, Result = ungreasedBrowserResult });
                    AddTimingInference(report, "Firefox Preset", ungreasedBrowserResult);

                    if (ungreasedBrowserResult.Success)
                    {
                        report.Inferences.Add("Possible explanation: endpoint rejects GREASE values, padding, or a browser-specific extension ordering (the Firefox preset disables all three).");

                        // Isolate GREASE vs padding with paired single-field probes.
                        var noGreaseProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                        noGreaseProfile.EnableGrease = false;
                        var rNoGrease = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(noGreaseProfile), timeoutMs);
                        report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome (No GREASE)", Success = rNoGrease.Success, Result = rNoGrease });
                        AddTimingInference(report, "Chrome (No GREASE)", rNoGrease);

                        var noPaddingProfile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                        noPaddingProfile.PaddingTargetSize = 0;
                        var rNoPadding = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(noPaddingProfile), timeoutMs);
                        report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Chrome (No Padding)", Success = rNoPadding.Success, Result = rNoPadding });
                        AddTimingInference(report, "Chrome (No Padding)", rNoPadding);

                        if (rNoGrease.Success && !rNoPadding.Success)
                            report.Inferences.Add("Isolated: GREASE intolerance (succeeded with GREASE disabled; still failed without padding).");
                        else if (!rNoGrease.Success && rNoPadding.Success)
                            report.Inferences.Add("Isolated: padding intolerance (succeeded with padding disabled; still failed with GREASE).");
                        else if (rNoGrease.Success && rNoPadding.Success)
                            report.Inferences.Add("Possible explanation: endpoint rejects the combination of GREASE and padding, or reacts to a specific extension ordering.");
                        else
                            report.Inferences.Add("Neither GREASE nor padding alone explains the failure; the cause may be extension ordering or another preset difference.");

                        report.Inferences.Add($"Endpoint negotiated: {ungreasedBrowserResult.NegotiatedVersionName} with cipher {ungreasedBrowserResult.NegotiatedCipherName}");
                    }
                    else
                    {
                        // Legacy TLS 1.2
                        var legProfile = TlsProfilePresets.GetLegacy(host);
                        var rLegacy = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(legProfile), timeoutMs);
                        report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Legacy Preset", Success = rLegacy.Success, Result = rLegacy });
                        AddTimingInference(report, "Legacy Preset", rLegacy);

                        if (rLegacy.Success)
                        {
                            report.Inferences.Add("Possible explanation: endpoint only supports TLS 1.2, or rejects the Chrome/Firefox cipher, group, ALPN, or version offerings (the Legacy preset changes all of these together).");
                        }
                        else
                        {
                            // Legacy No-SNI as final fallback
                            var legNoSni = TlsProfilePresets.GetLegacy(host);
                            legNoSni.Sni = "";
                            var rLegacyNoSni = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(legNoSni), timeoutMs);
                            report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Legacy (No SNI)", Success = rLegacyNoSni.Success, Result = rLegacyNoSni });
                            AddTimingInference(report, "Legacy (No SNI)", rLegacyNoSni);

                            if (rLegacyNoSni.Success)
                                report.Inferences.Add("Possible explanation: endpoint only supports a TLS 1.2 profile and does not require SNI (Legacy No-SNI succeeded).");
                            else
                                report.Inferences.Add("Endpoint rejected all custom probes (possible network block, unsupported ciphers, or certificate configuration issues)");
                        }
                    }
                }
                // Scenario C: protocol_version (Alert 70) - TLS 1.3 explicitly rejected
                else if (greasedBrowserResult.AlertCode == 70)
                {
                    report.Inferences.Add("Endpoint rejected TLS 1.3 version offerings with Alert 70 (protocol_version)");

                    var legProfile = TlsProfilePresets.GetLegacy(host);
                    var rLegacy = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(legProfile), timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Legacy Preset", Success = rLegacy.Success, Result = rLegacy });
                    AddTimingInference(report, "Legacy Preset", rLegacy);

                    if (rLegacy.Success)
                        report.Inferences.Add("Possible explanation: endpoint only supports TLS 1.2 (rejected TLS 1.3 with Alert 70 and accepted the Legacy TLS 1.2 preset).");
                    else
                        report.Inferences.Add("Endpoint rejected both TLS 1.3 and standard TLS 1.2 offerings");
                }
                // Scenario D: generic fallback - try both Firefox and Legacy
                else
                {
                    var ungreasedBrowserProfile = TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host);
                    var ungreasedBrowserResult = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(ungreasedBrowserProfile), timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Firefox Preset", Success = ungreasedBrowserResult.Success, Result = ungreasedBrowserResult });
                    AddTimingInference(report, "Firefox Preset", ungreasedBrowserResult);

                    if (ungreasedBrowserResult.Success)
                    {
                        report.Inferences.Add("Endpoint accepts Firefox preset; original Chrome preset failure might be due to GREASE or padding restrictions.");
                        report.Inferences.Add($"Endpoint negotiated version: {ungreasedBrowserResult.NegotiatedVersionName} with cipher {ungreasedBrowserResult.NegotiatedCipherName}");
                    }

                    var legProfile = TlsProfilePresets.GetLegacy(host);
                    var rLegacy = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(legProfile), timeoutMs);
                    report.Runs.Add(new probe.Core.Heuristics.TlsDiagnosticRun { RunName = "Legacy Preset", Success = rLegacy.Success, Result = rLegacy });
                    AddTimingInference(report, "Legacy Preset", rLegacy);

                    if (rLegacy.Success)
                    {
                        report.Inferences.Add("Endpoint accepts Legacy TLS 1.2 preset; only supports TLS 1.2 or rejects TLS 1.3-specific structures.");
                        report.Inferences.Add($"Endpoint negotiated version: {rLegacy.NegotiatedVersionName} with cipher {rLegacy.NegotiatedCipherName}");
                    }

                    if (!ungreasedBrowserResult.Success && !rLegacy.Success)
                        report.Inferences.Add("Endpoint rejected all custom probes (possible network block, unsupported ciphers, or certificate configuration issues)");
                }
            }

            return report;
        }
    }
}
