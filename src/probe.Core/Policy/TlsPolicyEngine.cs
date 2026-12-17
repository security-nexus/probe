using System;
using System.Collections.Generic;

namespace probe.Core.Policy
{
    /// <summary>Result of a TLS policy analysis: the collected facts and the matched inferences.</summary>
    public sealed class TlsPolicyReport
    {
        public string Target { get; init; } = string.Empty;
        public Dictionary<string, object> Facts { get; init; } = new();
        public List<PolicyInference> Inferences { get; init; } = new();
    }

    /// <summary>
    /// Declarative TLS policy inference: runs a fixed set of probes to collect facts, then
    /// evaluates JSON rules against them. The rules (not the inference logic) are configurable,
    /// so new signatures can be added by editing the rule JSON rather than recompiling.
    /// </summary>
    public static class TlsPolicyEngine
    {
        public const string DefaultRulesJson = """
[
  { "name": "plaintext-http", "severity": "Info", "description": "Endpoint is serving plaintext HTTP on this port.", "conditions": [ { "fact": "plaintext", "op": "==", "value": true } ] },
  { "name": "accepts-chrome", "severity": "Info", "description": "Endpoint accepts the Chrome ClientHello fingerprint.", "conditions": [ { "fact": "chrome.success", "op": "==", "value": true } ] },
  { "name": "sni-optional", "severity": "Info", "description": "SNI is optional (server responded without it).", "conditions": [ { "fact": "chrome.success", "op": "==", "value": true }, { "fact": "nosni.success", "op": "==", "value": true } ] },
  { "name": "sni-required", "severity": "Info", "description": "Endpoint requires SNI (failed when probed without it).", "conditions": [ { "fact": "chrome.success", "op": "==", "value": true }, { "fact": "nosni.success", "op": "==", "value": false } ] },
  { "name": "unrecognized-name", "severity": "Info", "description": "Endpoint rejects standard SNI with Alert 112 (unrecognized_name); requires a different domain or no SNI.", "conditions": [ { "fact": "chrome.alert", "op": "==", "value": 112 } ] },
  { "name": "grease-padding-intolerant", "severity": "Medium", "description": "Endpoint rejected the Chrome profile (Alert 40) but accepted the Firefox preset: GREASE/padding intolerance.", "conditions": [ { "fact": "chrome.success", "op": "==", "value": false }, { "fact": "chrome.alert", "op": "==", "value": 40 }, { "fact": "firefox.success", "op": "==", "value": true } ] },
  { "name": "tls12-only", "severity": "Medium", "description": "Endpoint rejected TLS 1.3 with Alert 70 and accepted the TLS 1.2 preset.", "conditions": [ { "fact": "chrome.alert", "op": "==", "value": 70 }, { "fact": "legacy.success", "op": "==", "value": true } ] },
  { "name": "alpn-conflict", "severity": "Medium", "description": "Endpoint sent Alert 120 (no_application_protocol): ALPN mismatch.", "conditions": [ { "fact": "chrome.alert", "op": "==", "value": 120 } ] },
  { "name": "downgrade-protection", "severity": "Info", "description": "Endpoint sent Alert 86 (inappropriate_fallback): downgrade protection active.", "conditions": [ { "fact": "chrome.alert", "op": "==", "value": 86 } ] }
]
""";

        public static TlsPolicyReport Analyze(string host, int port, int timeoutMs = 5000, string? rulesJson = null)
        {
            Dictionary<string, object> facts = CollectFacts(host, port, timeoutMs);
            List<PolicyRule> rules = PolicyRuleEngine.LoadRules(rulesJson ?? DefaultRulesJson);
            List<PolicyInference> inferences = PolicyRuleEngine.Evaluate(facts, rules);
            return new TlsPolicyReport { Target = $"{host}:{port}", Facts = facts, Inferences = inferences };
        }

        private static Dictionary<string, object> CollectFacts(string host, int port, int timeoutMs)
        {
            var facts = new Dictionary<string, object>();

            PlaintextCheckResult plaintext = PlaintextChecker.CheckPlaintext(host, port, timeoutMs);
            facts["plaintext"] = plaintext.IsPlaintext;
            if (plaintext.IsPlaintext)
            {
                return facts;
            }

            TlsProbeResult greasedBrowserResult = TlsEngine.PerformProbe(
                host, port, TlsEngine.BuildClientHello(TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host)), timeoutMs);
            facts["chrome.success"] = greasedBrowserResult.Success;
            facts["chrome.alert"] = greasedBrowserResult.AlertCode;
            facts["chrome.hrr"] = greasedBrowserResult.IsHelloRetryRequest;

            TlsProfile noSni = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
            noSni.Sni = "";
            TlsProbeResult rNoSni = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(noSni), timeoutMs);
            facts["nosni.success"] = rNoSni.Success;

            TlsProbeResult ungreasedBrowserResult = TlsEngine.PerformProbe(
                host, port, TlsEngine.BuildClientHello(TlsProfilePresets.CreateUngreasedX25519FirstBrowserProfile(host)), timeoutMs);
            facts["firefox.success"] = ungreasedBrowserResult.Success;

            TlsProbeResult legacy = TlsEngine.PerformProbe(
                host, port, TlsEngine.BuildClientHello(TlsProfilePresets.GetLegacy(host)), timeoutMs);
            facts["legacy.success"] = legacy.Success;

            return facts;
        }
    }
}
