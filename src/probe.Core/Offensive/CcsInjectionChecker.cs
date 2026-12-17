using System;
using System.Collections.Generic;
using probe.Core.Workflow;

namespace probe.Core.Offensive
{
    /// <summary>Result of the CCS Injection (CVE-2014-0224) probe.</summary>
    public sealed class CcsInjectionResult
    {
        public bool ReachedServerHelloDone { get; set; }
        public bool EarlyCcsSent { get; set; }
        public bool ServerAborted { get; set; }
        public byte AlertCode { get; set; }
        public string AlertDescription { get; set; } = string.Empty;
        /// <summary>True when the handshake reached ServerHelloDone and the server did NOT abort after the early CCS.</summary>
        public bool Vulnerable { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// CCS Injection (CVE-2014-0224): during a TLS 1.2 handshake, injects a ChangeCipherSpec record
    /// before the ClientKeyExchange and observes whether the server aborts (patched) or continues
    /// (possibly vulnerable). Scripted with the <c>Workflow.TlsWorkflowEngine</c>.
    /// </summary>
    public static class CcsInjectionChecker
    {
        public static CcsInjectionResult Check(string host, int port, int timeoutMs = 5000)
        {
            var result = new CcsInjectionResult();
            try
            {
                byte[] clientHello = TlsEngine.BuildClientHello(TlsProfilePresets.GetLegacy(host));

                var actions = new List<TlsAction>
                {
                    TlsAction.SendBytes(clientHello, "send ClientHello"),
                    TlsAction.ReceiveRecord("receive ServerHello"),
                    TlsAction.ReceiveRecord("receive Certificate"),
                    TlsAction.ReceiveRecord("receive ServerKeyExchange"),
                    TlsAction.ReceiveRecord("receive ServerHelloDone"),
                    TlsAction.SendBytes(TlsRecord.ChangeCipherSpec, "inject early ChangeCipherSpec"),
                    TlsAction.ReceiveRecordOrTimeout("observe server response")
                };

                TlsWorkflowResult workflow = TlsWorkflowEngine.Run(host, port, actions, timeoutMs);
                result.ReachedServerHelloDone = workflow.CompletedActions >= 5;
                result.EarlyCcsSent = workflow.CompletedActions >= 6;

                TlsRawRecord? last = workflow.State.ReceivedRecords.Count > 0 ? workflow.State.ReceivedRecords[^1] : null;
                if (last is not null && last.Type == 21 && last.Payload.Length >= 2)
                {
                    result.ServerAborted = true;
                    result.AlertCode = last.Payload[1];
                    result.AlertDescription = TlsEngine.GetAlertDescriptionName(result.AlertCode);
                }

                result.Vulnerable = result.ReachedServerHelloDone && result.EarlyCcsSent && !result.ServerAborted;

                if (result.Vulnerable)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Cve = "CVE-2014-0224",
                        Name = "CCS Injection (early ChangeCipherSpec accepted)",
                        Severity = "High",
                        Description = "The server did not abort when a ChangeCipherSpec was injected before the ClientKeyExchange, so it may accept an early CCS and desynchronize the key exchange (CVE-2014-0224).",
                        Evidence = "Early ChangeCipherSpec was sent after ServerHelloDone; no alert was received in response."
                    });
                }
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }
    }
}
