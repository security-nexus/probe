using System;
using System.Collections.Generic;

namespace probe.Core.Offensive
{
    /// <summary>Result of the Ticketbleed (CVE-2016-9244) probe.</summary>
    public sealed class SessionTicketBoundaryResult
    {
        public bool ServerHelloReceived { get; set; }
        public int SessionIdLength { get; set; }
        public bool Vulnerable { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Ticketbleed (CVE-2016-9244): sends a ClientHello resuming with a 1-byte session ticket and checks
    /// whether the ServerHello echoes a 32-byte session ID — the F5 BIG-IP session-ticket over-read that
    /// leaks uninitialized memory. A patched server rejects the 1-byte ticket and returns an empty session ID.
    /// </summary>
    public static class SessionTicketBoundaryChecker
    {
        public static SessionTicketBoundaryResult Check(string host, int port, int timeoutMs = 5000)
        {
            var result = new SessionTicketBoundaryResult();
            try
            {
                TlsProfile profile = TlsProfilePresets.GetLegacy(host);
                profile.SessionId = Array.Empty<byte>(); // an empty client session id, so the server's is the signal
                profile.CustomExtensionEntries = new[]
                {
                    new TlsProfileCustomExtension
                    {
                        Type = 0x0023, // session_ticket
                        Data = new byte[] { 0x00, 0x01, 0x00 }, // a 1-byte ticket (value 0x00)
                        Mode = TlsProfileExtensionMode.ReplaceExisting
                    }
                };

                TlsProbeResult probe = TlsEngine.PerformProbe(host, port, TlsEngine.BuildClientHello(profile), timeoutMs);
                result.ServerHelloReceived = probe.Success;
                result.SessionIdLength = probe.SessionId.Length;

                // A 1-byte ticket should not yield a 32-byte session id; a 32-byte one means the server
                // over-read the ticket buffer into adjacent memory (the Ticketbleed leak).
                result.Vulnerable = probe.Success && probe.SessionId.Length == 32;

                if (result.Vulnerable)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Cve = "CVE-2016-9244",
                        Name = "Ticketbleed (session-ticket over-read)",
                        Severity = "Medium",
                        Description = "The server returned a 32-byte session ID in response to a 1-byte session ticket, indicating it over-read the ticket buffer into uninitialized memory (F5 BIG-IP Ticketbleed).",
                        Evidence = $"Client sent a 1-byte session ticket; the ServerHello session ID was {probe.SessionId.Length} bytes."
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
