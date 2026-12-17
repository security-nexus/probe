using System;
using System.Collections.Generic;

namespace probe.Core.Offensive
{
    /// <summary>Result of a 0-RTT replay check: whether early data, and its replay, were accepted.</summary>
    public sealed class ZeroRttReplayResult
    {
        /// <summary>True when the server issued a NewSessionTicket to resume from.</summary>
        public bool TicketObtained { get; set; }
        /// <summary>True when the server accepted 0-RTT early data on the first connection.</summary>
        public bool FirstEarlyDataAccepted { get; set; }
        /// <summary>True when the server accepted the same ticket's early data on a second (replay) connection.</summary>
        public bool ReplayEarlyDataAccepted { get; set; }
        /// <summary>True when the server accepted the replayed early data, indicating missing/weak anti-replay protection.</summary>
        public bool ReplayVulnerable => FirstEarlyDataAccepted && ReplayEarlyDataAccepted;
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Tests TLS 1.3 0-RTT early-data acceptance and anti-replay protection. A full handshake
    /// obtains a session ticket; a resumption ClientHello then offers it with early data. The
    /// same ticket is offered again on a second connection to observe whether the server rejects
    /// the replayed early data (RFC 8446 section 8).
    /// </summary>
    public static class ZeroRttReplayChecker
    {
        public static ZeroRttReplayResult Run(string host, int port, int timeoutMs = 15000)
        {
            var result = new ZeroRttReplayResult();
            try
            {
                TlsProfile profile = TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host);
                TlsHandshakeResult full = TlsEngine.PerformHandshake(host, port, profile, timeoutMs);
                if (full.ParsedNewSessionTickets.Count == 0)
                {
                    result.ErrorMessage = "Server did not issue a NewSessionTicket; 0-RTT cannot be tested.";
                    return result;
                }

                Tls13NewSessionTicket ticket = full.ParsedNewSessionTickets[0];
                ushort cipher = full.ServerHello?.NegotiatedCipher ?? 0x1301;
                result.TicketObtained = true;

                // Build the 0-RTT flight once so the replay sends byte-identical bytes.
                Tls13ZeroRttFlight flight = TlsEngine.BuildZeroRttFlight(host, cipher, ticket);

                Tls13ResumptionProbeResult first = TlsEngine.SendZeroRttFlight(host, port, cipher, ticket, flight, timeoutMs);
                result.FirstEarlyDataAccepted = first.EarlyDataAccepted;

                // Replay: a second connection sending the exact same ClientHello + early data.
                Tls13ResumptionProbeResult replay = TlsEngine.SendZeroRttFlight(host, port, cipher, ticket, flight, timeoutMs);
                result.ReplayEarlyDataAccepted = replay.EarlyDataAccepted;

                if (result.FirstEarlyDataAccepted)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Name = "TLS 1.3 0-RTT early data accepted",
                        Severity = "Info",
                        Description = "Server accepts TLS 1.3 0-RTT early data, trading replay risk for lower latency.",
                        Evidence = "EncryptedExtensions carried the early_data extension."
                    });
                }

                if (result.ReplayVulnerable)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Name = "0-RTT replay not detected",
                        Severity = "Medium",
                        Description = "Server accepted the same session ticket's early data on a second connection, indicating missing or weak anti-replay protection.",
                        Evidence = "Replayed early data was accepted (early_data in EncryptedExtensions on both connections)."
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
