using System;
using System.Collections.Generic;
using probe.Core.Offensive;

namespace probe.Core.Ech
{
    /// <summary>Result of an ECH probe: whether the server accepted the encrypted ClientHello.</summary>
    public sealed class EchProbeResult
    {
        public string Target { get; set; } = string.Empty;
        public string PublicName { get; set; } = string.Empty;
        public byte ConfigId { get; set; }
        public ushort KdfId { get; set; }
        public ushort AeadId { get; set; }

        /// <summary>True when an "encrypted_client_hello" extension was actually offered.</summary>
        public bool EchOffered { get; set; }

        /// <summary>True when the server accepted ECH, false when rejected, null when it could not be determined.</summary>
        public bool? EchAccepted { get; set; }

        public bool ServerHelloReceived { get; set; }
        public ushort NegotiatedVersion { get; set; }
        public ushort NegotiatedCipher { get; set; }

        /// <summary>The 8-byte accept_confirmation the client computed, for inspection.</summary>
        public string AcceptConfirmationHex { get; set; } = string.Empty;

        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Sends an ECH ClientHelloOuter to a target and determines whether the server accepted ECH by
    /// checking the accept_confirmation in ServerHello.random (RFC 9849 section 6.1.4). This
    /// verifies whether an endpoint supports secure SNI routing or drops the encrypted SNI.
    /// </summary>
    public static class EchProbe
    {
        public static EchProbeResult Probe(string host, int port, EchConfig config, int timeoutMs = 5000)
        {
            var result = new EchProbeResult { Target = $"{host}:{port}", PublicName = config.PublicName, ConfigId = config.ConfigId };
            try
            {
                EchClientResult outer = EchClient.BuildClientHelloOuter(host, config);
                if (!string.IsNullOrEmpty(outer.ErrorMessage) || outer.ClientHelloOuter.Length == 0)
                {
                    result.ErrorMessage = outer.ErrorMessage;
                    return result;
                }

                result.KdfId = outer.CipherSuite!.KdfId;
                result.AeadId = outer.CipherSuite.AeadId;
                result.EchOffered = true;

                TlsProbeResult probe = TlsEngine.PerformProbe(host, port, outer.ClientHelloOuter, timeoutMs);

                // A HelloRetryRequest is reported with Success=false, so it must be handled before the
                // generic failure path (RFC 9849 section 6.1.4): its ECH acceptance signal is an
                // "encrypted_client_hello" extension carrying an 8-byte confirmation, which a single
                // probe does not continue — so the result is indeterminate.
                if (probe.IsHelloRetryRequest)
                {
                    result.EchAccepted = null;
                    result.ErrorMessage = "Server sent a HelloRetryRequest; ECH acceptance requires the HRR continuation.";
                    return result;
                }

                if (!probe.Success)
                {
                    result.EchAccepted = false;
                    result.ErrorMessage = probe.ErrorMessage;
                    return result;
                }

                result.ServerHelloReceived = true;
                result.NegotiatedVersion = probe.NegotiatedVersion;
                result.NegotiatedCipher = probe.NegotiatedCipher;

                if (probe.NegotiatedVersion != 0x0304)
                {
                    // Below TLS 1.3 the server has rejected ECH (RFC 9849 section 6.1.4).
                    result.EchAccepted = false;
                    result.Findings.Add(RejectedFinding("server negotiated below TLS 1.3"));
                    return result;
                }

                byte[] confirmation = EchClient.ComputeAcceptConfirmation(
                    probe.NegotiatedCipher, outer.InnerRandom, outer.ClientHelloInner, probe.RawHandshakeMessage);
                result.AcceptConfirmationHex = Convert.ToHexString(confirmation);

                bool matched = probe.ServerRandom.Length >= 8 &&
                    confirmation.AsSpan().SequenceEqual(probe.ServerRandom.AsSpan(probe.ServerRandom.Length - 8));
                result.EchAccepted = matched;

                result.Findings.Add(matched
                    ? new VulnerabilityFinding
                    {
                        Name = "ECH accepted (secure SNI routing)",
                        Severity = "Info",
                        Description = "The server decrypted the ClientHelloInner and confirmed ECH acceptance, so the plaintext SNI is hidden from on-path observers.",
                        Evidence = $"ServerHello.random carried the accept_confirmation for {host} behind public_name '{config.PublicName}'."
                    }
                    : new VulnerabilityFinding
                    {
                        Name = "ECH rejected (encrypted SNI dropped)",
                        Severity = "Info",
                        Description = "The server did not confirm ECH acceptance; it either does not support ECH or dropped the encrypted_client_hello extension, so the connection used the plaintext ClientHelloOuter.",
                        Evidence = "accept_confirmation did not match the last 8 bytes of ServerHello.random."
                    });
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static VulnerabilityFinding RejectedFinding(string evidence) => new()
        {
            Name = "ECH rejected (encrypted SNI dropped)",
            Severity = "Info",
            Description = "The server did not negotiate TLS 1.3 with the ClientHelloOuter, so ECH was rejected and the connection used the plaintext ClientHelloOuter.",
            Evidence = evidence
        };
    }
}
