using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using probe.Core.Reconnaissance;

namespace probe.Core.Offensive
{
    /// <summary>Result of the CBC padding-oracle (Lucky 13 / POODLE family) probe.</summary>
    public sealed class CbcPaddingOracleResult
    {
        public bool HandshakeCompleted { get; set; }
        public ushort NegotiatedCipher { get; set; }
        public List<byte> ValidPaddingAlerts { get; set; } = new();
        public List<byte> InvalidPaddingAlerts { get; set; } = new();
        /// <summary>True when the alert response to invalid padding differs from the response to valid padding.</summary>
        public bool OracleDetected { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// CBC padding-oracle probe (Lucky 13 / POODLE family): completes a TLS 1.2 ECDHE handshake over
    /// TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (0xc013) and sends two application-data records — one with valid
    /// padding and a deliberately wrong MAC, one with malformed padding. A server that returns a different
    /// alert for the malformed-padding record (e.g. <c>decrypt_error</c> 51 vs <c>bad_record_mac</c> 20) leaks
    /// a padding oracle. Patched stacks respond identically to both. The SSLv3 downgrade half of POODLE is
    /// already covered by <see cref="DowngradeChecker"/>.
    /// </summary>
    public static class CbcPaddingOracleChecker
    {
        private const ushort CbcCipherSuite = 0xc013; // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA

        public static CbcPaddingOracleResult Check(string host, int port, int samples = 3, int timeoutMs = 5000)
        {
            var result = new CbcPaddingOracleResult();
            try
            {
                TlsProfile profile = TlsProfilePresets.GetLegacy(host);
                profile.CipherSuites = new ushort[] { CbcCipherSuite };

                // Warm-up handshake: confirms the target offers the CBC cipher and surfaces handshake errors early.
                using (Tls12Session warmup = Tls12Engine.EstablishSession(host, port, profile, timeoutMs))
                {
                    result.HandshakeCompleted = warmup.Result.Success;
                    result.NegotiatedCipher = warmup.Result.NegotiatedCipher;
                    if (!warmup.Result.Success)
                    {
                        result.ErrorMessage = warmup.Result.ErrorMessage;
                        return result;
                    }

                    if (warmup.Result.NegotiatedCipher != CbcCipherSuite)
                    {
                        result.ErrorMessage = $"Server negotiated 0x{warmup.Result.NegotiatedCipher:X4}, not the CBC cipher 0x{CbcCipherSuite:X4}.";
                        return result;
                    }
                }

                for (int i = 0; i < samples; i++)
                {
                    result.ValidPaddingAlerts.Add(ProbeOnce(host, port, profile, invalidPadding: false, timeoutMs));
                }

                for (int i = 0; i < samples; i++)
                {
                    result.InvalidPaddingAlerts.Add(ProbeOnce(host, port, profile, invalidPadding: true, timeoutMs));
                }

                List<byte> validAlerts = result.ValidPaddingAlerts.Distinct().OrderBy(a => a).ToList();
                List<byte> invalidAlerts = result.InvalidPaddingAlerts.Distinct().OrderBy(a => a).ToList();
                result.OracleDetected = !validAlerts.SequenceEqual(invalidAlerts);

                if (result.OracleDetected)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Cve = "CVE-2013-0169 (Lucky 13) / CVE-2014-3566 (POODLE)",
                        Name = "CBC padding oracle",
                        Severity = "High",
                        Description = "The server's response to a malformed-padding CBC record differs from its response to a well-padded record, leaking a padding oracle that enables plaintext recovery (Lucky 13 / POODLE family).",
                        Evidence = $"Valid-padding alerts [{string.Join(",", validAlerts)}] differ from invalid-padding alerts [{string.Join(",", invalidAlerts)}]."
                    });
                }
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static byte ProbeOnce(string host, int port, TlsProfile profile, bool invalidPadding, int timeoutMs)
        {
            using Tls12Session session = Tls12Engine.EstablishSession(host, port, profile, timeoutMs);
            if (!session.Result.Success || session.Result.NegotiatedCipher != CbcCipherSuite)
            {
                return 0;
            }

            session.SendRaw(BuildAppDataRecord(session, invalidPadding));
            session.SetReadTimeout(timeoutMs);
            try
            {
                TlsRawRecord? response = session.ReadRawRecord();
                if (response is not null && response.Type == 21 && response.Payload.Length >= 2)
                {
                    return response.Payload[1];
                }
            }
            catch (System.IO.IOException)
            {
                // No alert within the timeout.
            }

            return 0;
        }

        private static byte[] BuildAppDataRecord(Tls12Session session, bool invalidPadding)
        {
            byte[] plaintext = { 0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54, 0x54, 0x50 }; // "GET / HTTP"
            // For the valid-padding probe the MAC is deliberately wrong (all-zero key), so the server reaches the
            // MAC check and returns bad_record_mac. For the invalid-padding probe the real MAC key is irrelevant.
            byte[] macKey = invalidPadding ? session.ClientMacKey : new byte[session.ClientMacKey.Length];

            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);
            return Tls12Cbc.EncryptRecord(session.ClientKey, macKey, HashAlgorithmName.SHA1, iv, 1, 0x17, plaintext, validPadding: !invalidPadding);
        }
    }
}
