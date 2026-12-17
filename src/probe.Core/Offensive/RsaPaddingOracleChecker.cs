using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using probe.Core.Reconnaissance;
using probe.Core.Workflow;

namespace probe.Core.Offensive
{
    /// <summary>Result of the ROBOT / Marvin (RSA PKCS#1 v1.5 Bleichenbacher oracle) probe.</summary>
    public sealed class RsaPaddingOracleResult
    {
        public bool RsaStaticKeyHandshakeReached { get; set; }
        public int ValidPaddingSamples { get; set; }
        public int InvalidPaddingSamples { get; set; }
        public List<byte> ValidPaddingAlerts { get; set; } = new();
        public List<byte> InvalidPaddingAlerts { get; set; } = new();
        public List<double> ValidPaddingTimings { get; set; } = new();
        public List<double> InvalidPaddingTimings { get; set; } = new();
        /// <summary>True when the alert responses to valid vs invalid padding differ (the classic Bleichenbacher oracle).</summary>
        public bool OracleDetected { get; set; }
        /// <summary>True when the timing distributions differ significantly (the Marvin timing oracle).</summary>
        public bool TimingOracleDetected { get; set; }
        public double TimingPValue { get; set; }
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// ROBOT / Marvin (Bleichenbacher) oracle probe: performs an RSA static-key TLS 1.2 handshake and sends
    /// ClientKeyExchange messages carrying a valid-padding and an invalid-padding PKCS#1 v1.5 premaster
    /// secret. A server whose response distinguishes the two (e.g. bad_record_mac vs decrypt_error, or a
    /// timing difference) leaks the Bleichenbacher oracle. Alert responses are compared directly; timing
    /// is compared with the Mann-Whitney U test.
    /// </summary>
    public static class RsaPaddingOracleChecker
    {
        private const ushort RsaCipherSuite = 0x002f; // TLS_RSA_WITH_AES_128_CBC_SHA

        public static RsaPaddingOracleResult Check(string host, int port, int samples = 6, int timeoutMs = 5000)
        {
            var result = new RsaPaddingOracleResult();
            try
            {
                byte[] clientHello = BuildRsaClientHello(host);
                using RSA? rsa = ExtractRsaPublicKey(host, port, clientHello, timeoutMs);
                if (rsa is null)
                {
                    result.ErrorMessage = "Could not extract the server's RSA public key (the target may not offer TLS_RSA_WITH_AES_128_CBC_SHA).";
                    return result;
                }

                result.RsaStaticKeyHandshakeReached = true;

                var parameters = rsa.ExportParameters(false);
                int modulusLength = parameters.Modulus!.Length;

                byte[] premaster = new byte[48];
                RandomNumberGenerator.Fill(premaster);
                premaster[0] = 0x03;
                premaster[1] = 0x03; // ClientHello.client_version

                byte[] validCiphertext = rsa.Encrypt(premaster, RSAEncryptionPadding.Pkcs1);

                byte[] invalidPlaintext = new byte[modulusLength];
                RandomNumberGenerator.Fill(invalidPlaintext);
                invalidPlaintext[0] = 0x01; // not 0x00 0x02 -> invalid PKCS#1 v1.5 padding
                invalidPlaintext[1] = 0x00;
                byte[] invalidCiphertext = RawRsaEncrypt(invalidPlaintext, parameters);

                for (int i = 0; i < samples; i++)
                {
                    (byte alert, double timing) = ProbeOnce(host, port, clientHello, validCiphertext, timeoutMs);
                    result.ValidPaddingAlerts.Add(alert);
                    result.ValidPaddingTimings.Add(timing);
                }

                for (int i = 0; i < samples; i++)
                {
                    (byte alert, double timing) = ProbeOnce(host, port, clientHello, invalidCiphertext, timeoutMs);
                    result.InvalidPaddingAlerts.Add(alert);
                    result.InvalidPaddingTimings.Add(timing);
                }

                result.ValidPaddingSamples = result.ValidPaddingAlerts.Count;
                result.InvalidPaddingSamples = result.InvalidPaddingAlerts.Count;

                List<byte> validAlerts = result.ValidPaddingAlerts.Distinct().OrderBy(a => a).ToList();
                List<byte> invalidAlerts = result.InvalidPaddingAlerts.Distinct().OrderBy(a => a).ToList();
                result.OracleDetected = !validAlerts.SequenceEqual(invalidAlerts);

                if (result.ValidPaddingTimings.Count >= 3 && result.InvalidPaddingTimings.Count >= 3)
                {
                    MannWhitneyResult mw = TimingAnalyzer.MannWhitneyU(result.ValidPaddingTimings, result.InvalidPaddingTimings);
                    result.TimingPValue = mw.PValue;
                    result.TimingOracleDetected = mw.Significant;
                }

                if (result.OracleDetected || result.TimingOracleDetected)
                {
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Cve = "CVE-2017-6168 / CVE-2017-17382 (ROBOT); CVE-2023-xx (Marvin)",
                        Name = "Bleichenbacher RSA PKCS#1 v1.5 oracle",
                        Severity = "High",
                        Description = "The server's response to a malformed RSA-encrypted premaster secret differs from its response to a well-formed one (via alert or timing), leaking a Bleichenbacher oracle that enables session-key recovery (ROBOT / Marvin).",
                        Evidence = result.OracleDetected
                            ? $"Valid-padding alerts [{string.Join(",", validAlerts)}] differ from invalid-padding alerts [{string.Join(",", invalidAlerts)}]."
                            : $"Timing distributions differ (Mann-Whitney U p = {result.TimingPValue:E2})."
                    });
                }
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static byte[] BuildRsaClientHello(string host)
        {
            TlsProfile profile = TlsProfilePresets.GetLegacy(host);
            profile.CipherSuites = new ushort[] { RsaCipherSuite };
            profile.SupportedVersions = Array.Empty<ushort>();
            profile.LegacyVersion = 0x0303;
            return TlsEngine.BuildClientHello(profile);
        }

        private static RSA? ExtractRsaPublicKey(string host, int port, byte[] clientHello, int timeoutMs)
        {
            using TlsEngine.TlsConnection connection = TlsEngine.TlsConnection.Connect(host, port, timeoutMs);
            connection.SendRaw(clientHello);
            connection.ReadRawRecord(); // ServerHello
            TlsRawRecord? certificate = connection.ReadRawRecord(); // Certificate
            connection.ReadRawRecord(); // ServerHelloDone (drain so the close is a clean FIN)
            if (certificate is null || certificate.Type != 0x16)
            {
                return null;
            }

            byte[] certDer = ExtractFirstCertificate(certificate.Payload);
            if (certDer.Length == 0)
            {
                return null;
            }

            try
            {
                using var x509 = new X509Certificate2(certDer);
                return x509.GetRSAPublicKey();
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        private static byte[] ExtractFirstCertificate(byte[] certificateMessage)
        {
            // certificateMessage = handshake type(1) || length(3) || certificate_list_length(3) || cert(3 + DER).
            if (certificateMessage.Length < 4 + 3 + 3)
            {
                return Array.Empty<byte>();
            }

            int offset = 4 + 3; // skip the handshake header and the certificate_list length
            int certLength = (certificateMessage[offset] << 16) | (certificateMessage[offset + 1] << 8) | certificateMessage[offset + 2];
            offset += 3;
            return offset + certLength <= certificateMessage.Length
                ? certificateMessage.AsSpan(offset, certLength).ToArray()
                : Array.Empty<byte>();
        }

        private static byte[] RawRsaEncrypt(byte[] plaintext, RSAParameters parameters)
        {
            var modulus = new BigInteger(parameters.Modulus!, isUnsigned: true, isBigEndian: true);
            var exponent = new BigInteger(parameters.Exponent!, isUnsigned: true, isBigEndian: true);
            var message = new BigInteger(plaintext, isUnsigned: true, isBigEndian: true);

            byte[] ciphertext = BigInteger.ModPow(message, exponent, modulus).ToByteArray(isUnsigned: true, isBigEndian: true);
            if (ciphertext.Length < parameters.Modulus!.Length)
            {
                var padded = new byte[parameters.Modulus.Length];
                ciphertext.CopyTo(padded, parameters.Modulus.Length - ciphertext.Length);
                ciphertext = padded;
            }

            return ciphertext;
        }

        private static (byte AlertCode, double TimingMs) ProbeOnce(string host, int port, byte[] clientHello, byte[] ciphertext, int timeoutMs)
        {
            using TlsEngine.TlsConnection connection = TlsEngine.TlsConnection.Connect(host, port, timeoutMs);
            connection.SendRaw(clientHello);
            connection.ReadRawRecord(); // ServerHello
            connection.ReadRawRecord(); // Certificate
            connection.ReadRawRecord(); // ServerHelloDone

            byte[] clientKeyExchange = BuildClientKeyExchange(ciphertext);
            Stopwatch stopwatch = Stopwatch.StartNew();
            connection.SendRaw(TlsRecord.Wrap(0x16, clientKeyExchange));
            connection.SetReadTimeout(timeoutMs);

            byte alertCode = 0;
            try
            {
                TlsRawRecord? response = connection.ReadRawRecord();
                if (response is not null && response.Type == 21 && response.Payload.Length >= 2)
                {
                    alertCode = response.Payload[1];
                }
            }
            catch (System.IO.IOException)
            {
                // No alert within the timeout.
            }

            stopwatch.Stop();
            return (alertCode, stopwatch.Elapsed.TotalMilliseconds);
        }

        private static byte[] BuildClientKeyExchange(byte[] ciphertext)
        {
            byte[] message = new byte[4 + 2 + ciphertext.Length];
            message[0] = 0x10; // ClientKeyExchange
            int bodyLength = 2 + ciphertext.Length;
            message[1] = (byte)(bodyLength >> 16);
            message[2] = (byte)(bodyLength >> 8);
            message[3] = (byte)bodyLength;
            message[4] = (byte)(ciphertext.Length >> 8);
            message[5] = (byte)ciphertext.Length;
            ciphertext.CopyTo(message, 6);
            return message;
        }
    }
}
