using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace probe.Core.Offensive
{
    /// <summary>Result of the ALPACA cross-protocol TLS confusion probe.</summary>
    public sealed class CrossProtocolConfusionResult
    {
        public bool SpeaksTls { get; set; }
        /// <summary>Identified non-TLS protocol banner (e.g. "smtp/ftp", "imap", "pop3", "ssh", "http"), or empty.</summary>
        public string DetectedProtocol { get; set; } = string.Empty;
        /// <summary>True when the response echoes back bytes from the ClientHello (the active ALPACA reflection signal).</summary>
        public bool ReflectsClientHello { get; set; }
        public string BannerPreview { get; set; } = string.Empty;
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// ALPACA (CVE-2021-3618) cross-protocol probe: sends a real TLS ClientHello (SNI + ALPN) and inspects
    /// the server's reply. A server that answers with a non-TLS application-protocol banner (FTP/SMTP/IMAP/POP3/
    /// SSH/HTTP) — or one that reflects the ClientHello back — satisfies the precondition for ALPACA
    /// cross-protocol certificate confusion, where a client's TLS handshake is redirected onto a different
    /// application protocol whose certificate is nonetheless valid for the target name.
    /// </summary>
    public static class CrossProtocolConfusionChecker
    {
        private const int MaxResponseBytes = 512;

        public static CrossProtocolConfusionResult Check(string host, int port, int timeoutMs = 5000)
        {
            var result = new CrossProtocolConfusionResult();
            try
            {
                byte[] clientHello = TlsEngine.BuildClientHello(TlsProfilePresets.CreateGreasedPaddedBrowserProfile(host));

                using var tcp = new TcpClient();
                if (!tcp.ConnectAsync(host, port).Wait(timeoutMs))
                {
                    result.ErrorMessage = "TCP connection timeout.";
                    return result;
                }

                tcp.NoDelay = true;
                using NetworkStream stream = tcp.GetStream();
                stream.ReadTimeout = timeoutMs;
                stream.WriteTimeout = timeoutMs;

                stream.Write(clientHello, 0, clientHello.Length);
                byte[] response = ReadInitialResponse(stream, timeoutMs);
                Classify(response, clientHello, result);

                if (!result.SpeaksTls && (result.DetectedProtocol.Length > 0 || result.ReflectsClientHello))
                {
                    string evidence = result.ReflectsClientHello
                        ? "The server reflected the TLS ClientHello bytes in its response."
                        : $"The server answered the TLS ClientHello with a '{result.DetectedProtocol}' banner: \"{result.BannerPreview}\".";
                    result.Findings.Add(new VulnerabilityFinding
                    {
                        Cve = "CVE-2021-3618",
                        Name = "ALPACA (cross-protocol TLS confusion)",
                        Severity = "Medium",
                        Description = "A TLS ClientHello was answered by a non-TLS application protocol rather than a TLS ServerHello — the precondition for ALPACA cross-protocol certificate confusion, in which an HTTPS client's handshake is redirected onto a different protocol whose certificate is still valid for the target name.",
                        Evidence = evidence
                    });
                }
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static void Classify(byte[] response, byte[] clientHello, CrossProtocolConfusionResult result)
        {
            // A record header is 5 bytes; byte 5 is the handshake type. A real ServerHello is 0x02, whereas a
            // reflected ClientHello is 0x01 — the exact ALPACA confusion, where the server echoes the ClientHello
            // back and a client mistakes it for the ServerHello.
            if (response.Length >= 6 && response[0] == 0x16 && response[1] == 0x03)
            {
                if (response[5] == 0x01)
                {
                    result.SpeaksTls = false;
                    result.ReflectsClientHello = true;
                    result.DetectedProtocol = "clienthello-reflection";
                    result.BannerPreview = HexPreview(response, 32);
                    return;
                }

                result.SpeaksTls = true;
                return;
            }

            result.SpeaksTls = false;
            string banner = Encoding.ASCII.GetString(response).TrimEnd('\r', '\n', '\0');
            result.BannerPreview = banner.Length > 64 ? banner.Substring(0, 64) : banner;

            if (banner.StartsWith("220", StringComparison.Ordinal))
            {
                result.DetectedProtocol = "smtp/ftp";
            }
            else if (banner.StartsWith("* OK", StringComparison.OrdinalIgnoreCase))
            {
                result.DetectedProtocol = "imap";
            }
            else if (banner.StartsWith("+OK", StringComparison.Ordinal))
            {
                result.DetectedProtocol = "pop3";
            }
            else if (banner.StartsWith("SSH-", StringComparison.Ordinal))
            {
                result.DetectedProtocol = "ssh";
            }
            else if (banner.StartsWith("HTTP/", StringComparison.Ordinal))
            {
                result.DetectedProtocol = "http";
            }
            else if (banner.Length > 0)
            {
                result.DetectedProtocol = "non-tls";
            }

            result.ReflectsClientHello = Reflects(response, clientHello);
        }

        private static string HexPreview(byte[] bytes, int maxBytes)
        {
            int length = Math.Min(bytes.Length, maxBytes);
            var sb = new StringBuilder();
            for (int i = 0; i < length; i++)
            {
                sb.Append(bytes[i].ToString("X2"));
                if (i + 1 < length)
                {
                    sb.Append(' ');
                }
            }

            return sb.ToString();
        }

        private static bool Reflects(byte[] response, byte[] clientHello)
        {
            int prefixLength = Math.Min(8, clientHello.Length);
            if (prefixLength < 4 || response.Length < prefixLength)
            {
                return false;
            }

            ReadOnlySpan<byte> prefix = clientHello.AsSpan(0, prefixLength);
            for (int i = 0; i + prefixLength <= response.Length; i++)
            {
                if (response.AsSpan(i, prefixLength).SequenceEqual(prefix))
                {
                    return true;
                }
            }

            return false;
        }

        private static byte[] ReadInitialResponse(NetworkStream stream, int timeoutMs)
        {
            stream.ReadTimeout = timeoutMs;
            byte[] buffer = new byte[MaxResponseBytes];
            int n;
            try
            {
                n = stream.Read(buffer, 0, buffer.Length);
            }
            catch (System.IO.IOException)
            {
                n = 0;
            }

            if (n <= 0)
            {
                return Array.Empty<byte>();
            }

            byte[] result = buffer.AsSpan(0, n).ToArray();

            // A TLS record carries its total length in the header; read the remainder so classification sees the
            // full ServerHello rather than just the first TCP segment.
            if (n >= 5 && result[0] == 0x16)
            {
                int total = 5 + ((result[3] << 8) | result[4]);
                if (total > result.Length && total <= MaxResponseBytes)
                {
                    var full = new byte[total];
                    result.CopyTo(full, 0);
                    int read = n;
                    try
                    {
                        while (read < total)
                        {
                            int r = stream.Read(full, read, total - read);
                            if (r <= 0)
                            {
                                break;
                            }

                            read += r;
                        }
                    }
                    catch (System.IO.IOException)
                    {
                    }

                    result = full.AsSpan(0, read).ToArray();
                }
            }

            return result;
        }
    }
}
