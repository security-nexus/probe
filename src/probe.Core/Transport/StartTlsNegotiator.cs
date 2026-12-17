using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace probe.Core.Transport
{
    /// <summary>The plaintext protocols that support a STARTTLS-style upgrade to TLS.</summary>
    public enum StartTlsProtocol
    {
        Smtp,
        Imap,
        Pop3,
        Ftp,
        Ldap,
        Xmpp,
        PostgreSql
    }

    /// <summary>The outcome of a STARTTLS negotiation (before any TLS bytes are exchanged).</summary>
    public sealed class StartTlsResult
    {
        public bool Success { get; set; }
        public string Protocol { get; set; } = string.Empty;
        /// <summary>The server's initial greeting/banner line.</summary>
        public string Banner { get; set; } = string.Empty;
        /// <summary>The client/server transcript of the upgrade exchange.</summary>
        public List<string> Conversation { get; set; } = new();
        public long ConnectMilliseconds { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;

        /// <summary>The still-plaintext connection, consumed by the TLS layer after a successful upgrade.</summary>
        internal TcpClient? Client { get; set; }
        internal NetworkStream? Stream { get; set; }
    }

    /// <summary>A STARTTLS upgrade followed by a raw ClientHello probe over the upgraded stream.</summary>
    public sealed class StartTlsProbeResult
    {
        public string Target { get; set; } = string.Empty;
        public string Protocol { get; set; } = string.Empty;
        public bool StartTlsSucceeded { get; set; }
        public string Banner { get; set; } = string.Empty;
        public List<string> Conversation { get; set; } = new();
        public probe.Core.TlsProbeResult? TlsResult { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Performs plaintext protocol upgrades (STARTTLS) for SMTP, IMAP, POP3, FTP, LDAP, XMPP, and
    /// PostgreSQL, handing the upgraded (still-unencrypted) stream to the TLS layer. Reads are done
    /// byte-by-byte on the raw NetworkStream so no bytes are buffered past the upgrade boundary.
    /// </summary>
    public static class StartTlsNegotiator
    {
        // LDAP StartTLS extended request (RFC 4511): messageID=1, requestName OID 1.3.6.1.4.1.1466.20037.
        private static readonly byte[] LdapStartTlsRequest =
            Convert.FromHexString("301d02010177188016312e332e362e312e342e312e313436362e3230303337");

        public static string GetProtocolName(StartTlsProtocol protocol) => protocol switch
        {
            StartTlsProtocol.Smtp => "smtp",
            StartTlsProtocol.Imap => "imap",
            StartTlsProtocol.Pop3 => "pop3",
            StartTlsProtocol.Ftp => "ftp",
            StartTlsProtocol.Ldap => "ldap",
            StartTlsProtocol.Xmpp => "xmpp",
            StartTlsProtocol.PostgreSql => "postgresql",
            _ => protocol.ToString()
        };

        public static StartTlsProtocol? ParseProtocol(string name) => name?.Trim().ToLowerInvariant() switch
        {
            "smtp" => StartTlsProtocol.Smtp,
            "imap" => StartTlsProtocol.Imap,
            "pop3" => StartTlsProtocol.Pop3,
            "ftp" => StartTlsProtocol.Ftp,
            "ldap" => StartTlsProtocol.Ldap,
            "xmpp" => StartTlsProtocol.Xmpp,
            "postgresql" or "postgres" => StartTlsProtocol.PostgreSql,
            _ => null
        };

        /// <summary>Opens a TCP connection, runs the STARTTLS upgrade, and returns the still-plaintext stream.</summary>
        public static StartTlsResult Negotiate(string host, int port, StartTlsProtocol protocol, int timeoutMs = 5000)
        {
            var result = new StartTlsResult { Protocol = GetProtocolName(protocol) };
            var tcp = new TcpClient();
            try
            {
                var stopwatch = Stopwatch.StartNew();
                if (!tcp.ConnectAsync(host, port).Wait(timeoutMs))
                {
                    throw new TimeoutException("TCP connection timeout.");
                }

                stopwatch.Stop();
                result.ConnectMilliseconds = stopwatch.ElapsedMilliseconds;

                tcp.NoDelay = true;
                NetworkStream stream = tcp.GetStream();
                stream.ReadTimeout = timeoutMs;
                stream.WriteTimeout = timeoutMs;

                Negotiate(stream, protocol, result, host);

                result.Success = true;
                result.Client = tcp;
                result.Stream = stream;
                return result;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
                tcp.Dispose();
                return result;
            }
        }

        private static void Negotiate(NetworkStream stream, StartTlsProtocol protocol, StartTlsResult result, string host)
        {
            switch (protocol)
            {
                case StartTlsProtocol.Smtp:
                    NegotiateSmtp(stream, result, host);
                    break;
                case StartTlsProtocol.Imap:
                    NegotiateImap(stream, result);
                    break;
                case StartTlsProtocol.Pop3:
                    NegotiatePop3(stream, result);
                    break;
                case StartTlsProtocol.Ftp:
                    NegotiateFtp(stream, result);
                    break;
                case StartTlsProtocol.Ldap:
                    NegotiateLdap(stream, result);
                    break;
                case StartTlsProtocol.Xmpp:
                    NegotiateXmpp(stream, result, host);
                    break;
                case StartTlsProtocol.PostgreSql:
                    NegotiatePostgreSql(stream, result);
                    break;
            }
        }

        // SMTP (RFC 3207): 220 banner -> EHLO -> 250-.../250 -> STARTTLS -> 220.
        private static void NegotiateSmtp(NetworkStream stream, StartTlsResult result, string host)
        {
            string banner = ReadLine(stream, result);
            Require(banner, "220", "SMTP banner");

            WriteLine(stream, $"EHLO {host}", result);
            string ehlo;
            do
            {
                ehlo = ReadLine(stream, result);
            }
            while (ehlo.StartsWith("250-", StringComparison.Ordinal));

            WriteLine(stream, "STARTTLS", result);
            string startTls = ReadLine(stream, result);
            Require(startTls, "220", "SMTP STARTTLS response");
        }

        // IMAP (RFC 2595): * OK banner -> a001 STARTTLS -> a001 OK.
        private static void NegotiateImap(NetworkStream stream, StartTlsResult result)
        {
            string banner = ReadLine(stream, result);
            Require(banner, "* OK", "IMAP banner");

            WriteLine(stream, "a001 STARTTLS", result);
            Require(ReadLine(stream, result), "a001 OK", "IMAP STARTTLS response");
        }

        // POP3 (RFC 2595): +OK banner -> STLS -> +OK.
        private static void NegotiatePop3(NetworkStream stream, StartTlsResult result)
        {
            string banner = ReadLine(stream, result);
            Require(banner, "+OK", "POP3 banner");

            WriteLine(stream, "STLS", result);
            Require(ReadLine(stream, result), "+OK", "POP3 STLS response");
        }

        // FTP (RFC 4217): 220 banner -> AUTH TLS -> 234.
        private static void NegotiateFtp(NetworkStream stream, StartTlsResult result)
        {
            string banner = ReadLine(stream, result);
            Require(banner, "220", "FTP banner");

            WriteLine(stream, "AUTH TLS", result);
            Require(ReadLine(stream, result), "234", "FTP AUTH TLS response");
        }

        // LDAP (RFC 4511): BER StartTLS extended request -> extended response with resultCode 0.
        private static void NegotiateLdap(NetworkStream stream, StartTlsResult result)
        {
            stream.Write(LdapStartTlsRequest, 0, LdapStartTlsRequest.Length);
            result.Conversation.Add($"C: StartTLS extended request ({LdapStartTlsRequest.Length} bytes)");

            byte[] body = ReadLdapResponse(stream);
            result.Conversation.Add($"S: LDAPMessage ({body.Length} bytes)");
            if (!LdapResponseIsSuccess(body))
            {
                throw new InvalidOperationException("LDAP StartTLS was not accepted (resultCode != 0).");
            }
        }

        // XMPP (RFC 6120): stream header -> features -> starttls -> proceed.
        private static void NegotiateXmpp(NetworkStream stream, StartTlsResult result, string host)
        {
            string open = $"<stream:stream to='{host}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>";
            WriteRaw(stream, open, result);

            string features = ReadUntilAfter(stream, "<stream:features");
            result.Banner = features;

            WriteRaw(stream, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>", result);
            ReadUntilAfter(stream, "<proceed");
        }

        // PostgreSQL (protocol 3.0): SSLRequest -> single-byte 'S'/'N'.
        private static void NegotiatePostgreSql(NetworkStream stream, StartTlsResult result)
        {
            byte[] sslRequest = { 0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F }; // length 8, code 80877103
            stream.Write(sslRequest, 0, sslRequest.Length);
            result.Conversation.Add("C: SSLRequest");

            int response = stream.ReadByte();
            result.Conversation.Add($"S: 0x{(response >= 0 ? response : 0):X2}");
            if (response != 'S')
            {
                throw new InvalidOperationException(response == 'N'
                    ? "PostgreSQL server does not support SSL (response 'N')."
                    : "Unexpected PostgreSQL SSL response.");
            }
        }

        // -- helpers -------------------------------------------------------------------------------

        private static void Require(string line, string expectedPrefix, string what)
        {
            if (!line.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"{what} was unexpected: '{line}'.");
            }
        }

        private static string ReadLine(NetworkStream stream, StartTlsResult result)
        {
            var sb = new StringBuilder();
            int c;
            while ((c = stream.ReadByte()) >= 0)
            {
                if (c == '\n')
                {
                    break;
                }

                if (c != '\r')
                {
                    sb.Append((char)c);
                }
            }

            string line = sb.ToString();
            result.Conversation.Add("S: " + line);
            return line;
        }

        private static void WriteLine(NetworkStream stream, string text, StartTlsResult result)
        {
            result.Conversation.Add("C: " + text);
            byte[] bytes = Encoding.ASCII.GetBytes(text + "\r\n");
            stream.Write(bytes, 0, bytes.Length);
        }

        private static void WriteRaw(NetworkStream stream, string text, StartTlsResult result)
        {
            result.Conversation.Add("C: " + text);
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            stream.Write(bytes, 0, bytes.Length);
        }

        /// <summary>Reads byte-by-byte until <paramref name="marker"/> and a following '&gt;' have been seen.</summary>
        private static string ReadUntilAfter(NetworkStream stream, string marker)
        {
            var sb = new StringBuilder();
            int markerIndex = -1;
            while (true)
            {
                int c = stream.ReadByte();
                if (c < 0)
                {
                    break;
                }

                sb.Append((char)c);
                if (markerIndex < 0)
                {
                    int idx = sb.ToString().IndexOf(marker, StringComparison.Ordinal);
                    if (idx >= 0)
                    {
                        markerIndex = idx;
                    }
                }

                if (markerIndex >= 0 && sb.ToString().IndexOf('>', markerIndex) >= 0)
                {
                    break;
                }
            }

            return sb.ToString();
        }

        private static byte[] ReadLdapResponse(NetworkStream stream)
        {
            int tag = stream.ReadByte();
            int length = stream.ReadByte();
            if (tag != 0x30)
            {
                throw new InvalidOperationException($"Expected LDAP SEQUENCE (0x30), got 0x{tag:X2}.");
            }

            byte[] body = new byte[length];
            int read = 0;
            while (read < length)
            {
                int n = stream.Read(body, read, length - read);
                if (n <= 0)
                {
                    break;
                }

                read += n;
            }

            return body;
        }

        private static bool LdapResponseIsSuccess(byte[] body)
        {
            // Look for the ExtendedResponse resultCode ENUMERATED with value 0: 0x0a 0x01 0x00.
            for (int i = 0; i + 2 < body.Length; i++)
            {
                if (body[i] == 0x0a && body[i + 1] == 0x01 && body[i + 2] == 0x00)
                {
                    return true;
                }
            }

            return false;
        }
    }
}
