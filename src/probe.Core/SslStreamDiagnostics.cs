using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;

namespace probe.Core
{
    public sealed class SslExceptionInfo
    {
        public string Type { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;
        public string HResult { get; set; } = string.Empty;
    }

    public sealed class SslHandshakeProbeResult
    {
        public bool Success { get; set; }
        public string Host { get; set; } = string.Empty;
        public int Port { get; set; }
        public string Sni { get; set; } = string.Empty;
        public string AllowedProtocols { get; set; } = string.Empty;
        public List<string> RequestedApplicationProtocols { get; set; } = new();
        public long HandshakeMilliseconds { get; set; }
        public string NegotiatedProtocol { get; set; } = string.Empty;
        public string CipherAlgorithm { get; set; } = string.Empty;
        public int CipherStrength { get; set; }
        public string HashAlgorithm { get; set; } = string.Empty;
        public int HashStrength { get; set; }
        public string KeyExchangeAlgorithm { get; set; } = string.Empty;
        public int KeyExchangeStrength { get; set; }
        public string NegotiatedCipherSuite { get; set; } = string.Empty;
        public string NegotiatedApplicationProtocol { get; set; } = string.Empty;
        public string RemoteCertSubject { get; set; } = string.Empty;
        public string RemoteCertIssuer { get; set; } = string.Empty;
        public DateTimeOffset? RemoteCertNotAfter { get; set; }
        public List<SslExceptionInfo> ErrorChain { get; set; } = new();
    }

    public sealed class SslProtocolMatrixReport
    {
        public string Target { get; set; } = string.Empty;
        public PlaintextCheckResult PlaintextOn443 { get; set; } = new();
        public SslHandshakeProbeResult Tls13Only { get; set; } = new();
        public SslHandshakeProbeResult Tls12Only { get; set; } = new();
        public SslHandshakeProbeResult Tls12Or13 { get; set; } = new();
        public SslHandshakeProbeResult TlsNoSniTls12Or13 { get; set; } = new();
        public string Note { get; set; } = "ClientHello cipher list is not exposed by SslStream; use packet capture to see offered suites.";
    }

    public sealed class PlatformTlsEventInfo
    {
        public DateTimeOffset TimeCreated { get; set; }
        public int Id { get; set; }
        public string LevelDisplayName { get; set; } = string.Empty;
        public string Message { get; set; } = string.Empty;
    }

    public sealed class SslAlpnDiagnosticReport
    {
        public string Target { get; set; } = string.Empty;
        public PlaintextCheckResult PlaintextOn443 { get; set; } = new();
        public SslHandshakeProbeResult TlsBothNoAlpn { get; set; } = new();
        public SslHandshakeProbeResult TlsBothHttp11 { get; set; } = new();
        public SslHandshakeProbeResult TlsBothH2 { get; set; } = new();
        public SslHandshakeProbeResult Tls12Http11 { get; set; } = new();
        public SslHandshakeProbeResult Tls13H2 { get; set; } = new();
        public SslHandshakeProbeResult TlsNoSni { get; set; } = new();
        [JsonPropertyName("SchannelNewEvents")]
        public List<PlatformTlsEventInfo> NewPlatformTlsEvents { get; set; } = new();
        public string Note { get; set; } = "If you need the exact offered cipher list (ClientHello), use packet capture; SslStream exposes negotiated cipher only.";
    }

    public sealed class TlsRawExchangeRequest
    {
        public string Host { get; set; } = string.Empty;
        public int Port { get; set; } = 443;
        public string? Sni { get; set; }
        public SslProtocols AllowedProtocols { get; set; } = SslProtocols.Tls12 | SslProtocols.Tls13;
        public int TimeoutMs { get; set; } = 8000;
        public bool IgnoreCertificateErrors { get; set; }
        public List<string> ApplicationProtocols { get; set; } = new();
        public byte[] RequestBytes { get; set; } = Array.Empty<byte>();
        public int ReadBufferSize { get; set; } = 16384;
    }

    public sealed class TlsRawExchangeResult
    {
        public bool Success { get; set; }
        public SslHandshakeProbeResult Handshake { get; set; } = new();
        public byte[] RequestBytes { get; set; } = Array.Empty<byte>();
        public byte[] ResponseBytes { get; set; } = Array.Empty<byte>();
        public string ResponseTextUtf8 { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
        public List<SslExceptionInfo> ErrorChain { get; set; } = new();
    }

    public sealed class TlsHttpRequest
    {
        public string Host { get; set; } = string.Empty;
        public int Port { get; set; } = 443;
        public string? Sni { get; set; }
        public string Method { get; set; } = "GET";
        public string Path { get; set; } = "/";
        public Dictionary<string, string> Headers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public string Body { get; set; } = string.Empty;
        public string BodyEncodingName { get; set; } = "utf-8";
        public string ResponseEncodingName { get; set; } = "utf-8";
        public string UserAgent { get; set; } = "RawTlsHttp/1.0";
        public bool AddDefaultJsonContentType { get; set; } = true;
        public SslProtocols AllowedProtocols { get; set; } = SslProtocols.Tls12 | SslProtocols.Tls13;
        public int TimeoutMs { get; set; } = 8000;
        public bool IgnoreCertificateErrors { get; set; }
        public List<string> ApplicationProtocols { get; set; } = new();
    }

    public sealed class TlsHttpResponse
    {
        public bool Success { get; set; }
        public SslHandshakeProbeResult Handshake { get; set; } = new();
        public string StatusLine { get; set; } = string.Empty;
        public Dictionary<string, string> Headers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public byte[] ResponseBytes { get; set; } = Array.Empty<byte>();
        public string ResponseText { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
        public List<SslExceptionInfo> ErrorChain { get; set; } = new();
    }

    public static class SslStreamDiagnostics
    {
        public static SslHandshakeProbeResult ProbeHandshake(
            string host,
            int port,
            string? sni,
            SslProtocols allowedProtocols,
            int timeoutMs = 8000,
            bool ignoreCertificateErrors = false,
            IEnumerable<string>? applicationProtocols = null)
        {
            var requestedProtocols = applicationProtocols?.Where(p => !string.IsNullOrWhiteSpace(p)).ToList() ?? new List<string>();
            string sniName = sni ?? host;

            var result = new SslHandshakeProbeResult
            {
                Host = host,
                Port = port,
                Sni = sniName,
                AllowedProtocols = allowedProtocols.ToString(),
                RequestedApplicationProtocols = requestedProtocols
            };

            using var tcp = new TcpClient();
            Stream? netStream = null;
            SslStream? sslStream = null;
            var stopwatch = Stopwatch.StartNew();

            try
            {
                var connectTask = tcp.ConnectAsync(host, port);
                if (!connectTask.Wait(timeoutMs))
                {
                    throw new TimeoutException($"TCP connect timeout after {timeoutMs}ms");
                }

                tcp.NoDelay = true;
                netStream = tcp.GetStream();
                netStream.ReadTimeout = timeoutMs;
                netStream.WriteTimeout = timeoutMs;

                sslStream = new SslStream(
                    netStream,
                    false,
                    (_, _, _, errors) => ignoreCertificateErrors || errors == SslPolicyErrors.None);

                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = sniName,
                    EnabledSslProtocols = allowedProtocols,
                    CertificateRevocationCheckMode = X509RevocationMode.Online
                };

                if (requestedProtocols.Count > 0)
                {
                    options.ApplicationProtocols = new List<SslApplicationProtocol>();
                    foreach (string protocol in requestedProtocols)
                    {
                        options.ApplicationProtocols.Add(new SslApplicationProtocol(protocol));
                    }
                }

                sslStream.AuthenticateAsClient(options);
                stopwatch.Stop();

                result.Success = true;
                result.HandshakeMilliseconds = stopwatch.ElapsedMilliseconds;
                result.NegotiatedProtocol = sslStream.SslProtocol.ToString();
                result.CipherAlgorithm = sslStream.CipherAlgorithm.ToString();
                result.CipherStrength = sslStream.CipherStrength;
                result.HashAlgorithm = sslStream.HashAlgorithm.ToString();
                result.HashStrength = sslStream.HashStrength;
                result.KeyExchangeAlgorithm = sslStream.KeyExchangeAlgorithm.ToString();
                result.KeyExchangeStrength = sslStream.KeyExchangeStrength;
                result.NegotiatedCipherSuite = sslStream.NegotiatedCipherSuite.ToString();

                if (!sslStream.NegotiatedApplicationProtocol.Protocol.IsEmpty)
                {
                    result.NegotiatedApplicationProtocol = Encoding.ASCII.GetString(sslStream.NegotiatedApplicationProtocol.Protocol.Span);
                }

                if (sslStream.RemoteCertificate is not null)
                {
#pragma warning disable SYSLIB0057
                    var remoteCert = new X509Certificate2(sslStream.RemoteCertificate);
#pragma warning restore SYSLIB0057
                    result.RemoteCertSubject = remoteCert.Subject;
                    result.RemoteCertIssuer = remoteCert.Issuer;
                    result.RemoteCertNotAfter = new DateTimeOffset(remoteCert.NotAfter);
                }

                return result;
            }
            catch (Exception ex)
            {
                stopwatch.Stop();
                result.Success = false;
                result.HandshakeMilliseconds = stopwatch.ElapsedMilliseconds;
                result.ErrorChain = GetExceptionChain(ex);
                return result;
            }
            finally
            {
                sslStream?.Dispose();
                netStream?.Dispose();
                tcp.Dispose();
            }
        }

        public static SslProtocolMatrixReport RunProtocolMatrix(
            Uri targetUri,
            string? sni = null,
            int timeoutMs = 8000,
            bool ignoreCertificateErrors = false)
        {
            string host = targetUri.DnsSafeHost;
            int port = targetUri.IsDefaultPort ? 443 : targetUri.Port;
            string effectiveSni = sni ?? host;
            var tls13 = SslProtocols.Tls13;
            var tls12 = SslProtocols.Tls12;
            var both = tls12 | tls13;

            return new SslProtocolMatrixReport
            {
                Target = targetUri.ToString(),
                PlaintextOn443 = PlaintextChecker.CheckPlaintext(host, port, Math.Min(timeoutMs, 3000)),
                Tls13Only = ProbeHandshake(host, port, effectiveSni, tls13, timeoutMs, ignoreCertificateErrors),
                Tls12Only = ProbeHandshake(host, port, effectiveSni, tls12, timeoutMs, ignoreCertificateErrors),
                Tls12Or13 = ProbeHandshake(host, port, effectiveSni, both, timeoutMs, ignoreCertificateErrors),
                TlsNoSniTls12Or13 = ProbeHandshake(host, port, string.Empty, both, timeoutMs, ignoreCertificateErrors)
            };
        }

        public static SslAlpnDiagnosticReport RunAlpnDiagnostics(
            Uri targetUri,
            string? sni = null,
            int timeoutMs = 8000,
            bool ignoreCertificateErrors = false,
            int platformTlsLookbackSeconds = 90)
        {
            string host = targetUri.DnsSafeHost;
            int port = targetUri.IsDefaultPort ? 443 : targetUri.Port;
            string effectiveSni = sni ?? host;
            var tls13 = SslProtocols.Tls13;
            var tls12 = SslProtocols.Tls12;
            var both = tls12 | tls13;

            List<PlatformTlsEventInfo> pre = ReadPlatformTlsEvents(platformTlsLookbackSeconds);

            var report = new SslAlpnDiagnosticReport
            {
                Target = targetUri.ToString(),
                PlaintextOn443 = PlaintextChecker.CheckPlaintext(host, port, Math.Min(timeoutMs, 3000)),
                TlsBothNoAlpn = ProbeHandshake(host, port, effectiveSni, both, timeoutMs, ignoreCertificateErrors),
                TlsBothHttp11 = ProbeHandshake(host, port, effectiveSni, both, timeoutMs, ignoreCertificateErrors, ["http/1.1"]),
                TlsBothH2 = ProbeHandshake(host, port, effectiveSni, both, timeoutMs, ignoreCertificateErrors, ["h2", "http/1.1"]),
                Tls12Http11 = ProbeHandshake(host, port, effectiveSni, tls12, timeoutMs, ignoreCertificateErrors, ["http/1.1"]),
                Tls13H2 = ProbeHandshake(host, port, effectiveSni, tls13, timeoutMs, ignoreCertificateErrors, ["h2", "http/1.1"]),
                TlsNoSni = ProbeHandshake(host, port, string.Empty, both, timeoutMs, ignoreCertificateErrors, ["http/1.1"])
            };

            List<PlatformTlsEventInfo> post = ReadPlatformTlsEvents(platformTlsLookbackSeconds);
            report.NewPlatformTlsEvents = DiffPlatformTlsEvents(pre, post);
            return report;
        }

        public static TlsRawExchangeResult ExchangeRaw(TlsRawExchangeRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            var result = new TlsRawExchangeResult
            {
                RequestBytes = request.RequestBytes ?? Array.Empty<byte>()
            };

            if (string.IsNullOrWhiteSpace(request.Host))
            {
                result.ErrorMessage = "Host is required.";
                return result;
            }

            using var tcp = new TcpClient();
            Stream? netStream = null;
            SslStream? sslStream = null;

            try
            {
                result.Handshake = AuthenticateSslStream(
                    tcp,
                    request.Host,
                    request.Port,
                    request.Sni,
                    request.AllowedProtocols,
                    request.TimeoutMs,
                    request.IgnoreCertificateErrors,
                    request.ApplicationProtocols,
                    out netStream,
                    out sslStream);

                if (!result.Handshake.Success || sslStream is null)
                {
                    result.ErrorMessage = FirstError(result.Handshake);
                    result.ErrorChain = result.Handshake.ErrorChain;
                    return result;
                }

                if (result.RequestBytes.Length > 0)
                {
                    sslStream.Write(result.RequestBytes, 0, result.RequestBytes.Length);
                    sslStream.Flush();
                }

                using var ms = new MemoryStream();
                byte[] buffer = new byte[Math.Max(1024, request.ReadBufferSize)];
                while (true)
                {
                    int read = sslStream.Read(buffer, 0, buffer.Length);
                    if (read <= 0)
                    {
                        break;
                    }

                    ms.Write(buffer, 0, read);
                }

                result.ResponseBytes = ms.ToArray();
                result.ResponseTextUtf8 = Encoding.UTF8.GetString(result.ResponseBytes);
                result.Success = true;
                return result;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.ErrorMessage = ex.Message;
                result.ErrorChain = GetExceptionChain(ex);
                if (result.Handshake.Success)
                {
                    result.Handshake.ErrorChain = result.ErrorChain;
                }
                return result;
            }
            finally
            {
                sslStream?.Dispose();
                netStream?.Dispose();
            }
        }

        public static TlsHttpResponse SendHttpRequest(TlsHttpRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            Encoding bodyEncoding = Encoding.GetEncoding(request.BodyEncodingName);
            Encoding responseEncoding = Encoding.GetEncoding(request.ResponseEncodingName);
            byte[] bodyBytes = bodyEncoding.GetBytes(request.Body ?? string.Empty);

            var headerLines = new List<string>
            {
                $"{request.Method} {NormalizeHttpPath(request.Path)} HTTP/1.1",
                $"Host: {request.Host}",
                "Connection: close"
            };

            if (!string.IsNullOrWhiteSpace(request.UserAgent))
            {
                headerLines.Add($"User-Agent: {request.UserAgent}");
            }

            bool hasContentType = false;
            foreach ((string key, string value) in request.Headers)
            {
                if (string.Equals(key, "Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    hasContentType = true;
                }

                headerLines.Add($"{key}: {value}");
            }

            if ((request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                || request.Method.Equals("PUT", StringComparison.OrdinalIgnoreCase)
                || bodyBytes.Length > 0))
            {
                if (request.AddDefaultJsonContentType && !hasContentType)
                {
                    headerLines.Add("Content-Type: application/json; charset=utf-8");
                }

                headerLines.Add($"Content-Length: {bodyBytes.Length}");
            }

            string requestText = string.Join("\r\n", headerLines) + "\r\n\r\n";
            byte[] requestHeaderBytes = Encoding.ASCII.GetBytes(requestText);
            byte[] requestBytes = new byte[requestHeaderBytes.Length + bodyBytes.Length];
            Buffer.BlockCopy(requestHeaderBytes, 0, requestBytes, 0, requestHeaderBytes.Length);
            if (bodyBytes.Length > 0)
            {
                Buffer.BlockCopy(bodyBytes, 0, requestBytes, requestHeaderBytes.Length, bodyBytes.Length);
            }

            var exchange = ExchangeRaw(new TlsRawExchangeRequest
            {
                Host = request.Host,
                Port = request.Port,
                Sni = request.Sni,
                AllowedProtocols = request.AllowedProtocols,
                TimeoutMs = request.TimeoutMs,
                IgnoreCertificateErrors = request.IgnoreCertificateErrors,
                ApplicationProtocols = request.ApplicationProtocols,
                RequestBytes = requestBytes
            });

            var response = new TlsHttpResponse
            {
                Success = exchange.Success,
                Handshake = exchange.Handshake,
                ResponseBytes = exchange.ResponseBytes,
                ResponseText = responseEncoding.GetString(exchange.ResponseBytes),
                ErrorMessage = exchange.ErrorMessage,
                ErrorChain = exchange.ErrorChain
            };

            PopulateHttpMetadata(response);
            return response;
        }

        private static List<SslExceptionInfo> GetExceptionChain(Exception exception)
        {
            var chain = new List<SslExceptionInfo>();
            Exception? current = exception;
            int depth = 0;

            while (current is not null && depth < 12)
            {
                chain.Add(new SslExceptionInfo
                {
                    Type = current.GetType().FullName ?? current.GetType().Name,
                    Message = current.Message,
                    HResult = $"0x{unchecked((uint)current.HResult):X8}"
                });

                current = current.InnerException;
                depth++;
            }

            return chain;
        }

        private static List<PlatformTlsEventInfo> ReadPlatformTlsEvents(int lookbackSeconds)
        {
            if (!OperatingSystem.IsWindows())
            {
                return new List<PlatformTlsEventInfo>();
            }

            DateTime start = DateTime.Now.AddSeconds(-1 * Math.Abs(lookbackSeconds));
            string query = $"*[System[Provider[@Name='Schannel'] and TimeCreated[@SystemTime>='{start.ToUniversalTime():O}']]]";
            var events = new List<PlatformTlsEventInfo>();

            try
            {
                using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, query));
                for (EventRecord? record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
                {
                    using (record)
                    {
                        events.Add(new PlatformTlsEventInfo
                        {
                            TimeCreated = record.TimeCreated.HasValue
                                ? new DateTimeOffset(record.TimeCreated.Value)
                                : DateTimeOffset.MinValue,
                            Id = record.Id,
                            LevelDisplayName = record.LevelDisplayName ?? string.Empty,
                            Message = record.FormatDescription() ?? string.Empty
                        });
                    }
                }
            }
            catch
            {
                return new List<PlatformTlsEventInfo>();
            }

            events.Sort((left, right) => right.TimeCreated.CompareTo(left.TimeCreated));
            return events;
        }

        private static List<PlatformTlsEventInfo> DiffPlatformTlsEvents(List<PlatformTlsEventInfo> pre, List<PlatformTlsEventInfo> post)
        {
            var preKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (PlatformTlsEventInfo entry in pre)
            {
                preKeys.Add(GetPlatformTlsEventKey(entry));
            }

            var delta = new List<PlatformTlsEventInfo>();
            foreach (PlatformTlsEventInfo entry in post)
            {
                if (!preKeys.Contains(GetPlatformTlsEventKey(entry)))
                {
                    delta.Add(entry);
                }
            }

            if (delta.Count > 8)
            {
                delta = delta.GetRange(0, 8);
            }

            return delta;
        }

        private static string GetPlatformTlsEventKey(PlatformTlsEventInfo entry)
        {
            return $"{entry.TimeCreated.UtcTicks}|{entry.Id}|{entry.Message.GetHashCode()}";
        }

        private static SslHandshakeProbeResult AuthenticateSslStream(
            TcpClient tcp,
            string host,
            int port,
            string? sni,
            SslProtocols allowedProtocols,
            int timeoutMs,
            bool ignoreCertificateErrors,
            IEnumerable<string>? applicationProtocols,
            out Stream? netStream,
            out SslStream? sslStream)
        {
            var requestedProtocols = applicationProtocols?.Where(p => !string.IsNullOrWhiteSpace(p)).ToList() ?? new List<string>();
            string sniName = sni ?? host;

            var result = new SslHandshakeProbeResult
            {
                Host = host,
                Port = port,
                Sni = sniName,
                AllowedProtocols = allowedProtocols.ToString(),
                RequestedApplicationProtocols = requestedProtocols
            };

            netStream = null;
            sslStream = null;
            var stopwatch = Stopwatch.StartNew();

            try
            {
                var connectTask = tcp.ConnectAsync(host, port);
                if (!connectTask.Wait(timeoutMs))
                {
                    throw new TimeoutException($"TCP connect timeout after {timeoutMs}ms");
                }

                tcp.NoDelay = true;
                netStream = tcp.GetStream();
                netStream.ReadTimeout = timeoutMs;
                netStream.WriteTimeout = timeoutMs;

                sslStream = new SslStream(
                    netStream,
                    false,
                    (_, _, _, errors) => ignoreCertificateErrors || errors == SslPolicyErrors.None);

                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = sniName,
                    EnabledSslProtocols = allowedProtocols,
                    CertificateRevocationCheckMode = X509RevocationMode.Online
                };

                if (requestedProtocols.Count > 0)
                {
                    options.ApplicationProtocols = new List<SslApplicationProtocol>();
                    foreach (string protocol in requestedProtocols)
                    {
                        options.ApplicationProtocols.Add(new SslApplicationProtocol(protocol));
                    }
                }

                sslStream.AuthenticateAsClient(options);
                stopwatch.Stop();

                result.Success = true;
                result.HandshakeMilliseconds = stopwatch.ElapsedMilliseconds;
                result.NegotiatedProtocol = sslStream.SslProtocol.ToString();
                result.CipherAlgorithm = sslStream.CipherAlgorithm.ToString();
                result.CipherStrength = sslStream.CipherStrength;
                result.HashAlgorithm = sslStream.HashAlgorithm.ToString();
                result.HashStrength = sslStream.HashStrength;
                result.KeyExchangeAlgorithm = sslStream.KeyExchangeAlgorithm.ToString();
                result.KeyExchangeStrength = sslStream.KeyExchangeStrength;
                result.NegotiatedCipherSuite = sslStream.NegotiatedCipherSuite.ToString();

                if (!sslStream.NegotiatedApplicationProtocol.Protocol.IsEmpty)
                {
                    result.NegotiatedApplicationProtocol = Encoding.ASCII.GetString(sslStream.NegotiatedApplicationProtocol.Protocol.Span);
                }

                if (sslStream.RemoteCertificate is not null)
                {
#pragma warning disable SYSLIB0057
                    var remoteCert = new X509Certificate2(sslStream.RemoteCertificate);
#pragma warning restore SYSLIB0057
                    result.RemoteCertSubject = remoteCert.Subject;
                    result.RemoteCertIssuer = remoteCert.Issuer;
                    result.RemoteCertNotAfter = new DateTimeOffset(remoteCert.NotAfter);
                }

                return result;
            }
            catch (Exception ex)
            {
                stopwatch.Stop();
                result.Success = false;
                result.HandshakeMilliseconds = stopwatch.ElapsedMilliseconds;
                result.ErrorChain = GetExceptionChain(ex);
                sslStream?.Dispose();
                netStream?.Dispose();
                sslStream = null;
                netStream = null;
                return result;
            }
        }

        private static string NormalizeHttpPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return "/";
            }

            return path.StartsWith("/", StringComparison.Ordinal) ? path : "/" + path;
        }

        private static void PopulateHttpMetadata(TlsHttpResponse response)
        {
            if (response.ResponseBytes.Length == 0)
            {
                return;
            }

            string responseText = response.ResponseText;
            int headerEnd = responseText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd < 0)
            {
                return;
            }

            string headerBlock = responseText.Substring(0, headerEnd);
            string[] lines = headerBlock.Split(["\r\n"], StringSplitOptions.None);
            if (lines.Length == 0)
            {
                return;
            }

            response.StatusLine = lines[0];
            for (int i = 1; i < lines.Length; i++)
            {
                string line = lines[i];
                int sep = line.IndexOf(':');
                if (sep <= 0)
                {
                    continue;
                }

                string key = line.Substring(0, sep).Trim();
                string value = line.Substring(sep + 1).Trim();
                response.Headers[key] = value;
            }
        }

        private static string FirstError(SslHandshakeProbeResult handshake)
        {
            if (handshake.ErrorChain.Count > 0)
            {
                return handshake.ErrorChain[0].Message;
            }

            return "TLS handshake failed.";
        }
    }
}
