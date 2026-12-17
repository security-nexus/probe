using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace probe.Core
{
    public class PlaintextCheckResult
    {
        public bool IsPlaintext { get; set; }
        public string Note { get; set; } = string.Empty;
        public string Snippet { get; set; } = string.Empty;
    }

    public class ServerCertChainResult
    {
        public bool Success { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
        public List<byte[]> Certificates { get; set; } = new();
        public byte[] Pkcs7Data { get; set; } = Array.Empty<byte>();
    }

    public static class PlaintextChecker
    {
        public static PlaintextCheckResult CheckPlaintext(string host, int port, int timeoutMs)
        {
            using var tcp = new TcpClient();
            try
            {
                var connectTask = tcp.ConnectAsync(host, port);
                if (!connectTask.Wait(timeoutMs))
                {
                    return new PlaintextCheckResult { IsPlaintext = false, Note = "TCP connect timeout" };
                }

                using var stream = tcp.GetStream();
                stream.ReadTimeout = timeoutMs;
                stream.WriteTimeout = timeoutMs;

                string req = $"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n";
                byte[] requestBytes = Encoding.ASCII.GetBytes(req);
                stream.Write(requestBytes, 0, requestBytes.Length);
                stream.Flush();

                byte[] buffer = new byte[2048];
                int read = stream.Read(buffer, 0, buffer.Length);
                if (read <= 0)
                {
                    return new PlaintextCheckResult { IsPlaintext = false, Note = "No plaintext response" };
                }

                string txt = Encoding.ASCII.GetString(buffer, 0, read);
                bool isHttp = txt.StartsWith("HTTP/") || Regex.IsMatch(txt, @"^\w+/\d\.\d\s+\d{3}");

                return new PlaintextCheckResult
                {
                    IsPlaintext = isHttp,
                    Note = isHttp ? $"Received plaintext HTTP on port {port}" : $"Received plaintext bytes on port {port} (non-HTTP)",
                    Snippet = txt.Substring(0, Math.Min(300, txt.Length))
                };
            }
            catch (Exception ex)
            {
                return new PlaintextCheckResult { IsPlaintext = false, Note = "Exception: " + ex.Message };
            }
        }
    }

    public static class CertChainDownloader
    {
        public static ServerCertChainResult GetServerCertificates(string host, int port, int timeoutMs)
        {
            var result = new ServerCertChainResult();
            using var tcp = new TcpClient();
            try
            {
                var connectTask = tcp.ConnectAsync(host, port);
                if (!connectTask.Wait(timeoutMs))
                {
                    result.ErrorMessage = "TCP connection timeout";
                    return result;
                }

                using var netStream = tcp.GetStream();
                netStream.ReadTimeout = timeoutMs;
                netStream.WriteTimeout = timeoutMs;

                var certsCollection = new X509Certificate2Collection();

                using var sslStream = new SslStream(
                    netStream,
                    false,
                    (sender, certificate, chain, errors) =>
                    {
                        if (chain != null)
                        {
                            foreach (X509ChainElement element in chain.ChainElements)
                            {
                                certsCollection.Add(element.Certificate);
                                result.Certificates.Add(element.Certificate.Export(X509ContentType.Cert));
                            }
                        }
                        else if (certificate != null)
                        {
#pragma warning disable SYSLIB0057
                            var cert2 = new X509Certificate2(certificate);
#pragma warning restore SYSLIB0057
                            certsCollection.Add(cert2);
                            result.Certificates.Add(cert2.Export(X509ContentType.Cert));
                        }
                        return true; // Ignore errors, we just want to download the chain
                    });

                try
                {
                    SslProtocols protocols = (SslProtocols)(3072 | 12288); // TLS 1.2 | TLS 1.3
                    sslStream.AuthenticateAsClient(host, null, protocols, false);
                }
                catch
                {
                    // Validation callback returns true, so we normally still capture elements.
                }

                if (certsCollection.Count > 0)
                {
                    try
                    {
#pragma warning disable SYSLIB0057
                        byte[]? pkcs7 = certsCollection.Export(X509ContentType.Pkcs7);
                        if (pkcs7 != null) result.Pkcs7Data = pkcs7;
#pragma warning restore SYSLIB0057
                    }
                    catch (Exception) { /* Ignored if Pkcs7 export fails */ }
                    
                    result.Success = true;
                }
                else
                {
                    result.ErrorMessage = "No certificates captured in validation callback.";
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
