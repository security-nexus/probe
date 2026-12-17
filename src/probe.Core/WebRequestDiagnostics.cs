using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace probe.Core
{
    public sealed class WebProxyOptions
    {
        public bool UseProxy { get; set; }
        public string ProxyUri { get; set; } = string.Empty;
        public bool UseDefaultCredentials { get; set; }
    }

    public sealed class WebTlsRequest
    {
        public string Url { get; set; } = string.Empty;
        public string Method { get; set; } = "GET";
        public Dictionary<string, string> Headers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public string Body { get; set; } = string.Empty;
        public string BodyEncodingName { get; set; } = "utf-8";
        public string ResponseEncodingName { get; set; } = "utf-8";
        public int TimeoutMs { get; set; } = 15000;
        public bool CaptureCertificates { get; set; }
        public bool IgnoreCertificateErrors { get; set; } = true;
        public SslProtocols AllowedProtocols { get; set; } = SslProtocols.Tls12;
        public WebProxyOptions Proxy { get; set; } = new();
    }

    public sealed class WebTlsResponse
    {
        public bool Success { get; set; }
        public bool ResponseReceived { get; set; }
        public int? StatusCode { get; set; }
        public string ReasonPhrase { get; set; } = string.Empty;
        public string ResponseBody { get; set; } = string.Empty;
        public byte[] ResponseBytes { get; set; } = Array.Empty<byte>();
        public string ErrorMessage { get; set; } = string.Empty;
        public string PolicyErrors { get; set; } = string.Empty;
        public ServerCertChainResult CertificateChain { get; set; } = new();
        public List<SslExceptionInfo> ErrorChain { get; set; } = new();
    }

    public sealed class CertificateArtifactOptions
    {
        public string Pkcs7Path { get; set; } = string.Empty;
        public string PolicyErrorsPath { get; set; } = string.Empty;
        public string IndividualCertificateDirectory { get; set; } = string.Empty;
        public string IndividualCertificateBaseName { get; set; } = "Certinfo";
    }

    public static class WebRequestDiagnostics
    {
        public static WebTlsResponse Send(WebTlsRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            var result = new WebTlsResponse();
            var capturedChain = new ServerCertChainResult();
            var certCollection = new X509Certificate2Collection();

            if (string.IsNullOrWhiteSpace(request.Url))
            {
                result.ErrorMessage = "Url is required.";
                return result;
            }

            var handler = new HttpClientHandler();
            ConfigureProxy(handler, request.Proxy);
            ConfigureProtocols(handler, request.AllowedProtocols);

            handler.ServerCertificateCustomValidationCallback = (_, certificate, chain, errors) =>
            {
                result.PolicyErrors = errors.ToString();

                if (request.CaptureCertificates)
                {
                    CaptureCertificates(capturedChain, certCollection, certificate, chain);
                }

                return request.IgnoreCertificateErrors || errors == SslPolicyErrors.None;
            };

            try
            {
                using var client = new HttpClient(handler)
                {
                    Timeout = TimeSpan.FromMilliseconds(request.TimeoutMs)
                };

                using var message = new HttpRequestMessage(new HttpMethod(request.Method), request.Url);

                // Create the final request content first so that content headers (e.g. Content-Type)
                // attach to the object that actually carries the body rather than a throwaway
                // empty content that is later replaced.
                if (!string.IsNullOrEmpty(request.Body))
                {
                    byte[] bodyBytes = Encoding.GetEncoding(request.BodyEncodingName).GetBytes(request.Body);
                    message.Content = new ByteArrayContent(bodyBytes);
                }

                foreach ((string key, string value) in request.Headers)
                {
                    if (!message.Headers.TryAddWithoutValidation(key, value))
                    {
                        if (message.Content is null)
                        {
                            message.Content = new ByteArrayContent(Array.Empty<byte>());
                        }

                        message.Content.Headers.TryAddWithoutValidation(key, value);
                    }
                }

                using HttpResponseMessage response = client.Send(message);
                PopulateResponse(result, response, request.ResponseEncodingName);
                result.Success = response.IsSuccessStatusCode;
            }
            catch (HttpRequestException ex) when (ex.StatusCode.HasValue)
            {
                result.Success = false;
                result.ErrorMessage = ex.Message;
                result.ErrorChain = GetExceptionChain(ex);
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.ErrorMessage = ex.Message;
                result.ErrorChain = GetExceptionChain(ex);
            }
            finally
            {
                FinalizeCertificateCapture(result, capturedChain, certCollection);
                handler.Dispose();
            }

            return result;
        }

        public static void SaveCertificateArtifacts(WebTlsResponse response, CertificateArtifactOptions options)
        {
            ArgumentNullException.ThrowIfNull(response);
            ArgumentNullException.ThrowIfNull(options);

            if (response.CertificateChain.Pkcs7Data.Length > 0 && !string.IsNullOrWhiteSpace(options.Pkcs7Path))
            {
                EnsureParentDirectory(options.Pkcs7Path);
                File.WriteAllBytes(options.Pkcs7Path, response.CertificateChain.Pkcs7Data);
            }

            if (!string.IsNullOrWhiteSpace(options.PolicyErrorsPath))
            {
                EnsureParentDirectory(options.PolicyErrorsPath);
                File.AppendAllText(options.PolicyErrorsPath, response.PolicyErrors + Environment.NewLine, Encoding.UTF8);
            }

            if (!string.IsNullOrWhiteSpace(options.IndividualCertificateDirectory))
            {
                Directory.CreateDirectory(options.IndividualCertificateDirectory);
                for (int i = 0; i < response.CertificateChain.Certificates.Count; i++)
                {
                    string path = Path.Combine(
                        options.IndividualCertificateDirectory,
                        $"{options.IndividualCertificateBaseName}_{i}.cer");
                    File.WriteAllBytes(path, response.CertificateChain.Certificates[i]);
                }
            }
        }

        private static void ConfigureProxy(HttpClientHandler handler, WebProxyOptions options)
        {
            if (!options.UseProxy || string.IsNullOrWhiteSpace(options.ProxyUri))
            {
                return;
            }

            var proxy = new WebProxy(options.ProxyUri, true);
            if (options.UseDefaultCredentials)
            {
                proxy.Credentials = CredentialCache.DefaultNetworkCredentials;
            }

            handler.UseProxy = true;
            handler.Proxy = proxy;
            if (options.UseDefaultCredentials)
            {
                handler.DefaultProxyCredentials = CredentialCache.DefaultNetworkCredentials;
            }
        }

        private static void ConfigureProtocols(HttpClientHandler handler, SslProtocols protocols)
        {
            handler.SslProtocols = protocols;
        }

        private static void CaptureCertificates(
            ServerCertChainResult capturedChain,
            X509Certificate2Collection certCollection,
            X509Certificate2? certificate,
            X509Chain? chain)
        {
            if (chain is not null && chain.ChainElements.Count > 0)
            {
                foreach (X509ChainElement element in chain.ChainElements)
                {
                    byte[] certBytes = element.Certificate.Export(X509ContentType.Cert);
#pragma warning disable SYSLIB0057
                    certCollection.Add(new X509Certificate2(certBytes));
#pragma warning restore SYSLIB0057
                    capturedChain.Certificates.Add(certBytes);
                }
            }
            else if (certificate is not null)
            {
                byte[] certBytes = certificate.Export(X509ContentType.Cert);
#pragma warning disable SYSLIB0057
                certCollection.Add(new X509Certificate2(certBytes));
#pragma warning restore SYSLIB0057
                capturedChain.Certificates.Add(certBytes);
            }
        }

        private static void FinalizeCertificateCapture(
            WebTlsResponse result,
            ServerCertChainResult capturedChain,
            X509Certificate2Collection certCollection)
        {
            if (capturedChain.Certificates.Count > 0)
            {
                capturedChain.Success = true;
                try
                {
                    var exportCollection = new X509Certificate2Collection();
                    foreach (byte[] certBytes in capturedChain.Certificates)
                    {
#pragma warning disable SYSLIB0057
                        exportCollection.Add(new X509Certificate2(certBytes));
#pragma warning restore SYSLIB0057
                    }

#pragma warning disable SYSLIB0057
                    byte[]? pkcs7 = exportCollection.Export(X509ContentType.Pkcs7);
#pragma warning restore SYSLIB0057
                    if (pkcs7 is not null)
                    {
                        capturedChain.Pkcs7Data = pkcs7;
                    }
                }
                catch (Exception ex)
                {
                    capturedChain.ErrorMessage = ex.Message;
                }
            }
            else if (string.IsNullOrEmpty(capturedChain.ErrorMessage))
            {
                capturedChain.ErrorMessage = "No certificates captured.";
            }

            result.CertificateChain = capturedChain;
        }

        private static void PopulateResponse(WebTlsResponse result, HttpResponseMessage response, string responseEncodingName)
        {
            result.ResponseReceived = true;
            result.StatusCode = (int)response.StatusCode;
            result.ReasonPhrase = response.ReasonPhrase ?? string.Empty;

            byte[] responseBytes = response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            result.ResponseBytes = responseBytes;
            result.ResponseBody = Encoding.GetEncoding(responseEncodingName).GetString(responseBytes);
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

        private static void EnsureParentDirectory(string path)
        {
            string? directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }
        }
    }
}
