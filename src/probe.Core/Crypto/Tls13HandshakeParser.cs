using System;
using System.Collections.Generic;

namespace probe.Core
{
    /// <summary>Decrypted TLS 1.3 handshake messages captured after ServerHello.</summary>
    public sealed class Tls13DecryptedHandshake
    {
        public byte[]? EncryptedExtensions { get; set; }
        public byte[]? CertificateMessage { get; set; }
        public byte[]? CertificateVerify { get; set; }
        public byte[]? Finished { get; set; }
        /// <summary>Raw CertificateRequest message, present when the server requests client authentication.</summary>
        public byte[]? CertificateRequest { get; set; }
        /// <summary>Signature schemes the server accepts for the client certificate (from CertificateRequest).</summary>
        public List<ushort> ClientSignatureAlgorithms { get; set; } = new();
        /// <summary>DER-encoded distinguished names of acceptable client-certificate CAs (from CertificateRequest).</summary>
        public List<byte[]> ClientCertificateAuthorities { get; set; } = new();
        /// <summary>DER certificate bytes extracted from the Certificate handshake message.</summary>
        public List<byte[]> Certificates { get; set; } = new();
        /// <summary>Parsed certificate fields for each extracted DER certificate.</summary>
        public List<TlsCertificateInfo> ParsedCertificates { get; set; } = new();
        /// <summary>Diagnostic trace of the records read while decrypting (type and payload length).</summary>
        public List<string> RecordTrace { get; set; } = new();
    }

    /// <summary>
    /// Parses decrypted TLS 1.3 handshake fragments into their constituent messages, and
    /// extracts the DER certificate chain from a Certificate message (RFC 8446 section 4.4.2).
    /// </summary>
    public static class Tls13HandshakeParser
    {
        public static Tls13DecryptedHandshake Parse(IEnumerable<byte[]> handshakeFragments)
        {
            var result = new Tls13DecryptedHandshake();
            foreach (byte[] fragment in handshakeFragments)
            {
                int offset = 0;
                while (offset + 4 <= fragment.Length)
                {
                    byte type = fragment[offset];
                    int length = (fragment[offset + 1] << 16) | (fragment[offset + 2] << 8) | fragment[offset + 3];
                    if (offset + 4 + length > fragment.Length)
                    {
                        break;
                    }

                    byte[] body = fragment.AsSpan(offset + 4, length).ToArray();
                    byte[] message = fragment.AsSpan(offset, 4 + length).ToArray();

                    switch (type)
                    {
                        case 8: // EncryptedExtensions
                            result.EncryptedExtensions = message;
                            break;
                        case 11: // Certificate
                            result.CertificateMessage = message;
                            {
                                List<byte[]> certs = ExtractCertificates(body);
                                result.Certificates.AddRange(certs);
                                foreach (byte[] der in certs)
                                {
                                    result.ParsedCertificates.Add(CertificateParser.Parse(der));
                                }
                            }

                            break;
                        case 13: // CertificateRequest
                            result.CertificateRequest = message;
                            ParseCertificateRequest(body, result);
                            break;
                        case 15: // CertificateVerify
                            result.CertificateVerify = message;
                            break;
                        case 20: // Finished
                            result.Finished = message;
                            break;
                    }

                    offset += 4 + length;
                }
            }

            return result;
        }

        private static void ParseCertificateRequest(byte[] body, Tls13DecryptedHandshake result)
        {
            // CertificateRequest: certificate_request_context<0..2^8-1> + extensions<2..2^16-1>.
            if (body.Length < 1)
            {
                return;
            }

            int offset = 0;
            int contextLength = body[offset];
            offset += 1 + contextLength;
            if (offset + 2 > body.Length)
            {
                return;
            }

            int extensionsLength = (body[offset] << 8) | body[offset + 1];
            offset += 2;
            int end = offset + extensionsLength;

            while (offset + 4 <= end)
            {
                ushort type = (ushort)((body[offset] << 8) | body[offset + 1]);
                ushort length = (ushort)((body[offset + 2] << 8) | body[offset + 3]);
                offset += 4;
                if (offset + length > end)
                {
                    break;
                }

                if (type == 0x000d) // signature_algorithms
                {
                    int listLength = (body[offset] << 8) | body[offset + 1];
                    for (int i = offset + 2; i + 2 <= offset + 2 + listLength; i += 2)
                    {
                        result.ClientSignatureAlgorithms.Add((ushort)((body[i] << 8) | body[i + 1]));
                    }
                }
                else if (type == 0x002f) // certificate_authorities
                {
                    int listLength = (body[offset] << 8) | body[offset + 1];
                    int caEnd = offset + 2 + listLength;
                    int caOffset = offset + 2;
                    while (caOffset + 2 <= caEnd)
                    {
                        int dnLength = (body[caOffset] << 8) | body[caOffset + 1];
                        caOffset += 2;
                        if (caOffset + dnLength > caEnd)
                        {
                            break;
                        }

                        result.ClientCertificateAuthorities.Add(body.AsSpan(caOffset, dnLength).ToArray());
                        caOffset += dnLength;
                    }
                }

                offset += length;
            }
        }

        public static List<byte[]> ExtractCertificates(byte[] certificateBody)
        {
            var certs = new List<byte[]>();
            int offset = 0;

            // certificate_request_context<0..2^8-1>
            if (offset + 1 > certificateBody.Length)
            {
                return certs;
            }

            int contextLength = certificateBody[offset];
            offset += 1 + contextLength;
            if (offset > certificateBody.Length)
            {
                return certs;
            }

            // certificate_list<0..2^24-1>
            if (offset + 3 > certificateBody.Length)
            {
                return certs;
            }

            int listLength = (certificateBody[offset] << 16) | (certificateBody[offset + 1] << 8) | certificateBody[offset + 2];
            offset += 3;
            int listEnd = offset + listLength;

            while (offset + 3 <= listEnd)
            {
                int certLength = (certificateBody[offset] << 16) | (certificateBody[offset + 1] << 8) | certificateBody[offset + 2];
                offset += 3;
                if (offset + certLength > listEnd)
                {
                    break;
                }

                certs.Add(certificateBody.AsSpan(offset, certLength).ToArray());
                offset += certLength;

                // extensions<0..2^16-1>
                if (offset + 2 > listEnd)
                {
                    break;
                }

                int extLength = (certificateBody[offset] << 8) | certificateBody[offset + 1];
                offset += 2 + extLength;
            }

            return certs;
        }
    }
}
