using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace probe.Core
{
    /// <summary>A generated client certificate and its private key, for mTLS (TLS 1.3 client authentication).</summary>
    public sealed class TlsClientCertificate
    {
        /// <summary>DER-encoded certificate (the bytes sent in the Certificate handshake message).</summary>
        public byte[] Der { get; init; } = Array.Empty<byte>();
        /// <summary>The private key used to sign the CertificateVerify message.</summary>
        public ECDsa Key { get; init; } = null!;
        /// <summary>The signature scheme this certificate uses (ecdsa_secp256r1_sha256).</summary>
        public ushort SignatureScheme { get; init; } = 0x0403;
    }

    /// <summary>
    /// Generates a self-signed client certificate for TLS 1.3 mTLS. The certificate uses an
    /// ECDSA P-256 key with the clientAuth extended key usage, signed with ecdsa_secp256r1_sha256.
    /// </summary>
    public static class TlsClientCertificateGenerator
    {
        public static TlsClientCertificate Generate(string commonName = "tls-probing-client")
        {
            ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false)); // clientAuth

            using X509Certificate2 cert = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            return new TlsClientCertificate
            {
                Der = cert.RawData,
                Key = key,
                SignatureScheme = 0x0403, // ecdsa_secp256r1_sha256
            };
        }

        /// <summary>
        /// Builds the client Certificate handshake message (RFC 8446 section 4.4.2): the
        /// certificate_request_context (empty) followed by a single-certificate list.
        /// </summary>
        public static byte[] BuildCertificateMessage(byte[] certificateDer)
        {
            // certificate_request_context<0..2^8-1> = 0 (empty)
            // certificate_list: [cert_len(3)][cert][extensions_len(2)=0]
            int certListLength = 3 + certificateDer.Length + 2;
            byte[] message = new byte[4 + 1 + 3 + certListLength];
            int offset = 0;
            message[offset++] = 0x0b; // Certificate
            message[offset++] = (byte)((1 + 3 + certListLength) >> 16);
            message[offset++] = (byte)((1 + 3 + certListLength) >> 8);
            message[offset++] = (byte)(1 + 3 + certListLength);

            message[offset++] = 0x00; // certificate_request_context length = 0

            message[offset++] = (byte)(certListLength >> 16);
            message[offset++] = (byte)(certListLength >> 8);
            message[offset++] = (byte)certListLength;

            message[offset++] = (byte)(certificateDer.Length >> 16);
            message[offset++] = (byte)(certificateDer.Length >> 8);
            message[offset++] = (byte)certificateDer.Length;
            certificateDer.CopyTo(message, offset);
            offset += certificateDer.Length;

            message[offset++] = 0x00; // extensions length = 0
            message[offset] = 0x00;

            return message;
        }
    }
}
